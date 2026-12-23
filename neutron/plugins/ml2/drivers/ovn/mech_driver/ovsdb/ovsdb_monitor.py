# Copyright 2016 Red Hat, Inc.
#
#    Licensed under the Apache License, Version 2.0 (the "License"); you may
#    not use this file except in compliance with the License. You may obtain
#    a copy of the License at
#
#         http://www.apache.org/licenses/LICENSE-2.0
#
#    Unless required by applicable law or agreed to in writing, software
#    distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
#    WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
#    License for the specific language governing permissions and limitations
#    under the License.

import abc
import datetime

import netaddr
from neutron_lib import constants as n_const
from neutron_lib import context as neutron_context
from neutron_lib.exceptions import agent as agent_exc
from neutron_lib.plugins import constants
from neutron_lib.plugins import directory
from neutron_lib.plugins.ml2 import ovs_constants
from neutron_lib.utils import helpers
from oslo_config import cfg
from oslo_log import log
from oslo_utils import strutils
from oslo_utils import timeutils
from ovs.stream import Stream
from ovsdbapp.backend.ovs_idl import connection
from ovsdbapp.backend.ovs_idl import event as row_event
from ovsdbapp.backend.ovs_idl import idlutils

from neutron.common.ovn import constants as ovn_const
from neutron.common.ovn import exceptions
from neutron.common.ovn import hash_ring_manager
from neutron.common.ovn import utils
from neutron.conf.plugins.ml2.drivers.ovn import ovn_conf
from neutron.db import ovn_hash_ring_db
from neutron.objects import router as router_obj
from neutron.plugins.ml2.drivers.ovn.agent import neutron_agent as n_agent
from neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb.extensions import \
    placement
from neutron.services.portforwarding import constants as pf_const


CONF = cfg.CONF
LOG = log.getLogger(__name__)


class ChassisEvent(row_event.RowEvent):
    """Chassis create update delete event."""
    table: str = 'Chassis'
    events: tuple[str, ...] = (row_event.RowEvent.ROW_CREATE,
                               row_event.RowEvent.ROW_UPDATE,
                               row_event.RowEvent.ROW_DELETE)

    def __init__(self, driver):
        self.driver = driver
        self.l3_plugin = directory.get_plugin(constants.L3)
        super().__init__(self.events, self.table, None)

    def _get_ha_chassis_groups_within_azs(self, az_hints,
                                          include_routers_without_azs=True):
        """Find all HA Chassis groups that are within the given AZs.

        A router HA Chassis Group without AZ hints can be hosted on any
        gateway chassis, regardless of the chassis AZs (see
        ``utils.filter_candidates_for_ha_chassis_group``).

        :param az_hints: A list of availability zones hints
        :param include_routers_without_azs: if True, the router HA Chassis
               Groups without AZ hints are always returned; if False, they
               are never returned
        :returns: A set with the HA Chassis Groups objects
        """
        ha_chassis_list = []
        for hcg in self.driver.nb_ovn.db_list_rows(
                'HA_Chassis_Group').execute(check_error=True):
            if not hcg.name.startswith(ovn_const.OVN_NAME_PREFIX):
                continue

            net_id = hcg.external_ids.get(ovn_const.OVN_NETWORK_ID_EXT_ID_KEY)
            router_id = hcg.external_ids.get(
                ovn_const.OVN_ROUTER_ID_EXT_ID_KEY)
            if net_id and router_id:
                # This HA_Chassis_Group is linked to a router, it will be
                # updated matching the router Gateway_Chassis registers.
                continue

            # The filter() is to get rid of the empty string in
            # the list that is returned because of split()
            azs = set(utils.get_az_hints_from_external_ids(
                hcg.external_ids))
            if router_id and not azs:
                if include_routers_without_azs:
                    ha_chassis_list.append(hcg)
                continue
            # Find which Ha Chassis Group that is included in the
            # Availability Zone hints
            if az_hints.intersection(azs):
                ha_chassis_list.append(hcg)
            # If the Availability Zone hints is empty return a list
            # of HA Chassis Groups that does not belong to any AZ
            elif not az_hints and not azs:
                ha_chassis_list.append(hcg)
        return ha_chassis_list

    def _get_min_priority_in_hcg(self, ha_chassis_group):
        """Find the next lowest priority number within a HA Chassis Group."""
        min_priority = min(
            (ch.priority for ch in ha_chassis_group.ha_chassis),
            default=ovn_const.HA_CHASSIS_GROUP_HIGHEST_PRIORITY)
        return min_priority - 1

    def _get_priority_for_new_chassis(self, ha_chassis_group):
        """Return the priority for a new ``HA_Chassis``, ``None`` if none.

        A ``None`` means the Chassis cannot be added to this HA Chassis
        Group, either because the group is already full or because the next
        priority would be lower than
        ``HA_CHASSIS_GROUP_LOWEST_PRIORITY``. The ``HA_Chassis.priority``
        column only accepts values in the [0, 32767] range, so a lower
        value would make the whole transaction fail and would roll back the
        update of any other HA Chassis Group in the same event.

        Router ``HA_Chassis_Group`` created by the OVN L3 scheduler use the
        priorities ``1..MAX_GW_CHASSIS`` (see ``utils.get_chassis_priority``),
        so they reach the lowest priority before the tunnelled routers,
        which start at ``HA_CHASSIS_GROUP_HIGHEST_PRIORITY``.
        """
        if (len(ha_chassis_group.ha_chassis) >=
                ovn_const.MAX_CHASSIS_IN_HA_GROUP):
            LOG.debug('HA Chassis Group %s is full; not adding more '
                      'Chassis', ha_chassis_group.name)
            return None

        priority = self._get_min_priority_in_hcg(ha_chassis_group)
        if priority < ovn_const.HA_CHASSIS_GROUP_LOWEST_PRIORITY:
            LOG.warning('HA Chassis Group %s has no priority available; '
                        'not adding more Chassis', ha_chassis_group.name)
            return None
        return priority

    def handle_ha_chassis_group_changes(self, event, row, old):
        """Handle HA Chassis Group changes.

        This method handles the inclusion and removal of Chassis to/from
        the default HA Chassis Group.
        """
        is_gw_chassis = utils.is_gateway_chassis(row)
        # If the Chassis being created is not a gateway, ignore it
        if not is_gw_chassis and event == self.ROW_CREATE:
            return

        azs = utils.get_chassis_availability_zones(row)

        if event == self.ROW_UPDATE:
            is_old_gw = utils.is_gateway_chassis(old)
            if is_gw_chassis and is_old_gw:
                old_azs = utils.get_chassis_availability_zones(old)
                # If there are no differences in the AZs, return
                if azs == old_azs:
                    return
                # Find out the HA Chassis Groups that were affected by
                # the update (to add and/or remove the updated Chassis).
                # The router HA Chassis Groups without AZ hints are not
                # affected by a gateway chassis AZ change.
                ha_ch_add = self._get_ha_chassis_groups_within_azs(
                    azs - old_azs, include_routers_without_azs=False)
                ha_ch_del = self._get_ha_chassis_groups_within_azs(
                    old_azs - azs, include_routers_without_azs=False)
                with self.driver.nb_ovn.transaction(check_error=True) as txn:
                    # Skip any chassis that are already members of the group.
                    for hcg in (hcg for hcg in ha_ch_add if
                                not any(chassis.chassis_name == row.name
                                        for chassis in hcg.ha_chassis)):
                        priority = self._get_priority_for_new_chassis(hcg)
                        if priority is None:
                            continue
                        txn.add(
                            self.driver.nb_ovn.ha_chassis_group_add_chassis(
                                hcg.name, row.name, priority=priority))
                    for hcg in ha_ch_del:
                        txn.add(
                            self.driver.nb_ovn.ha_chassis_group_del_chassis(
                                hcg.name, row.name, if_exists=True))
                return
            if not is_gw_chassis and is_old_gw:
                # Chassis is not a gateway anymore, treat it as deletion
                event = self.ROW_DELETE
            elif is_gw_chassis and not is_old_gw:
                # Chassis is now a gateway, treat it as creation
                event = self.ROW_CREATE

        if event == self.ROW_CREATE:
            ha_chassis_list = self._get_ha_chassis_groups_within_azs(azs)
            with self.driver.nb_ovn.transaction(check_error=True) as txn:
                # Skip any chassis that are already members of the group.
                for hcg in (hcg for hcg in ha_chassis_list if
                            not any(chassis.chassis_name == row.name
                                    for chassis in hcg.ha_chassis)):
                    priority = self._get_priority_for_new_chassis(hcg)
                    if priority is None:
                        continue
                    txn.add(self.driver.nb_ovn.ha_chassis_group_add_chassis(
                        hcg.name, row.name, priority=priority))

        elif event == self.ROW_DELETE:
            ha_chassis_list = self._get_ha_chassis_groups_within_azs(azs)
            with self.driver.nb_ovn.transaction(check_error=True) as txn:
                for hcg in ha_chassis_list:
                    txn.add(self.driver.nb_ovn.ha_chassis_group_del_chassis(
                        hcg.name, row.name, if_exists=True))

    def match_fn(self, event, row, old):
        if event != self.ROW_UPDATE:
            return True

        # NOTE(lucasgomes): If the other_config/external_ids column wasn't
        # updated (meaning, Chassis "gateway" status didn't change) just
        # returns
        if not hasattr(old, 'other_config') and event == self.ROW_UPDATE:
            return False
        old_br_mappings = old.other_config.get('ovn-bridge-mappings')
        new_br_mappings = row.other_config.get('ovn-bridge-mappings')
        if old_br_mappings != new_br_mappings:
            return True
        # Check if either the Gateway status or Availability Zones has
        # changed in the Chassis
        is_gw = utils.is_gateway_chassis(row)
        is_gw_old = utils.is_gateway_chassis(old)
        azs = utils.get_chassis_availability_zones(row)
        old_azs = utils.get_chassis_availability_zones(old)
        if is_gw != is_gw_old or azs != old_azs:
            return True
        return False

    def run(self, event, row, old):
        host = row.hostname
        phy_nets = []
        new_other_config = row.other_config
        if event != self.ROW_DELETE:
            bridge_mappings = new_other_config.get('ovn-bridge-mappings', '')
            mapping_dict = helpers.parse_mappings(bridge_mappings.split(','))
            phy_nets = list(mapping_dict)

        self.driver.update_segment_host_mapping(host, phy_nets)

        if utils.is_ovn_l3(self.l3_plugin):
            # If chassis lost physnet or has been
            # deleted we can limit the scope and
            # reschedule only ports from this chassis.
            # In other cases we need to reschedule all gw ports.
            kwargs = {'event_from_chassis': None}
            if event == self.ROW_DELETE:
                kwargs['event_from_chassis'] = row.name
            elif event == self.ROW_UPDATE:
                old_mappings = old.other_config.get('ovn-bridge-mappings',
                                                    set()) or set()
                new_mappings = new_other_config.get('ovn-bridge-mappings',
                                                    set()) or set()
                if old_mappings:
                    old_mappings = set(old_mappings.split(','))
                if new_mappings:
                    new_mappings = set(new_mappings.split(','))

                mappings_removed = old_mappings - new_mappings
                mappings_added = new_mappings - old_mappings
                if mappings_removed and not mappings_added:
                    # Mapping has been only removed. So we can
                    # limit scope of rescheduling only to impacted
                    # gateway chassis.
                    kwargs['event_from_chassis'] = row.name
            self.l3_plugin.schedule_unhosted_gateways(**kwargs)

        self.handle_ha_chassis_group_changes(event, row, old)


class WaitForChassisNbCfgEvent(utils.TimedOnetimeEvent):
    """Wait for a destination chassis to reach a specific nb_cfg threshold.

    During live migration, after ovn-controller sets additional_chassis
    on the Port_Binding (meaning it detected the TAP device), we wait for
    the destination Chassis_Private.nb_cfg to reach at least the current
    NB_Global.nb_cfg. This ensures ovn-controller has completed a full
    processing cycle and the OpenFlow rules for the migrating port are
    fully written before we signal the port as UP to Nova.

    This event must be GLOBAL so it is dispatched regardless of the hash
    ring winner for the Chassis_Private row. Without GLOBAL, a different
    worker could win the hash ring for the Chassis_Private update, and
    this event (registered on the worker that processed the Port_Binding
    update) would never fire. Since this event is ONETIME and dynamically
    registered on a single handler, only one worker will ever execute it.

    The hardcoded timeout=120 (secs) is supposed to be enough to wait for
    the destination chassis to install the OF rules related to this new TAP
    device.
    """
    GLOBAL = True
    TIMEOUT = 120

    def __init__(self, driver, chassis_name, port_id, expected_nb_cfg):
        super().__init__(
            events=(self.ROW_UPDATE, self.ROW_CREATE),
            table='Chassis_Private',
            conditions=(('name', '=', chassis_name),),
            timeout=self.TIMEOUT,
        )
        self._driver = driver
        self._port_id = port_id
        self._expected_nb_cfg = expected_nb_cfg

    @property
    def key(self):
        return (self.__class__, self.table, tuple(self.events),
                self._port_id, self._expected_nb_cfg)

    def match_fn(self, event, row, old):
        if not hasattr(old, 'nb_cfg'):
            return False
        return row.nb_cfg >= self._expected_nb_cfg

    def run(self, event, row, old):
        super().run(event, row, old)
        LOG.debug('Chassis %s reached nb_cfg %d (expected %d) for port %s '
                  'during live migration, setting port status UP',
                  row.name, row.nb_cfg, self._expected_nb_cfg, self._port_id)
        self._driver.set_port_status_up(self._port_id)


class PortBindingChassisUpdateEvent(row_event.RowEvent):
    """Event for matching a port (re)binding to a chassis

    If the LSP is up and the Port_Binding chassis has just changed,
    there is a good chance the host died without cleaning up the chassis
    column on the Port_Binding. The port never goes down, so we won't
    see update the driver with the LogicalSwitchPortUpdateUpEvent which
    only monitors for transitions from DOWN to UP.

    Also we check here if additional_chassis is set, which means, we have a
    LSP migration and the ovn-controller at destination has claimed the
    port. In this case also we need to inform nova via network-vif-plugged
    event, that migration can continue.

    The same applies during a nova instance rebuild: nova unplugs and then
    quickly replugs the VIF on the same chassis before OVN registers the
    port going down. The Logical_Switch_Port never transitions DOWN to UP,
    so LogicalSwitchPortUpdateUpEvent is not fired and nova times out
    waiting for the network-vif-plugged event. By matching on the
    Port_Binding chassis being (re)set while the LSP stays up, we emit the
    required port status update (and therefore the vif-plugged event).
    """

    def __init__(self, driver):
        self.driver = driver
        table = 'Port_Binding'
        events = (self.ROW_UPDATE,)
        super().__init__(
            events, table, None)
        self.event_name = self.__class__.__name__

    @staticmethod
    def is_live_migration(row, old):
        old_additional_chassis = getattr(old, 'additional_chassis', None)
        # This checks if the port is being live migrated. When a TAP device
        # is created in the destination host (there is another copy still
        # present in the source host), the destination host ovn-controller
        # will populate the ``Port_Binding.additional_chassis``.
        # Conditions:
        # * There is no additional chassis configured
        # * The older additional is not present (NOTE: when the
        #   ``additional_chassis`` field is updated, the old one is []).
        # * The register has not changed.
        no_live_migration = (not row.additional_chassis or
                             old_additional_chassis is None or
                             row.additional_chassis == old_additional_chassis)
        return not no_live_migration

    def match_fn(self, event, row, old=None):
        # NOTE(twilson) ROW_UPDATE events always pass old, but chassis will
        # only be set if chassis has changed
        old_chassis = getattr(old, 'chassis', None)
        old_additional_chassis = getattr(old, 'additional_chassis', None)

        # ``old`` only carries the chassis column when it changed, so a
        # missing attribute means no change. When it did change, treat it as a
        # (re)bind whenever the port now has a chassis that differs from the
        # previous value, unless the port is being unbound (new chassis empty).
        # This matches any transition into a chassis from unbound ([] -> X),
        # which includes a re-bind to the same chassis (chassis cleared and set
        # again) as happens during a nova instance rebuild. It is intentionally
        # broad: run() gates the emit on the LSP being up and enabled, and
        # set_port_status_up is idempotent, so a redundant match (e.g. a first
        # bind whose LSP is already up) is harmless.
        no_chassis_change = (not hasattr(old, 'chassis') or
                             not row.chassis or
                             row.chassis == old_chassis)

        # When the chassis/additional_chassis not set or not changed,
        # we send no event
        if no_chassis_change and not self.is_live_migration(row, old):
            return False

        if row.type == ovn_const.OVN_CHASSIS_REDIRECT:
            return False
        if old_additional_chassis and row.additional_chassis == []:
            # Now the Port_Binding is cleaned up, so additional_chassis is
            # cleared -> we send no event.
            # This event has been issued during a LSP migration when the
            # port is claimed on the destination chassis and additional_chassis
            # got set
            return False

        return True

    def run(self, event, row, old=None):
        # Matching runs under the SB IDL lock. Defer the NB lookup to the
        # notification thread to avoid deadlocking with NB transactions
        # that read SB while scheduling gateway chassis.
        try:
            lsp = self.driver.nb_ovn.lookup('Logical_Switch_Port',
                                            row.logical_port)
        except idlutils.RowNotFound:
            LOG.warning("Logical Switch Port %(port)s not found for "
                        "Port_Binding %(binding)s",
                        {'port': row.logical_port, 'binding': row.uuid})
            return

        if not (utils.is_lsp_enabled(lsp) and utils.is_lsp_up(lsp)):
            return

        try:
            add_chassis = row.additional_chassis[0].uuid
            dest_dp_type = utils.get_datapath_type(self.driver.sb_ovn,
                                                   _uuid=add_chassis)
        except IndexError:
            dest_dp_type = ''
        if (not self.is_live_migration(row, old) or
                dest_dp_type != ovs_constants.OVS_DATAPATH_SYSTEM):
            self.driver.set_port_status_up(row.logical_port)
            return

        # NOTE(ralonsoh): this code branch is only reached if:
        # * The port is being migrated.
        # * The datapath type is "system" (not DPDK).
        chassis_name = row.additional_chassis[0].name

        # Bump NB_Global.nb_cfg to force a new generation. Without this,
        # the current nb_cfg value N may have already been consumed by
        # ovn-controller before the TAP device existed, so waiting for
        # Chassis_Private.nb_cfg >= N would be trivially satisfied without
        # guaranteeing that the port's OpenFlow rules were written.
        nb_cfg = self.driver.nb_ovn.nb_global.nb_cfg + 1
        wait_event = WaitForChassisNbCfgEvent(
            self.driver, chassis_name, row.logical_port, nb_cfg)
        wait_event.watch(self.driver.sb_ovn.idl.notify_handler)

        # NOTE(ralonsoh): always bump NB_Global.nb_cfg after installing the
        # ``WaitForChassisNbCfgEvent`` event.
        self.driver.nb_ovn.bump_nb_cfg().execute(check_error=True)
        LOG.debug('Live migration detected for port %s: bumped nb_cfg to %d, '
                  'waiting for chassis %s to reach it before signaling '
                  'port UP', row.logical_port, nb_cfg, chassis_name)


class ChassisAgentEvent(row_event.RowEvent):
    table = 'Chassis_Private'

    def __init__(self, driver):
        self.driver = driver
        super().__init__(self.events, self.table, None)


class ChassisAgentDownEvent(ChassisAgentEvent):
    """Mark agents as down when their Chassis_Private is gone or orphaned.

    Fires on ROW_DELETE (Chassis_Private removed) and on ROW_UPDATE when
    the Chassis reference in Chassis_Private is cleared (Chassis was
    deleted but Chassis_Private remained, e.g. ungraceful shutdown in
    containerized deployments).
    """
    events = (row_event.RowEvent.ROW_DELETE, row_event.RowEvent.ROW_UPDATE)

    def match_fn(self, event, row, old=None):
        if event == self.ROW_DELETE:
            return True
        # ROW_UPDATE: only match when chassis reference was cleared.
        # NOTE: we cannot rely on ``old.chassis`` still containing the
        # previous Chassis UUID, because when the Chassis row is deleted
        # the weak reference in Chassis_Private.chassis is cleared at the
        # same time the Chassis row is removed from the IDL cache. When
        # ``old.chassis`` is resolved through ``Datum.to_python()``, any
        # UUID that no longer points to an existing row is dropped from
        # the returned list, so ``old.chassis`` ends up empty. Instead,
        # detect the clearing by checking that the ``chassis`` column was
        # part of the update (``hasattr(old, 'chassis')``) and that the
        # new value is empty.
        return hasattr(old, 'chassis') and not row.chassis

    def run(self, event, row, old):
        agent_id = n_agent.ControllerAgent.id_from_chassis_private(row)
        try:
            self.driver._plugin.update_agent(
                neutron_context.get_admin_context(), agent_id,
                {'agent': {'heartbeat_timestamp': datetime.datetime.min}})
        except agent_exc.AgentNotFound:
            # The agent has been deleted; deleting an OVN controller agent
            # deletes its "Chassis_Private" register too.
            LOG.debug('Agent %s not found, it has been deleted', agent_id)


class ChassisAgentWriteEvent(ChassisAgentEvent):
    events = (row_event.RowEvent.ROW_CREATE, row_event.RowEvent.ROW_UPDATE)

    def match_fn(self, event, row, old=None):
        # On events for Chassis_Private without a Chassis (the Chassis has
        # been deleted), don't create or update the agent. We use
        # chassis_private.chassis to return data about the agent, and an
        # orphaned row would otherwise collide with an existing agent ID under
        # DeletedChassis.hostname or revive a dead agent. On updates, match
        # either a normal nb_cfg update or a chassis reference being restored.
        if not getattr(row, 'chassis', None):
            return False
        return (event == self.ROW_CREATE or
                hasattr(old, 'nb_cfg') or
                (hasattr(old, 'chassis') and not old.chassis))

    def run(self, event, row, old):
        agent = n_agent.ControllerAgent(row)
        self.driver._plugin.create_or_update_agent(
            neutron_context.get_admin_context(), agent.agent_state())


class ChassisAgentTypeChangeEvent(ChassisEvent):
    """Chassis Agent class change event"""
    events = (row_event.RowEvent.ROW_UPDATE,)

    def match_fn(self, event, row, old=None):
        try:
            return row.other_config.get('ovn-cms-options', []) != (
                old.other_config.get('ovn-cms-options', []))
        except AttributeError:
            # No change to other_config
            return False

    def run(self, event, row, old):
        try:
            ch_private = self.driver.sb_ovn.db_find_rows(
                'Chassis_Private', ('chassis', '=', row.uuid)).execute(
                    check_error=True)[0]
        except IndexError:
            LOG.error("The Chassis_Private row for Chassis %s was not found.",
                      row.uuid)
            return
        agent = n_agent.ControllerAgent(ch_private)
        state = agent.agent_state()
        self.driver._plugin.update_agent(
            neutron_context.get_admin_context(), state['id'],
            {'agent': {'agent_type': state['agent_type']}})


class ChassisOVNAgentWriteEvent(ChassisAgentEvent):
    events = (row_event.RowEvent.ROW_CREATE, row_event.RowEvent.ROW_UPDATE)

    @staticmethod
    def _agent_sb_cfg(row):
        external_ids = row.external_ids
        return int(
            external_ids.get(ovn_const.OVN_AGENT_NEUTRON_SB_CFG_KEY, -1))

    @staticmethod
    def agent_id(row):
        external_ids = row.external_ids
        return external_ids.get(ovn_const.OVN_AGENT_NEUTRON_ID_KEY)

    def match_fn(self, event, row, old=None):
        if not self.agent_id(row):
            # Don't create a cached object with an agent_id of 'None'
            return False

        # On events for Chassis_Private without a Chassis (the Chassis has
        # been deleted), don't create or update the agent. We use
        # chassis_private.chassis to return data about the agent.
        if not getattr(row, 'chassis', None):
            return False

        if event == self.ROW_CREATE:
            return True

        # Check if both rows have external_ids before comparing nb_cfg
        if not (hasattr(old, 'external_ids') and row.external_ids):
            return False

        try:
            # Cache the nb_cfg values to avoid duplicate calculations
            row_sb_cfg = self._agent_sb_cfg(row)
            old_sb_cfg = self._agent_sb_cfg(old)
            return row_sb_cfg != old_sb_cfg
        except (AttributeError, KeyError, TypeError):
            return False

    def run(self, event, row, old):
        agent = n_agent.OVNNeutronAgent(row)
        self.driver._plugin.create_or_update_agent(
            neutron_context.get_admin_context(), agent.agent_state())


class PortBindingChassisEvent(row_event.RowEvent):
    """Port_Binding update event - set chassis for chassisredirect port.

    When a chassisredirect port is updated with chassis, this event get
    generated. We will update corresponding router's gateway port with
    the chassis's host_id. Later, users can check router's gateway port
    host_id to find the location of primary HA router.
    When the chassis is removed, mark the affected gateway DOWN while
    preserving its host bindings until it is rebound.
    """

    def __init__(self, driver):
        self.driver = driver
        self.l3_plugin = directory.get_plugin(constants.L3)
        table = 'Port_Binding'
        events = (self.ROW_UPDATE,)
        super().__init__(events, table, None)
        self.event_name = 'PortBindingChassisEvent'

    def match_fn(self, event, row, old):
        if ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY not in row.external_ids:
            return False

        if row.type != ovn_const.OVN_CHASSIS_REDIRECT:
            return False

        # Only process events where the chassis binding actually changed.
        # This also guards against external_ids-only updates that would
        # otherwise cause an infinite NB→SB→NB update loop.
        # See: https://www.mail-archive.com/ovs-dev@openvswitch.org/
        #      msg62836.html
        if 'chassis' not in old._data:
            return False

        if not utils.is_ovn_l3(self.l3_plugin):
            return False

        return True

    def run(self, event, row, old):
        chassis = getattr(row, 'chassis', None)
        if not chassis:
            # "match_fn" ensures the chassis column changed. Do not check
            # old.chassis: a deleted Chassis resolves to an empty list too.
            prefix = utils.ovn_cr_lrouter_port_name('')
            if row.logical_port.startswith(prefix):
                port_id = row.logical_port.removeprefix(prefix)
                self.l3_plugin.set_router_gateway_port_down(port_id)
            return

        router = row.datapath.external_ids.get('name', '').replace(
            'neutron-', '')
        host = chassis[0].hostname
        LOG.info("Router %(router)s is bound to host %(host)s",
                 {'router': router, 'host': host})
        # NOTE: the "old" row contains only the modified columns. The
        # "chassis" column is always present (see "match_fn") but can be
        # empty if the port was not bound before. If the previous Chassis
        # register was deleted concurrently, the weak reference resolves
        # to an empty list too.
        try:
            old_chassis_name = old.chassis[0].name
        except (AttributeError, IndexError):
            old_chassis_name = None
        LOG.debug("Chassis failover of port %(port)s, new chassis: "
                  "%(new_chassis)s, old chassis: %(old_chassis)s",
                  {'port': row.logical_port,
                   'new_chassis': chassis[0].name,
                   'old_chassis': old_chassis_name})
        if (old_chassis_name and
                ovn_conf.is_reset_crashed_chassis_priority_enabled()):
            try:
                self.l3_plugin.demote_crashed_chassis_on_failover(
                    row, old_chassis_name)
            except Exception:
                LOG.exception("Failed to demote the crashed chassis "
                              "%(chassis)s, gateway port %(port)s",
                              {'chassis': old_chassis_name,
                               'port': row.logical_port})
        self.l3_plugin.update_router_gateway_port_bindings(
            router, host)


class LogicalSwitchPortEvent(row_event.RowEvent):
    def match_fn(self, event, row, old=None):
        if not super().match_fn(event, row, old):
            return False
        return ovn_const.OVN_PORT_NAME_EXT_ID_KEY in row.external_ids


class LogicalSwitchPortCreateEvent(LogicalSwitchPortEvent):
    """Row create event - Checks Logical_Switch_Port is UP and enabled.

    On connection, we get a dump of all ports, so if there is a neutron
    port that has been activated or deactivated, we'll catch it here.
    """

    def __init__(self, driver):
        self.driver = driver
        table = 'Logical_Switch_Port'
        events = (self.ROW_CREATE,)
        super().__init__(events, table, [])
        self.event_name = 'LogicalSwitchPortCreateEvent'

    def run(self, event, row, old):
        if utils.is_lsp_up(row) and utils.is_lsp_enabled(row):
            self.driver.set_port_status_up(row.name)
        else:
            self.driver.set_port_status_down(row.name)


class LogicalSwitchPortUpdateUpEvent(LogicalSwitchPortEvent):
    """Row update event - Logical_Switch_Port UP or enabled going True

    This happens when the VM goes up.
    """

    def __init__(self, driver):
        self.driver = driver
        table = 'Logical_Switch_Port'
        events = (self.ROW_UPDATE,)
        super().__init__(
            events, table, None)
        self.event_name = 'LogicalSwitchPortUpdateUpEvent'

    def match_fn(self, event, row, old):
        if not super().match_fn(event, row, old):
            return False

        if not (utils.is_lsp_up(row) and utils.is_lsp_enabled(row)):
            return False

        if hasattr(old, 'up') and not utils.is_lsp_up(old):
            # The port has transitioned from DOWN to UP, and the admin state
            # is UP (lsp.enabled=True)
            return True
        if hasattr(old, 'enabled') and not utils.is_lsp_enabled(old):
            # The user has set the admin state to UP and the port is UP too.
            return True
        return False

    def run(self, event, row, old):
        self.driver.set_port_status_up(row.name)


class LogicalSwitchPortUpdateDownEvent(LogicalSwitchPortEvent):
    """Row update event - Logical_Switch_Port UP or enabled going to False

    This happens when the VM goes down or the port is disabled.
    """

    def __init__(self, driver):
        self.driver = driver
        table = 'Logical_Switch_Port'
        events = (self.ROW_UPDATE,)
        super().__init__(
            events, table, None)
        self.event_name = 'LogicalSwitchPortUpdateDownEvent'

    def match_fn(self, event, row, old):
        if not super().match_fn(event, row, old):
            return False

        if (hasattr(old, 'up') and
                utils.is_lsp_up(old) and
                not utils.is_lsp_up(row)):
            # If the port goes DOWN, update the port status to DOWN.
            return True
        if (hasattr(old, 'enabled') and
                utils.is_lsp_enabled(old) and
                not utils.is_lsp_enabled(row)):
            # If the port is disabled by the user, update the port status to
            # DOWN.
            return True
        return False

    def run(self, event, row, old):
        self.driver.set_port_status_down(row.name)


class LogicalSwitchPortUpdateLogicalRouterPortEvent(LogicalSwitchPortEvent):
    """Row update event - Logical_Switch_Port, that updates the sibling LRP"""

    def __init__(self, driver):
        self.driver = driver
        table = 'Logical_Switch_Port'
        events = (self.ROW_UPDATE,)
        super().__init__(events, table, None)
        self.event_name = 'LogicalSwitchPortUpdateLogicalRouterPortEvent'
        self.l3_plugin = directory.get_plugin(constants.L3)

    def match_fn(self, event, row, old):
        if not super().match_fn(event, row, old):
            return False

        device_id = row.external_ids.get(ovn_const.OVN_DEVID_EXT_ID_KEY)
        device_owner = row.external_ids.get(
            ovn_const.OVN_DEVICE_OWNER_EXT_ID_KEY)
        if (not device_id or
                device_owner not in n_const.ROUTER_INTERFACE_OWNERS):
            # This LSP does not belong to a router.
            return False

        lrp_name = utils.ovn_lrouter_port_name(row.name)
        if not self.driver.nb_ovn.lookup('Logical_Router_Port', lrp_name,
                                         default=None):
            # The LRP has not been created yet.
            return False

        # TODO(ralonsoh): store the router "flavor_id" in the LSP.external_ids
        # or the LRP.external_ids (better the second).
        admin_context = neutron_context.get_admin_context()
        router = router_obj.Router.get_object(admin_context, id=device_id,
                                              fields=('flavor_id', ))
        if (utils.is_lsp_router_port(lsp=row) and
                router and
                utils.is_ovn_provider_router(router)):
            return True
        return False

    def run(self, event, row, old):
        admin_context = neutron_context.get_admin_context()
        # In some cases, it is possible for the logical switch port to be
        # already removed from db by some other concurrent event when this
        # method is called. Therefore, use get_ports to just query for this
        # port instead of directly trying to get it from db causing not
        # found exception.
        ports = self.driver._plugin.get_ports(
            admin_context,
            filters={'id': [row.name]})
        if ports:
            self.l3_plugin._ovn_client.update_router_port(
                admin_context,
                ports[0])
        else:
            LOG.debug('Port %(port_id)s not found when '
                      'run of %(event_name)s was called. '
                      'Router port was not updated.',
                      {'port_id': row.name,
                       'event_name': self.event_name})


class PortBindingUpdateVirtualPortsEvent(LogicalSwitchPortEvent):
    """Row update event - Port_Binding for virtual ports

    The goal of this event is to catch the events of the virtual ports and
    update the hostname in the related "portbinding" register.
    """

    def __init__(self, driver):
        self.driver = driver
        table = 'Port_Binding'
        events = (self.ROW_UPDATE, self.ROW_DELETE)
        super().__init__(events, table, None)
        self.event_name = 'PortBindingUpdateVirtualPortsEvent'

    def match_fn(self, event, row, old):
        if not super().match_fn(event, row, old):
            return False

        # This event should catch the events related to virtual parents (that
        # are associated to virtual ports).
        if event == self.ROW_DELETE:
            # The port binding has been deleted, delete the host ID (if the
            # port was not deleted before).
            return row.type == ovn_const.LSP_TYPE_VIRTUAL

        virtual_parents = (row.options or {}).get(
            ovn_const.LSP_OPTIONS_VIRTUAL_PARENTS_KEY)

        if getattr(old, 'chassis', None) is not None and virtual_parents:
            # The port moved from chassis due to VIP failover or migration,
            # which means we need to update the host_id information
            return True

        if getattr(old, 'options', None) is None:
            # The "old.options" dictionary is not being modified,
            # thus the virtual parents didn't change.
            return False

        old_virtual_parents = getattr(old, 'options', {}).get(
            ovn_const.LSP_OPTIONS_VIRTUAL_PARENTS_KEY)
        if virtual_parents != old_virtual_parents:
            # 1) if virtual_parents and not old_virtual_parents:
            # The port has received a virtual parent and now is bound.
            # 2) elif (virtual_parents and old_virtual_parents and
            #          old_virtual_parents != virtual_parents):
            # If the port virtual parents have changed (the VIP is bound
            # to another host because it's owned by another port).
            # 3) if not virtual_parents and old_virtual_parents:
            # All virtual parent ports are removed, the VIP is unbound.
            return True
        return False

    def run(self, event, row, old):
        if event == self.ROW_DELETE:
            chassis_uuid = None
        else:
            virtual_parents = (row.options or {}).get(
                ovn_const.LSP_OPTIONS_VIRTUAL_PARENTS_KEY)
            chassis_uuid = (row.chassis[0].uuid if
                            row.chassis and virtual_parents else None)
        admin_context = neutron_context.get_admin_context()
        self.driver._ovn_client.update_virtual_port_parent_host(
            admin_context, row.logical_port, chassis_id=chassis_uuid)


class FIPAddDeleteEvent(row_event.RowEvent):
    """Row event - NAT 'dnat_and_snat' entry added, removed, or updated.

    Creating or removing a floating IP deletes MAC_Binding rows for its
    external IP. An in-place external_mac change does the same.
    ovn-controller only refreshes a MAC_Binding when an ARP is punted,
    and the stale entry prevents that ARP from being sent.
    """

    def __init__(self, driver):
        self.driver = driver
        table = 'NAT'
        events = (self.ROW_CREATE, self.ROW_UPDATE, self.ROW_DELETE)
        super().__init__(
            events, table, (('type', '=', 'dnat_and_snat'),))
        self.event_name = 'FIPAddDeleteEvent'

    def match_fn(self, event, row, old=None):
        if not super().match_fn(event, row, old):
            return False
        if ovn_const.OVN_FIP_EXT_ID_KEY not in row.external_ids:
            return False
        if event != self.ROW_UPDATE:
            return True
        # old only lists columns that changed. Skip updates that leave
        # external_mac alone.
        return (hasattr(old, 'external_mac') and
                old.external_mac != row.external_mac)

    def run(self, event, row, old):
        # When a FIP is added or deleted, or its external_mac changes, we
        # will delete all entries in the MAC_Binding table of SB OVSDB
        # corresponding to that IP Address.
        # TODO(dalvarez): Remove this workaround once fixed in core OVN:
        # https://mail.openvswitch.org/pipermail/ovs-discuss/2018-October/047604.html
        self.driver.delete_mac_binding_entries(row.external_ip)


class PortForwardingLBAddDeleteEvent(row_event.RowEvent):
    """Row event - port forwarding Load_Balancer added or deleted

    A floating IP with port forwardings has no NAT entry, its address is
    a Load_Balancer VIP of the router, so ``FIPAddDeleteEvent`` does not
    clean the MAC_Binding rows of that address. OVN does not send GARPs
    for it either, because the gateway ports have
    ``exclude-lb-vips-from-garp=true``. A MAC_Binding left by a previous
    owner of the address (for example the gateway port of a deleted
    router) would then be used forever by the other routers. Delete the
    MAC_Binding rows of the floating IP when the port forwarding
    Load_Balancer is created or deleted.
    """

    def __init__(self, driver):
        self.driver = driver
        table = 'Load_Balancer'
        events = (self.ROW_CREATE, self.ROW_DELETE)
        super().__init__(events, table, None)

    def match_fn(self, event, row, old=None):
        return (row.external_ids.get(ovn_const.OVN_DEVICE_OWNER_EXT_ID_KEY) ==
                pf_const.PORT_FORWARDING_PLUGIN)

    def run(self, event, row, old):
        # A port forwarding VIP is "IPv4:port" or "[IPv6]:port".
        addresses = {str(netaddr.IPAddress(vip.rsplit(':', 1)[0].strip('[]')))
                     for vip in row.vips}
        for address in sorted(addresses):
            LOG.info('Port forwarding Load_Balancer %(lb)s %(event)s, '
                     'deleting the MAC_Binding entries of %(address)s',
                     {'lb': row.name, 'event': event, 'address': address})
            self.driver.delete_mac_binding_entries(address)


class LogicalRouterGatewayPortDeleteEvent(row_event.RowEvent):
    """Row event - router gateway Logical_Router_Port deleted

    The other routers connected to the external network can have
    MAC_Binding rows that map the gateway port addresses to its MAC
    address. ovn-northd only deletes the MAC_Binding rows of the deleted
    port itself, and with ``always_learn_from_arp_request=false`` the
    other routers keep these rows until they age out (aging is disabled
    by default). If the address is later reused, for example by a
    floating IP with port forwardings, the traffic from these routers
    is sent to a MAC address that does not exist anymore. Delete the
    MAC_Binding rows of the gateway port MAC address, as it is done for
    the router interfaces in ``OVNClient.delete_router_port()``.
    """

    def __init__(self, driver):
        self.driver = driver
        table = 'Logical_Router_Port'
        events = (self.ROW_DELETE,)
        super().__init__(events, table, None)

    def match_fn(self, event, row, old=None):
        return bool(row.mac) and strutils.bool_from_string(
            row.external_ids.get(ovn_const.OVN_ROUTER_IS_EXT_GW))

    def run(self, event, row, old):
        LOG.info('Router gateway port %(lrp)s deleted, deleting the '
                 'MAC_Binding entries of %(mac)s',
                 {'lrp': row.name, 'mac': row.mac})
        self.driver._ovn_client.delete_mac_binding_entries_by_mac(row.mac)


class FIPAddExternalMacEvent(row_event.RowEvent):
    """Row create event - NAT 'dnat_and_snat' entry added

    When a NAT entry is created without external_mac (because the LSP was
    already UP before the NAT was committed), this event sets external_mac
    if the LSP is currently UP. This closes the race window where
    FIP creation and LSP UP happen concurrently.
    """

    def __init__(self, driver):
        self.driver = driver
        table = 'NAT'
        events = (self.ROW_CREATE,)
        super().__init__(
            events, table, (('type', '=', 'dnat_and_snat'),))
        self.event_name = 'FIPAddExternalMacEvent'

    def match_fn(self, event, row, old=None):
        if (not super().match_fn(event, row, old) or
                not ovn_conf.is_ovn_distributed_floating_ip() or
                ovn_const.OVN_FIP_EXT_MAC_KEY not in row.external_ids or
                not row.logical_port):
            return False
        return True

    def run(self, event, row, old):
        logical_port = row.logical_port[0]
        lsp = self.driver.nb_ovn.lookup(
            'Logical_Switch_Port', logical_port, default=None)
        if not lsp:
            LOG.warning('Logical Switch Port %s not found for '
                        'NAT entry %s', logical_port, row.uuid)
            return

        external_mac = row.external_ids[ovn_const.OVN_FIP_EXT_MAC_KEY]
        if utils.is_lsp_up(lsp) and row.external_mac != [external_mac]:
            LOG.debug('Setting external_mac of NAT entry %s to %s',
                      row.uuid, external_mac)
            self.driver.nb_ovn.db_set(
                'NAT', row.uuid, ('external_mac', external_mac)).execute(
                check_error=True)


class OvnDbNotifyHandler(row_event.RowEventHandler):
    def __init__(self, driver):
        self.driver = driver
        super().__init__()
        try:
            self._lock = self._RowEventHandler__lock
            self._watched_events = self._RowEventHandler__watched_events
        except AttributeError:
            pass

    def notify(self, event, row, updates=None, global_=False):
        matching = self.matching_events(event, row, updates, global_)
        if matching:
            row = idlutils.frozen_row(row)
        for match in matching:
            self.notifications.put((match, event, row, updates))

    def matching_events(self, event, row, updates, global_=False):
        with self._lock:
            return tuple(t for t in self._watched_events
                         if getattr(t, 'GLOBAL', False) == global_ and
                         self.match(t, event, row, updates))


class Ml2OvnIdlBase(connection.OvsdbIdl):
    def __init__(self, remote, schema, probe_interval=(), **kwargs):
        if probe_interval == ():  # None is a valid value to pass
            probe_interval = ovn_conf.get_ovn_ovsdb_probe_interval()
        super().__init__(
            remote, schema, probe_interval=probe_interval, **kwargs)

    def set_table_condition(self, table_name, condition):
        self.cond_change(table_name, condition)


class BaseOvnIdl(Ml2OvnIdlBase):
    def __init__(self, remote, schema, driver=None, notify_handler=None,
                 **kwargs):
        self.notify_handler = notify_handler or row_event.RowEventHandler()
        super().__init__(remote, schema, **kwargs)

    @classmethod
    def from_server(cls, connection_string, helper, driver=None):
        helper.register_all()
        return cls(connection_string, helper, driver=driver)

    def notify(self, event, row, updates=None):
        self.notify_handler.notify(event, row, updates)


class BaseOvnSbIdl(Ml2OvnIdlBase):
    def __init__(self, remote, schema, **kwargs):
        self.notify_handler = row_event.RowEventHandler()
        super().__init__(remote, schema, **kwargs)

    @classmethod
    def from_server(cls, connection_string, helper, driver=None):
        helper.register_table('Chassis_Private')
        helper.register_table('Chassis')
        helper.register_table('Encap')
        helper.register_table('Port_Binding')
        helper.register_table('Datapath_Binding')
        return cls(connection_string, helper, leader_only=False)

    def notify(self, event, row, updates=None):
        self.notify_handler.notify(event, row, updates)


class OvnIdl(BaseOvnIdl):

    def __init__(self, driver, remote, schema, **kwargs):
        super().__init__(remote, schema, **kwargs)
        self.driver = driver
        self.notify_handler = OvnDbNotifyHandler(driver)

    def notify(self, event, row, updates=None):
        # Do not handle the notification if the event lock is requested,
        # but not granted by the ovsdb-server.
        if self.is_lock_contended:
            return
        self.notify_handler.notify(event, row, updates)

    @abc.abstractmethod
    def post_connect(self):
        """Should be called after the idl has been initialized"""


class OvnIdlDistributedLock(BaseOvnIdl):

    def __init__(self, driver, remote, schema, **kwargs):
        super().__init__(remote, schema, **kwargs)
        self.driver = driver
        self.notify_handler = OvnDbNotifyHandler(driver)
        self._node_uuid = self.driver.node_uuid
        self._hash_ring = hash_ring_manager.HashRingManager(
            self.driver.hash_ring_group)

    def notify(self, event, row, updates=None):
        try:
            self.notify_handler.notify(event, row, updates, global_=True)
            try:
                target_node, node_last_touch = self._hash_ring.get_node(
                    str(row.uuid))
            except exceptions.HashRingIsEmpty as e:
                LOG.error('HashRing is empty, error: %s', e)
                return
            if target_node != self._node_uuid:
                return

            # If the worker hasn't been health checked by the maintenance
            # thread (see bug #1834498), indicate that it's alive here
            touch_timeout = timeutils.utcnow() - datetime.timedelta(
                seconds=ovn_const.HASH_RING_TOUCH_INTERVAL)
            if not node_last_touch or touch_timeout >= node_last_touch:
                # NOTE(lucasagomes): Guard the db operation with an exception
                # handler. If heartbeating fails for whatever reason, log
                # the error and continue with processing the event
                try:
                    ctx = neutron_context.get_admin_context()
                    LOG.debug(
                        'Touching Hash Ring node "%s" from IDL notify handler',
                        self._node_uuid)
                    ovn_hash_ring_db.touch_node(ctx, self._node_uuid)
                except Exception:
                    LOG.exception('Hash Ring node %s failed to heartbeat',
                                  self._node_uuid)

            LOG.debug('Hash Ring: Node %(node)s (host: %(hostname)s) '
                      'handling event "%(event)s" for row %(row)s '
                      '(table: %(table)s)',
                      {'node': self._node_uuid, 'hostname': CONF.host,
                       'event': event, 'row': row.uuid,
                       'table': row._table.name})
            self.notify_handler.notify(event, row, updates)
        except Exception as e:
            LOG.exception(e)

    @abc.abstractmethod
    def post_connect(self):
        """Should be called after the idl has been initialized"""


class OvnNbIdl(OvnIdlDistributedLock):

    def __init__(self, driver, remote, schema):
        super().__init__(driver, remote, schema)
        self._lsp_update_up_event = LogicalSwitchPortUpdateUpEvent(driver)
        self._lsp_update_down_event = LogicalSwitchPortUpdateDownEvent(driver)
        self._lsp_create_event = LogicalSwitchPortCreateEvent(driver)
        self._lsp_lrp_event = (
            LogicalSwitchPortUpdateLogicalRouterPortEvent(driver))
        self._fip_create_delete_event = FIPAddDeleteEvent(driver)
        self._nat_dnat_and_snat_event = FIPAddExternalMacEvent(driver)
        self._pf_lb_create_delete_event = PortForwardingLBAddDeleteEvent(
            driver)
        self._lrp_gw_delete_event = LogicalRouterGatewayPortDeleteEvent(
            driver)

        self.notify_handler.watch_events([self._lsp_create_event,
                                          self._lsp_update_up_event,
                                          self._lsp_update_down_event,
                                          self._fip_create_delete_event,
                                          self._nat_dnat_and_snat_event,
                                          self._pf_lb_create_delete_event,
                                          self._lrp_gw_delete_event,
                                          self._lsp_lrp_event,
                                          ])

    @classmethod
    def from_server(cls, connection_string, helper, driver):

        helper.register_all()
        return cls(driver, connection_string, helper)


class OvnSbIdl(OvnIdlDistributedLock):

    def __init__(self, driver, remote, schema, **kwargs):
        super().__init__(driver, remote, schema, **kwargs)
        self.notify_handler.watch_events([
            ChassisAgentDownEvent(self.driver),
            ChassisAgentWriteEvent(self.driver),
            ChassisAgentTypeChangeEvent(self.driver),
            ChassisOVNAgentWriteEvent(self.driver),
            PortBindingUpdateVirtualPortsEvent(driver),
            placement.ChassisBandwidthConfigEvent(driver),
        ])

    @classmethod
    def from_server(cls, connection_string, helper, driver):
        helper.register_table('Chassis_Private')
        helper.register_table('Chassis')
        helper.register_table('Encap')
        helper.register_table('Port_Binding')
        helper.register_table('Datapath_Binding')
        helper.register_columns('SB_Global', ['external_ids'])
        return cls(driver, connection_string, helper, leader_only=False)

    def post_connect(self):
        """Watch Chassis events.

        When the ovs idl client connects to the ovsdb-server, it gets
        a dump of all Chassis create event. We don't need to process them
        because there will be sync up at startup. After that, we will watch
        the events to make notify work.
        """
        self._chassis_event = ChassisEvent(self.driver)
        self._portbinding_event = PortBindingChassisEvent(self.driver)
        self.notify_handler.watch_events(
            [self._chassis_event, self._portbinding_event,
             PortBindingChassisUpdateEvent(self.driver)])


def _check_and_set_ssl_files(schema_name):
    if schema_name == 'OVN_Southbound':
        priv_key_file = ovn_conf.get_ovn_sb_private_key()
        cert_file = ovn_conf.get_ovn_sb_certificate()
        ca_cert_file = ovn_conf.get_ovn_sb_ca_cert()
    else:
        priv_key_file = ovn_conf.get_ovn_nb_private_key()
        cert_file = ovn_conf.get_ovn_nb_certificate()
        ca_cert_file = ovn_conf.get_ovn_nb_ca_cert()

    if priv_key_file:
        Stream.ssl_set_private_key_file(priv_key_file)

    if cert_file:
        Stream.ssl_set_certificate_file(cert_file)

    if ca_cert_file:
        Stream.ssl_set_ca_cert_file(ca_cert_file)
