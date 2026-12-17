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
#

import netaddr
from neutron_lib.api.definitions import external_net
from neutron_lib.api.definitions import l3 as l3_apidef
from neutron_lib.api.definitions import \
    l3_agent_scheduler_ha_chassis_priority as l3_ha_prio_apidef
from neutron_lib.api.definitions import portbindings
from neutron_lib.api.definitions import provider_net as pnet
from neutron_lib.api.definitions import qos_fip as qos_fip_apidef
from neutron_lib.api.definitions import qos_gateway_ip as qos_gateway_ip_apidef
from neutron_lib.callbacks import events
from neutron_lib.callbacks import priority_group
from neutron_lib.callbacks import registry
from neutron_lib.callbacks import resources
from neutron_lib import constants as n_const
from neutron_lib import context as n_context
from neutron_lib.db import api as db_api
from neutron_lib.db import resource_extend
from neutron_lib import exceptions as n_exc
from neutron_lib.exceptions import agent as agent_exc
from neutron_lib.exceptions import availability_zone as az_exc
from neutron_lib.plugins import constants as plugin_constants
from neutron_lib.plugins import directory
from neutron_lib.services import base as service_base
from oslo_log import log

from neutron._i18n import _
from neutron.api.rpc.agentnotifiers import utils as notifier_utils
from neutron.api import wsgi
from neutron.common.ovn import constants as ovn_const
from neutron.common.ovn import extensions
from neutron.common.ovn import utils
from neutron.conf.plugins.ml2.drivers.ovn import ovn_conf
from neutron.db.availability_zone import router as router_az_db
from neutron.db import dns_db
from neutron.db import extraroute_db
from neutron.db import l3_db
from neutron.db import l3_extra_gws_db
from neutron.db import l3_fip_pools_db
from neutron.db import l3_fip_port_details
from neutron.db import l3_fip_qos
from neutron.db import l3_gateway_ip_qos
from neutron.db.models import l3 as l3_models
from neutron.db import segments_db
from neutron.extensions import l3agentscheduler
from neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb import ovn_client
from neutron.quota import resource_registry
from neutron.scheduler import l3_ovn_scheduler
from neutron.services.ovn_l3 import exceptions as ovn_l3_exc
from neutron.services.ovn_l3 import ovsdb_monitor
from neutron.services.ovn_l3.service_providers import driver_controller
from neutron.services.portforwarding.drivers.ovn import driver \
    as port_forwarding

LOG = log.getLogger(__name__)


@registry.has_registry_receivers
class OVNL3RouterPlugin(service_base.ServicePluginBase,
                        extraroute_db.ExtraRoute_dbonly_mixin,
                        l3_db.L3NotifierMixin,
                        dns_db.DNSDbMixin,
                        l3_fip_port_details.Fip_port_details_db_mixin,
                        router_az_db.RouterAvailabilityZoneMixin,
                        l3_fip_qos.FloatingQoSDbMixin,
                        l3_gateway_ip_qos.L3_gw_ip_qos_dbonly_mixin,
                        l3_fip_pools_db.FloatingIPPoolsMixin,
                        l3_extra_gws_db.ExtraGatewaysDbOnlyMixin,
                        l3agentscheduler.L3AgentSchedulerPluginBase,
                        ):
    """Implementation of the OVN L3 Router Service Plugin.

    This class implements a L3 service plugin that provides
    router and floatingip resources and manages associated
    request/response.
    """

    # TODO(mjozefcz): Start consuming it from neutron-lib
    # once available.
    _supported_extension_aliases = (
        extensions.ML2_SUPPORTED_API_EXTENSIONS_OVN_L3)

    @resource_registry.tracked_resources(router=l3_models.Router,
                                         floatingip=l3_models.FloatingIP)
    def __init__(self):
        LOG.info("Starting OVNL3RouterPlugin")
        super().__init__()
        self._plugin_property = None
        self._mech = None
        self._initialize_plugin_driver()
        self._ovn_client_inst = None
        self.scheduler = l3_ovn_scheduler.get_scheduler()
        self.port_forwarding = port_forwarding.OVNPortForwarding(self)
        self.l3_driver_controller = driver_controller.DriverController(self)
        self.subscribe()
        self._l3_rpc_notifier = notifier_utils.RPCNotifierHandler()

    @property
    def l3_rpc_notifier(self):
        # The OVN L3 plugin notifier does not have an RPC instance. There is
        # no need to send any RPC update.
        return self._l3_rpc_notifier

    @staticmethod
    def _disable_fip_router_writable_extension(aliases):
        if not ovn_conf.is_ovn_router_indirect_snat_enabled():
            LOG.info('Disabled floating-ip-router-writable extension because '
                     'ovn_router_indirect_snat is disabled.')
            aliases.remove('floating-ip-router-writable')

    @staticmethod
    def _disable_qos_extensions_by_extension_drivers(aliases):
        qos_service_plugin = directory.get_plugin(plugin_constants.QOS)
        qos_fip_in_aliases = qos_fip_apidef.ALIAS in aliases
        qos_gwip_in_aliases = qos_gateway_ip_apidef.ALIAS in aliases
        if not qos_service_plugin and qos_fip_in_aliases:
            aliases.remove(qos_fip_apidef.ALIAS)
        if not qos_service_plugin and qos_gwip_in_aliases:
            aliases.remove(qos_gateway_ip_apidef.ALIAS)

    @property
    def supported_extension_aliases(self):
        if not hasattr(self, '_aliases'):
            self._aliases = self._supported_extension_aliases[:]
            self._disable_fip_router_writable_extension(self._aliases)
            self._disable_qos_extensions_by_extension_drivers(self._aliases)
            self._aliases.append(l3_ha_prio_apidef.ALIAS)
        return self._aliases

    @property
    def _ovn_client(self):
        if self._ovn_client_inst is None:
            self._ovn_client_inst = ovn_client.OVNClient(self._nb_ovn,
                                                         self._sb_ovn)
        return self._ovn_client_inst

    @property
    def _nb_ovn(self):
        return self._plugin_driver.nb_ovn

    @property
    def _sb_ovn(self):
        return self._plugin_driver.sb_ovn

    @property
    def _plugin(self):
        if self._plugin_property is None:
            self._plugin_property = directory.get_plugin()
        return self._plugin_property

    def _initialize_plugin_driver(self):
        # This method initializes the mechanism driver variable and checks
        # if any of the valid drivers ('ovn', 'ovn-sync') is loaded.
        drivers = ('ovn', 'ovn-sync')
        for driver in drivers:
            try:
                self._mech = self._plugin.mechanism_manager.mech_drivers[
                    driver].obj
                break
            except KeyError:
                pass
        else:
            raise ovn_l3_exc.MechanismDriverNotFound(mechanism_drivers=drivers)

    @property
    def _plugin_driver(self):
        if self._mech is None:
            self._initialize_plugin_driver()
        return self._mech

    def get_plugin_type(self):
        return plugin_constants.L3

    def get_plugin_description(self):
        """returns string description of the plugin."""
        return ("L3 Router Service Plugin for basic L3 forwarding"
                " using OVN")

    def subscribe(self):
        # By default, the post fork initialization must be done first in the
        # ML2 plugin (the lower the priority number, the sooner is attended).
        registry.subscribe(self._post_fork_initialize,
                           resources.PROCESS, events.AFTER_INIT,
                           priority=priority_group.PRIORITY_DEFAULT + 1,
                           cancellable=True)

    def _post_fork_initialize(self, resource, event, trigger, payload=None):
        if utils.get_class(trigger) != wsgi.WorkerService:
            return

        if not self._nb_ovn or not self._sb_ovn:
            raise ovn_l3_exc.MechanismDriverOVNNotReady()

        # Register needed events, only for the Neutron API workers.
        self._nb_ovn.idl.notify_handler.watch_events([
            ovsdb_monitor.LogicalRouterPortEvent(self),
            ovsdb_monitor.RouterHAChassisGroupEvent(self),
        ])

    def _add_neutron_router_interface(self, context, router_id,
                                      interface_info):
        try:
            router_interface_info = (
                super().add_router_interface(
                    context, router_id, interface_info))
        except n_exc.PortInUse:
            # NOTE(lucasagomes): If the port is already being used it means
            # the interface has been created already, let's just fetch it from
            # the database. Perhaps the code below should live in Neutron
            # itself, a get_router_interface() method in the main class
            # would be handy
            port = self._plugin.get_port(context, interface_info['port_id'])
            subnets = [self._plugin.get_subnet(context, s)
                       for s in utils.get_port_subnet_ids(port)]
            router_interface_info = (
                self._make_router_interface_info(
                    router_id, port['project_id'], port['id'],
                    port['network_id'], subnets[0]['id'],
                    [subnet['id'] for subnet in subnets]))

        return router_interface_info

    def create_floatingip(self, context, floatingip,
                          initial_status=n_const.FLOATINGIP_STATUS_DOWN):
        # The OVN L3 plugin creates floating IPs in down status by default,
        # whereas the L3 DB layer creates them in active status. So we keep
        # this method to create the floating IP in the DB with status down,
        # while the flavor drivers are responsible for calling the correct
        # backend to instatiate the floating IP in the data plane
        return super().create_floatingip(
            context, floatingip, initial_status)

    def update_floatingip_status(self, context, floatingip_id, status):
        fip = self.update_floatingip_status_retry(
            context, floatingip_id, status)
        registry.publish(
            resources.FLOATING_IP, events.AFTER_STATUS_UPDATE, self,
            payload=events.DBEventPayload(
                context, states=(fip,),
                resource_id=floatingip_id))
        return fip

    @db_api.retry_if_session_inactive()
    def update_floatingip_status_retry(self, context, floatingip_id, status):
        with db_api.CONTEXT_WRITER.using(context):
            return super().update_floatingip_status(
                context, floatingip_id, status)

    def set_router_gateway_port_down(self, port_id):
        if not port_id:
            return
        context = n_context.get_admin_context()
        # Keep the last Neutron and NB host until this gateway is rebound.
        self._plugin.update_port_status(
            context, port_id, n_const.PORT_STATUS_DOWN)

    def _get_gateway_port_physnet_mapping(self):
        # This function returns all gateway ports with corresponding
        # external network's physnet
        net_physnet_dict = {}
        net_segment_physnets = {}
        port_physnet_dict = {}
        l3plugin = directory.get_plugin(plugin_constants.L3)
        if not l3plugin:
            return port_physnet_dict
        context = n_context.get_admin_context()
        for net in l3plugin._plugin.get_networks(
                context, {external_net.EXTERNAL: [True]}):
            if pnet.NETWORK_TYPE in net:
                if net.get(pnet.NETWORK_TYPE) in n_const.TYPE_PHYSICAL:
                    net_physnet_dict[net['id']] = net.get(
                        pnet.PHYSICAL_NETWORK)
            else:
                # For multi-segment networks, the top-level provider
                # attributes are not set. Query the DB segments to
                # build a segment_id -> physnet mapping.
                seg_physnets = segments_db.get_segments_physnets(
                    context, net['id'])
                if seg_physnets:
                    net_segment_physnets[net['id']] = seg_physnets

        for port in l3plugin._plugin.get_ports(context, filters={
                'device_owner': [n_const.DEVICE_OWNER_ROUTER_GW]}):
            if not utils.is_ovn_provider_router(
                    l3plugin.get_router(context, port['device_id'])):
                continue
            physnet = net_physnet_dict.get(port['network_id'])
            if (physnet is None and
                    port['network_id'] in net_segment_physnets):
                seg_physnets = net_segment_physnets[
                    port['network_id']]
                subnet_ids = [fip['subnet_id']
                              for fip in port.get('fixed_ips', [])]
                if subnet_ids:
                    subnets = l3plugin._plugin.get_subnets(
                        context, filters={'id': subnet_ids})
                    for subnet in subnets:
                        seg_id = subnet.get('segment_id')
                        if seg_id and seg_id in seg_physnets:
                            physnet = seg_physnets[seg_id]
                            break
                if physnet is None:
                    physnet = next(iter(seg_physnets.values()))
            port_physnet_dict[port['id']] = physnet
        return port_physnet_dict

    def update_router_gateway_port_bindings(self, router, host):
        status = (n_const.PORT_STATUS_ACTIVE if host
                  else n_const.PORT_STATUS_DOWN)
        context = n_context.get_admin_context()
        filters = {'device_id': [router],
                   'device_owner': [n_const.DEVICE_OWNER_ROUTER_GW]}
        for port in self._plugin.get_ports(context, filters=filters):
            # FIXME(lucasagomes): Ideally here we would use only
            # one database transaction for the status and binding the
            # host but, even tho update_port_status() receives a "host"
            # parameter apparently it doesn't work for ports which the
            # device owner is router_gateway. We need to look into it and
            # fix the problem in Neutron before updating it here.
            if host:
                port = self._plugin.update_port(
                    context, port['id'],
                    {'port': {portbindings.HOST_ID: host}})
                # Updates OVN NB database with hostname for lsp router
                # gateway port
                with self._nb_ovn.transaction(check_error=True) as txn:
                    ext_ids = (
                        "external_ids",
                        {ovn_const.OVN_HOST_ID_EXT_ID_KEY: host},
                    )
                    txn.add(
                        self._nb_ovn.db_set(
                            "Logical_Switch_Port", port["id"], ext_ids
                        )
                    )
            if port['status'] != status:
                self._plugin.update_port_status(context, port['id'], status)

    def demote_crashed_chassis_on_failover(self, port_binding,
                                           crashed_chassis_name):
        """Demote a crashed chassis to the lowest priority on failover

        When a gateway chassis crashes, OVN binds the gateway ports to the
        next chassis in the ``HA_Chassis_Group`` but the ``HA_Chassis``
        priorities are not modified. Once the crashed chassis is back, it
        preempts the currently active one, bouncing the gateway ports again.

        This method demotes the crashed chassis to
        ``HA_CHASSIS_GROUP_LOWEST_PRIORITY`` in **all** the HCGs it belongs
        to. A single event only covers the LRP that triggered the rebinding,
        but the chassis can be a member of several HCGs; updating only the
        triggering one would leave the chassis with a high priority in the
        rest of them, bouncing those gateway ports on recovery.
        """
        hcgs = self._nb_ovn.get_ha_chassis_group_from_chassis(
            crashed_chassis_name)
        if not hcgs:
            # If the chassis was removed, the chassis removal event already
            # deleted the ``HA_Chassis`` registers from the HCGs.
            return

        LOG.info("Chassis failover: demoting the crashed chassis "
                 "%(chassis)s to priority %(priority)s in %(num)d "
                 "HA_Chassis_Group(s), triggering port %(port)s",
                 {'chassis': crashed_chassis_name,
                  'priority': ovn_const.HA_CHASSIS_GROUP_LOWEST_PRIORITY,
                  'num': len(hcgs),
                  'port': port_binding.logical_port})
        with self._nb_ovn.transaction(check_error=True) as txn:
            for hcg in hcgs:
                txn.add(self._nb_ovn.ha_chassis_group_add_chassis(
                    hcg.name, crashed_chassis_name,
                    priority=ovn_const.HA_CHASSIS_GROUP_LOWEST_PRIORITY))

    def schedule_unhosted_gateways(self, event_from_chassis=None):
        # GW ports and its physnets.
        port_physnet_dict = self._get_gateway_port_physnet_mapping()
        # Filter out unwanted ports in case of event.
        if event_from_chassis:
            hcgs = self._nb_ovn.get_ha_chassis_group_from_chassis(
                event_from_chassis)
            lrps = self._nb_ovn.get_lrp_from_ha_chassis_group(hcgs)
            ports = [lrp.name.replace(ovn_const.LRP_PREFIX, '', 1) for
                     lrp in lrps]
            port_physnet_dict = {
                k: v for k, v in port_physnet_dict.items() if k in ports}
        if not port_physnet_dict:
            return
        # All chassis with physnets configured.
        chassis_with_physnets = self._sb_ovn.get_chassis_and_physnets()
        # All chassis with enable_as_gw_chassis set
        all_gw_chassis = self._sb_ovn.get_gateway_chassis_from_cms_options()
        chassis_with_azs = self._sb_ovn.get_chassis_and_azs()
        unhosted_gateways = self._nb_ovn.get_unhosted_gateways(
            port_physnet_dict, chassis_with_physnets,
            all_gw_chassis, chassis_with_azs)

        self._reschedule_lrps(unhosted_gateways)

    def _reschedule_lrps(self, lrps):
        # GW ports and its physnets.
        port_physnet_dict = self._get_gateway_port_physnet_mapping()
        # All chassis with physnets configured.
        chassis_with_physnets = self._sb_ovn.get_chassis_and_physnets()
        # All chassis with enable_as_gw_chassis set
        all_gw_chassis = self._sb_ovn.get_gateway_chassis_from_cms_options()
        chassis_with_azs = self._sb_ovn.get_chassis_and_azs()

        with self._nb_ovn.transaction(check_error=True) as txn:
            for g_name in lrps:
                # NOTE(fnordahl): Make scheduling decissions in ovsdbapp
                # command so that scheduling is done based on up to date
                # information as the transaction is applied.
                #
                # We pass in a reference to our class instance so that the
                # ovsdbapp command can call the scheduler methods from within
                # its context.
                txn.add(self._nb_ovn.schedule_unhosted_gateways(
                    g_name, self._sb_ovn, self, port_physnet_dict,
                    all_gw_chassis, chassis_with_physnets, chassis_with_azs))

    @staticmethod
    @registry.receives(resources.SUBNET, [events.AFTER_UPDATE])
    def _subnet_update(resource, event, trigger, payload):
        l3plugin = directory.get_plugin(plugin_constants.L3)
        if not l3plugin:
            return
        context = payload.context
        orig = payload.states[0]
        current = payload.latest_state
        orig_gw_ip = orig['gateway_ip']
        current_gw_ip = current['gateway_ip']
        if orig_gw_ip == current_gw_ip:
            return
        prefix = n_const.IP_ANY[netaddr.IPAddress(orig_gw_ip).version]
        gw_ports = l3plugin._plugin.get_ports(context, filters={
            'network_id': [orig['network_id']],
            'device_owner': [n_const.DEVICE_OWNER_ROUTER_GW],
            'fixed_ips': {'subnet_id': [orig['id']]},
        })
        router_ids = {port['device_id'] for port in gw_ports
                      if utils.is_ovn_provider_router(
                          l3plugin.get_router(context, port['device_id']))}
        remove = [{'destination': prefix, 'nexthop': orig_gw_ip}
                  ] if orig_gw_ip else []
        add = [{'destination': prefix, 'nexthop': current_gw_ip}
               ] if current_gw_ip else []
        add_columns = [{'external_ids': {
            ovn_const.OVN_ROUTER_IS_EXT_GW: 'true',
            ovn_const.OVN_SUBNET_EXT_ID_KEY: orig['id'],
            ovn_const.OVN_LRSR_EXT_ID_KEY: 'true'}}
        ]
        with l3plugin._nb_ovn.transaction(check_error=True) as txn:
            for router_id in router_ids:
                l3plugin._ovn_client.update_router_routes(
                    context, router_id, add, remove, add_columns, txn=txn,
                    route_filter=utils.is_lrouter_gateway_route)

    @staticmethod
    @registry.receives(
        resources.PORT,
        [events.BEFORE_UPDATE, events.AFTER_UPDATE]
    )
    def _port_update(resource, event, trigger, payload):
        l3plugin = directory.get_plugin(plugin_constants.L3)
        if not l3plugin:
            return

        context = payload.context
        current = payload.latest_state
        original = payload.states[0]

        # The OVN NB DB has a constraint where network has to be
        # greater than 0. Updating it with an empty network would
        # cause a constraint violation error. This problem happens
        # when the last IP of a LRP is deleted, in order to avoid it
        # an exception needs to be thrown before any write is performed
        # to the DB, since if not it would leave the Neutron DB and the
        # OVN DB unsync.
        # https://bugs.launchpad.net/neutron/+bug/1948457
        if (event == events.BEFORE_UPDATE and
                'fixed_ips' in current and not current['fixed_ips'] and
                utils.is_lsp_router_port(original) and
                utils.is_ovn_provider_router(
                    l3plugin.get_router(context, original['device_id']))):
            reason = _("Router port must have at least one IP.")
            raise n_exc.ServicePortInUse(port_id=original['id'], reason=reason)

    def get_router_availability_zones(self, router):
        lr = self._nb_ovn.get_lrouter(router['id'])
        if not lr:
            return []

        return utils.get_az_hints_from_external_ids(lr.external_ids)

    def validate_availability_zones(self, context, resource_type,
                                    availability_zones):
        """Verify that the availability zones exist."""
        if not availability_zones or resource_type != 'router':
            return

        azs = {az['name'] for az in
               self._plugin_driver.list_availability_zones(context).values()}
        diff = set(availability_zones) - azs
        if diff:
            raise az_exc.AvailabilityZoneNotFound(
                availability_zone=', '.join(diff))

    @staticmethod
    @resource_extend.extends([l3_apidef.ROUTERS])
    def add_flavor_id(router_res, router_db):
        router_res['flavor_id'] = router_db['flavor_id']

    def update_router_gw_ports(self, context, network, subnet):
        self._update_router_gateway_ports(context, network, subnet)

    def _get_ha_chassis_priority_for_router(self, router_id):
        """Return a dict mapping chassis_name to HA_Chassis priority."""
        lrouter_name = utils.ovn_name(router_id)
        nb_idl = self._nb_ovn
        hcg = nb_idl.lookup('HA_Chassis_Group', lrouter_name, default=None)
        if not hcg:
            return {}
        return {hc.chassis_name: hc.priority
                for hc in getattr(hcg, 'ha_chassis', [])}

    def _get_l3_agent_chassis_name(self, context, agent_id):
        """Return the OVN Chassis name of an ovn-controller agent.

        The agent ID is not the Chassis name when the latter is not UUID
        formatted, see ``utils.get_controller_agent_id``.
        """
        try:
            agent = self._plugin.get_agent(context, agent_id)
        except agent_exc.AgentNotFound:
            raise l3agentscheduler.InvalidL3Agent(id=agent_id)
        return agent['configurations'].get('chassis_name', agent['id'])

    def list_l3_agents_hosting_router(self, context, router_id):
        chassis_priorities = self._get_ha_chassis_priority_for_router(
            router_id)
        if not chassis_priorities:
            return {'agents': []}

        router_agents = []
        agent_ids = {chassis_name: utils.get_controller_agent_id(chassis_name)
                     for chassis_name in chassis_priorities}
        gw_agents = self._plugin.get_agents(
            context,
            filters={'id': list(agent_ids.values()),
                     'agent_type': ovn_const.OVN_CONTROLLER_GW_AGENT})
        gw_agents = {ag['id']: ag for ag in gw_agents}
        for chassis_name, priority in chassis_priorities.items():
            agent = gw_agents.get(agent_ids[chassis_name])
            if agent:
                agent['ha_chassis_priority'] = priority
                router_agents.append(agent)
        return {'agents': router_agents}

    def list_routers_on_l3_agent(self, context, agent_id):
        chassis_name = self._get_l3_agent_chassis_name(context, agent_id)
        chassis_bindings = self._nb_ovn.get_all_chassis_gateway_bindings(
            chassis_candidate_list=[chassis_name])
        router_ids = set()
        for lrp_name, _prio in chassis_bindings.get(chassis_name, []):
            lrp = self._nb_ovn.lookup(
                'Logical_Router_Port', lrp_name, default=None)
            if lrp:
                router_name = lrp.external_ids.get(
                    ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY)
                if router_name:
                    router_ids.add(utils.get_neutron_name(router_name))
        if not router_ids:
            return {'routers': []}

        routers = self.get_routers(
            context, filters={'id': list(router_ids)})
        return {'routers': routers}

    def add_router_to_l3_agent(self, context, agent_id, router_id,
                               ha_chassis_priority=None):
        if ha_chassis_priority is not None and not (
                ovn_const.HA_CHASSIS_GROUP_LOWEST_PRIORITY <=
                ha_chassis_priority <=
                ovn_const.HA_CHASSIS_GROUP_HIGHEST_PRIORITY):
            # This check should be done in the API.
            raise l3agentscheduler.InvalidHAChassisPriority()

        # TODO(ralonsoh): use the Logical_Router_Port to retrieve the AZs.
        router = self.get_router(context, router_id)
        chassis_name = self._get_l3_agent_chassis_name(context, agent_id)

        chassis_priorities = self._get_ha_chassis_priority_for_router(
            router_id)
        if chassis_name in chassis_priorities:
            raise l3agentscheduler.RouterHostedByL3Agent(
                router_id=router_id, agent_id=agent_id)

        if ha_chassis_priority in chassis_priorities.values():
            raise l3agentscheduler.HAChassisPriorityAlreadyAssigned(
                ha_chassis_priority=ha_chassis_priority)

        chassis_with_physnets = self._sb_ovn.get_chassis_and_physnets()
        all_gw_chassis = self._sb_ovn.get_gateway_chassis_from_cms_options()
        chassis_with_azs = self._sb_ovn.get_chassis_and_azs()
        gw_ports = self._nb_ovn.get_lrouter_gw_ports(utils.ovn_name(router_id))
        az_hints = router.get('availability_zone_hints', [])
        for gw_port in gw_ports:
            ls_name = gw_port.external_ids.get(
                ovn_const.OVN_NETWORK_NAME_EXT_ID_KEY)
            ls = self._nb_ovn.get_lswitch(ls_name)
            if not ls:
                # This is highly improbable to happen.
                LOG.warning('Logical_Switch %s, stored in the gateway '
                            'Logical_Router_Port %s, does not exist',
                            ls_name, gw_port.name)
                continue

            physnet = ls.external_ids.get(ovn_const.OVN_PHYSNET_EXT_ID_KEY)
            if utils.is_gateway_chassis_invalid(
                    chassis_name, all_gw_chassis, physnet,
                    chassis_with_physnets, az_hints, chassis_with_azs):
                raise l3agentscheduler.InvalidL3Agent(id=agent_id)

        if ha_chassis_priority is None:
            # The first chassis is the highest priority. Further chassis
            # are placed below the current lowest priority so they do not
            # preempt the active gateway.
            ha_chassis_priority = min(
                chassis_priorities.values(),
                default=ovn_const.HA_CHASSIS_GROUP_HIGHEST_PRIORITY + 1) - 1
            if (ha_chassis_priority <
                    ovn_const.HA_CHASSIS_GROUP_LOWEST_PRIORITY):
                raise l3agentscheduler.InvalidHAChassisPriority()

        lrouter_name = utils.ovn_name(router_id)
        with self._nb_ovn.transaction(check_error=True) as txn:
            txn.add(self._nb_ovn.ha_chassis_group_add_chassis(
                lrouter_name, chassis_name, priority=ha_chassis_priority))

    def update_router_in_l3_agent(self, context, agent_id, router_id,
                                  ha_chassis_priority=None):
        if ha_chassis_priority is None:
            # Currently only the ``ha_chassis_priority`` parameter update is
            # supported.
            return

        if not (ovn_const.HA_CHASSIS_GROUP_LOWEST_PRIORITY <=
                ha_chassis_priority <=
                ovn_const.HA_CHASSIS_GROUP_HIGHEST_PRIORITY):
            # This check should be done in the API.
            raise l3agentscheduler.InvalidHAChassisPriority()

        chassis_name = self._get_l3_agent_chassis_name(context, agent_id)
        chassis_priorities = self._get_ha_chassis_priority_for_router(
            router_id)
        if chassis_name not in chassis_priorities:
            raise l3agentscheduler.RouterNotHostedByL3Agent(
                router_id=router_id, agent_id=agent_id)

        if ha_chassis_priority in chassis_priorities.values():
            raise l3agentscheduler.HAChassisPriorityAlreadyAssigned(
                ha_chassis_priority=ha_chassis_priority)

        with self._nb_ovn.transaction(check_error=True) as txn:
            txn.add(self._nb_ovn.ha_chassis_group_add_chassis(
                utils.ovn_name(router_id), chassis_name,
                priority=ha_chassis_priority))

    def remove_router_from_l3_agent(self, context, agent_id, router_id):
        chassis_name = self._get_l3_agent_chassis_name(context, agent_id)
        chassis_priorities = self._get_ha_chassis_priority_for_router(
            router_id)
        if chassis_name not in chassis_priorities:
            raise l3agentscheduler.RouterNotHostedByL3Agent(
                router_id=router_id, agent_id=agent_id)

        lrouter_name = utils.ovn_name(router_id)
        with self._nb_ovn.transaction(check_error=True) as txn:
            txn.add(self._nb_ovn.ha_chassis_group_del_chassis(
                lrouter_name, chassis_name, if_exists=True))
