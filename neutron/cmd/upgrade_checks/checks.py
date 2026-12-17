# Copyright 2018 Red Hat Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License"); you may
# not use this file except in compliance with the License. You may obtain
# a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
# WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
# License for the specific language governing permissions and limitations
# under the License.

from neutron_lib.api import converters
from neutron_lib import constants
from neutron_lib import context
from neutron_lib.db import api as db_api
from neutron_lib.db import model_query
from neutron_lib.utils import upgrade_checks
from oslo_config import cfg
from oslo_upgradecheck import common_checks
from oslo_upgradecheck import upgradecheck
from oslo_utils import uuidutils
from sqlalchemy import and_
from sqlalchemy import exists
from sqlalchemy import func
from sqlalchemy import or_
from sqlalchemy import text

from neutron._i18n import _
from neutron.common.ovn import exceptions as ovn_exc
from neutron.common.ovn import utils as ovn_utils
from neutron.common import utils as common_utils
from neutron.conf.db import extraroute_db
from neutron.conf.plugins.ml2 import config as ml2_conf
from neutron.conf.plugins.ml2.drivers.ovn import ovn_conf
from neutron.conf import service as conf_service
from neutron.db.extra_dhcp_opt import models as extra_dhcp_opt_models
from neutron.db.models import agent as agent_model
from neutron.db.models import external_net
from neutron.db.models import l3 as l3_models
from neutron.db.models import l3ha as l3ha_models
from neutron.db.models import segment
from neutron.db.models import tag as tag_model
from neutron.db import models_v2
from neutron.db.qos import models as qos_models
from neutron.db import rbac_db_models
from neutron.extensions import tagging
from neutron.objects import ports as port_obj
from neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb import impl_idl_ovn
from neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb import ovn_client
from neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb import ovsdb_monitor


OVN_ALEMBIC_TABLE_NAME = "ovn_alembic_version"
LAST_NETWORKING_OVN_EXPAND_HEAD = "e55d09277410"
LAST_NETWORKING_OVN_CONTRACT_HEAD = "1d271ead4eb6"

_OVN_CLIENT = None
_OVN_SB_API = None


def get_agents(agt_type):
    """Get agent information from Database

    :param agt_type: agent type, one of constants.AGENT_TYPE_*
    :return: list of database query results
    """
    filters = {'agent_type': [agt_type]}
    ctx = context.get_admin_context()
    with db_api.CONTEXT_READER.using(ctx):
        query = model_query.get_collection_query(ctx,
                                                 agent_model.Agent,
                                                 filters=filters)
        return query.all()


def get_extra_dhcp_opts():
    """Get extra DHCP options for all ports from Database

    :return: list of ports' extra_dhcp_option names and values
    """
    ctx = context.get_admin_context()
    with db_api.CONTEXT_READER.using(ctx):
        query = model_query.get_collection_query(
            ctx, extra_dhcp_opt_models.ExtraDhcpOpt)
        return query.all()


def get_nic_switch_agents():
    return get_agents(constants.AGENT_TYPE_NIC_SWITCH)


def get_networks():
    ctx = context.get_admin_context()
    with db_api.CONTEXT_READER.using(ctx):
        query = model_query.get_collection_query(ctx,
                                                 models_v2.Network)
        return query.all()


def table_exists(table_name):
    ctx = context.get_admin_context()
    with db_api.CONTEXT_READER.using(ctx):
        tables = [t[0] for t in ctx.session.execute(text("SHOW TABLES;"))]
        return table_name in tables


def port_mac_addresses():
    ctx = context.get_admin_context()
    with db_api.CONTEXT_READER.using(ctx):
        return [port[0] for port in
                ctx.session.query(models_v2.Port.mac_address).all()]


def get_duplicate_network_segment_count():
    """Return number of networksegment groups that violate uniqueness.

    Checks both constraints that are enforced after the NULL-to-''
    migration:

    1. Existing: ``(network_id, network_type, physical_network,
       segment_index)`` — tunnel segments with NULL
       ``physical_network`` currently bypass this constraint
       because ``NULL != NULL``.

    2. New: ``(network_type, physical_network, segmentation_id)``
       — prevents two networks from using the same segmentation
       ID on the same physical network / tunnel type.
    """
    ctx = context.get_admin_context()
    with db_api.CONTEXT_READER.using(ctx):
        # Existing constraint: non-tunnel duplicates (already
        # enforced, but check anyway).
        query = ctx.session.query(segment.NetworkSegment.network_id)
        query = query.filter(
            segment.NetworkSegment.physical_network.isnot(None),
            segment.NetworkSegment.physical_network != '')
        query = query.group_by(
            segment.NetworkSegment.network_id,
            segment.NetworkSegment.network_type,
            segment.NetworkSegment.physical_network,
            segment.NetworkSegment.segment_index,
        )
        query = query.having(func.count() > 1)
        count = query.count()

        # Existing constraint: tunnel duplicates (currently hidden
        # by NULL != NULL, exposed after NULL -> '').
        query = ctx.session.query(segment.NetworkSegment.network_id)
        query = query.filter(or_(
            segment.NetworkSegment.physical_network.is_(None),
            segment.NetworkSegment.physical_network == ''))
        query = query.group_by(
            segment.NetworkSegment.network_id,
            segment.NetworkSegment.network_type,
            segment.NetworkSegment.segment_index,
        )
        query = query.having(func.count() > 1)
        count += query.count()

        # New constraint: duplicate (type, physnet, segmentation_id)
        # across networks — tunnel types.
        query = ctx.session.query(
            segment.NetworkSegment.network_type,
            segment.NetworkSegment.segmentation_id)
        query = query.filter(
            segment.NetworkSegment.segmentation_id.isnot(None),
            or_(
                segment.NetworkSegment.physical_network.is_(None),
                segment.NetworkSegment.physical_network == ''))
        query = query.group_by(
            segment.NetworkSegment.network_type,
            segment.NetworkSegment.segmentation_id)
        query = query.having(func.count() > 1)
        count += query.count()

        # New constraint: duplicate (type, physnet, segmentation_id)
        # across networks — VLAN type.
        query = ctx.session.query(
            segment.NetworkSegment.network_type,
            segment.NetworkSegment.physical_network,
            segment.NetworkSegment.segmentation_id)
        query = query.filter(
            segment.NetworkSegment.segmentation_id.isnot(None),
            segment.NetworkSegment.physical_network.isnot(None),
            segment.NetworkSegment.physical_network != '')
        query = query.group_by(
            segment.NetworkSegment.network_type,
            segment.NetworkSegment.physical_network,
            segment.NetworkSegment.segmentation_id)
        query = query.having(func.count() > 1)
        count += query.count()

        return count


def port_binding_profiles():
    ctx = context.get_admin_context()
    with db_api.CONTEXT_READER.using(ctx):
        return [port_binding.profile
                for port_binding in port_obj.PortBinding.get_objects(ctx)]


def get_external_networks_with_qos_policies():
    ctx = context.get_admin_context()
    with db_api.CONTEXT_READER.using(ctx):
        query = ctx.session.query(external_net.ExternalNetwork.network_id)
        query = query.filter(external_net.ExternalNetwork.network_id ==
                             qos_models.QosNetworkPolicyBinding.network_id)
        return [network[0] for network in query.all()]


def get_fip_per_network_without_qos_policies(network_id):
    ctx = context.get_admin_context()
    with db_api.CONTEXT_READER.using(ctx):
        query = ctx.session.query(l3_models.FloatingIP)
        query = query.filter(and_(
            ~exists().where(qos_models.QosFIPPolicyBinding.fip_id ==
                            l3_models.FloatingIP.id),
            l3_models.FloatingIP.floating_network_id == network_id))
        return query.count()


def get_duplicated_ha_networks_per_project():
    """Return those HA network reg. that have more than 1 entry per project"""
    ctx = context.get_admin_context()
    with db_api.CONTEXT_READER.using(ctx):
        query = ctx.session.query(l3ha_models.L3HARouterNetwork)
        query = query.group_by(l3ha_models.L3HARouterNetwork.project_id)
        query = query.having(func.count() > 1)
        return query.all()


def is_tags_limit_reached_for_any_resource():
    """Return True if any resource has more tags then defined limit."""
    ctx = context.get_admin_context()
    with db_api.CONTEXT_READER.using(ctx):
        query = ctx.session.query(
            tag_model.Tag,
            func.count(tag_model.Tag.tag))
        query = query.group_by(tag_model.Tag.standard_attr_id)
        query = query.having(func.count() > tagging.MAX_TAGS_COUNT)
        return bool(query.one_or_none())


def get_rbac_policies_with_invalid_target_project():
    """Return RBAC policies where target_project is not '*' or a UUID."""
    invalid_policies = []
    ctx = context.get_admin_context()
    with db_api.CONTEXT_READER.using(ctx):
        for rbac_model in rbac_db_models.RBACColumns.__subclasses__():
            query = model_query.get_collection_query(ctx, rbac_model)
            for entry in query.all():
                if (entry.target_project != '*' and
                        not uuidutils.is_uuid_like(entry.target_project)):
                    invalid_policies.append(
                        {'id': entry.id,
                         'object_type': entry.object_type,
                         'object_id': entry.object_id,
                         'target_project': entry.target_project})
    return invalid_policies


def get_ovn_client():
    global _OVN_CLIENT
    if _OVN_CLIENT is None:
        ovn_api = impl_idl_ovn.OvsdbNbOvnIdl.from_server(
            ovsdb_monitor.BaseOvnIdl)
        ovn_sb_api = impl_idl_ovn.OvsdbSbOvnIdl.from_server(
            ovsdb_monitor.BaseOvnSbIdl)
        _OVN_CLIENT = ovn_client.OVNClient(ovn_api, ovn_sb_api)
    return _OVN_CLIENT


def get_ovn_sb_api():
    global _OVN_SB_API
    if _OVN_SB_API is None:
        _OVN_SB_API = impl_idl_ovn.OvsdbSbOvnIdl.from_server(
            ovsdb_monitor.BaseOvnSbIdl)
    return _OVN_SB_API


def get_chassis_with_ovn_metadata_agent():
    """Return Chassis_Private names that still have a metadata agent registered

    The standalone ``neutron-ovn-metadata-agent`` sets
    ``neutron:ovn-metadata-id`` in Chassis_Private.external_ids.
    """
    chassis_names = []
    for ch_private in get_ovn_sb_api().db_list_rows(
            'Chassis_Private').execute(check_error=True):
        # NOTE(ralonsoh): the new OVN agent adds the key
        # OVN_AGENT_NEUTRON_ID_KEY = 'neutron:ovn-neutron-agent-id' to the
        # Chassis_Private register, instead of 'neutron:ovn-metadata-id'.
        if ch_private.external_ids.get('neutron:ovn-metadata-id'):
            chassis_names.append(ch_private.name)
    return chassis_names


def get_non_uuid_chassis_names():
    """Return Chassis and Chassis_Private names that are not UUID formatted.

    The Chassis name is the local OVS ``external_ids:system-id``, that is
    expected to be a random UUID. A non-UUID formatted system-id is
    usually the result of a manual update of this OVS configuration.
    The name is considered UUID formatted only if it is in the canonical
    dashed lowercase form, as ``ovn_utils.get_controller_agent_id`` does
    to decide if the agent ID can be the chassis name itself.
    """
    chassis_names = set()
    sb_api = get_ovn_sb_api()
    for table in ('Chassis', 'Chassis_Private'):
        for chassis in sb_api.db_list_rows(
                table).execute(check_error=True):
            chassis_names.add(chassis.name)
    return [name for name in sorted(chassis_names)
            if not common_utils.is_uuid_like(name)]


class CoreChecks(upgrade_checks.BaseChecks):

    def __init__(self):
        super().__init__()
        extraroute_db.register_db_extraroute_opts()
        ml2_conf.register_ml2_plugin_opts()
        ovn_conf.register_opts()

    def get_checks(self):
        return [
            (_("Worker counts configured"), self.worker_count_check),
            (_("NIC Switch agent check kernel"),
             self.nic_switch_agent_min_kernel_check),
            (_('Policy File JSON to YAML Migration'),
             (common_checks.check_policy_json, {'conf': cfg.CONF})),
            (_('Port MAC address sanity check'),
             self.port_mac_address_sanity),
            (_('NetworkSegments unique constraint check'),
             self.networksegments_unique_constraint_check),
            (_('Port Binding profile sanity check'),
             self.port_binding_profile_sanity),
            (_('Floating IP inherits the QoS policy from the external '
               'network'),
             self.floatingip_inherit_qos_from_network),
            (_('Port extra DHCP options check'),
             self.extra_dhcp_options_check),
            (_('Duplicated HA network per project check'),
             self.extra_dhcp_options_check),
            (_('OVN support for BM provisioning over IPv6 check'),
             self.ovn_for_bm_provisioning_over_ipv6_check),
            (_('OVN Metadata agent check'),
             self.ovn_metadata_agent_check),
            (_('OVN Chassis name UUID format check'),
             self.ovn_chassis_name_uuid_check),
            (_('ML2/OVS IGMP Flood check'),
             self.ml2_ovs_igmp_flood_check),
            (_('Floating IP Port forwarding and OVN L3 plugin configuration'),
             self.ovn_port_forwarding_configuration_check),
            (_('Existing tags exceeds limit per resource'),
             self.tags_over_limit_check),
            (_('Deprecated max_routes configuration'),
             self.max_routes_check),
            (_('RBAC policies with invalid target_project'),
             self.rbac_target_project_check),
        ]

    @staticmethod
    def worker_count_check(checker):

        if conf_service.get_rpc_workers():
            return upgradecheck.Result(
                upgradecheck.Code.SUCCESS, _("Number of RPC workers already "
                                             "defined in config"))
        return upgradecheck.Result(
            upgradecheck.Code.WARNING,
            _("The default number of RPC workers "
              "has changed. Please see release notes for the new values, "
              "but it is strongly encouraged for deployers to manually "
              "set the values for rpc_workers."))

    @staticmethod
    def network_mtu_check(checker):
        if not cfg.CONF.database.connection:
            return upgradecheck.Result(
                upgradecheck.Code.WARNING,
                _("Database connection string is not set. Check of 'mtu' in "
                  "networks can't be done"))

        networks_with_empty_mtu_attr = []
        for network in get_networks():
            mtu = network.get('mtu', None)
            if not mtu:
                networks_with_empty_mtu_attr.append(network.get("id"))

        if networks_with_empty_mtu_attr:
            networks_list = ", ".join(networks_with_empty_mtu_attr)
            return upgradecheck.Result(
                upgradecheck.Code.WARNING,
                _("The 'mtu' attribute of networks %s are not set "
                  "This attribute can't be null now.") % networks_list)
        return upgradecheck.Result(
            upgradecheck.Code.SUCCESS,
            _("The 'mtu' attribute of all networks are set."))

    @staticmethod
    def nic_switch_agent_min_kernel_check(checker):
        # TODO(adrianc): This was introduced in U release, consider removing
        # in 1-2 cycles.
        # Background: Issue with old kernel is apparent in CentOS 7 and older.
        # U release is the first release that moves from CentOS-7 to CentOS-8,
        # this was added as a "heads-up" for operators to make sure min kernel
        # requirement is fulfilled.
        if not cfg.CONF.database.connection:
            return upgradecheck.Result(
                upgradecheck.Code.WARNING,
                _("Database connection string is not set. "
                  "Check for NIC Switch agent can't be done."))

        agents = get_nic_switch_agents()
        if len(agents):
            hosts = ','.join([agent.get("host") for agent in agents])
            return upgradecheck.Result(
                upgradecheck.Code.WARNING,
                _("NIC Switch agents detected on hosts %s, please ensure the "
                  "hosts run with a kernel version 3.13 or newer.") % hosts)
        return upgradecheck.Result(
            upgradecheck.Code.SUCCESS, _("No NIC Switch agents detected."))

    @staticmethod
    def port_mac_address_sanity(checker):
        """Checks the MAC address sanity of each port in the BD

        All MAC addresses should be stored in the format xx:xx:xx:xx:xx:xx.
        """
        if not cfg.CONF.database.connection:
            return upgradecheck.Result(
                upgradecheck.Code.WARNING,
                _("Database connection string is not set. Check for port MAC "
                  "sanity can't be done."))

        for mac in port_mac_addresses():
            if mac != converters.convert_to_sanitized_mac_address(mac):
                return upgradecheck.Result(
                    upgradecheck.Code.WARNING,
                    _("There are port MAC addresses not correctly formatted "
                      "in the database. The script "
                      "neutron-sanitize-port-mac-addresses should be "
                      "executed."))

        return upgradecheck.Result(
            upgradecheck.Code.SUCCESS,
            _("All port MAC addresses are correctly formatted in the "
              "database."))

    @staticmethod
    def networksegments_unique_constraint_check(checker):
        """Checks that there are no duplicate networksegments

        Detects rows that would violate either of the two unique
        constraints on ``networksegments`` after the migration that
        converts tunnel ``physical_network`` from NULL to '':

        1. Existing ``(network_id, network_type, physical_network,
           segment_index)`` — currently bypassed for tunnels because
           ``NULL != NULL``.

        2. New ``(network_type, physical_network, segmentation_id)``
           — prevents two networks from sharing the same
           segmentation ID.

        Duplicates must be resolved manually before upgrading.
        """
        if not cfg.CONF.database.connection:
            return upgradecheck.Result(
                upgradecheck.Code.WARNING,
                _("Database connection string is not set. Check for "
                  "duplicate networksegments can't be done."))

        count = get_duplicate_network_segment_count()
        if count:
            return upgradecheck.Result(
                upgradecheck.Code.WARNING,
                _("There are %d groups of duplicate networksegments "
                  "that would violate unique constraints after the "
                  "physical_network NULL-to-empty-string migration. "
                  "These duplicates must be resolved manually before "
                  "upgrading.") % count)

        return upgradecheck.Result(
            upgradecheck.Code.SUCCESS,
            _("No duplicate networksegments found."))

    @staticmethod
    def port_binding_profile_sanity(checker):
        """Checks that "ml2_port_bindings.profile" uses the new format

        All allocation information should be stored in the following format:
        {'allocation': {'<group_uuid>': '<rp_uuid>'}}.
        """
        if not cfg.CONF.database.connection:
            return upgradecheck.Result(
                upgradecheck.Code.WARNING,
                _("Database connection string is not set. Check for "
                  "ml2_port_bindings.profile sanity can't be done."))

        for profile in port_binding_profiles():
            allocation = profile.get('allocation')
            if (allocation and not isinstance(allocation, dict)):
                return upgradecheck.Result(
                    upgradecheck.Code.FAILURE,
                    _("ml2_port_bindings.profile rows are not correctly "
                      "formatted in the database. The script "
                      "neutron-sanitize-port-binding-profile-allocation "
                      "should be executed"))

        return upgradecheck.Result(
            upgradecheck.Code.SUCCESS,
            _("All ml2_port_bindings.profile rows are correctly formatted in "
              "the database."))

    @staticmethod
    def floatingip_inherit_qos_from_network(checker):
        """Check if a floating IP network has a QoS policy

        Since LP#1950454, the floating IPs inherit the QoS policy from the
        external network. This check emits a warning message in case of having
        any external network with a QoS policy associated and at least one
        bound floating IPs with no QoS policy.
        """
        if not cfg.CONF.database.connection:
            return upgradecheck.Result(
                upgradecheck.Code.WARNING,
                _("Database connection string is not set. Check for "
                  "floating IP network QoS inheritance can't be done."))

        network_ids = []
        for network_id in get_external_networks_with_qos_policies():
            if get_fip_per_network_without_qos_policies(network_id):
                network_ids.append(network_id)

        if network_ids:
            return upgradecheck.Result(
                upgradecheck.Code.WARNING,
                _('The following external networks have a QoS policy '
                  'associated and at least one floating IP without QoS: %s. '
                  'Since LP#1950454, the floating IPs will inherit the QoS '
                  'policy from the external network.') %
                ', '.join(network_ids))

        return upgradecheck.Result(
            upgradecheck.Code.SUCCESS,
            _('There are no external networks with QoS policies associated '
              'and floating IPs without.'))

    @staticmethod
    def extra_dhcp_options_check(checker):
        """Check newline char in the extra_dhcp_opts

        Since LP#1939733, extra_dhcp_opts names and values shouldn't contain
        newline characters. This check emits a warning message in case of
        having any extra dhcp option defined with newline char in the name or
        value.
        """
        if not cfg.CONF.database.connection:
            return upgradecheck.Result(
                upgradecheck.Code.WARNING,
                _("Database connection string is not set. Check for "
                  "extra_dhcp_opts can't be done."))

        ports_with_invalid_options = []
        for extra_dhcp_opt in get_extra_dhcp_opts():
            if (len(extra_dhcp_opt.opt_name.splitlines()) > 1 or
                    len(extra_dhcp_opt.opt_value.splitlines()) > 1):
                ports_with_invalid_options.append(extra_dhcp_opt.port_id)

        if ports_with_invalid_options:
            return upgradecheck.Result(
                upgradecheck.Code.WARNING,
                _('The following ports have an extra DHCP options with '
                  'the newline character inside: %s. '
                  'Please update them manually in the Neutron Database, '
                  'otherwise they will be trimmed automatically before '
                  'used in the DHCP service') %
                ', '.join(ports_with_invalid_options))

        return upgradecheck.Result(
            upgradecheck.Code.SUCCESS,
            _('There are no extra_dhcp_opts with the newline character '
              'in the option name or option value.'))

    @staticmethod
    def duplicated_ha_network_per_project_check(checker):
        """Check if there are duplicated HA networks per project

        By definition there could be zero or one HA network per project. In
        case of having more than one register associated to any existing
        project (that should never happen), this check will fail.
        """
        if not cfg.CONF.database.connection:
            return upgradecheck.Result(
                upgradecheck.Code.WARNING,
                _("Database connection string is not set. Check for "
                  "extra_dhcp_opts can't be done."))

        ha_networks = get_duplicated_ha_networks_per_project()
        project_ids = {ha_network['project_id'] for ha_network in ha_networks}
        network_ids = {ha_network['network_id'] for ha_network in ha_networks}
        if project_ids:
            return upgradecheck.Result(
                upgradecheck.Code.WARNING,
                _('The following projects have duplicated HA networks: '
                  '%(project_ids)s. This is the list of duplicated HA '
                  'networks: %(network_ids)s') %
                {'project_ids': project_ids, 'network_ids': network_ids})

        return upgradecheck.Result(
            upgradecheck.Code.SUCCESS,
            _('There are no duplicated HA networks in the system.'))

    @staticmethod
    def ovn_for_bm_provisioning_over_ipv6_check(checker):
        """Check if OVN version is new enough to handle IPv6 provisioning

        Support for the required DHCPv6 options was recently added in core
        OVN with c5fd51bd154147a567097eaf61fbebc0b5b39e28 in OVN.
        This check function will raise warning if user is using older OVN
        version, withouth this patch and will have
        ``disable_ovn_dhcp_for_baremetal_ports`` option set to False.
        """

        if cfg.CONF.ovn.disable_ovn_dhcp_for_baremetal_ports:
            return upgradecheck.Result(
                upgradecheck.Code.SUCCESS,
                _("Native OVN DHCP is disabed for baremetal ports."))
        try:
            get_ovn_client()
        except RuntimeError:
            return upgradecheck.Result(
                upgradecheck.Code.WARNING,
                _("Invalid OVN connection parameters provided."))
        except Exception as err:
            return upgradecheck.Result(
                upgradecheck.Code.WARNING,
                _("Failed to connect to OVN. Error: %s") % err)

        return upgradecheck.Result(
            upgradecheck.Code.SUCCESS,
            _('Version of OVN supports iPXE over IPv6.'))

    @staticmethod
    def ovn_metadata_agent_check(checker):
        """Check that the deprecated OVN Met. agent is not registered in OVN.

        The standalone ``neutron-ovn-metadata-agent`` was removed. Its
        presence is indicated by ``neutron:ovn-metadata-id`` in the OVN SB
        Chassis_Private table.
        """
        if 'ovn' not in cfg.CONF.ml2.mechanism_drivers:
            return upgradecheck.Result(
                upgradecheck.Code.SUCCESS,
                _('ML2/OVN mechanism driver is not enabled; skipping OVN '
                  'Metadata agent check.'))
        try:
            chassis_names = get_chassis_with_ovn_metadata_agent()
        except RuntimeError:
            return upgradecheck.Result(
                upgradecheck.Code.WARNING,
                _('Invalid OVN connection parameters provided. OVN Metadata '
                  'agent check could not be completed.'))
        except Exception as err:
            return upgradecheck.Result(
                upgradecheck.Code.WARNING,
                _('Failed to connect to OVN Southbound database. OVN Metadata '
                  'agent check could not be completed. Error: %s') % err)

        if chassis_names:
            return upgradecheck.Result(
                upgradecheck.Code.WARNING,
                _('The deprecated OVN Metadata agent '
                  '(``neutron-ovn-metadata-agent``) is still registered in '
                  'the OVN Southbound database on chassis: %(chassis)s. Stop '
                  'the service on those hosts and use '
                  '``neutron-ovn-agent`` with the metadata extension '
                  'instead. The ``neutron-ovn-agent`` will remove the stale '
                  'Chassis_Private external IDs on startup.') %
                {'chassis': ', '.join(sorted(chassis_names))})

        return upgradecheck.Result(
            upgradecheck.Code.SUCCESS,
            _('No OVN Metadata agent is registered in the OVN Southbound '
              'database.'))

    @staticmethod
    def ovn_chassis_name_uuid_check(checker):
        """Check that the OVN Chassis names are UUID formatted.

        The Chassis name is the local OVS ``external_ids:system-id``.
        Previous Neutron releases did not impose any format restriction on
        the chassis name. However, now that the OVN agent health is
        tracked in the Neutron database, the agent ID of an
        ``OVN Controller agent`` (and the gateway variant) must be a UUID;
        on chassis with a non-UUID name, the agent ID is derived from the
        chassis name. This check warns about chassis with a name that is
        not a UUID, typically the result of a manual update of the OVS
        system-id. Non-UUID chassis names are deprecated and will not be
        accepted in the 2028.1 release.
        """
        if 'ovn' not in cfg.CONF.ml2.mechanism_drivers:
            return upgradecheck.Result(
                upgradecheck.Code.SUCCESS,
                _('ML2/OVN mechanism driver is not enabled; skipping OVN '
                  'Chassis name UUID format check.'))
        try:
            chassis_names = get_non_uuid_chassis_names()
        except RuntimeError:
            return upgradecheck.Result(
                upgradecheck.Code.WARNING,
                _('Invalid OVN connection parameters provided. OVN Chassis '
                  'name UUID format check could not be completed.'))
        except Exception as err:
            return upgradecheck.Result(
                upgradecheck.Code.WARNING,
                _('Failed to connect to OVN Southbound database. OVN Chassis '
                  'name UUID format check could not be completed. '
                  'Error: %s') % err)

        if chassis_names:
            return upgradecheck.Result(
                upgradecheck.Code.WARNING,
                _('The following OVN Chassis names are not UUID formatted: '
                  '%(chassis)s. The Chassis name is the local OVS '
                  '``external_ids:system-id`` and should be a UUID. '
                  'Non-UUID chassis names are deprecated and will not be '
                  'accepted in the 2028.1 release. Please update the OVS '
                  'system-id of those hosts to a UUID.') %
                {'chassis': ', '.join(chassis_names)})

        return upgradecheck.Result(
            upgradecheck.Code.SUCCESS,
            _('All OVN Chassis names are UUID formatted.'))

    @staticmethod
    def ml2_ovs_igmp_flood_check(checker):
        """Check for IGMP related traffic behavior changes for ML2/OVS

        Since LP#2044272, the default behavior of IGMP related traffic has
        changed for the ML2/OVS driver. This check raises a warning and
        instruct the user how to configure IGMP to keep the same behavior
        as prior to the upgrade.
        """
        # NOTE(lucasagomes): igmp_flood_reports is not checked as part
        # of this function because its default is already True.
        if ('ovn' not in cfg.CONF.ml2.mechanism_drivers and
                cfg.CONF.OVS.igmp_snooping_enable and
                not cfg.CONF.OVS.igmp_flood_unregistered and
                not cfg.CONF.OVS.igmp_flood):
            return upgradecheck.Result(
                upgradecheck.Code.WARNING,
                _('For non-ML2/OVN deployments where ``igmp_snooping_enable`` '
                  'is enabled, the default behavior of IGMP related traffic '
                  'has changed after LP#2044272. To keep the same behavior '
                  'as before please ensure that the configuration options: '
                  '``igmp_flood_unregistered`` and ``igmp_flood`` are also '
                  'enabled in the [OVS] section of the configuration file.'))

        return upgradecheck.Result(
            upgradecheck.Code.SUCCESS,
            _('IGMP related traffic configuration is not affected.'))

    @staticmethod
    def ovn_port_forwarding_configuration_check(checker):
        ovn_l3_plugin_names = [
            'ovn-router',
            'neutron.services.ovn_l3.plugin.OVNL3RouterPlugin']
        if not any(plugin in ovn_l3_plugin_names
                   for plugin in cfg.CONF.service_plugins):
            return upgradecheck.Result(
                upgradecheck.Code.SUCCESS, _('No OVN L3 plugin enabled.'))

        ml2_conf.register_ml2_plugin_opts()
        ovn_conf.register_opts()
        try:
            ovn_utils.validate_port_forwarding_configuration()
            return upgradecheck.Result(
                upgradecheck.Code.SUCCESS,
                _('OVN L3 plugin and Port Forwarding configuration are fine.'))
        except ovn_exc.InvalidPortForwardingConfiguration:
            return upgradecheck.Result(
                upgradecheck.Code.WARNING,
                _('Neutron configuration is invalid. Port forwardings '
                  'can not be used with ML2/OVN backend, distributed '
                  'floating IPs and provider network type(s) used as '
                  'tenant networks.'))

    @staticmethod
    def tags_over_limit_check(checker):

        if not cfg.CONF.database.connection:
            return upgradecheck.Result(
                upgradecheck.Code.WARNING,
                _("Database connection string is not set. Check for "
                  "extra_dhcp_opts can't be done."))
        if is_tags_limit_reached_for_any_resource():
            return upgradecheck.Result(
                upgradecheck.Code.WARNING,
                _('Some resources have already more than %(limit)d tags '
                  'created. There is a limit of %(limit)d tags per '
                  'resource and because of that limit creation of new '
                  'tags for the resources that exceed the limit will '
                  'not be possible until some of the tags are removed.') %
                {'limit': tagging.MAX_TAGS_COUNT})
        return upgradecheck.Result(
            upgradecheck.Code.SUCCESS,
            _('Number of tags for each resource is below the limit of %d. ') %
            tagging.MAX_TAGS_COUNT)

    @staticmethod
    def max_routes_check(checker):
        """Check if the deprecated max_routes option is configured

        The ``max_routes`` configuration option has been removed and
        replaced by the ``quota_router_route`` quota in the [QUOTAS]
        section. If the operator had set ``max_routes`` to a non-default
        value, they need to configure the new quota instead.
        """
        default_max_routes = 30
        if cfg.CONF.max_routes != default_max_routes:
            return upgradecheck.Result(
                upgradecheck.Code.WARNING,
                _('The "max_routes" configuration option is set to '
                  '%(value)d but this option has been removed. The '
                  'per-router route limit is now enforced by the '
                  '"quota_router_route" quota in the [QUOTAS] section '
                  '(default: %(default)d). Please update the quota '
                  'configuration and remove "max_routes" from the '
                  'configuration file.') %
                {'value': cfg.CONF.max_routes,
                 'default': default_max_routes})
        return upgradecheck.Result(
            upgradecheck.Code.SUCCESS,
            _('The deprecated "max_routes" option is not configured.'))

    @staticmethod
    def rbac_target_project_check(checker):
        """Check for RBAC policies with non-UUID target_project values

        Since LP#2161653, the ``target_tenant`` field of RBAC policies is
        validated to be either ``*`` or a valid UUID. Existing RBAC policies
        with non-UUID ``target_project`` values (e.g. a project name) are
        silently ineffective because Neutron compares this field against
        project IDs (UUIDs) during enforcement. This typically affects
        non-admin users whose client could not resolve a project name to an
        ID via Keystone.
        """
        if not cfg.CONF.database.connection:
            return upgradecheck.Result(
                upgradecheck.Code.WARNING,
                _("Database connection string is not set. Check for "
                  "RBAC policies with invalid target_project can't be "
                  "done."))

        invalid = get_rbac_policies_with_invalid_target_project()
        if invalid:
            details = ', '.join(
                '%(object_type)s RBAC %(id)s '
                '(target_project=%(target_project)s)' % p
                for p in invalid)
            return upgradecheck.Result(
                upgradecheck.Code.WARNING,
                _('Found %(count)d RBAC policy(ies) with a non-UUID '
                  'target_project value. These policies are silently '
                  'ineffective because Neutron compares target_project '
                  'against project IDs (UUIDs). They should be deleted '
                  'and re-created with a valid project ID. Affected '
                  'policies: %(details)s') %
                {'count': len(invalid), 'details': details})

        return upgradecheck.Result(
            upgradecheck.Code.SUCCESS,
            _('All RBAC policies have a valid target_project value.'))
