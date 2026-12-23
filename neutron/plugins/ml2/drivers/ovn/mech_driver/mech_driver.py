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

import atexit
import collections
import copy
import functools
import operator
import os
import threading
import types
import uuid

import netaddr
from neutron_lib.api.definitions import portbindings
from neutron_lib.api.definitions import provider_net
from neutron_lib.api.definitions import segment as segment_def
from neutron_lib.callbacks import events
from neutron_lib.callbacks import registry
from neutron_lib.callbacks import resources
from neutron_lib import constants as const
from neutron_lib import context as n_context
from neutron_lib.db import api as db_api
from neutron_lib import exceptions as n_exc
from neutron_lib.exceptions import availability_zone as az_exc
from neutron_lib.placement import constants as place_const
from neutron_lib.placement import utils as place_utils
from neutron_lib.plugins import directory
from neutron_lib.plugins.ml2 import api
from neutron_lib.utils import helpers
from oslo_config import cfg
from oslo_db import exception as os_db_exc
from oslo_log import log
from oslo_service import loopingcall
from oslo_service import service as oslo_service
from ovsdbapp.backend.ovs_idl import idlutils

from neutron._i18n import _
from neutron.api import wsgi
from neutron.common import _constants as n_const
from neutron.common.ovn import acl as ovn_acl
from neutron.common.ovn import constants as ovn_const
from neutron.common.ovn import exceptions as ovn_exceptions
from neutron.common.ovn import extensions as ovn_extensions
from neutron.common.ovn import utils as ovn_utils
from neutron.common import utils as n_utils
from neutron.common import wsgi_utils
from neutron.conf.plugins.ml2.drivers.ovn import ovn_conf
from neutron.db import ovn_hash_ring_db
from neutron.db import ovn_revision_numbers_db
from neutron.db import provisioning_blocks
from neutron.db import segments_db
from neutron.extensions import securitygroup as ext_sg
from neutron.objects import router
from neutron.plugins.ml2 import db as ml2_db
from neutron.plugins.ml2.drivers.ovn.agent import neutron_agent as n_agent
from neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb.extensions \
    import placement as placement_ext
from neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb import impl_idl_ovn
from neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb import maintenance
from neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb import ovn_client
from neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb import ovn_db_sync
from neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb import ovs_fixes
from neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb import worker
from neutron import service
from neutron.services.logapi.drivers.ovn import driver as log_driver
from neutron.services.pvlan.drivers.ovn import driver as pvlan_driver
from neutron.services.qos.drivers.ovn import driver as qos_driver
from neutron.services.segments import db as segment_service_db
from neutron.services.trunk.drivers.ovn import trunk_driver


LOG = log.getLogger(__name__)
OVN_MIN_GENEVE_MAX_HEADER_SIZE = 38


class OVNPortUpdateError(n_exc.BadRequest):
    pass


class OVNMechanismDriver(api.MechanismDriver):
    """OVN ML2 mechanism driver

    A mechanism driver is called on the creation, update, and deletion
    of networks and ports. For every event, there are two methods that
    get called - one within the database transaction (method suffix of
    _precommit), one right afterwards (method suffix of _postcommit).

    Exceptions raised by methods called inside the transaction can
    rollback, but should not make any blocking calls (for example,
    REST requests to an outside controller). Methods called after
    transaction commits can make blocking external calls, though these
    will block the entire process. Exceptions raised in calls after
    the transaction commits may cause the associated resource to be
    deleted.

    Because rollback outside of the transaction is not done in the
    update network/port case, all data validation must be done within
    methods that are part of the database transaction.
    """
    resource_provider_uuid5_namespace = ovn_const.OVN_RP_UUID

    def initialize(self):
        """Perform driver initialization.

        Called after all drivers have been loaded and the database has
        been initialized. No abstract methods defined below will be
        called prior to this method being called.
        """
        LOG.info("Starting OVNMechanismDriver")
        self._nb_ovn = None
        self._sb_ovn = None
        self._plugin_property = None
        self._ovn_client_inst = None
        self._maintenance_thread = None
        self._heartbeat = None
        self._hash_ring_thread = None
        self._node_uuid = None
        self.hash_ring_group = ovn_const.HASH_RING_ML2_GROUP
        self.sg_enabled = ovn_acl.is_sg_enabled()
        ovn_conf.register_opts()
        self._post_fork_event = threading.Event()
        if cfg.CONF.SECURITYGROUP.firewall_driver:
            LOG.warning('Firewall driver configuration is ignored')
        if (const.TYPE_GENEVE in cfg.CONF.ml2.type_drivers and
                cfg.CONF.ml2_type_geneve.max_header_size <
                OVN_MIN_GENEVE_MAX_HEADER_SIZE):
            LOG.critical('Geneve max_header_size set too low for OVN '
                         '(%d vs %d)',
                         cfg.CONF.ml2_type_geneve.max_header_size,
                         OVN_MIN_GENEVE_MAX_HEADER_SIZE)
            raise SystemExit(1)
        self._setup_vif_port_bindings()
        self.subscribe()
        self.qos_driver = qos_driver.OVNQosDriver.create(self)
        self.trunk_driver = trunk_driver.OVNTrunkDriver.create(self)
        self.log_driver = log_driver.register(self)
        pvlan_driver.register(self)
        self._start_time = None

    @property
    def nb_schema_helper(self):
        return impl_idl_ovn.OvsdbNbOvnIdl.schema_helper

    @property
    def sb_schema_helper(self):
        return impl_idl_ovn.OvsdbSbOvnIdl.schema_helper

    @property
    def _plugin(self):
        if self._plugin_property is None:
            self._plugin_property = directory.get_plugin()
        return self._plugin_property

    @property
    def _ovn_client(self):
        if self._ovn_client_inst is None:
            self._ovn_client_inst = ovn_client.OVNClient(self.nb_ovn,
                                                         self.sb_ovn)
        return self._ovn_client_inst

    @property
    def nb_ovn(self):
        self._post_fork_event.wait()
        return self._nb_ovn

    @nb_ovn.setter
    def nb_ovn(self, val):
        self._nb_ovn = val

    @property
    def sb_ovn(self):
        self._post_fork_event.wait()
        return self._sb_ovn

    @sb_ovn.setter
    def sb_ovn(self, val):
        self._sb_ovn = val

    @property
    def start_time(self):
        if self._start_time:
            return self._start_time

        self._start_time = wsgi_utils.get_start_time()
        return self._start_time

    @property
    def node_uuid(self):
        if self._node_uuid:
            return self._node_uuid

        self._node_uuid = ovn_hash_ring_db.get_node_uuid(
            self.hash_ring_group, cfg.CONF.host, os.getpid())

        return self._node_uuid

    def get_supported_vif_types(self):
        vif_types = set()
        for ch in self.sb_ovn.chassis_list().execute(check_error=True):
            other_config = ch.other_config
            dp_type = other_config.get(ovn_const.OVN_DATAPATH_TYPE, '')
            if dp_type == ovn_const.CHASSIS_DATAPATH_NETDEV:
                vif_types.add(portbindings.VIF_TYPE_VHOST_USER)
            else:
                vif_types.add(portbindings.VIF_TYPE_OVS)
        return list(vif_types)

    def check_vlan_transparency(self, context):
        """OVN driver vlan transparency support."""
        vlan_transparency_network_types = [
            const.TYPE_LOCAL,
            const.TYPE_GENEVE,
            const.TYPE_VXLAN,
            const.TYPE_VLAN
        ]
        return (context.current.get(provider_net.NETWORK_TYPE)
                in vlan_transparency_network_types)

    def check_vlan_qinq(self, context):
        """OVN driver vlan QinQ support."""
        vlan_qinq_network_types = [
            const.TYPE_VLAN,
        ]
        return (context.current.get(provider_net.NETWORK_TYPE)
                in vlan_qinq_network_types)

    def _setup_vif_port_bindings(self):
        self.supported_vnic_types = ovn_const.OVN_SUPPORTED_VNIC_TYPES
        self.vif_details = {
            portbindings.VIF_TYPE_OVS: {
                portbindings.CAP_PORT_FILTER: self.sg_enabled,
                portbindings.VIF_DETAILS_CONNECTIVITY: self.connectivity,
                # TODO(ralonsoh): add "ovs_create_tap" to n-lib
                # port_binding constants.
                'ovs_create_tap': True,
            },
            portbindings.VIF_TYPE_AGILIO_OVS: {
                portbindings.CAP_PORT_FILTER: self.sg_enabled,
                portbindings.VIF_DETAILS_CONNECTIVITY: self.connectivity,
            },
            portbindings.VIF_TYPE_VHOST_USER: {
                portbindings.CAP_PORT_FILTER: False,
                portbindings.VHOST_USER_MODE:
                portbindings.VHOST_USER_MODE_SERVER,
                portbindings.VHOST_USER_OVS_PLUG: True,
                portbindings.VIF_DETAILS_CONNECTIVITY: self.connectivity,
            },
        }
        self.supported_vif_types = tuple(self.vif_details)

    @property
    def connectivity(self):
        return portbindings.CONNECTIVITY_L2

    def supported_extensions(self, extensions):
        return set(ovn_extensions.ML2_SUPPORTED_API_EXTENSIONS) & extensions

    @staticmethod
    def provider_network_attribute_updates_supported():
        return [provider_net.SEGMENTATION_ID]

    def subscribe(self):
        registry.subscribe(self.pre_fork_initialize,
                           resources.PROCESS,
                           events.BEFORE_SPAWN)
        registry.subscribe(self.post_fork_initialize,
                           resources.PROCESS,
                           events.AFTER_INIT,
                           cancellable=True)
        registry.subscribe(self._add_segment_host_mapping_for_segment,
                           resources.SEGMENT,
                           events.AFTER_CREATE)
        registry.subscribe(self._create_segment_revision_precommit,
                           resources.SEGMENT,
                           events.PRECOMMIT_CREATE)
        registry.subscribe(self.create_segment_provnet_port,
                           resources.SEGMENT,
                           events.AFTER_CREATE)
        registry.subscribe(self.delete_segment_provnet_port,
                           resources.SEGMENT,
                           events.AFTER_DELETE)
        registry.subscribe(self._validate_allowed_address_pairs,
                           resources.ALLOWED_ADDRESS_PAIR,
                           events.BEFORE_CREATE)
        registry.subscribe(self._delete_agent_chassis,
                           resources.AGENT,
                           events.AFTER_DELETE)
        registry.subscribe(self._delete_agent_chassis_private_keys,
                           resources.AGENT,
                           events.AFTER_DELETE)

        # Handle security group/rule or address group notifications
        if self.sg_enabled:
            registry.subscribe(self._create_security_group_precommit,
                               resources.SECURITY_GROUP,
                               events.PRECOMMIT_CREATE)
            registry.subscribe(self._update_security_group,
                               resources.SECURITY_GROUP,
                               events.AFTER_UPDATE)
            registry.subscribe(self._create_security_group,
                               resources.SECURITY_GROUP,
                               events.AFTER_CREATE)
            registry.subscribe(self._delete_security_group_precommit,
                               resources.SECURITY_GROUP,
                               events.PRECOMMIT_DELETE)
            registry.subscribe(self._delete_security_group,
                               resources.SECURITY_GROUP,
                               events.AFTER_DELETE)
            registry.subscribe(self._create_sg_rule_precommit,
                               resources.SECURITY_GROUP_RULE,
                               events.PRECOMMIT_CREATE)
            registry.subscribe(self._process_sg_rule_notification,
                               resources.SECURITY_GROUP_RULE,
                               events.AFTER_CREATE)
            registry.subscribe(self._process_sg_rule_notification,
                               resources.SECURITY_GROUP_RULE,
                               events.BEFORE_DELETE)
            registry.subscribe(self._process_ag_notification,
                               resources.ADDRESS_GROUP,
                               events.AFTER_CREATE)
            registry.subscribe(self._process_ag_notification,
                               resources.ADDRESS_GROUP,
                               events.AFTER_UPDATE)
            registry.subscribe(self._process_ag_notification,
                               resources.ADDRESS_GROUP,
                               events.AFTER_DELETE)

    def _remove_node_from_hash_ring(self, *args, **kwargs):
        # The node_uuid attribute will be empty for worker types
        # that are not added to the Hash Ring and can be skipped
        if self.node_uuid is None:
            return
        admin_context = n_context.get_admin_context()
        ovn_hash_ring_db.remove_node_by_uuid(
            admin_context, self.node_uuid)

    def pre_fork_initialize(self, resource, event, trigger, payload=None):
        """Pre-initialize the ML2/OVN driver."""
        ovn_utils.create_neutron_pg_drop()

    @staticmethod
    def should_post_fork_initialize(worker_class):
        return worker_class in (wsgi.WorkerService,
                                worker.MaintenanceWorker,
                                service.RpcWorker,
                                service.AllServicesNeutronWorker)

    def _setup_hash_ring(self):
        """Setup the hash ring.

        The first worker to execute this method will remove the hash ring from
        previous runs as well as start the probing thread for this host.
        Subsequently workers just need to register themselves to the hash ring.
        """
        # Attempt to remove the node from the ring when the worker stops
        sh = oslo_service.SignalHandler()
        atexit.register(self._remove_node_from_hash_ring)
        sh.add_handler("SIGTERM", self._remove_node_from_hash_ring)
        self._init_hash_ring(n_context.get_admin_context())
        self._register_hash_ring_maintenance()

    def _register_hash_ring_maintenance(self):
        """Maintenance method for the node OVN hash ring register

        The ``self.node_uuid`` value must be set before calling this method.
        """
        self._hash_ring_thread = maintenance.MaintenanceThread()
        self._hash_ring_thread.add_periodics(
            maintenance.HashRingHealthCheckPeriodics(
                self.hash_ring_group, self.node_uuid))
        self._hash_ring_thread.start()
        LOG.info('Hash Ring probing thread for node %s has started',
                 self.node_uuid)

    @db_api.retry_if_session_inactive()
    @db_api.CONTEXT_WRITER
    def _init_hash_ring(self, context):
        LOG.debug('Hash Ring setup using WSGI start time %s',
                  n_utils.ts_to_datetime(self.start_time))
        created_at = n_utils.ts_to_datetime(self.start_time)
        ovn_hash_ring_db.remove_nodes_from_host(
            context, self.hash_ring_group, created_at=created_at)
        ovn_hash_ring_db.add_node(
            context, self.hash_ring_group, self.node_uuid,
            created_at=created_at)
        newer_nodes = ovn_hash_ring_db.get_nodes(
            context, self.hash_ring_group, created_at=created_at)
        LOG.debug('Hash Ring setup, this worker has detected %s OVN hash '
                  'ring registers in the database', len(newer_nodes))

    def post_fork_initialize(self, resource, event, trigger, payload=None):
        # Initialize API/Maintenance workers with OVN IDL connections
        worker_class = ovn_utils.get_class(trigger)
        if not self.should_post_fork_initialize(worker_class):
            return

        self._post_fork_event.clear()
        self._ovn_client_inst = None

        # Patch python-ovs for fixes not yet released
        ovs_fixes.apply_ovs_fixes()

        if worker_class == wsgi.WorkerService:
            self._setup_hash_ring()

        self.nb_ovn, self.sb_ovn = impl_idl_ovn.get_ovn_apis(
            self, worker_class)

        # Override availability zone methods
        self.patch_plugin_merge("get_availability_zones",
                                get_availability_zones)
        self.patch_plugin_choose("validate_availability_zones",
                                 validate_availability_zones)
        self.patch_plugin_choose("get_network_availability_zones",
                                 get_network_availability_zones)

        # Now IDL connections can be safely used.
        self._post_fork_event.set()

        if worker_class == worker.MaintenanceWorker:
            # Call the synchronization task if its maintenance worker
            # This sync neutron DB to OVN-NB DB only in inconsistent states
            self.nb_synchronizer = ovn_db_sync.OvnNbSynchronizer(
                self._plugin, self, ovn_conf.get_ovn_neutron_sync_mode(),
                is_maintenance=True,
            )
            # This sync neutron DB to OVN-SB DB only in inconsistent states
            self.sb_synchronizer = ovn_db_sync.OvnSbSynchronizer(
                self._plugin, self, ovn_conf.get_ovn_neutron_sync_mode(),
                is_maintenance=True,
            )
            self.nb_ovn.idl.notify_handler.sync_ready.set()

            self._start_maintenance_thread()

        LOG.info('%s process has finished the post initialization',
                 worker_class.__name__)

    def _start_maintenance_thread(self):
        self._maintenance_thread = maintenance.MaintenanceThread()
        self._maintenance_thread.add_periodics(
            maintenance.DBInconsistenciesPeriodics(self._ovn_client))
        # Plugins may want to add more periodics.
        # If `ovn_maintenance_periodics` is implemented it's expected to
        # return a list of periodics objects that will be added here.
        for plugin in directory.get_plugins().values():
            try:
                for periodics in plugin.ovn_maintenance_periodics(
                        self._ovn_client):
                    self._maintenance_thread.add_periodics(periodics)
            except AttributeError:
                pass
        self._maintenance_thread.start()
        LOG.info("Maintenance task thread has started")

        report_interval = max(cfg.CONF.agent_down_time // 2, 1)
        self._heartbeat = loopingcall.FixedIntervalLoopingCall(
            self._report_state)
        self._heartbeat.start(interval=report_interval)

    def _stop_heartbeat(self):
        if self._heartbeat is not None:
            self._heartbeat.stop()
            self._heartbeat.wait()
            self._heartbeat = None

    def _report_state(self):
        if not self.nb_ovn.idl.has_lock:
            return
        try:
            self.ping_all_chassis()
        except Exception:
            LOG.exception("Error pinging all chassis")

    def _create_security_group_precommit(self, resource, event, trigger,
                                         payload):
        context = payload.context
        security_group = payload.latest_state
        ovn_revision_numbers_db.create_initial_revision(
            context, security_group['id'],
            ovn_const.TYPE_SECURITY_GROUPS,
            std_attr_id=security_group['standard_attr_id'])
        for sg_rule in security_group['security_group_rules']:
            ovn_revision_numbers_db.create_initial_revision(
                context, sg_rule['id'],
                ovn_const.TYPE_SECURITY_GROUP_RULES,
                std_attr_id=sg_rule['standard_attr_id'])

    def _create_security_group(self, resource, event, trigger, payload):
        context = payload.context
        security_group = payload.latest_state
        self._ovn_client.create_security_group(context,
                                               security_group)

    def _delete_security_group_precommit(self, resource, event, trigger,
                                         payload):
        context = payload.context
        security_group_id = payload.resource_id
        rules = self._plugin.get_security_group_rules(
            context, filters={'remote_group_id': [security_group_id]})
        if rules:
            with self._ovn_client._nb_idl.transaction(
                    check_error=True) as txn:
                for sg_rule in rules:
                    self._ovn_client.delete_security_group_rule(
                        context.elevated(), sg_rule, txn=txn)

    def _delete_security_group(self, resource, event, trigger, payload):
        context = payload.context
        security_group_id = payload.resource_id
        self._ovn_client.delete_security_group(
            context, security_group_id, delete_sg_rules=True)

    def _update_security_group(self, resource, event, trigger, payload):
        context = payload.context
        security_group = payload.latest_state

        old_state, new_state = payload.states
        old_stateful = ovn_acl.is_sg_stateful(old_state)
        new_stateful = ovn_acl.is_sg_stateful(new_state)
        if old_stateful != new_stateful:
            rules = self._plugin.get_security_group_rules(
                context, {'security_group_id': [security_group['id']]})
            if rules:
                with self._ovn_client._nb_idl.transaction(
                        check_error=True) as txn:
                    for rule in rules:
                        self._ovn_client.delete_security_group_rule(
                            context, rule, txn=txn)
                        self._ovn_client.create_security_group_rule(
                            context, rule, txn=txn)

        ovn_revision_numbers_db.bump_revision(
            context, security_group, ovn_const.TYPE_SECURITY_GROUPS)

    def _create_sg_rule_precommit(self, resource, event, trigger,
                                  payload):
        sg_rule = payload.latest_state
        context = payload.context
        ovn_revision_numbers_db.create_initial_revision(
            context, sg_rule['id'], ovn_const.TYPE_SECURITY_GROUP_RULES,
            std_attr_id=sg_rule['standard_attr_id'])

    def _process_sg_rule_notification(
            self, resource, event, trigger, payload):
        context = payload.context
        security_group_rule = payload.latest_state
        security_group_rule_id = payload.resource_id
        if event == events.AFTER_CREATE:
            self._ovn_client.create_security_group_rule(
                context, security_group_rule)
        elif event == events.BEFORE_DELETE:
            try:
                sg_rule = self._plugin.get_security_group_rule(
                    context, security_group_rule_id)
            except ext_sg.SecurityGroupRuleNotFound:
                return

            if sg_rule.get('remote_ip_prefix') is not None:
                if self._sg_has_rules_with_same_normalized_cidr(
                        context, sg_rule):
                    return
            self._ovn_client.delete_security_group_rule(
                context,
                sg_rule)

    def _sg_has_rules_with_same_normalized_cidr(self, context, sg_rule):
        compare_keys = [
            'ethertype', 'direction', 'protocol',
            'port_range_min', 'port_range_max']
        sg_rules = self._plugin.get_security_group_rules(
            context.elevated(),
            {'security_group_id': [sg_rule['security_group_id']]})

        def _rules_equal(rule1, rule2):
            return not any(
                rule1.get(key) != rule2.get(key) for key in compare_keys)

        for rule in sg_rules:
            if not rule.get('remote_ip_prefix') or rule['id'] == sg_rule['id']:
                continue
            if sg_rule.get('normalized_cidr') != rule.get('normalized_cidr'):
                continue
            if _rules_equal(sg_rule, rule):
                return True
        return False

    def _process_ag_notification(
            self, resource, event, trigger, payload):
        context = payload.context
        address_group = payload.latest_state
        address_group_id = payload.resource_id
        if event == events.AFTER_CREATE:
            ovn_revision_numbers_db.create_initial_revision(
                context, address_group_id, ovn_const.TYPE_ADDRESS_GROUPS,
                std_attr_id=address_group['standard_attr_id'])
            self._ovn_client.create_address_group(
                context, address_group)
        elif event == events.AFTER_UPDATE:
            self._ovn_client.update_address_group(
                context, address_group)
        elif event == events.AFTER_DELETE:
            self._ovn_client.delete_address_group(
                context,
                address_group_id)

    def _is_network_type_supported(self, network_type):
        return (network_type in [const.TYPE_LOCAL,
                                 const.TYPE_FLAT,
                                 const.TYPE_GENEVE,
                                 const.TYPE_VXLAN,
                                 const.TYPE_VLAN])

    def _get_max_tunid(self):
        try:
            return int(self.nb_ovn.nb_global.options.get('max_tunid'))
        except (ValueError, TypeError):
            # max_tunid may be absent in older OVN versions, return None
            pass

    def _validate_network_segments(self, network_segments):
        max_tunid = self._get_max_tunid()
        for network_segment in network_segments:
            network_type = network_segment['network_type']
            segmentation_id = network_segment['segmentation_id']
            physical_network = network_segment['physical_network']
            LOG.debug('Validating network segment with '
                      'type %(network_type)s, '
                      'segmentation ID %(segmentation_id)s, '
                      'physical network %(physical_network)s',
                      {'network_type': network_type,
                       'segmentation_id': segmentation_id,
                       'physical_network': physical_network})
            if not self._is_network_type_supported(network_type):
                msg = _('Network type %s is not supported') % network_type
                raise n_exc.InvalidInput(error_message=msg)
            if segmentation_id and max_tunid and segmentation_id > max_tunid:
                m = (
                    _('Segmentation ID should be lower or equal to %d') %
                    max_tunid
                )
                raise n_exc.InvalidInput(error_message=m)

    def _validate_allowed_address_pairs(self, resource, event, trigger,
                                        payload):
        context = payload.desired_state['context']
        allowed_address_pairs = payload.desired_state['allowed_address_pairs']
        network_id = payload.desired_state['network_id']
        if not allowed_address_pairs:
            return

        port_allowed_address_pairs_ip_addresses = [
            netaddr.IPNetwork(pair['ip_address'])
            for pair in allowed_address_pairs]

        distributed_ports = self._plugin.get_ports(
            context.elevated(),
            filters={'device_owner': [const.DEVICE_OWNER_DISTRIBUTED],
                     'network_id': [network_id]})
        if not distributed_ports:
            return

        def _get_common_ips(ip_addresses, ip_networks):
            common_ips = set()
            for ip_address in ip_addresses:
                if any(ip_address in ip_net for ip_net in ip_networks):
                    common_ips.add(str(ip_address))
            return common_ips

        # NOTE(slaweq): We can safely ignore any CIDR larger than /32 (for
        # IPv4) or /128 (for IPv6) in the allowed_address_pairs, since such
        # CIDRs cannot be set as a Virtual IP in OVN.
        # Only /32 and /128 CIDRs are allowed to be set as Virtual IPs in OVN.
        address_pairs_to_check = [
            ip_net for ip_net in port_allowed_address_pairs_ip_addresses
            if ip_net.size == 1]

        for distributed_port in distributed_ports:
            distributed_port_ip_addresses = [
                netaddr.IPAddress(fixed_ip['ip_address']) for fixed_ip in
                distributed_port.get('fixed_ips', [])]

            common_ips = _get_common_ips(
                distributed_port_ip_addresses,
                address_pairs_to_check)

            if common_ips:
                err_msg = (
                    _("IP addresses '%(ips)s' already used by the '%(dist)s' "
                      "port(s) in the same network") %
                    {'ips': ";".join(common_ips),
                     'dist': const.DEVICE_OWNER_DISTRIBUTED}
                )
                raise n_exc.InvalidInput(error_message=err_msg)

    def _create_segment_revision_precommit(self, resource, event, trigger,
                                           payload=None):
        """Create initial revision for segments in VLAN-only routed networks.
        """
        # Ignore events from add_network_segment (network creation)
        # We already handle those revisions in create_network_precommit method
        if trigger is segments_db.add_network_segment:
            return

        context = payload.context
        segment = payload.latest_state

        # Get the network for this segment
        network = self._plugin.get_network(context, segment['network_id'])

        # Only create segment revision for VLAN-only routed networks
        if not ovn_utils.network_needs_lswitch(context,
                                               network=network):
            # VLAN-only routed networks: Create revision for the segment
            ovn_revision_numbers_db.create_initial_revision(
                context, segment['id'], ovn_const.TYPE_SEGMENTS,
                std_attr_id=network['standard_attr_id'])

    def create_segment_provnet_port(self, resource, event, trigger,
                                    payload=None):
        segment = payload.latest_state
        if not segment.get(segment_def.PHYSICAL_NETWORK):
            return
        self._ovn_client.create_provnet_port(payload.context,
                                             segment['network_id'], segment)

    def delete_segment_provnet_port(self, resource, event, trigger,
                                    payload):
        # NOTE(mjozefcz): Get the last state of segment resource.
        segment = payload.states[-1]
        if segment.get(segment_def.PHYSICAL_NETWORK):
            self._ovn_client.delete_provnet_port(
                segment['network_id'], segment,
                payload.metadata[segment_service_db.FOR_NET_DELETE])

    def _get_controller_agent_chassis_name(self, agent_id):
        """Return the chassis name of an OVN controller agent, if present.

        The agent ID is the chassis name if it is UUID formatted, otherwise
        it is derived from it (see ``ovn_utils.get_controller_agent_id``).
        The agent "chassis_name" configuration is not used because, if the
        "Chassis" register does not exist, it is ``DeletedChassis.name``.
        """
        for table in ('Chassis_Private', 'Chassis'):
            rows = self.sb_ovn.db_list_rows(table).execute(check_error=True)
            for row in rows:
                if ovn_utils.get_controller_agent_id(row.name) == agent_id:
                    return row.name
        return None

    def _delete_agent_chassis(self, resource, event, trigger, payload):
        """Delete the OVN SB registers of a deleted OVN controller agent.

        The "Chassis_Private" register is deleted explicitly, also if the
        "Chassis" register does not exist (orphaned "Chassis_Private");
        otherwise the agent would be created again when the Neutron server
        restarts. It is deleted before the "Chassis" register because
        ``chassis_del`` deletes it too. A missing register is not expected
        and is reported.

        The registers are deleted after the agent: if the "ovn-controller"
        process of the chassis is still running, it will create both
        registers again, and the agent with them.
        """
        agent = payload.states[0]
        if agent.agent_type not in ovn_const.OVN_CONTROLLER_TYPES:
            return
        agent_id = payload.resource_id
        chassis_name = self._get_controller_agent_chassis_name(agent_id)
        if not chassis_name:
            LOG.warning('The OVN SB "Chassis" and "Chassis_Private" registers '
                        'of the OVN controller agent %s do not exist',
                        agent_id)
            return
        try:
            self.sb_ovn.db_destroy('Chassis_Private', chassis_name).execute(
                check_error=True)
        except idlutils.RowNotFound:
            LOG.warning('The OVN SB "Chassis_Private" register %s of the OVN '
                        'controller agent %s does not exist', chassis_name,
                        agent_id)
        try:
            self.sb_ovn.chassis_del(chassis_name).execute(check_error=True)
        except idlutils.RowNotFound:
            LOG.warning('The OVN SB "Chassis" register %s of the OVN '
                        'controller agent %s does not exist', chassis_name,
                        agent_id)

    def _delete_agent_chassis_private_keys(self, resource, event, trigger,
                                           payload):
        """Remove the "Chassis_Private" keys of a deleted dead OVN agent.

        The OVN agents other than the OVN controller agents (e.g.: the OVN
        Neutron agent or any agent defined by other projects) store their
        state in the "external_ids" column of the "Chassis_Private" register,
        shared with the OVN controller agent of the chassis. If these keys
        are not removed, the deleted agent is created again when the Neutron
        server restarts or the OVN SB IDL reconnects. The keys are defined by
        the agent class, registered in ``NeutronAgent.types``.

        Only the keys of a dead agent are removed. If the agent is alive, it
        will report its state again in the next heartbeat and the agent will
        be created again.
        """
        agent = payload.states[0]
        agent_cls = n_agent.NeutronAgent.types.get(agent.agent_type)
        if not agent_cls or not agent_cls.chassis_private_keys:
            return
        agent_id = payload.resource_id
        if agent.is_active:
            LOG.debug('The %s %s is alive, its "Chassis_Private" keys are '
                      'not removed', agent.agent_type, agent_id)
            return
        rows = self.sb_ovn.db_list_rows('Chassis_Private').execute(
            check_error=True)
        found = False
        for row in rows:
            if agent_cls.id_from_chassis_private(row) != agent_id:
                continue
            found = True
            self.sb_ovn.db_remove(
                'Chassis_Private', row.name, 'external_ids',
                *agent_cls.chassis_private_keys,
                if_exists=True).execute(check_error=True)
        if not found:
            LOG.debug('No OVN SB "Chassis_Private" register found for '
                      '%s %s', agent.agent_type, agent_id)

    def create_network_precommit(self, context):
        """Allocate resources for a new network.

        :param context: NetworkContext instance describing the new
        network.

        Create a new network, allocating resources as necessary in the
        database. Called inside transaction context on session. Call
        cannot block.  Raising an exception will result in a rollback
        of the current transaction.
        """
        self._validate_network_segments(context.network_segments)

        # Create revisions based on logical switch strategy
        if ovn_utils.network_needs_lswitch(context.plugin_context,
                                           network=context.current):
            # Regular/mixed networks: Create network revision
            ovn_revision_numbers_db.create_initial_revision(
                context.plugin_context, context.current['id'],
                ovn_const.TYPE_NETWORKS,
                std_attr_id=context.current['standard_attr_id'])
        else:
            # VLAN-only routed networks: Create revision for each segment
            for segment in context.network_segments:
                ovn_revision_numbers_db.create_initial_revision(
                    context.plugin_context, segment['id'],
                    ovn_const.TYPE_SEGMENTS,
                    std_attr_id=context.current['standard_attr_id'])

    def create_network_postcommit(self, context):
        """Create a network.

        :param context: NetworkContext instance describing the new
        network.

        Called after the transaction commits. Call can block, though
        will block the entire process so care should be taken to not
        drastically affect performance. Raising an exception will
        cause the deletion of the resource.
        """
        network = context.current
        self._ovn_client.create_network(context.plugin_context, network)

    def update_network_precommit(self, context):
        """Update resources of a network.

        :param context: NetworkContext instance describing the new
        state of the network, as well as the original state prior
        to the update_network call.

        Update values of a network, updating the associated resources
        in the database. Called inside transaction context on session.
        Raising an exception will result in rollback of the
        transaction.

        update_network_precommit is called for all changes to the
        network state. It is up to the mechanism driver to ignore
        state or state changes that it does not know or care about.
        """
        self._validate_network_segments(context.network_segments)

    def update_network_postcommit(self, context):
        """Update a network.

        :param context: NetworkContext instance describing the new
        state of the network, as well as the original state prior
        to the update_network call.

        Called after the transaction commits. Call can block, though
        will block the entire process so care should be taken to not
        drastically affect performance. Raising an exception will
        cause the deletion of the resource.

        update_network_postcommit is called for all changes to the
        network state.  It is up to the mechanism driver to ignore
        state or state changes that it does not know or care about.
        """
        self._ovn_client.update_network(
            context.plugin_context, context.current,
            original_network=context.original)

    def delete_network_postcommit(self, context):
        """Delete a network.

        :param context: NetworkContext instance describing the current
        state of the network, prior to the call to delete it.

        Called after the transaction commits. Call can block, though
        will block the entire process so care should be taken to not
        drastically affect performance. Runtime errors are not
        expected, and will not prevent the resource from being
        deleted.
        """
        self._ovn_client.delete_network(
            context.plugin_context,
            context.current['id'])

    def create_subnet_precommit(self, context):
        ovn_revision_numbers_db.create_initial_revision(
            context.plugin_context, context.current['id'],
            ovn_const.TYPE_SUBNETS,
            std_attr_id=context.current['standard_attr_id'])

    def create_subnet_postcommit(self, context):
        self._ovn_client.create_subnet(context.plugin_context,
                                       context.current,
                                       context.network.current)

    def update_subnet_postcommit(self, context):
        self._ovn_client.update_subnet(
            context.plugin_context, context.current, context.network.current)

    def delete_subnet_postcommit(self, context):
        self._ovn_client.delete_subnet(context.plugin_context,
                                       context.current['id'])

    def _validate_port_extra_dhcp_opts(self, port):
        result = ovn_utils.validate_port_extra_dhcp_opts(port)
        if not result.failed:
            return
        ipv4_opts = ', '.join(result.invalid_ipv4)
        ipv6_opts = ', '.join(result.invalid_ipv6)
        LOG.info('The following extra DHCP options for port %(port_id)s '
                 'are not supported by OVN. IPv4: "%(ipv4_opts)s" and '
                 'IPv6: "%(ipv6_opts)s"',
                 {'port_id': port['id'],
                  'ipv4_opts': ipv4_opts,
                  'ipv6_opts': ipv6_opts})

    def create_port_precommit(self, context):
        """Allocate resources for a new port.

        :param context: PortContext instance describing the port.

        Create a new port, allocating resources as necessary in the
        database. Called inside transaction context on session. Call
        cannot block.  Raising an exception will result in a rollback
        of the current transaction.
        """
        port = context.current
        if ovn_utils.is_lsp_ignored(port):
            return
        ovn_utils.validate_and_get_data_from_binding_profile(port)
        self._validate_port_extra_dhcp_opts(port)
        if self._is_port_provisioning_required(port, context.host):
            self._insert_port_provisioning_block(context.plugin_context,
                                                 port['id'])

        ovn_revision_numbers_db.create_initial_revision(
            context.plugin_context, port['id'], ovn_const.TYPE_PORTS,
            std_attr_id=context.current['standard_attr_id'])

        # in the case of router ports we also need to
        # track the creation and update of the LRP OVN objects
        if (ovn_utils.is_lsp_router_port(port) and
                self._is_ovn_router_flavor_port(context, port)):
            ovn_revision_numbers_db.create_initial_revision(
                context.plugin_context, port['id'],
                ovn_const.TYPE_ROUTER_PORTS,
                std_attr_id=context.current['standard_attr_id'])

    def _is_ovn_router_flavor_port(self, context, port):
        router_obj = router.Router.get_object(context.plugin_context,
                                              id=port['device_id'])
        return ovn_utils.is_ovn_provider_router(router_obj)

    def _is_port_provisioning_required(self, port, host, original_host=None):
        vnic_type = port.get(portbindings.VNIC_TYPE, portbindings.VNIC_NORMAL)
        if vnic_type not in self.supported_vnic_types:
            LOG.debug('No provisioning block for port %(port_id)s due to '
                      'unsupported vnic_type: %(vnic_type)s',
                      {'port_id': port['id'], 'vnic_type': vnic_type})
            return False

        if port['status'] == const.PORT_STATUS_ACTIVE:
            LOG.debug('No provisioning block for port %s since it is active',
                      port['id'])
            return False

        if not host:
            LOG.debug('No provisioning block for port %s since it does not '
                      'have a host', port['id'])
            return False

        if host == original_host:
            LOG.debug('No provisioning block for port %s since host unchanged',
                      port['id'])
            return False

        if not self.sb_ovn.chassis_exists(host):
            LOG.debug('No provisioning block for port %(port_id)s since no '
                      'OVN chassis for host: %(host)s',
                      {'port_id': port['id'], 'host': host})
            return False

        return True

    def _insert_port_provisioning_block(self, context, port_id):
        # Insert a provisioning block to prevent the port from
        # transitioning to active until OVN reports back that
        # the port is up.
        provisioning_blocks.add_provisioning_component(
            context, port_id, resources.PORT,
            provisioning_blocks.L2_AGENT_ENTITY
        )

    def _notify_dhcp_updated(self, context, port_id):
        """Notifies Neutron that the DHCP has been update for port."""
        admin_context = context.elevated()
        if provisioning_blocks.is_object_blocked(
                admin_context, port_id, resources.PORT):
            provisioning_blocks.provisioning_complete(
                admin_context, port_id, resources.PORT,
                provisioning_blocks.DHCP_ENTITY)

    def _validate_ignored_port(self, port, original_port):
        if ovn_utils.is_lsp_ignored(port):
            if not ovn_utils.is_lsp_ignored(original_port):
                # From not ignored port to ignored port
                msg = (_('Updating device_owner to %(device_owner)s for port '
                         '%(port_id)s is not supported') %
                       {'device_owner': port['device_owner'],
                        'port_id': port['id']})
                raise OVNPortUpdateError(resource='port', msg=msg)
        elif ovn_utils.is_lsp_ignored(original_port):
            # From ignored port to not ignored port
            msg = (_('Updating device_owner for port %(port_id)s owned by '
                     '%(device_owner)s is not supported') %
                   {'port_id': port['id'],
                    'device_owner': original_port['device_owner']})
            raise OVNPortUpdateError(resource='port', msg=msg)

    def _ovn_update_port(self, plugin_context, port, original_port,
                         retry_on_revision_mismatch):
        try:
            self._ovn_client.update_port(plugin_context, port,
                                         port_object=original_port)
        except ovn_exceptions.RevisionConflict:
            if retry_on_revision_mismatch:
                # NOTE(slaweq): I know this is terrible hack but there is no
                # other way to workaround possible race between port update
                # event from the OVN (port down on the src node) and API
                # request from nova-compute to activate binding of the port on
                # the dest node.
                original_port_migrating_to = original_port.get(
                    portbindings.PROFILE, {}).get('migrating_to')
                port_host_id = port.get(portbindings.HOST_ID)
                if (original_port_migrating_to is not None and
                        original_port_migrating_to == port_host_id):
                    LOG.debug("Revision number of the port %s has changed "
                              "probably during live migration. Retrying "
                              "update port in OVN.", port)
                    db_port = self._plugin.get_port(plugin_context,
                                                    port['id'])
                    port['revision_number'] = db_port['revision_number']
                    self._ovn_update_port(plugin_context, port, original_port,
                                          retry_on_revision_mismatch=False)
        except ovn_revision_numbers_db.StandardAttributeIDNotFound:
            LOG.debug("Standard attribute was not found for port %s. It was "
                      "possibly deleted concurrently.", port['id'])

    def create_port_postcommit(self, context):
        """Create a port.

        :param context: PortContext instance describing the port.

        Called after the transaction completes. Call can block, though
        will block the entire process so care should be taken to not
        drastically affect performance.  Raising an exception will
        result in the deletion of the resource.
        """
        port = copy.deepcopy(context.current)
        port['network'] = context.network.current

        # Only create port in network logical switch if network needs one
        # For routed networks with multiple segments per host, ports are
        # created in segment logical switches during binding
        if ovn_utils.network_needs_lswitch(
                context.plugin_context,
                network=context.network.current):
            self._ovn_client.create_port(context.plugin_context, port)
            self._notify_dhcp_updated(context.plugin_context, port['id'])
        else:
            ovn_revision_numbers_db.bump_revision(context.plugin_context, port,
                                                  ovn_const.TYPE_PORTS)

    def update_port_precommit(self, context):
        """Update resources of a port.

        :param context: PortContext instance describing the new
        state of the port, as well as the original state prior
        to the update_port call.

        Called inside transaction context on session to complete a
        port update as defined by this mechanism driver. Raising an
        exception will result in rollback of the transaction.

        update_port_precommit is called for all changes to the port
        state. It is up to the mechanism driver to ignore state or
        state changes that it does not know or care about.
        """
        port = context.current
        original_port = context.original
        self._validate_ignored_port(port, original_port)
        ovn_utils.validate_and_get_data_from_binding_profile(port)
        self._validate_port_extra_dhcp_opts(port)
        if context.vif_type in self.supported_vif_types:
            # Validate the AAP only if the port is bound and belongs to the
            # ML2/OVN supported VIF types.
            ovn_utils.validate_port_allowed_address_pairs_vrrp_mac(port)
        ovn_utils.validate_port_binding_and_virtual_port(
            context, self._plugin, port, original_port)
        if self._is_port_provisioning_required(port, context.host,
                                               context.original_host):
            self._insert_port_provisioning_block(context.plugin_context,
                                                 port['id'])

        if (ovn_utils.is_lsp_router_port(port) and
                self._is_ovn_router_flavor_port(context, port)):
            # handle the case when an existing port is added to a
            # logical router so we need to track the creation of the lrp
            if not ovn_utils.is_lsp_router_port(original_port):
                ovn_revision_numbers_db.create_initial_revision(
                    context.plugin_context, port['id'],
                    ovn_const.TYPE_ROUTER_PORTS, may_exist=True,
                    std_attr_id=context.current['standard_attr_id'])

    def _extract_vlan_segment_from_binding_levels(self, binding_levels):
        """Extract VLAN segment from binding_levels list."""
        if not binding_levels:
            return None

        for level in binding_levels:
            segment = level.get('bound_segment')
            if segment and ovn_utils.is_vlan_segment(segment):
                return segment
        return None

    def _handle_segment_port_binding_changes(self, context, port):
        """Handle port binding changes for segment logical switches.

        This implementation does not support hierarchical port binding.
        We only handle single-level bindings with at most 1 element.

        Returns:
            bool: True if port update should continue, False otherwise
        """
        # Check for hierarchical binding - not supported in this version
        if (context.binding_levels and len(context.binding_levels) > 1):
            LOG.warning("Hierarchical port binding not supported for "
                        "segment logical switches. Port: %s", port['id'])
            return True  # Continue with normal update

        if (context.original_binding_levels and
                len(context.original_binding_levels) > 1):
            LOG.warning("Hierarchical port binding not supported for "
                        "segment logical switches. Port: %s", port['id'])
            return True  # Continue with normal update

        current_segment = self._extract_vlan_segment_from_binding_levels(
            context.binding_levels)
        original_segment = self._extract_vlan_segment_from_binding_levels(
            context.original_binding_levels)

        # Case 1: the port is transitioning from unbound status to bound to a
        # vlan segment
        if original_segment is None and current_segment is not None:
            self._create_segment_port(context, port, current_segment)
            return False  # Don't continue with normal update

        # Case 2: the port is being unbound from a vlan segment and bound to a
        # different one
        if (original_segment is not None and current_segment is not None and
                original_segment['id'] != current_segment['id']):
            self._delete_segment_port(context, port, original_segment)
            self._create_segment_port(context, port, current_segment)
            return False  # Don't continue with normal update

        # Case 3: the port is being unbound
        if original_segment is not None and current_segment is None:
            self._delete_segment_port(context, port, original_segment)

        # Case 4: If we get here, it is either because we are continuing case 3
        # or because there is no change in the port binding. In either case, we
        # update the port
        return True  # Default to continue with normal update

    def _create_segment_port(self, context, port, segment):
        """Create port in segment-specific logical switch."""
        self._ovn_client.create_port(
            context.plugin_context, port, segment_id=segment['id'])
        self._notify_dhcp_updated(context.plugin_context, port['id'])

    def _delete_segment_port(self, context, port, segment):
        """Delete port from segment-specific logical switch."""
        # The delete_port method is port-centric and works regardless
        # of which logical switch the port is on
        self._ovn_client.delete_port(context.plugin_context, port['id'],
                                     port_object=port, keep_revision=True)

    def update_port_postcommit(self, context):
        """Update a port.

        :param context: PortContext instance describing the new
        state of the port, as well as the original state prior
        to the update_port call.

        Called after the transaction completes. Call can block, though
        will block the entire process so care should be taken to not
        drastically affect performance.  Raising an exception will
        result in the deletion of the resource.

        update_port_postcommit is called for all changes to the port
        state. It is up to the mechanism driver to ignore state or
        state changes that it does not know or care about.
        """
        port = copy.deepcopy(context.current)
        port['network'] = context.network.current
        original_port = copy.deepcopy(context.original)
        original_port['network'] = context.network.current

        # NOTE(mjozefcz,shoffmann): Check if port is in migration state.
        # This is needed to perform live-migration with the Nova configuration
        # flag ``live_migration_wait_for_vif_plug=True``.
        if (port['status'] == const.PORT_STATUS_DOWN and
                ovn_const.MIGRATING_ATTR in port[portbindings.PROFILE].keys()):
            # NOTE(ykarel): For vif_type=unbound, during migration it means
            # the port will be rebind so we just continue here
            if port[portbindings.VIF_TYPE] == portbindings.VIF_TYPE_UNBOUND:
                pass
            # NOTE(ykarel): For vif_type=ovs, return without sending a fake
            # event. Wait for PortBindingChassisUpdateEvent Southbound event
            # which is triggered when ``Port_Binding.additional_chassis`` is
            # populated.
            elif port[portbindings.VIF_TYPE] == portbindings.VIF_TYPE_OVS:
                return
            # NOTE(ykarel): For vif_type=vhostuser we create a fake event
            # instead of waiting for the Southbound event.
            elif port[portbindings.VIF_TYPE] == (
                    portbindings.VIF_TYPE_VHOST_USER):
                # Update the port status from DOWN to UP in order to generate
                # a "fake" ``vif-interface-plugged`` event.
                LOG.info("Setting port %s status from DOWN to UP in order "
                         "to emit vif-interface-plugged event.",
                         port['id'])
                self._plugin.update_port_status(context.plugin_context,
                                                port['id'],
                                                const.PORT_STATUS_ACTIVE)
                # The revision has been changed. In the meantime
                # port-update event already updated the OVN configuration,
                # So there is no need to update it again here. Anyway it
                # will fail that OVN has port with bigger revision.
                return
        else:
            # Handle segment-specific port creation/deletion for
            # VLAN segments in routed networks
            if not ovn_utils.network_needs_lswitch(
                    context.plugin_context,
                    network=context.network.current):
                # This is a VLAN-only routed network
                should_continue = (
                    self._handle_segment_port_binding_changes(
                        context, port))
                if not should_continue:
                    return

        self._ovn_update_port(context.plugin_context, port, original_port,
                              retry_on_revision_mismatch=True)
        self._notify_dhcp_updated(context.plugin_context, port['id'])

    def delete_port_postcommit(self, context):
        """Delete a port.

        :param context: PortContext instance describing the current
        state of the port, prior to the call to delete it.

        Called after the transaction completes. Call can block, though
        will block the entire process so care should be taken to not
        drastically affect performance.  Runtime errors are not
        expected, and will not prevent the resource from being
        deleted.
        """
        port = copy.deepcopy(context.current)
        port['network'] = context.network.current
        self._ovn_client.delete_port(context.plugin_context, port['id'],
                                     port_object=port)

    def _get_subnets_from_fixed_ips(self, context):
        subnets = []
        for data in context.current.get('fixed_ips', []):
            subnet_id = data.get('subnet_id')
            if subnet_id:
                subnets.append(self._plugin.get_subnet(
                    context.plugin_context, subnet_id))
        return subnets

    def _get_allowed_binding_segments(self, context):
        needs_ls = ovn_utils.network_needs_lswitch(
            context._plugin_context,
            network=context.network.current)
        allowed_binding_segments = []
        subnets = self._get_subnets_from_fixed_ips(context)
        if not subnets and not needs_ls:
            # NOTE(ralonsoh): this check keeps the behaviour of
            # 559e50ac8a0849d6a43b4ddda844ad348583d2d3: if the port has no
            # subnets and this is a routed provider network with multiple
            # segments, an empty list is returned.
            pass
        elif subnets:
            for segment in context.segments_to_bind:
                for subnet in subnets:
                    seg_id = subnet.get('segment_id')
                    # If subnet is not attached to any segment, let's use
                    # default behavior.
                    if seg_id is None or seg_id == segment[api.ID]:
                        allowed_binding_segments.append(segment)
        else:
            allowed_binding_segments = context.segments_to_bind
        return allowed_binding_segments

    def bind_port(self, context):
        """Attempt to bind a port.

        :param context: PortContext instance describing the port

        This method is called outside any transaction to attempt to
        establish a port binding using this mechanism driver. Bindings
        may be created at each of multiple levels of a hierarchical
        network, and are established from the top level downward. At
        each level, the mechanism driver determines whether it can
        bind to any of the network segments in the
        context.segments_to_bind property, based on the value of the
        context.host property, any relevant port or network
        attributes, and its own knowledge of the network topology. At
        the top level, context.segments_to_bind contains the static
        segments of the port's network. At each lower level of
        binding, it contains static or dynamic segments supplied by
        the driver that bound at the level above. If the driver is
        able to complete the binding of the port to any segment in
        context.segments_to_bind, it must call context.set_binding
        with the binding details. If it can partially bind the port,
        it must call context.continue_binding with the network
        segments to be used to bind at the next lower level.

        If the binding results are committed after bind_port returns,
        they will be seen by all mechanism drivers as
        update_port_precommit and update_port_postcommit calls. But if
        some other thread or process concurrently binds or updates the
        port, these binding results will not be committed, and
        update_port_precommit and update_port_postcommit will not be
        called on the mechanism drivers with these results. Because
        binding results can be discarded rather than committed,
        drivers should avoid making persistent state changes in
        bind_port, or else must ensure that such state changes are
        eventually cleaned up.

        Implementing this method explicitly declares the mechanism
        driver as having the intention to bind ports. This is inspected
        by the QoS service to identify the available QoS rules you
        can use with ports.
        """
        port = context.current
        vnic_type = port.get(portbindings.VNIC_TYPE, portbindings.VNIC_NORMAL)
        if vnic_type not in self.supported_vnic_types:
            LOG.debug('Refusing to bind port %(port_id)s due to unsupported '
                      'vnic_type: %(vnic_type)s',
                      {'port_id': port['id'], 'vnic_type': vnic_type})
            return

        if ovn_utils.is_port_external(port):
            LOG.debug("Refusing to bind port due to unsupported vnic_type: %s "
                      "with no switchdev capability", vnic_type)
            return

        # OVN chassis information is needed to ensure a valid port bind.
        # Collect port binding data and refuse binding if the OVN chassis
        # cannot be found or is dead.
        try:
            # The PortContext host property contains special handling that
            # we need to take into account, thus passing both the port Dict
            # and the PortContext instance so that the helper can decide
            # which to use.
            bind_host = ovn_utils.determine_bind_host(self._sb_ovn, port,
                                                      port_context=context)
        except n_exc.InvalidInput as e:
            # The port binding profile is validated both on port creation and
            # update.  The new rules apply to a VNIC type previously not
            # consumed by the OVN mechanism driver, so this should never
            # happen.
            LOG.error('Validation of binding profile unexpectedly failed '
                      'while attempting to bind port %s', port['id'])
            raise e
        agents = self._plugin.get_agents(
            n_context.get_admin_context(),
            filters={'host': [bind_host],
                     'agent_type': list(ovn_const.OVN_CONTROLLER_TYPES)})
        if not agents:
            LOG.warning('Refusing to bind port %(port_id)s due to '
                        'no OVN chassis for host: %(host)s',
                        {'port_id': port['id'], 'host': bind_host})
            return
        agent = agents[0]
        if not agent['alive']:
            LOG.warning("Refusing to bind port %(pid)s to dead agent:  "
                        "%(agent)s", {'pid': context.current['id'],
                                      'agent': agent})
            return
        chassis_name = agent['configurations']['chassis_name']
        chassis = self.sb_ovn.lookup('Chassis', chassis_name,
                                     default=None)
        if not chassis:
            LOG.warning('Refusing to bind port %(port_id)s: '
                        'chassis %(chassis)s not found',
                        {'port_id': port['id'], 'chassis': chassis_name})
            return
        other_config = chassis.other_config
        datapath_type = other_config.get(ovn_const.OVN_DATAPATH_TYPE, '')
        iface_types = other_config.get('iface-types', '')
        iface_types = iface_types.split(',') if iface_types else []
        chassis_physnets = self.sb_ovn._get_chassis_physnets(chassis)
        for segment_to_bind in self._get_allowed_binding_segments(context):
            network_type = segment_to_bind['network_type']
            segmentation_id = segment_to_bind['segmentation_id']
            physical_network = segment_to_bind['physical_network']
            LOG.debug('Attempting to bind port %(port_id)s on host %(host)s '
                      'for network segment with type %(network_type)s, '
                      'segmentation ID %(segmentation_id)s, '
                      'physical network %(physical_network)s',
                      {'port_id': port['id'],
                       'host': bind_host,
                       'network_type': network_type,
                       'segmentation_id': segmentation_id,
                       'physical_network': physical_network})
            # TODO(rtheis): This scenario is only valid on an upgrade from
            # neutron ML2 OVS since invalid network types are prevented during
            # network creation and update. The upgrade should convert invalid
            # network types. Once bug/1621879 is fixed, refuse to bind
            # ports with unsupported network types.
            if not self._is_network_type_supported(network_type):
                LOG.info('Upgrade allowing bind port %(port_id)s with '
                         'unsupported network type: %(network_type)s',
                         {'port_id': port['id'],
                          'network_type': network_type})

            if ((network_type in [const.TYPE_FLAT, const.TYPE_VLAN]) and
                    (physical_network not in chassis_physnets)):
                LOG.info('Refusing to bind port %(port_id)s on '
                         'host %(host)s due to the OVN chassis '
                         'bridge mapping physical networks '
                         '%(chassis_physnets)s not supporting '
                         'physical network: %(physical_network)s',
                         {'port_id': port['id'],
                          'host': bind_host,
                          'chassis_physnets': chassis_physnets,
                          'physical_network': physical_network})
            else:
                if (datapath_type == ovn_const.CHASSIS_DATAPATH_NETDEV and
                        ovn_const.CHASSIS_IFACE_DPDKVHOSTUSER in iface_types):
                    vhost_user_socket = ovn_utils.ovn_vhu_sockpath(
                        ovn_conf.get_ovn_vhost_sock_dir(), port['id'])
                    vif_type = portbindings.VIF_TYPE_VHOST_USER
                    port[portbindings.VIF_DETAILS].update({
                        portbindings.VHOST_USER_SOCKET: vhost_user_socket})
                    vif_details = copy.deepcopy(self.vif_details[vif_type])
                    vif_details[portbindings.VHOST_USER_SOCKET] = (
                        vhost_user_socket)
                elif vnic_type == portbindings.VNIC_VIRTIO_FORWARDER:
                    vhost_user_socket = ovn_utils.ovn_vhu_sockpath(
                        ovn_conf.get_ovn_vhost_sock_dir(), port['id'])
                    vif_type = portbindings.VIF_TYPE_AGILIO_OVS
                    port[portbindings.VIF_DETAILS].update({
                        portbindings.VHOST_USER_SOCKET: vhost_user_socket})
                    vif_details = copy.deepcopy(self.vif_details[vif_type])
                    vif_details[portbindings.VHOST_USER_SOCKET] = (
                        vhost_user_socket)
                    vif_details[portbindings.VHOST_USER_MODE] = (
                        portbindings.VHOST_USER_MODE_CLIENT)
                else:
                    vif_type = portbindings.VIF_TYPE_OVS
                    vif_details = copy.deepcopy(self.vif_details[vif_type])

                ext_ids = self.sb_ovn.db_get(
                    'Chassis_Private', chassis_name,
                    'external_ids').execute(check_error=False) or {}
                ovn_bridge = ext_ids.get(
                    ovn_const.OVN_AGENT_OVN_BRIDGE,
                    n_const.DEFAULT_BR_INT)
                dp_type = ovn_utils.get_datapath_type(
                    self.sb_ovn, hostname=bind_host)
                vif_details.update({
                    portbindings.VIF_DETAILS_BRIDGE_NAME: ovn_bridge,
                    portbindings.OVS_DATAPATH_TYPE: dp_type,
                })
                context.set_binding(segment_to_bind[api.ID], vif_type,
                                    vif_details)
                break

    def get_workers(self):
        """Get any worker instances that should have their own process

        Any driver that needs to run processes separate from the API or RPC
        workers, can return a sequence of worker instances.
        """
        # See doc/source/design/ovn_worker.rst for more details.
        return [worker.MaintenanceWorker(self)]

    def _update_dnat_entry_if_needed(self, port_id, up=True):
        """Update DNAT entry if using distributed floating ips."""
        if not self.nb_ovn:
            self.nb_ovn = self._ovn_client._nb_idl

        nat = self.nb_ovn.db_find('NAT',
                                  ('logical_port', '=', port_id),
                                  ('type', '=', 'dnat_and_snat')).execute()
        if not nat:
            return
        # We take first entry as one port can only have one FIP
        nat = nat[0]
        if ovn_conf.is_ovn_distributed_floating_ip():
            if up:
                mac = nat['external_ids'][ovn_const.OVN_FIP_EXT_MAC_KEY]
                if mac and nat['external_mac'] != mac:
                    LOG.debug("Setting external_mac of port %s to %s",
                              port_id, mac)
                    self.nb_ovn.db_set(
                        'NAT', nat['_uuid'], ('external_mac', mac)).execute(
                            check_error=True)
        else:
            if nat['external_mac']:
                LOG.debug("Clearing up external_mac of port %s", port_id)
                self.nb_ovn.db_clear(
                    'NAT', nat['_uuid'], 'external_mac').execute(
                        check_error=True)

    def _should_notify_nova(self, db_port):
        # NOTE(twilson) It is possible for a test to override a config option
        # after the plugin has been initialized so the nova_notifier attribute
        # is not set on the plugin
        return (cfg.CONF.notify_nova_on_port_status_changes and
                hasattr(self._plugin, 'nova_notifier') and
                db_port.device_owner.startswith(
                    const.DEVICE_OWNER_COMPUTE_PREFIX))

    def set_port_status_up(self, port_id):
        # Port provisioning is complete now that OVN has reported that the
        # port is up. Any provisioning block (possibly added during port
        # creation or when OVN reports that the port is down) must be removed.
        LOG.info("OVN reports status up for port: %s", port_id)

        self._update_dnat_entry_if_needed(port_id)

        admin_context = n_context.get_admin_context()
        provisioning_blocks.provisioning_complete(
            admin_context,
            port_id,
            resources.PORT,
            provisioning_blocks.L2_AGENT_ENTITY)

        try:
            # NOTE(lucasagomes): Router ports in OVN is never bound
            # to a host given their decentralized nature. By calling
            # provisioning_complete() - as above - don't do it for us
            # because the router ports are unbind so, for OVN we are
            # forcing the status here. Maybe it's something that we can
            # change in core Neutron in the future.
            db_port = ml2_db.get_port(admin_context, port_id)
            if not db_port:
                return

            if db_port.device_owner in (const.DEVICE_OWNER_ROUTER_INTF,
                                        const.DEVICE_OWNER_DVR_INTERFACE,
                                        const.DEVICE_OWNER_ROUTER_HA_INTF):
                self._plugin.update_port_status(admin_context, port_id,
                                                const.PORT_STATUS_ACTIVE)
            elif self._should_notify_nova(db_port):
                self._plugin.nova_notifier.notify_port_active_direct(db_port)

            self._ovn_client.update_lsp_host_info(admin_context, db_port)
        except (os_db_exc.DBReferenceError, n_exc.PortNotFound):
            LOG.debug('Port not found during OVN status up report: %s',
                      port_id)
            return

    def set_port_status_down(self, port_id):
        # Port provisioning is required now that OVN has reported that the
        # port is down. Insert a provisioning block and mark the port down
        # in neutron. The block is inserted before the port status update
        # to prevent another entity from bypassing the block with its own
        # port status update.
        LOG.info("OVN reports status down for port: %s", port_id)
        self._update_dnat_entry_if_needed(port_id, False)
        admin_context = n_context.get_admin_context()
        try:
            db_port = ml2_db.get_port(admin_context, port_id)
            if not db_port:
                return

            self._insert_port_provisioning_block(admin_context, port_id)
            self._plugin.update_port_status(admin_context, port_id,
                                            const.PORT_STATUS_DOWN)

            if self._should_notify_nova(db_port):
                self._plugin.nova_notifier.record_port_status_changed(
                    db_port, const.PORT_STATUS_DOWN, const.PORT_STATUS_ACTIVE,
                    None)
                self._plugin.nova_notifier.send_port_status(
                    None, None, db_port)

            self._ovn_client.update_lsp_host_info(
                admin_context, db_port, up=False)
        except (os_db_exc.DBReferenceError, n_exc.PortNotFound):
            LOG.debug("Port not found during OVN status down report: %s",
                      port_id)

    def delete_mac_binding_entries(self, external_ip):
        """Delete all MAC_Binding entries associated to this IP address"""
        cmd = [
            "OVN_Southbound", {
                "op": "delete",
                "table": "MAC_Binding",
                "where": [
                    ["ip", "==", external_ip]
                ]
            }
        ]

        return ovn_utils.OvsdbClientTransactCommand.run(cmd)

    def update_segment_host_mapping(self, host, phy_nets):
        """Update SegmentHostMapping in DB"""
        if not host:
            return

        ctx = n_context.get_admin_context()
        segments = segment_service_db.get_segments_with_phys_nets(
            ctx, phy_nets)

        available_seg_ids = {
            segment['id'] for segment in segments
            if segment['network_type'] in (const.TYPE_FLAT, const.TYPE_VLAN)}

        segment_service_db.update_segment_host_mapping(
            ctx, host, available_seg_ids)

    def _add_segment_host_mapping_for_segment(self, resource, event, trigger,
                                              payload=None):
        context = payload.context
        segment = payload.latest_state
        phynet = segment.physical_network
        if not phynet:
            return

        host_phynets_map = self.sb_ovn.get_chassis_hostname_and_physnets()
        hosts = {host for host, phynets in host_phynets_map.items()
                 if phynet in phynets}
        segment_service_db.map_segment_to_hosts(context, segment.id, hosts)

    def check_segment_for_agent(self, segment, agent):
        """Check if the OVN controller agent br mappings has segment physnet

        Only segments on physical networks (flat or vlan) can be associated
        to a host.
        """
        if agent['agent_type'] not in ovn_const.OVN_CONTROLLER_TYPES:
            return False

        br_map = agent.get('configurations', {}).get('bridge-mappings', '')
        mapping_dict = helpers.parse_mappings(br_map.split(','))
        return segment['physical_network'] in mapping_dict

    def patch_plugin_merge(self, method_name, new_fn, op=operator.add):
        old_method = getattr(self._plugin, method_name)

        @functools.wraps(old_method)
        def fn(slf, *args, **kwargs):
            new_method = types.MethodType(new_fn, self._plugin)
            results = old_method(*args, **kwargs)
            return op(results, new_method(*args, _driver=self, **kwargs))

        setattr(self._plugin, method_name, types.MethodType(fn, self._plugin))

    def patch_plugin_choose(self, method_name, new_fn):
        old_method = getattr(self._plugin, method_name)

        @functools.wraps(old_method)
        def fn(slf, *args, **kwargs):
            new_method = types.MethodType(new_fn, self._plugin)
            try:
                return new_method(*args, _driver=self, **kwargs)
            except n_exc.NotFound:
                return old_method(*args, **kwargs)

        setattr(self._plugin, method_name, types.MethodType(fn, self._plugin))

    def ping_all_chassis(self):
        """Request agent heartbeats by incrementing NB_Global.nb_cfg."""
        # The maintenance loop controls the reporting interval. Checking the
        # last transaction's timestamp here can skip a scheduled heartbeat.
        with self.nb_ovn.create_transaction(check_error=True,
                                            bump_nb_cfg=True) as txn:
            txn.add(self.nb_ovn.check_liveness())
        return True

    def list_availability_zones(self, context, filters=None):
        """List all availability zones from gateway chassis."""
        azs = {}
        # TODO(lucasagomes): In the future, once the agents API in OVN
        # gets more stable we should consider getting the information from
        # the availability zones from the agents API itself. That would
        # allow us to do things like: Do not schedule router ports on
        # chassis that are offline (via the "alive" attribute for agents).
        for ch in self.sb_ovn.chassis_list().execute(check_error=True):
            # Only take in consideration gateway chassis because that's where
            # the router ports are scheduled on
            if not ovn_utils.is_gateway_chassis(ch):
                continue

            azones = ovn_utils.get_chassis_availability_zones(ch)
            for azone in azones:
                azs[azone] = {'name': azone, 'resource': 'router',
                              'state': 'available',
                              'project_id': context.project_id}
        return azs

    def responsible_for_ports_allocation(self, context):
        """Report if a chassis is responsible for a resource provider.

        New "allocation" resource request defined in
        https://review.opendev.org/c/openstack/neutron-specs/+/785236

        This method replicates the logic implemented in
        ``AgentMechanismDriverBase.responsible_for_ports_allocation``.

        :param context: PortContext instance describing the port
        :returns: True for responsible, False for not responsible
        """
        uuid_ns = self.resource_provider_uuid5_namespace
        if uuid_ns is None:
            return False
        try:
            allocation = context.current['binding:profile'][
                place_const.ALLOCATION]
        except KeyError:
            return False

        reported = collections.defaultdict(list)
        _placement = self._ovn_client.placement_extension
        for ch_name, state in _placement.get_chassis_config().items():
            for device in state._rp_bandwidths:
                # chassis = {RP_HYPERVISORS:
                #     {device1: {name: hostname1, uuid: uuid1}
                #     {device2: {name: hostname1, uuid: uuid2} ...}
                hostname = state._hypervisor_rps.get(device, {}).get('name')
                if not hostname:
                    continue
                device_rp_uuid = place_utils.device_resource_provider_uuid(
                    namespace=uuid_ns, host=hostname, device=device)
                for group, rp in allocation.items():
                    if device_rp_uuid == uuid.UUID(rp):
                        reported[group].append((ch_name, state))

        for group, states in reported.items():
            if len(states) == 1:
                ch_name = states[0][0]
                ch_rp = placement_ext.dict_chassis_config(states[0][1])
                LOG.debug('Chassis %s is reponsible of the resource provider '
                          '%s', ch_name, ch_rp)
                return True
            if len(states) > 1:
                rps = {state[0]: placement_ext.dict_chassis_config(state[1])
                       for state in states}
                LOG.error('Several chassis reported the requested resource '
                          'provider: %s', rps)
                return False

        return False


def get_availability_zones(cls, context, _driver, filters=None, fields=None,
                           sorts=None, limit=None, marker=None,
                           page_reverse=False):
    return list(_driver.list_availability_zones(context, filters).values())


def validate_availability_zones(cls, context, resource_type,
                                availability_zones, _driver):
    if not availability_zones or resource_type != 'network':
        return

    azs = {az['name'] for az in
           _driver.list_availability_zones(context).values()}
    diff = set(availability_zones) - azs
    if diff:
        raise az_exc.AvailabilityZoneNotFound(
            availability_zone=', '.join(diff))


def get_network_availability_zones(cls, network, _driver):
    ls_name = ovn_utils.ovn_name(network['id'])
    lswitch = _driver._nb_ovn.get_lswitch(ls_name)
    if not lswitch:
        return []

    return ovn_utils.get_az_hints_from_external_ids(lswitch.external_ids)
