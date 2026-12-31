# Copyright 2019 Red Hat, Inc.
# All Rights Reserved.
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
import functools
import inspect
import threading

import futurist
from futurist import periodics
from neutron_lib.api.definitions import dns as dns_apidef
from neutron_lib.api.definitions import external_net
from neutron_lib.api.definitions import portbindings
from neutron_lib.api.definitions import provider_net as pnet
from neutron_lib.api import extensions
from neutron_lib import constants as n_const
from neutron_lib import context as n_context
from neutron_lib import exceptions as n_exc
from neutron_lib.exceptions import address_group as ag_exc
from neutron_lib.exceptions import l3 as l3_exc
from neutron_lib.services.pvlan import constants as pvlan_const
from neutron_lib.services.trunk import constants as trunk_consts
from oslo_config import cfg
from oslo_log import log
from oslo_utils import strutils
from oslo_utils import timeutils
from ovsdbapp.backend.ovs_idl import event as row_event
from ovsdbapp.backend.ovs_idl import rowview

from neutron.common.ovn import constants as ovn_const
from neutron.common.ovn import utils
from neutron.common import wsgi_utils
from neutron.conf.agent import ovs_conf
from neutron.conf.plugins.ml2.drivers.ovn import ovn_conf
from neutron.db.models import evpn as evpn_models
from neutron.db import ovn_hash_ring_db as hash_ring_db
from neutron.db import ovn_revision_numbers_db as revision_numbers_db
from neutron.db import segments_db
from neutron.objects import network as network_obj
from neutron.objects import ports as ports_obj
from neutron.objects import pvlan as pvlan_obj
from neutron.objects import router as router_obj
from neutron.objects import securitygroup as sg_obj
from neutron.objects import trunk as trunk_obj
from neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb import commands
from neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb import ovsdb_monitor
from neutron.services.bgp import constants as bgp_const
from neutron.services.evpn import commands as evpn_commands
from neutron.services.evpn import constants as evpn_const
from neutron.services.pvlan.drivers.ovn import driver as pvlan_ovn_driver


CONF = cfg.CONF
LOG = log.getLogger(__name__)

INCONSISTENCY_TYPE_CREATE_UPDATE = 'create/update'
INCONSISTENCY_TYPE_DELETE = 'delete'


class MaintenanceOvnDbNotifyHandler(row_event.RowEventHandler):
    """Schedule startup synchronization on the existing notification queue."""

    def __init__(self, driver):
        self.driver = driver
        self.sync_ready = threading.Event()
        self._sync_handled = False
        super().__init__()

    def lock_acquired(self, lock_name):
        # The initial notification can arrive before the SB API and both
        # synchronizers have been constructed. Only the notify loop waits;
        # the connection thread remains free to finish initialization.
        self.sync_ready.wait()
        if self._sync_handled or not self.driver.nb_ovn.idl.has_lock:
            return
        # A cooldown skip consumes this process's startup opportunity too.
        self._sync_handled = True
        min_interval = ovn_conf.get_ovn_neutron_sync_min_interval()
        if not commands.CheckSyncStartCommand(
                self.driver.nb_ovn, min_interval).execute(check_error=True):
            LOG.info('Skipping startup synchronization: minimum interval '
                     'of %s minutes has not elapsed', min_interval)
            return
        for synchronizer in (self.driver.nb_synchronizer,
                             self.driver.sb_synchronizer):
            synchronizer.sync(delay_seconds=0)


class MaintenanceOvnNbIdl(ovsdb_monitor.BaseOvnIdl):
    """NB IDL with maintenance leadership and startup lock notifications."""

    def __init__(self, remote, schema, driver):
        # Locks are per-server, so only a leader-only NB connection can
        # elect the maintenance owner. Never use the SB connection's lock.
        super().__init__(remote, schema, leader_only=True,
                         notify_handler=MaintenanceOvnDbNotifyHandler(driver))
        self.set_lock(ovn_const.MAINTENANCE_NB_IDL_LOCK_NAME)

    def notify_lock(self, lock_name, acquired):
        self.notify_handler.notify_lock(lock_name, acquired)


def has_lock_periodic(*args, periodic_run_limit=0, **kwargs):
    def wrapper(f):
        _retries = 0

        @functools.wraps(f)
        @periodics.periodic(*args, **kwargs)
        def decorator(self, *args, **kwargs):
            # This periodic task is included in DBInconsistenciesPeriodics
            # since it uses the lock to ensure only one worker is executing
            # additonally, if periodic_run_limit parameter with value > 0 is
            # provided and lock is not acquired for periodic_run_limit
            # times, task will not be run anymore by this maintenance worker
            nonlocal _retries
            if not self.has_lock:
                if periodic_run_limit > 0:
                    if _retries >= periodic_run_limit:
                        LOG.debug("Have not been able to acquire lock to run "
                                  "task '%s' after %s tries, limit reached. "
                                  "No more attempts will be made.",
                                  f, _retries)
                        raise periodics.NeverAgain()
                    _retries += 1
                return
            return f(self, *args, **kwargs)
        return decorator
    return wrapper


def log_maintenance_task(func=None, *, start_message=None):
    """Wrap a maintenance task with timing logs.

    Use ``@log_maintenance_task`` or pass optional ``start_message``: a static
    string logged at DEBUG immediately after the standard "Starting OVN
    maintenance task" line. For DEBUG lines that must run only after
    in-method guards (early returns), keep those in the task body instead of
    ``start_message``.
    """

    def decorator(f):
        @functools.wraps(f)
        def wrapper(*args, **kwargs):
            LOG.debug("Starting OVN maintenance task: %s", f.__name__)
            if start_message:
                LOG.debug("OVN maintenance task: %s", start_message)
            watch = timeutils.StopWatch()
            watch.start()
            never_again = False
            result = None
            try:
                result = f(*args, **kwargs)
            except periodics.NeverAgain:
                # Catch it, flag it, and move on to the shared logging below
                never_again = True
            except Exception:
                # Real failures still get their own exception logging
                watch.stop()
                LOG.exception(
                    "OVN maintenance task %(name)s failed after "
                    "%(time).3f seconds",
                    {'name': f.__name__, 'time': watch.elapsed()})
                raise
            # This handles BOTH normal success and NeverAgain
            watch.stop()
            LOG.info(
                "OVN maintenance task %(name)s finished in "
                "%(time).3f seconds",
                {'name': f.__name__, 'time': watch.elapsed()})

            # Re-raise the signal if the flag was set
            if never_again:
                raise periodics.NeverAgain()

            return result
        return wrapper

    if func is not None:
        return decorator(func)
    return decorator


class MaintenanceThread:

    def __init__(self):
        self._callables = []
        self._thread = None
        self._worker = None

    def add_periodics(self, obj):
        for name, member in inspect.getmembers(obj):
            if periodics.is_periodic(member):
                LOG.debug('Periodic task found: %(owner)s.%(member)s',
                          {'owner': obj.__class__.__name__, 'member': name})
                self._callables.append((member, (), {}))

    def start(self):
        if self._thread is None:
            self._worker = periodics.PeriodicWorker(
                self._callables,
                executor_factory=lambda: futurist.ThreadPoolExecutor(
                    max_workers=1))
            self._thread = threading.Thread(target=self._worker.start)
            self._thread.daemon = True
            self._thread.start()

    def stop(self):
        self._worker.stop()
        self._worker.wait()
        self._thread.join()
        self._worker = self._thread = None


def rerun_on_schema_updates(func):
    """Tasks decorated with this will rerun upon database version updates."""
    func._rerun_on_schema_updates = True
    return func


class OVNNBDBReconnectionEvent(row_event.RowEvent):
    """Event listening to reconnections from OVN Northbound DB."""

    def __init__(self, driver, version):
        self.driver = driver
        self.version = version
        table = 'Connection'
        events = (self.ROW_CREATE,)
        super().__init__(events, table, None)
        self.event_name = self.__class__.__name__

    def run(self, event, row, old):
        curr_version = self.driver.get_ovn_nbdb_version()
        if self.version != curr_version:
            self.driver.nbdb_schema_updated_hook()
            self.version = curr_version


class SchemaAwarePeriodicsBase:

    def __init__(self, ovn_client):
        self._nb_idl = ovn_client._nb_idl
        self._set_schema_aware_periodics()
        self._nb_idl.idl.notify_handler.watch_event(OVNNBDBReconnectionEvent(
            self, self.get_ovn_nbdb_version()))

    def get_ovn_nbdb_version(self):
        return self._nb_idl.idl._db.version

    def _set_schema_aware_periodics(self):
        self._schema_aware_periodics = []
        for name, member in inspect.getmembers(self):
            if not inspect.ismethod(member):
                continue

            schema_upt = getattr(member, '_rerun_on_schema_updates', None)
            if schema_upt and periodics.is_periodic(member):
                LOG.debug('Schema aware periodic task found: '
                          '%(owner)s.%(member)s',
                          {'owner': self.__class__.__name__, 'member': name})
                self._schema_aware_periodics.append(member)

    @abc.abstractmethod
    def nbdb_schema_updated_hook(self):
        """Hook invoked upon OVN NB schema is updated."""


class DBInconsistenciesPeriodics(SchemaAwarePeriodicsBase):

    def __init__(self, ovn_client):
        self._ovn_client = ovn_client
        # FIXME(lucasagomes): We should not be accessing private
        # attributes like that, perhaps we should extend the OVNClient
        # class and create an interface for the locks ?
        self._nb_idl = self._ovn_client._nb_idl
        self._sb_idl = self._ovn_client._sb_idl
        self._idl = self._nb_idl.idl
        super().__init__(ovn_client)

        self._resources_func_map = {
            ovn_const.TYPE_NETWORKS: {
                'neutron_get': self._ovn_client._plugin.get_network,
                'ovn_get': self._nb_idl.get_lswitch,
                'ovn_create': self._ovn_client.create_network,
                'ovn_update': self._ovn_client.update_network,
                'ovn_delete': self._ovn_client.delete_network,
            },
            ovn_const.TYPE_PORTS: {
                'neutron_get': self._ovn_client._plugin.get_port,
                'ovn_get': self._nb_idl.get_lswitch_port,
                'ovn_create': self._ovn_client.create_port,
                'ovn_update': self._ovn_client.update_port,
                'ovn_delete': self._ovn_client.delete_port,
            },
            ovn_const.TYPE_FLOATINGIPS: {
                'neutron_get': self._ovn_client._l3_plugin.get_floatingip,
                'ovn_get': self._nb_idl.get_floatingip_in_nat_or_lb,
                'ovn_create': self._create_floatingip_and_pf,
                'ovn_update': self._update_floatingip_and_pf,
                'ovn_delete': self._delete_floatingip_and_pf,
            },
            ovn_const.TYPE_ROUTERS: {
                'neutron_get': self._ovn_client._l3_plugin.get_router,
                'ovn_get': self._nb_idl.get_lrouter,
                'ovn_create': self._ovn_client.create_router,
                'ovn_update': self._ovn_client.update_router,
                'ovn_delete': self._ovn_client.delete_router,
            },
            ovn_const.TYPE_ADDRESS_GROUPS: {
                'neutron_get': self._ovn_client._plugin.get_address_group,
                'ovn_get': self._nb_idl.get_address_set,
                'ovn_create': self._ovn_client.create_address_group,
                'ovn_update': self._ovn_client.update_address_group,
                'ovn_delete': self._ovn_client.delete_address_group,
            },
            ovn_const.TYPE_SECURITY_GROUPS: {
                'neutron_get': self._ovn_client._plugin.get_security_group,
                'ovn_get': self._nb_idl.get_port_group,
                'ovn_create': self._ovn_client.create_security_group,
                'ovn_delete': self._ovn_client.delete_security_group,
            },
            ovn_const.TYPE_SECURITY_GROUP_RULES: {
                'neutron_get':
                    self._ovn_client._plugin.get_security_group_rule,
                'ovn_get': self._nb_idl.get_acl_by_id,
                'ovn_create': self._ovn_client.create_security_group_rule,
                'ovn_delete': self._ovn_client.delete_security_group_rule,
            },
            ovn_const.TYPE_ROUTER_PORTS: {
                'neutron_get':
                    self._ovn_client._plugin.get_port,
                'ovn_get': self._nb_idl.get_lrouter_port,
                'ovn_create': self._create_lrouter_port,
                'ovn_update': self._ovn_client.update_router_port,
                'ovn_delete': self._ovn_client.delete_router_port,
            },
        }

    @property
    def has_lock(self):
        return self._idl.has_lock

    def nbdb_schema_updated_hook(self):
        if not self.has_lock:
            return

        for func in self._schema_aware_periodics:
            LOG.debug('OVN Northbound DB schema version was updated,'
                      'invoking "%s"', func.__name__)
            try:
                func()
            except periodics.NeverAgain:
                pass
            except Exception:
                LOG.exception(
                    'Unknown error while executing "%s"', func.__name__)

    def _fix_create_update(self, context, row):
        res_map = self._resources_func_map[row.resource_type]
        try:
            # Get the latest version of the resource in Neutron DB
            n_obj = res_map['neutron_get'](context, row.resource_uuid)
        except n_exc.NotFound:
            LOG.warning('Skip fixing resource %(res_uuid)s (type: '
                        '%(res_type)s). Resource does not exist in Neutron '
                        'database anymore', {'res_uuid': row.resource_uuid,
                                             'res_type': row.resource_type})
            return

        ovn_obj = res_map['ovn_get'](row.resource_uuid)
        try:
            if not ovn_obj:
                res_map['ovn_create'](context, n_obj)
            else:
                if row.resource_type == ovn_const.TYPE_SECURITY_GROUP_RULES:
                    LOG.error("SG rule %s found with a revision number while "
                              "this resource doesn't support updates",
                              row.resource_uuid)
                elif row.resource_type == ovn_const.TYPE_SECURITY_GROUPS:
                    # In OVN, we don't care about updates to security groups,
                    # so just bump the revision number to whatever it's
                    # supposed to be.
                    revision_numbers_db.bump_revision(context, n_obj,
                                                      row.resource_type)
                elif row.resource_type == ovn_const.TYPE_ADDRESS_GROUPS:
                    need_bump = False
                    for obj in ovn_obj:
                        if not obj:
                            # NOTE(liushy): We create two Address_Sets for
                            # one Address_Group at one ovn_create func.
                            res_map['ovn_create'](context, n_obj)
                            need_bump = False
                            break
                        ext_ids = getattr(obj, 'external_ids', {})
                        ovn_revision = int(ext_ids.get(
                            ovn_const.OVN_REV_NUM_EXT_ID_KEY, -1))
                        # NOTE(liushy): We have created two Address_Sets
                        # for one Address_Group, and we update both of
                        # them at one ovn_update func.
                        if ovn_revision != n_obj['revision_number']:
                            res_map['ovn_update'](context, n_obj)
                            need_bump = False
                            break
                        need_bump = True
                    if need_bump:
                        revision_numbers_db.bump_revision(context, n_obj,
                                                          row.resource_type)
                else:
                    ext_ids = getattr(ovn_obj, 'external_ids', {})
                    ovn_revision = int(ext_ids.get(
                        ovn_const.OVN_REV_NUM_EXT_ID_KEY, -1))
                    # If the resource exist in the OVN DB but the revision
                    # number is different from Neutron DB, updated it.
                    if ovn_revision != n_obj['revision_number']:
                        res_map['ovn_update'](context, n_obj)
                    else:
                        # If the resource exist and the revision number
                        # is equal on both databases just bump the revision on
                        # the cache table.
                        revision_numbers_db.bump_revision(context, n_obj,
                                                          row.resource_type)
        except revision_numbers_db.StandardAttributeIDNotFound:
            LOG.error('Standard attribute ID not found for object ID %s',
                      n_obj['id'])

    def _fix_delete(self, context, row):
        res_map = self._resources_func_map[row.resource_type]
        ovn_obj = res_map['ovn_get'](row.resource_uuid)
        if not ovn_obj:
            revision_numbers_db.delete_revision(
                context, row.resource_uuid, row.resource_type)
        else:
            res_map['ovn_delete'](context, row.resource_uuid)

    def _fix_create_update_subnet(self, context, row):
        # Get the lasted version of the port in Neutron DB
        sn_db_obj = self._ovn_client._plugin.get_subnet(
            context, row.resource_uuid)
        n_db_obj = self._ovn_client._plugin.get_network(
            context, sn_db_obj['network_id'])

        if row.revision_number == ovn_const.INITIAL_REV_NUM:
            self._ovn_client.create_subnet(context, sn_db_obj, n_db_obj)
        else:
            self._ovn_client.update_subnet(context, sn_db_obj, n_db_obj)

    def _fix_create_update_segment(self, context, row):
        """Fix create/update inconsistencies for segment logical switches."""
        # Get the latest version of the segment from Neutron DB
        segment = segments_db.get_segment_by_id(context, row.resource_uuid)
        segment_ls_name = utils.ovn_name(row.resource_uuid)
        ovn_ls = self._nb_idl.get_lswitch(segment_ls_name)
        if not segment:
            LOG.warning('Segment %(seg_uuid)s does not exist in Neutron '
                        'database anymore',
                        {'seg_uuid': row.resource_uuid})
            if ovn_ls:
                self._nb_idl.ls_del(
                    segment_ls_name).execute(check_error=True)
            revision_numbers_db.delete_revision(
                context, row.resource_uuid, row.resource_type)
            return

        if not ovn_ls:
            # Logical switch doesn't exist, create it
            self._ovn_client.create_provnet_port(
                context, segment['network_id'], segment)
        else:
            # Logical switch exists, update it
            # Get the network from Neutron DB for the update call
            network = self._ovn_client._plugin.get_network(
                context, segment['network_id'])
            # Call update with a list containing only this segment
            self._ovn_client.update_network_vlan_segments(
                context, network, [segment])

    def _fix_delete_segment(self, context, row):
        """Fix delete inconsistencies for segment logical switches."""
        # Get the logical switch for this segment
        segment_ls_name = utils.ovn_name(row.resource_uuid)
        ovn_ls = self._nb_idl.get_lswitch(segment_ls_name)

        if not ovn_ls:
            # Logical switch doesn't exist, just clean up revision entry
            revision_numbers_db.delete_revision(
                context, row.resource_uuid, row.resource_type)
        else:
            # Logical switch exists, get segment and delete it
            segment = segments_db.get_segment_by_id(context, row.resource_uuid)
            if segment:
                self._ovn_client.delete_provnet_port(
                    segment['network_id'], segment)
            else:
                # Segment doesn't exist in DB but logical switch does,
                # force delete the logical switch
                self._nb_idl.ls_del(segment_ls_name).execute(check_error=True)
                revision_numbers_db.delete_revision(
                    context, row.resource_uuid, row.resource_type)

    def _log_maintenance_inconsistencies(self, create_update_inconsistencies,
                                         delete_inconsistencies):
        if not CONF.debug:
            return

        def _log(inconsistencies, type_):
            if not inconsistencies:
                return

            c = {}
            for f in inconsistencies:
                if f.resource_type not in c:
                    c[f.resource_type] = 1
                else:
                    c[f.resource_type] += 1

            fail_str = ', '.join(f'{k}={v}' for k, v in c.items())
            LOG.debug('Maintenance task: Number of inconsistencies '
                      'found at %(type_)s: %(fail_str)s',
                      {'type_': type_, 'fail_str': fail_str})

        _log(create_update_inconsistencies, INCONSISTENCY_TYPE_CREATE_UPDATE)
        _log(delete_inconsistencies, INCONSISTENCY_TYPE_DELETE)

    @has_lock_periodic(spacing=ovn_const.DB_CONSISTENCY_CHECK_INTERVAL,
                       run_immediately=True)
    @log_maintenance_task(
        start_message='Checking Neutron and OVN revision consistency.')
    def check_for_inconsistencies(self):
        admin_context = n_context.get_admin_context()
        create_update_inconsistencies = (
            revision_numbers_db.get_inconsistent_resources(admin_context))
        delete_inconsistencies = (
            revision_numbers_db.get_deleted_resources(admin_context))
        if not any([create_update_inconsistencies, delete_inconsistencies]):
            LOG.debug('Maintenance task: No inconsistencies found. Skipping')
            return

        LOG.debug('Maintenance task: Synchronizing Neutron '
                  'and OVN databases started')
        self._log_maintenance_inconsistencies(create_update_inconsistencies,
                                              delete_inconsistencies)

        dbg_log_msg = ('Maintenance task: Fixing resource %(res_uuid)s '
                       '(type: %(res_type)s) at %(type_)s')
        # Fix the create/update resources inconsistencies
        for row in create_update_inconsistencies:
            LOG.debug(dbg_log_msg, {'res_uuid': row.resource_uuid,
                                    'res_type': row.resource_type,
                                    'type_': INCONSISTENCY_TYPE_CREATE_UPDATE})
            try:
                # NOTE(lucasagomes): The way to fix subnets is bit
                # different than other resources. A subnet in OVN language
                # is just a DHCP rule but, this rule only exist if the
                # subnet in Neutron has the "enable_dhcp" attribute set
                # to True. So, it's possible to have a consistent subnet
                # resource even when it does not exist in the OVN database.
                if row.resource_type == ovn_const.TYPE_SUBNETS:
                    self._fix_create_update_subnet(admin_context, row)
                elif row.resource_type == ovn_const.TYPE_SEGMENTS:
                    self._fix_create_update_segment(admin_context, row)
                else:
                    self._fix_create_update(admin_context, row)
            except Exception:
                LOG.exception('Maintenance task: Failed to fix resource '
                              '%(res_uuid)s (type: %(res_type)s)',
                              {'res_uuid': row.resource_uuid,
                               'res_type': row.resource_type})

        # Fix the deleted resources inconsistencies
        for row in delete_inconsistencies:
            LOG.debug(dbg_log_msg, {'res_uuid': row.resource_uuid,
                                    'res_type': row.resource_type,
                                    'type_': INCONSISTENCY_TYPE_DELETE})
            try:
                if row.resource_type == ovn_const.TYPE_SUBNETS:
                    self._ovn_client.delete_subnet(admin_context,
                                                   row.resource_uuid)
                elif row.resource_type == ovn_const.TYPE_SEGMENTS:
                    self._fix_delete_segment(admin_context, row)
                elif row.resource_type == ovn_const.TYPE_PORTS:
                    self._ovn_client.delete_port(admin_context,
                                                 row.resource_uuid)
                else:
                    self._fix_delete(admin_context, row)
            except Exception:
                LOG.exception('Maintenance task: Failed to fix deleted '
                              'resource %(res_uuid)s (type: %(res_type)s)',
                              {'res_uuid': row.resource_uuid,
                               'res_type': row.resource_type})

    def _create_lrouter_port(self, context, port):
        router_id = port['device_id']
        iface_info = self._ovn_client._l3_plugin._add_neutron_router_interface(
            context, router_id, {'port_id': port['id']})
        self._ovn_client.create_router_port(context, router_id, iface_info)

    def _check_subnet_global_dhcp_opts(self):
        inconsistent_subnets = []
        admin_context = n_context.get_admin_context()
        subnet_filter = {'enable_dhcp': [True]}
        neutron_subnets = self._ovn_client._plugin.get_subnets(
            admin_context, subnet_filter)
        global_v4_opts = ovn_conf.get_global_dhcpv4_opts()
        global_v6_opts = ovn_conf.get_global_dhcpv6_opts()
        LOG.debug('Checking %s subnets for global DHCP option consistency',
                  len(neutron_subnets))
        for subnet in neutron_subnets:
            ovn_dhcp_opts = self._nb_idl.get_subnet_dhcp_options(
                subnet['id'])['subnet']
            inconsistent_opts = []
            if ovn_dhcp_opts:
                if subnet['ip_version'] == n_const.IP_VERSION_4:
                    for opt, value in global_v4_opts.items():
                        if value != ovn_dhcp_opts['options'].get(opt, None):
                            inconsistent_opts.append(opt)
                if subnet['ip_version'] == n_const.IP_VERSION_6:
                    for opt, value in global_v6_opts.items():
                        if value != ovn_dhcp_opts['options'].get(opt, None):
                            inconsistent_opts.append(opt)
            if inconsistent_opts:
                LOG.debug('Subnet %s has inconsistent DHCP opts: %s',
                          subnet['id'], inconsistent_opts)
                inconsistent_subnets.append(subnet)
        return inconsistent_subnets

    def _create_floatingip_and_pf(self, context, floatingip):
        self._ovn_client.create_floatingip(context, floatingip)
        self._ovn_client._l3_plugin.port_forwarding.maintenance_create(
            context, floatingip)

    def _update_floatingip_and_pf(self, context, floatingip):
        self._ovn_client.update_floatingip(context, floatingip)
        self._ovn_client._l3_plugin.port_forwarding.maintenance_update(
            context, floatingip)

    def _delete_floatingip_and_pf(self, context, fip_id):
        self._ovn_client._l3_plugin.port_forwarding.maintenance_delete(
            context, fip_id)
        self._ovn_client.delete_floatingip(context, fip_id)

    # A static spacing value is used here, but this method will only run
    # once per lock due to the use of periodics.NeverAgain().
    @has_lock_periodic(
        periodic_run_limit=ovn_const.MAINTENANCE_TASK_RETRY_LIMIT,
        spacing=ovn_const.MAINTENANCE_ONE_RUN_TASK_SPACING,
        run_immediately=True)
    @log_maintenance_task(
        start_message='Check missing prefix router_name in external_ids '
                      'of LRPs.')
    def update_lrouter_ports_ext_ids_name_prefix(self):
        """Update OVN logical router ports if missing external ids
        "neutron-" prefix for router name.
        """
        lrp_key = ('external_ids', '!=',
                   {ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY: ''})
        lrp_router_id_map = {
            lrp['name']: lrp['external_ids'][
                ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY]
            for lrp in self._nb_idl.db_find(
                'Logical_Router_Port', lrp_key).execute(check_error=True)
            if not lrp['external_ids'].get(
                ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY,
                '').startswith(ovn_const.OVN_NAME_PREFIX)
        }

        if lrp_router_id_map:
            LOG.debug('Update missing prefix for router_name in %d LRPs:\n%s',
                      len(lrp_router_id_map), [lrp_router_id_map.keys()])
            with self._nb_idl.transaction(check_error=True) as txn:
                for lrp_name, router_id in lrp_router_id_map.items():
                    router_name = {
                        ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY:
                            ovn_const.OVN_NAME_PREFIX + router_id}
                    txn.add(self._nb_idl.db_set(
                        'Logical_Router_Port', lrp_name,
                        ('external_ids', router_name)))

        raise periodics.NeverAgain()

    # A static spacing value is used here, but this method will only run
    # once per lock due to the use of periodics.NeverAgain().
    @has_lock_periodic(
        periodic_run_limit=ovn_const.MAINTENANCE_TASK_RETRY_LIMIT,
        spacing=ovn_const.MAINTENANCE_ONE_RUN_TASK_SPACING,
        run_immediately=True)
    @log_maintenance_task(
        start_message='Check global DHCP options consistency.')
    def check_global_dhcp_opts(self):
        if (not ovn_conf.get_global_dhcpv4_opts() and
                not ovn_conf.get_global_dhcpv6_opts()):
            # No need to scan the subnets if the settings are unset.
            raise periodics.NeverAgain()
        fix_subnets = self._check_subnet_global_dhcp_opts()
        if fix_subnets:
            admin_context = n_context.get_admin_context()
            LOG.debug('Triggering update for %s subnets', len(fix_subnets))
            net_ids = {s['network_id'] for s in fix_subnets}
            nets = {n['id']: n for n in self._ovn_client._plugin.get_networks(
                admin_context, filters={'id': list(net_ids)})}
            for subnet in fix_subnets:
                neutron_net = nets[subnet['network_id']]
                try:
                    self._ovn_client.update_subnet(admin_context, subnet,
                                                   neutron_net)
                except Exception:
                    LOG.exception('Failed to update subnet %s',
                                  subnet['id'])

        raise periodics.NeverAgain()

    # A static spacing value is used here, but this method will only run
    # once per lock due to the use of periodics.NeverAgain().
    @has_lock_periodic(
        periodic_run_limit=ovn_const.MAINTENANCE_TASK_RETRY_LIMIT,
        spacing=ovn_const.MAINTENANCE_ONE_RUN_TASK_SPACING,
        run_immediately=True)
    @log_maintenance_task(
        start_message='Check for IGMP snoop support.')
    def check_for_igmp_snoop_support(self):
        snooping_conf = ovs_conf.get_igmp_snooping_enabled()
        flood_conf = ovs_conf.get_igmp_flood_unregistered()

        cmds = []
        for ls in self._nb_idl.ls_list().execute(check_error=True):
            if ovn_const.OVN_NETWORK_NAME_EXT_ID_KEY not in ls.external_ids:
                continue
            snooping = ls.other_config.get(ovn_const.MCAST_SNOOP)
            flood = ls.other_config.get(ovn_const.MCAST_FLOOD_UNREGISTERED)

            if (not ls.name or (snooping == snooping_conf and
                                flood == flood_conf)):
                continue

            cmds.append(self._nb_idl.db_set(
                    'Logical_Switch', ls.name,
                    ('other_config', {
                        ovn_const.MCAST_SNOOP: snooping_conf,
                        ovn_const.MCAST_FLOOD_UNREGISTERED: flood_conf})))

        if cmds:
            with self._nb_idl.transaction(check_error=True) as txn:
                for cmd in cmds:
                    txn.add(cmd)

        raise periodics.NeverAgain()

    # A static spacing value is used here, but this method will only run
    # once per lock due to the use of periodics.NeverAgain().
    @has_lock_periodic(
        periodic_run_limit=ovn_const.MAINTENANCE_TASK_RETRY_LIMIT,
        spacing=ovn_const.MAINTENANCE_ONE_RUN_TASK_SPACING,
        run_immediately=True)
    @log_maintenance_task(
        start_message=(
            'Ensure localnet ports have learn-fdb set per '
            'configuration.'))
    def check_localnet_port_has_learn_fdb(self):
        ports = self._nb_idl.db_find_rows(
            "Logical_Switch_Port", ("type", "=", ovn_const.LSP_TYPE_LOCALNET)
        ).execute(check_error=True)

        with self._nb_idl.transaction(check_error=True) as txn:
            for port in ports:
                if ovn_conf.is_learn_fdb_enabled():
                    fdb_opt = port.options.get(
                        ovn_const.LSP_OPTIONS_LOCALNET_LEARN_FDB)
                    if not fdb_opt or fdb_opt == 'false':
                        txn.add(self._nb_idl.db_set(
                            'Logical_Switch_Port', port.name,
                            ('options',
                             {ovn_const.LSP_OPTIONS_LOCALNET_LEARN_FDB: 'true'}
                             )))
                elif strutils.bool_from_string(port.options.get(
                        ovn_const.LSP_OPTIONS_LOCALNET_LEARN_FDB)):
                    txn.add(self._nb_idl.db_set(
                        'Logical_Switch_Port', port.name,
                        ('options',
                         {ovn_const.LSP_OPTIONS_LOCALNET_LEARN_FDB: 'false'})))
        raise periodics.NeverAgain()

    # TODO(jlibosva): to remove in H+3=K (2028.1) cycle
    #                 (2nd next SLURP release)
    # A static spacing value is used here, but this method will only run
    # once per lock due to the use of periodics.NeverAgain().
    @has_lock_periodic(
        periodic_run_limit=ovn_const.MAINTENANCE_TASK_RETRY_LIMIT,
        spacing=ovn_const.MAINTENANCE_ONE_RUN_TASK_SPACING,
        run_immediately=True)
    def add_provnet_ext_id_to_localnet_ports(self):
        """Backfill OVN_PHYSNET_EXT_ID_KEY on existing localnet ports.

        Newly created localnet ports will have the
        ``neutron:provnet-physical-network`` external_id set to the physical
        network name. This one-time task backfills the key on any existing
        ports that were created before this change.
        """
        context = n_context.get_admin_context()
        segments = network_obj.NetworkSegment.get_objects(context)
        neutron_port_to_physnet = {
            utils.ovn_provnet_port_name(seg.id): seg.physical_network
            for seg in segments
            if seg.physical_network
        }

        ports = self._nb_idl.db_find_rows(
            'Logical_Switch_Port', ('type', '=', ovn_const.LSP_TYPE_LOCALNET)
        ).execute(check_error=True)

        cmds = []
        for port in ports:
            physnet = neutron_port_to_physnet.get(port.name)
            if not physnet:
                continue
            if ovn_const.OVN_PHYSNET_EXT_ID_KEY in port.external_ids:
                continue
            cmds.append(self._nb_idl.db_set(
                'Logical_Switch_Port', port.name,
                ('external_ids',
                 {ovn_const.OVN_PHYSNET_EXT_ID_KEY: physnet})))

        if cmds:
            with self._nb_idl.transaction(check_error=True) as txn:
                for cmd in cmds:
                    txn.add(cmd)

        raise periodics.NeverAgain()

    # TODO(ralonsoh): to remove in 2029.1 cycle (2nd next SLURP release)
    # A static spacing value is used here, but this method will only run
    # once per lock due to the use of periodics.NeverAgain().
    @has_lock_periodic(
        periodic_run_limit=ovn_const.MAINTENANCE_TASK_RETRY_LIMIT,
        spacing=ovn_const.MAINTENANCE_ONE_RUN_TASK_SPACING,
        run_immediately=True)
    @log_maintenance_task(
        start_message=(
            'Set ``tag_request`` on localnet ports created before '
            'Neutron started using it.'))
    def set_tag_request_on_localnet_ports(self):
        """Backfill ``tag_request`` on existing localnet ports.

        Neutron writes the VLAN tag of a provider network into the
        ``tag_request`` column of the localnet port since OVN northd
        clears ``tag`` when ``tag_request`` is empty (OVN >= 26.03.2).
        Localnet ports created before that change only have ``tag``
        set; this one-time task backfills ``tag_request`` from the
        Neutron segment so that ovn-northd does not clear the VLAN
        tag of those ports.
        """
        context = n_context.get_admin_context()
        segments = network_obj.NetworkSegment.get_objects(context)
        port_tag_request = {}
        needs_lswitch = {}
        for segment in segments:
            if not segment.segmentation_id:
                continue
            if segment.network_id not in needs_lswitch:
                needs_lswitch[segment.network_id] = (
                    utils.network_needs_lswitch(
                        context, network_id=segment.network_id))
            if needs_lswitch[segment.network_id]:
                port_tag_request[utils.ovn_provnet_port_name(segment.id)] = (
                    segment.segmentation_id)

        cmds = []
        for port in self._nb_idl.db_find_rows(
                'Logical_Switch_Port',
                ('type', '=', ovn_const.LSP_TYPE_LOCALNET)
        ).execute(check_error=True):
            if not port.tag_request:
                tag_request = port_tag_request.get(port.name)
                if tag_request:
                    cmds.append(self._nb_idl.db_set(
                        'Logical_Switch_Port', port.name,
                        ('tag_request', [tag_request])))

        if cmds:
            with self._nb_idl.transaction(check_error=True) as txn:
                for cmd in cmds:
                    txn.add(cmd)

        raise periodics.NeverAgain()

    # To be removed in the 2029.1 cycle (2nd next SLURP release), with
    # set_tag_request_on_localnet_ports().
    # A static spacing value is used here, but this method will only run
    # once per lock due to the use of periodics.NeverAgain().
    @has_lock_periodic(
        periodic_run_limit=ovn_const.MAINTENANCE_TASK_RETRY_LIMIT,
        spacing=ovn_const.MAINTENANCE_ONE_RUN_TASK_SPACING,
        run_immediately=True)
    @log_maintenance_task(
        start_message=(
            'Set ``tag_request`` on child ports (trunk subports, nested '
            'ports) created before Neutron started using it.'))
    def set_tag_request_on_child_ports(self):
        """Backfill ``tag_request`` on existing child ports."""
        context = n_context.get_admin_context()
        subport_tags = {
            subport.port_id: subport.segmentation_id
            for subport in trunk_obj.SubPort.get_objects(
                context,
                segmentation_type=trunk_consts.SEGMENTATION_TYPE_VLAN)}

        child_ports = [
            lsp for lsp in self._nb_idl.db_find_rows(
                'Logical_Switch_Port').execute(check_error=True)
            if lsp.parent_name and not lsp.tag_request]
        nested_ids = [lsp.name for lsp in child_ports
                      if lsp.name not in subport_tags]
        profile_tags = {}
        if nested_ids:
            for port_id, profile in ports_obj.PortBinding.get_profiles(
                    context, nested_ids):
                if profile.get('tag') is not None:
                    profile_tags.setdefault(port_id, profile['tag'])

        cmds = []
        for lsp in child_ports:
            tag = subport_tags.get(lsp.name, profile_tags.get(lsp.name))
            if tag is None:
                continue
            if lsp.tag and lsp.tag != [tag]:
                LOG.warning('Child port %(port)s has tag %(tag)s in OVN and '
                            '%(neutron_tag)s in Neutron; setting '
                            'tag_request to %(neutron_tag)s',
                            {'port': lsp.name, 'tag': lsp.tag,
                             'neutron_tag': tag})
            cmds.append(self._nb_idl.db_set(
                'Logical_Switch_Port', lsp.name, ('tag_request', [tag])))

        if cmds:
            with self._nb_idl.transaction(check_error=True) as txn:
                for cmd in cmds:
                    txn.add(cmd)

        raise periodics.NeverAgain()

    # A static spacing value is used here, but this method will only run
    # once per lock due to the use of periodics.NeverAgain().
    @has_lock_periodic(
        periodic_run_limit=ovn_const.MAINTENANCE_TASK_RETRY_LIMIT,
        spacing=ovn_const.MAINTENANCE_ONE_RUN_TASK_SPACING,
        run_immediately=True)
    @log_maintenance_task(
        start_message=(
            'Align router gateway redirect-type for provider '
            'VLAN/FLAT networks.'))
    def check_redirect_type_router_gateway_ports(self):
        """Check OVN router gateway ports
        Check for the option "redirect-type=bridged" value for
        router gateway ports.
        """
        context = n_context.get_admin_context()
        cmds = []
        gw_ports = self._ovn_client._plugin.get_ports(
            context, {'device_owner': [n_const.DEVICE_OWNER_ROUTER_GW]})
        for gw_port in gw_ports:
            router = self._ovn_client._l3_plugin.get_router(
                context, gw_port['device_id'])
            if not utils.is_ovn_provider_router(router):
                continue
            enable_redirect = False
            if ovn_conf.is_ovn_distributed_floating_ip():
                try:
                    r_ports = self._ovn_client._get_router_ports(
                        context, gw_port['device_id'])
                except l3_exc.RouterNotFound:
                    LOG.debug("No Router %s not found", gw_port['device_id'])
                    continue
                else:
                    network_ids = {port['network_id'] for port in r_ports}
                    networks = self._ovn_client._plugin.get_networks(
                        context, filters={'id': network_ids})
                    # NOTE(ltomasbo): For VLAN type networks connected through
                    # the gateway port there is a need to set the redirect-type
                    # option to bridge to ensure traffic is not centralized
                    # through the controller.
                    # If there are no VLAN type networks attached we need to
                    # still make it centralized.
                    if networks:
                        enable_redirect = all(
                            net.get(pnet.NETWORK_TYPE) in [n_const.TYPE_VLAN,
                                                           n_const.TYPE_FLAT]
                            for net in networks)

            lrp_name = utils.ovn_lrouter_port_name(gw_port['id'])
            lrp = self._nb_idl.get_lrouter_port(lrp_name)
            if not lrp:
                # NOTE(ralonsoh): the `Logical_Router_Port` has been deleted
                # during the processing of the `gw_ports`.
                continue

            redirect_value = lrp.options.get(
                ovn_const.LRP_OPTIONS_REDIRECT_TYPE)
            if enable_redirect:
                if redirect_value != ovn_const.BRIDGE_REDIRECT_TYPE:
                    opt = {ovn_const.LRP_OPTIONS_REDIRECT_TYPE:
                           ovn_const.BRIDGE_REDIRECT_TYPE}
                    cmds.append(self._nb_idl.db_set(
                        'Logical_Router_Port', lrp_name, ('options', opt)))
            else:
                if redirect_value == ovn_const.BRIDGE_REDIRECT_TYPE:
                    cmds.append(self._nb_idl.db_remove(
                        'Logical_Router_Port', lrp_name, 'options',
                        (ovn_const.LRP_OPTIONS_REDIRECT_TYPE)))
        if cmds:
            with self._nb_idl.transaction(check_error=True) as txn:
                for cmd in cmds:
                    txn.add(cmd)
        raise periodics.NeverAgain()

    # A static spacing value is used here, but this method will only run
    # once per lock due to the use of periodics.NeverAgain().
    @has_lock_periodic(
        periodic_run_limit=ovn_const.MAINTENANCE_TASK_RETRY_LIMIT,
        spacing=ovn_const.MAINTENANCE_ONE_RUN_TASK_SPACING,
        run_immediately=True)
    @log_maintenance_task(
        start_message=(
            'Align reside-on-redirect-chassis on VLAN/FLAT '
            'distributed ports.'))
    def check_provider_distributed_ports(self):
        """Check provider (VLAN and FLAT) distributed ports
        Check for the option "reside-on-redirect-chassis" value for
        distributed ports which belongs to the FLAT or VLAN networks.
        """
        context = n_context.get_admin_context()
        cmds = []
        # Get router ports belonging to VLAN or FLAT networks
        vlan_nets = self._ovn_client._plugin.get_networks(
            context, {pnet.NETWORK_TYPE: [n_const.TYPE_VLAN,
                                          n_const.TYPE_FLAT]})
        vlan_net_ids = [vn['id'] for vn in vlan_nets]
        router_ports = self._ovn_client._plugin.get_ports(
            context, {'network_id': vlan_net_ids,
                      'device_owner': n_const.ROUTER_PORT_OWNERS})

        for rp in router_ports:
            expected_value = (
                self._ovn_client._get_reside_redir_for_gateway_port(
                    context, rp['device_id']))
            lrp_name = utils.ovn_lrouter_port_name(rp['id'])
            lrp = self._nb_idl.get_lrouter_port(lrp_name)
            if lrp and lrp.options.get(
                    ovn_const.LRP_OPTIONS_RESIDE_REDIR_CH) != expected_value:
                opt = {ovn_const.LRP_OPTIONS_RESIDE_REDIR_CH: expected_value}
                cmds.append(self._nb_idl.db_set(
                    'Logical_Router_Port', lrp_name, ('options', opt)))
        if cmds:
            with self._nb_idl.transaction(check_error=True) as txn:
                for cmd in cmds:
                    txn.add(cmd)
        raise periodics.NeverAgain()

    # A static spacing value is used here, but this method will only run
    # once per lock due to the use of periodics.NeverAgain().
    @has_lock_periodic(
        periodic_run_limit=ovn_const.MAINTENANCE_TASK_RETRY_LIMIT,
        spacing=ovn_const.MAINTENANCE_ONE_RUN_TASK_SPACING,
        run_immediately=True)
    @log_maintenance_task(
        start_message=(
            'Apply FDB aging limits to NB_Global and provider '
            'switches.'))
    def check_fdb_aging_settings(self):
        """Check FDB aging settings

        Ensure FDB aging settings are enforced. This method should NOT be
        removed. It will be executed anytime the maintenance task is restarted.
        If the ``fdb_age_threshold`` configuration parameter changes, this
        method will update the ``Logical_Switch`` configuration.
        """
        context = n_context.get_admin_context()
        cmds = [self._nb_idl.set_nb_global_options(
            fdb_removal_limit=ovn_conf.get_fdb_removal_limit())]

        config_fdb_age_threshold = ovn_conf.get_fdb_age_threshold()
        # Get provider networks
        nets = self._ovn_client._plugin.get_networks(
            context, {pnet.NETWORK_TYPE: n_const.TYPE_PHYSICAL})
        for net in nets:
            ls_name = utils.ovn_name(net['id'])
            ls = self._nb_idl.get_lswitch(ls_name)
            ls_fdb_age_threshold = ls.other_config.get(
                ovn_const.LS_OPTIONS_FDB_AGE_THRESHOLD)

            if config_fdb_age_threshold != ls_fdb_age_threshold:
                other_config = {ovn_const.LS_OPTIONS_FDB_AGE_THRESHOLD:
                                config_fdb_age_threshold}
                cmds.append(self._nb_idl.db_set(
                    'Logical_Switch', ls_name,
                    ('other_config', other_config)))
        if cmds:
            with self._nb_idl.transaction(check_error=True) as txn:
                for cmd in cmds:
                    txn.add(cmd)
        raise periodics.NeverAgain()

    # A static spacing value is used here, but this method will only run
    # once per lock due to the use of periodics.NeverAgain().
    @has_lock_periodic(
        periodic_run_limit=ovn_const.MAINTENANCE_TASK_RETRY_LIMIT,
        spacing=ovn_const.MAINTENANCE_ONE_RUN_TASK_SPACING,
        run_immediately=True)
    @log_maintenance_task(
        start_message='Update MAC binding aging and router MAC age limits.')
    def update_mac_aging_settings(self):
        """Ensure that MAC_Binding aging options are set"""
        removal_limit = ovn_conf.get_ovn_mac_binding_removal_limit()
        with self._nb_idl.transaction(check_error=True) as txn:
            txn.add(self._nb_idl.set_nb_global_options(
                mac_binding_removal_limit=removal_limit))
            txn.add(self._nb_idl.set_router_mac_age_limit())
        raise periodics.NeverAgain()

    # A static spacing value is used here, but this method will only run
    # once per lock due to the use of periodics.NeverAgain().
    @has_lock_periodic(
        periodic_run_limit=ovn_const.MAINTENANCE_TASK_RETRY_LIMIT,
        spacing=ovn_const.MAINTENANCE_ONE_RUN_TASK_SPACING,
        run_immediately=True)
    @log_maintenance_task(
        start_message='Sync baremetal port DHCP options with configuration.')
    def check_baremetal_ports_dhcp_options(self):
        """Update baremetal ports DHCP options

        Update baremetal ports DHCP options based on the
        "disable_ovn_dhcp_for_baremetal_ports" configuration option.
        """
        context = n_context.get_admin_context()
        ports = ports_obj.Port.get_ports_by_vnic_type_and_host(
            context, portbindings.VNIC_BAREMETAL)
        ports = self._ovn_client._plugin.get_ports(
            context, filters={'id': [p.id for p in ports]})
        if not ports:
            raise periodics.NeverAgain()

        with self._nb_idl.transaction(check_error=True) as txn:
            for port in ports:
                lsp = self._nb_idl.lsp_get(port['id']).execute(
                    check_error=True)
                if not lsp:
                    continue

                update_dhcp = False
                if ovn_conf.is_ovn_dhcp_disabled_for_baremetal():
                    if lsp.dhcpv4_options or lsp.dhcpv6_options:
                        update_dhcp = True
                else:
                    if not lsp.dhcpv4_options and not lsp.dhcpv6_options:
                        update_dhcp = True

                if update_dhcp:
                    port_info = self._ovn_client._get_port_options(
                        context, port)
                    dhcpv4_options, dhcpv6_options = (
                        self._ovn_client.update_port_dhcp_options(
                            port_info, txn))
                    txn.add(self._nb_idl.set_lswitch_port(
                        lport_name=port['id'],
                        dhcpv4_options=dhcpv4_options,
                        dhcpv6_options=dhcpv6_options,
                        if_exists=False))

        raise periodics.NeverAgain()

    @has_lock_periodic(
        periodic_run_limit=ovn_const.MAINTENANCE_TASK_RETRY_LIMIT,
        spacing=ovn_const.MAINTENANCE_ONE_RUN_TASK_SPACING,
        run_immediately=True)
    @log_maintenance_task(
        start_message=(
            'Remove default routes with empty destination from '
            'routers.'))
    def check_router_default_route_empty_dst_ip(self):
        """Check routers with default route with empty dst-ip (LP: #2002993).
        """
        cmds = []
        for router in self._nb_idl.lr_list().execute(check_error=True):
            if ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY not in router.external_ids:
                continue
            routes_to_delete = [
                (r.ip_prefix, '')
                for r in self._nb_idl.lr_route_list(router.uuid).execute(
                    check_error=True)
                if r.nexthop == '' and r.ip_prefix in (n_const.IPv4_ANY,
                                                       n_const.IPv6_ANY)
            ]
            cmds.append(
                self._nb_idl.delete_static_routes(router.name,
                                                  routes_to_delete))

        if cmds:
            with self._nb_idl.transaction(check_error=True) as txn:
                for cmd in cmds:
                    txn.add(cmd)

        raise periodics.NeverAgain()

    @has_lock_periodic(
        periodic_run_limit=ovn_const.MAINTENANCE_TASK_RETRY_LIMIT,
        spacing=ovn_const.MAINTENANCE_ONE_RUN_TASK_SPACING,
        run_immediately=True)
    @log_maintenance_task(
        start_message=(
            'Refresh ACL logging fair meter after configuration '
            'reload.'))
    def check_fair_meter_consistency(self):
        """Update the logging meter after neutron-server reload

        When we change the rate and burst limit we need to update the fair
        meter band to apply the new values. This is called from the ML2/OVN
        driver after the OVN NB idl is loaded

        """
        meter_name = (
            cfg.CONF.network_log.local_output_log_base or "acl_log_meter")
        self._ovn_client.create_ovn_fair_meter(meter_name, from_reload=True)
        raise periodics.NeverAgain()

    @has_lock_periodic(spacing=86400, run_immediately=True)
    @log_maintenance_task(
        start_message='Purge stale hash ring nodes older than five days.')
    def cleanup_old_hash_ring_nodes(self):
        """Daily task to cleanup old stable Hash Ring node entries.

        Runs once a day and clean up Hash Ring entries that haven't
        been updated in more than 5 days. See LP #2033281 for more
        information.

        """
        context = n_context.get_admin_context()
        hash_ring_db.cleanup_old_nodes(context, days=5)

    @has_lock_periodic(spacing=86400, run_immediately=True)
    @log_maintenance_task(
        start_message='Apply ovn_nb_global settings to NB_Global options.')
    def configure_nb_global(self):
        """Configure Northbound OVN NB_Global options

        The method goes over all config options from ovn_nb_global config
        sections and configures same key/value pairs to the NB_Global:options
        column.
        """
        options = {opt.name: str(cfg.CONF.ovn_nb_global.get(opt.name)).lower()
                   for opt in ovn_conf.nb_global_opts}

        self._nb_idl.set_nb_global_options(**options).execute(
            check_error=True)

        raise periodics.NeverAgain()

    @has_lock_periodic(spacing=86400, run_immediately=True)
    @log_maintenance_task(
        start_message=(
            'Sync router.distributed with distributed floating IP '
            'config.'))
    def update_router_distributed_flag(self):
        """Set "enable_distributed_floating_ip" on the router.distributed flag.

        This method is needed to sync the static configuration parameter
        "enable_distributed_floating_ip", loaded when the Neutron API starts,
        and the router.distributed flag.

        NOTE: remove this method when the RFE that allows to define the
        distributed flag per FIP is implemented. At this point, the
        router.distributed flag will be useless.
            RFE: https://bugs.launchpad.net/neutron/+bug/1978039
        """
        distributed = ovn_conf.is_ovn_distributed_floating_ip()
        router_obj.RouterExtraAttributes.update_distributed_flag(
            n_context.get_admin_context(), distributed)

        raise periodics.NeverAgain()

    # TODO(ralonsoh): Remove this method in the G+4 cycle (SLURP release)
    @has_lock_periodic(
        periodic_run_limit=ovn_const.MAINTENANCE_TASK_RETRY_LIMIT,
        spacing=ovn_const.MAINTENANCE_ONE_RUN_TASK_SPACING,
        run_immediately=True)
    @log_maintenance_task(
        start_message=(
            'Set network type and physnet external_ids on logical '
            'switches.'))
    def set_network_type_and_physnet(self):
        """Add the network type and physnet to the Logical_Switch registers"""
        context = n_context.get_admin_context()
        net_segments = network_obj.NetworkSegment.get_objects(context)
        net_type = {seg.network_id: seg.network_type for seg in net_segments}
        net_physnet = {seg.network_id: seg.physical_network
                       for seg in net_segments}
        cmds = []
        for ls in self._nb_idl.ls_list().execute(check_error=True):
            if ovn_const.OVN_NETWORK_NAME_EXT_ID_KEY not in ls.external_ids:
                continue

            net_id = utils.get_neutron_name(ls.name)
            physnet = net_physnet[net_id]
            if ovn_const.OVN_NETTYPE_EXT_ID_KEY not in ls.external_ids or (
                ovn_const.OVN_PHYSNET_EXT_ID_KEY not in ls.external_ids and
                physnet
            ):
                external_ids = {
                    ovn_const.OVN_NETTYPE_EXT_ID_KEY: net_type[net_id]}
                if physnet:
                    external_ids[ovn_const.OVN_PHYSNET_EXT_ID_KEY] = physnet
                cmds.append(self._nb_idl.db_set(
                    'Logical_Switch', ls.uuid, ('external_ids', external_ids)))

        if cmds:
            with self._nb_idl.transaction(check_error=True) as txn:
                for cmd in cmds:
                    txn.add(cmd)

        raise periodics.NeverAgain()

    @has_lock_periodic(
        periodic_run_limit=ovn_const.MAINTENANCE_TASK_RETRY_LIMIT,
        spacing=ovn_const.MAINTENANCE_ONE_RUN_TASK_SPACING,
        run_immediately=True)
    @log_maintenance_task(
        start_message=(
            'Sync broadcast-arps-to-all-routers on external '
            'networks.'))
    def check_network_broadcast_arps_to_all_routers(self):
        """Check the broadcast-arps-to-all-routers config

        Ensure that the broadcast-arps-to-all-routers is set accordingly
        to the ML2/OVN configuration option.
        """
        context = n_context.get_admin_context()
        networks = self._ovn_client._plugin.get_networks(
            context, filters={external_net.EXTERNAL: [True]})
        cmds = []
        for net in networks:
            ls_name = utils.ovn_name(net['id'])
            ls = self._nb_idl.get_lswitch(ls_name)
            broadcast_value = strutils.bool_from_string(ls.other_config.get(
                ovn_const.LS_OPTIONS_BROADCAST_ARPS_ROUTERS))
            expected_broadcast_value = (
                ovn_conf.is_broadcast_arps_to_all_routers_enabled())
            # Assert the config value is the right one
            if broadcast_value == expected_broadcast_value:
                continue
            # If not, set the right value
            other_config = {ovn_const.LS_OPTIONS_BROADCAST_ARPS_ROUTERS:
                            str(expected_broadcast_value)}
            cmds.append(self._nb_idl.db_set('Logical_Switch', ls_name,
                                            ('other_config', other_config)))
        if cmds:
            with self._nb_idl.transaction(check_error=True) as txn:
                for cmd in cmds:
                    txn.add(cmd)
        raise periodics.NeverAgain()

    @has_lock_periodic(
        periodic_run_limit=ovn_const.MAINTENANCE_TASK_RETRY_LIMIT,
        spacing=ovn_const.MAINTENANCE_ONE_RUN_TASK_SPACING,
        run_immediately=True)
    @log_maintenance_task(
        start_message='Set distributed floating IP flag in NB_Global.')
    def set_fip_distributed_flag(self):
        """Set the NB_Global.external_ids:fip-distributed flag.

        This method should NOT be removed. It will be executed anytime the
        maintenance task is restarted. If the
        ``enable_distributed_floating_ip`` configuration parameter changes,
        this method will update the ``NB_Global`` register.
        """
        distributed = ovn_conf.is_ovn_distributed_floating_ip()
        LOG.debug(
            "Setting fip-distributed flag in NB_Global to %s", distributed)
        self._nb_idl.db_set(
            'NB_Global', '.', external_ids={
                ovn_const.OVN_FIP_DISTRIBUTED_KEY: str(distributed)}).execute(
                    check_error=True)
        raise periodics.NeverAgain()

    @has_lock_periodic(
        periodic_run_limit=ovn_const.MAINTENANCE_TASK_RETRY_LIMIT,
        spacing=ovn_const.MAINTENANCE_ONE_RUN_TASK_SPACING,
        run_immediately=True)
    @log_maintenance_task(
        start_message=(
            'Apply ovn_owned option on DNS records per '
            'configuration.'))
    def set_ovn_owned_dns_option(self):
        """Set the ovn_owned option as configured for the DNS records"""
        cmds = []
        ovn_owned = ('true' if ovn_conf.is_dns_records_ovn_owned()
                     else 'false')
        dns_options = {ovn_const.OVN_OWNED: ovn_owned}
        for dns in self._nb_idl.dns_list().execute(check_error=True):
            if ('ls_name' in dns.external_ids and
                    dns.options.get(ovn_const.OVN_OWNED) != ovn_owned):
                cmds.append(self._nb_idl.dns_set_options(
                    dns.uuid, **dns_options))

        if cmds:
            with self._nb_idl.transaction(check_error=True) as txn:
                for cmd in cmds:
                    txn.add(cmd)

        raise periodics.NeverAgain()

    @has_lock_periodic(
        periodic_run_limit=ovn_const.MAINTENANCE_TASK_RETRY_LIMIT,
        spacing=ovn_const.MAINTENANCE_ONE_RUN_TASK_SPACING,
        run_immediately=True)
    @log_maintenance_task(
        start_message=(
            'Remove stale DNS records when DNS integration is disabled.'))
    def remove_stale_dns_records(self):
        """Remove Neutron-owned DNS records if DNS integration is disabled."""
        plugin = self._ovn_client._plugin
        dns_integration_enabled = (
            extensions.is_extension_supported(plugin, dns_apidef.ALIAS) and
            CONF.dns_domain != n_const.DNS_DOMAIN_DEFAULT)
        if dns_integration_enabled:
            raise periodics.NeverAgain()

        dns_rows = self._nb_idl.dns_list().execute(check_error=True)
        cmds = [self._nb_idl.dns_del(dns.uuid)
                for dns in dns_rows if 'ls_name' in dns.external_ids]
        if cmds:
            with self._nb_idl.transaction(check_error=True) as txn:
                for cmd in cmds:
                    txn.add(cmd)

        raise periodics.NeverAgain()

    @has_lock_periodic(
        periodic_run_limit=ovn_const.MAINTENANCE_TASK_RETRY_LIMIT,
        spacing=ovn_const.MAINTENANCE_ONE_RUN_TASK_SPACING,
        run_immediately=True)
    @log_maintenance_task(
        start_message='Apply HA chassis failover BFD settings to NB_Global.')
    def update_ha_failover(self):
        """Set the OVN BFD settings to control the HA failover timeout"""
        strategy = cfg.CONF.ovn.ha_failover_strategy
        if strategy == ovn_const.OVN_HA_FAILOVER_NORMAL:
            bfd_min_rx = ovn_const.OVN_BFD_MIN_RX
            bfd_min_tx = ovn_const.OVN_BFD_MIN_TX
            bfd_mult = ovn_const.OVN_BFD_MULT
        elif strategy == ovn_const.OVN_HA_FAILOVER_AGGRESSIVE:
            bfd_min_rx = ovn_const.OVN_BFD_MIN_RX / 2
            bfd_min_tx = ovn_const.OVN_BFD_MIN_TX
            bfd_mult = ovn_const.OVN_BFD_MULT
        elif strategy == ovn_const.OVN_HA_FAILOVER_CONSERVATIVE:
            bfd_min_rx = ovn_const.OVN_BFD_MIN_RX
            bfd_min_tx = ovn_const.OVN_BFD_MIN_TX
            bfd_mult = ovn_const.OVN_BFD_MULT * 2
        else:
            bfd_min_rx = cfg.CONF.ovn.bfd_min_rx
            bfd_min_tx = cfg.CONF.ovn.bfd_min_tx
            bfd_mult = cfg.CONF.ovn.bfd_mult

        options = {'bfd-min-rx': str(bfd_min_rx),
                   'bfd-min-tx': str(bfd_min_tx),
                   'bfd-mult': str(bfd_mult),
                   }
        self._nb_idl.set_nb_global_options(**options).execute(
            check_error=True)

        raise periodics.NeverAgain()

    @has_lock_periodic(
        periodic_run_limit=ovn_const.MAINTENANCE_TASK_RETRY_LIMIT,
        spacing=ovn_const.MAINTENANCE_ONE_RUN_TASK_SPACING,
        run_immediately=True)
    @log_maintenance_task(
        start_message='Backfill network_id on DHCP_Options external_ids.')
    def check_dhcp_options_consistency(self):
        admin_context = n_context.get_admin_context()
        cmds = []
        all_dhcp_options = self._nb_idl.db_list_rows('DHCP_Options').execute(
            check_error=True)
        subnet_to_network_map = {
            subnet['id']: subnet['network_id']
            for subnet in self._ovn_client._plugin.get_subnets(
                admin_context, fields=['id', 'network_id'])
        }
        for dhcp_options in all_dhcp_options:
            if (ovn_const.OVN_NETWORK_ID_EXT_ID_KEY in
                    dhcp_options.external_ids):
                continue
            try:
                subnet_id = dhcp_options.external_ids['subnet_id']
            except KeyError:
                LOG.error('DHCP_Options %s have no subnet_id', dhcp_options)
                continue
            cmds.append(self._nb_idl.db_set(
                'DHCP_Options',
                dhcp_options.uuid,
                external_ids={
                    ovn_const.OVN_NETWORK_ID_EXT_ID_KEY:
                        subnet_to_network_map[subnet_id],
                }
            ))
        if cmds:
            with self._nb_idl.transaction(check_error=True) as txn:
                for cmd in cmds:
                    txn.add(cmd)
        raise periodics.NeverAgain()

    # TODO(ralonsoh): to remove in G+4 (2028.1) cycle (2nd next SLURP release)

    @has_lock_periodic(
        periodic_run_limit=ovn_const.MAINTENANCE_TASK_RETRY_LIMIT,
        spacing=ovn_const.MAINTENANCE_ONE_RUN_TASK_SPACING,
        run_immediately=True)
    @log_maintenance_task(
        start_message='Repair Address_Sets and ACLs for address group rules.')
    def update_security_group_with_address_group(self):
        """Create all Address_Set and update the corresponding ACLs"""
        # 1. List all Address Groups with missing Address_Set registers.
        admin_context = n_context.get_admin_context()
        ag_ids_missing_as = []
        for ag in self._ovn_client._plugin.get_address_groups(admin_context):
            for ip_version in n_const.IP_ALLOWED_VERSIONS:
                as_name = utils.ovn_ag_addrset_name(
                    ag['id'], 'ip' + str(ip_version))
                if not self._nb_idl.lookup('Address_Set', as_name,
                                           default=None):
                    ag_ids_missing_as.append(ag['id'])
                    break

        # 2. Create the corresponding Address_Set (IPv4, IPv6) registers.
        # The ``create_address_group`` method calls ``address_set_add`` with
        # may_exist=True, so is safe if any of these registers already exists.
        # This operation will also create the OVN revision number for each
        # Address Group.
        for ag_id in ag_ids_missing_as:
            try:
                _ag = self._ovn_client._plugin.get_address_group(
                    admin_context, ag_id)
            except ag_exc.AddressGroupNotFound:
                continue
            self._ovn_client.create_address_group(admin_context, _ag)

        # 3. Update all the ACLs associated to the SG rules that have these
        # Address Groups.
        filter = {'remote_address_group_id': ag_ids_missing_as}
        for sg_rule in sg_obj.SecurityGroupRule.get_objects(
                admin_context, **filter):
            # Delete the current ACL.
            self._ovn_client._nb_idl.delete_acl_by_sg_id(
                sg_rule['security_group_id'], sg_rule['id'],
                if_exists=True).execute(check_error=True)
            # Re-create the ACL including the Address Group (OVN Address_Set).
            self._ovn_client.create_security_group_rule(
                admin_context, sg_rule)

        raise periodics.NeverAgain()

    # TODO(ralonsoh): to remove in H+3=K (2028.1) cycle (2nd next SLURP
    # release)
    @has_lock_periodic(
        periodic_run_limit=ovn_const.MAINTENANCE_TASK_RETRY_LIMIT,
        spacing=ovn_const.MAINTENANCE_ONE_RUN_TASK_SPACING,
        run_immediately=True)
    def update_virtual_port_parent_hostname(self):
        """Virtual ports should have parent_hostname, NOT portbinding.host"""
        # 1. List and store all virtual ports with
        # "external_ids:neutron:host_id"
        lsp_with_host_id = []
        for lsp in self._nb_idl.lsp_list().execute(check_error=True):
            if lsp.type != ovn_const.LSP_TYPE_VIRTUAL:
                continue

            if lsp.external_ids.get(ovn_const.OVN_HOST_ID_EXT_ID_KEY):
                lsp_with_host_id.append(lsp)

        # 2. For all these LSPs, **if present** during this second loop,
        # (2.1) update the LSP.external_ids dictionary, (2.2) remove the
        # Neutron port host and (2.3) update the Neutron port VIF details.
        admin_context = n_context.get_admin_context()
        for lsp in lsp_with_host_id:
            host_id = lsp.external_ids[ovn_const.OVN_HOST_ID_EXT_ID_KEY]
            self._ovn_client.update_virtual_port_parent_host(
                admin_context, lsp.name, hostname=host_id)
            self._nb_idl.db_remove(
                'Logical_Switch_Port', lsp.uuid, 'external_ids',
                ovn_const.OVN_HOST_ID_EXT_ID_KEY).execute(check_error=True)

        raise periodics.NeverAgain()

    # TODO(ralonsoh): to remove in H+3=K (2028.1) cycle (2nd next SLURP
    # release)
    @has_lock_periodic(
        periodic_run_limit=ovn_const.MAINTENANCE_TASK_RETRY_LIMIT,
        spacing=ovn_const.MAINTENANCE_ONE_RUN_TASK_SPACING,
        run_immediately=True)
    def migrate_lrp_gateway_chassis_to_ha_chassis_group(self):
        """Migrate the LRP Gateway_Chassis to HA_Chassis_Group"""
        with self._nb_idl.transaction(check_error=True) as txn:
            for lrp in self._nb_idl.db_list_rows(
                    'Logical_Router_Port').execute(check_error=True):
                if not lrp.gateway_chassis:
                    continue

                r_name = lrp.external_ids.get(
                    ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY)
                if not r_name:
                    LOG.warning('Logical_Router_Port %s does not '
                                'have the router name in external_ids.',
                                lrp.name)
                    continue

                chassis_prio = {}
                for gc in lrp.gateway_chassis:
                    chassis_prio[gc.chassis_name] = gc.priority

                lr = self._nb_idl.lookup('Logical_Router', r_name,
                                         default=None)
                if not lr:
                    # NOTE(ralonsoh): this is almost impossible to have a
                    # LRP without a LR, but we consider this case too.
                    LOG.warning('Logical_Router %s does not exist', r_name)
                    continue

                # The AZ hints in the ``Logical_Router`` external_ids are
                # already stored as a comma-separated string. Parse them
                # into a list before joining them back, otherwise
                # ``','.join()`` would iterate over the string characters.
                az_hints = utils.get_az_hints_from_external_ids(
                    lr.external_ids)
                router_id = utils.get_neutron_name(r_name)
                # Add the new HA_Chassis_Group and assign to the LRP.
                external_ids = {
                    ovn_const.OVN_AZ_HINTS_EXT_ID_KEY: ','.join(az_hints),
                    ovn_const.OVN_ROUTER_ID_EXT_ID_KEY: router_id,
                }
                hcg_cmd = txn.add(self._nb_idl.ha_chassis_group_with_hc_add(
                    r_name, chassis_prio, may_exist=True,
                    external_ids=external_ids))
                txn.add(self._nb_idl.db_set(
                    'Logical_Router_Port', lrp.uuid,
                    ('ha_chassis_group', hcg_cmd)))
                # Unset the Gateway_Chassis in the LRP.
                txn.add(self._nb_idl.db_clear(
                    'Logical_Router_Port', lrp.uuid, 'gateway_chassis'))

        raise periodics.NeverAgain()

    # TODO(ralonsoh): to remove in I+4 (2029.1) cycle (2nd next SLURP release)
    @has_lock_periodic(
        periodic_run_limit=ovn_const.MAINTENANCE_TASK_RETRY_LIMIT,
        spacing=ovn_const.MAINTENANCE_ONE_RUN_TASK_SPACING,
        run_immediately=True)
    def migrate_lr_chassis_to_lrp_ha_chassis_group(self):
        """Migrate tunnelled GW routers from LR.options:chassis to LRP HCG

        Routers with a tunnelled external network were pinned to a chassis
        via ``Logical_Router.options:chassis``. This maintenance task
        migrates them to use a ``HA_Chassis_Group`` on the gateway
        ``Logical_Router_Port`` with ``centralize_routing=true``, which
        lets OVN handle the chassis binding natively.
        """
        with self._nb_idl.transaction(check_error=True) as txn:
            for lr in self._nb_idl.db_list_rows(
                    'Logical_Router').execute(check_error=True):
                chassis = getattr(lr, 'options', {}).get('chassis')
                if not chassis:
                    continue

                hcg = self._nb_idl.lookup('HA_Chassis_Group', lr.name,
                                          default=None)
                if not hcg:
                    LOG.warning('Logical_Router %s has options:chassis '
                                'but no HA_Chassis_Group found', lr.name)
                    continue

                gw_lrp = None
                for lrp in getattr(lr, 'ports', []):
                    ext_ids = getattr(lrp, 'external_ids', {})
                    if strutils.bool_from_string(
                            ext_ids.get(ovn_const.OVN_ROUTER_IS_EXT_GW,
                                        'false')):
                        gw_lrp = lrp
                        break

                if not gw_lrp:
                    LOG.warning('Logical_Router %s has options:chassis '
                                'but no gateway LRP found', lr.name)
                    continue

                txn.add(self._nb_idl.db_set(
                    'Logical_Router_Port', gw_lrp.uuid,
                    ('ha_chassis_group', hcg.uuid)))
                lrp_options = dict(getattr(gw_lrp, 'options', {}))
                lrp_options[ovn_const.LRP_OPTIONS_CENTRALIZE_ROUTING] = 'true'
                txn.add(self._nb_idl.db_set(
                    'Logical_Router_Port', gw_lrp.uuid,
                    ('options', lrp_options)))
                txn.add(self._nb_idl.db_remove(
                    'Logical_Router', lr.uuid, 'options', 'chassis',
                    if_exists=True))

        raise periodics.NeverAgain()

    # TODO(mnaser): to remove in H+3 (2028.1) cycle (2nd next SLURP release)
    @has_lock_periodic(
        periodic_run_limit=ovn_const.MAINTENANCE_TASK_RETRY_LIMIT,
        spacing=ovn_const.MAINTENANCE_ONE_RUN_TASK_SPACING,
        run_immediately=True)
    def update_neutron_pg_drop_priority(self):
        """Ensure neutron_pg_drop ACLs are at the expected priority.

        The global neutron_pg_drop ACLs must be at ACL_PRIORITY_DROP to
        make room for per-security-group drop ACLs at ACL_PRIORITY_LOG_DROP,
        which are used for correct network log attribution.
        See LP#2110087.
        """
        expected_priority = ovn_const.ACL_PRIORITY_DROP
        cmds = []
        pg = self._nb_idl.lookup(
            "Port_Group", ovn_const.OVN_DROP_PORT_GROUP_NAME, default=None)
        if pg is None:
            LOG.error('Port group %s was not found while updating its drop '
                      'ACL priority', ovn_const.OVN_DROP_PORT_GROUP_NAME)
            raise periodics.NeverAgain()

        for acl in pg.acls:
            acl = rowview.RowView(acl)
            if acl.priority != expected_priority and acl.action == 'drop':
                cmds.append(self._nb_idl.db_set(
                    'ACL', acl.uuid,
                    ('priority', expected_priority)))

        if cmds:
            with self._nb_idl.transaction(check_error=True) as txn:
                for cmd in cmds:
                    txn.add(cmd)

        raise periodics.NeverAgain()

    @has_lock_periodic(
        periodic_run_limit=ovn_const.MAINTENANCE_TASK_RETRY_LIMIT,
        spacing=ovn_const.MAINTENANCE_ONE_RUN_TASK_SPACING,
        run_immediately=True)
    @log_maintenance_task(
        start_message='Check if PVLAN PGs need to be cleaned or created.')
    def check_pvlan_plugin_status(self):
        """Remove/Recreate PVLAN OVN resources when disabled or enabled"""
        pvlan_driver = self._ovn_client.pvlan_driver
        if pvlan_driver:
            # Plugin is active. Check if pvlan network related PGs are present.
            admin_context = n_context.get_admin_context()
            pvlan_networks = pvlan_obj.NetworkPVLAN.get_objects(
                admin_context, pvlan=True)

            # No networks have pvlan enabled, nothing to check.
            if not pvlan_networks:
                raise periodics.NeverAgain()
            for pvlan_network in pvlan_networks:
                network_id = pvlan_network.network_id
                try:
                    isolated_pg = self._nb_idl.get_port_group(
                        pvlan_driver._get_pg_name(
                            network_id, pvlan_const.ISOLATED_TYPE))
                    promiscuous_pg = self._nb_idl.get_port_group(
                        pvlan_driver._get_pg_name(
                            network_id, pvlan_const.PROMISCUOUS_TYPE))
                    if isolated_pg and promiscuous_pg:
                        # Assume all pvlan PGs are present
                        continue

                    LOG.debug('PVLAN port groups missing for '
                              'network %s, recreating.', network_id)
                    # Recreate missing PGs and re-add ports to PGs.
                    missing_types = set()
                    net_ports = ports_obj.Port.get_objects(
                        admin_context, network_id=network_id)
                    with self._nb_idl.transaction(
                            check_error=True) as txn:
                        if not isolated_pg:
                            pvlan_driver._create_isolated_port_group(
                                network_id, txn)
                            missing_types.add(pvlan_const.ISOLATED_TYPE)
                        if not promiscuous_pg:
                            pvlan_driver._create_promiscuous_port_group(
                                network_id, txn)
                            missing_types.add(pvlan_const.PROMISCUOUS_TYPE)
                        for port in net_ports:
                            pvlan_type = port.get('pvlan_type')
                            if (pvlan_type in missing_types or
                                    pvlan_type ==
                                    pvlan_const.COMMUNITY_TYPE):
                                pvlan_driver.create_port(
                                    admin_context, txn, port)
                except Exception:
                    LOG.exception('Failed to reconcile PVLAN port groups '
                                  'for network %s', network_id)

            raise periodics.NeverAgain()

        # If not active, remove all pvlan port groups:
        pgs = [
            pg for pg in self._nb_idl.tables['Port_Group'].rows.values()
            if any(pg.name.startswith(p) for
                   p in pvlan_ovn_driver.PVLAN_PREFIXES)
        ]
        if pgs:
            with self._nb_idl.transaction(check_error=True) as txn:
                for pg in pgs:
                    txn.add(self._nb_idl.pg_del(pg.name, if_exists=True))

        raise periodics.NeverAgain()

    # TODO(ichen): Remove this method in the I+4=M (2029.1) cycle (2nd next
    # SLURP release)
    @has_lock_periodic(
        periodic_run_limit=ovn_const.MAINTENANCE_TASK_RETRY_LIMIT,
        spacing=ovn_const.MAINTENANCE_ONE_RUN_TASK_SPACING,
        run_immediately=True)
    @log_maintenance_task(
        start_message='Provisioning static route redistribution on existing '
                      'EVPN routers.')
    def provision_evpn_static_route_redistribution(self):
        """Set dynamic-routing-redistribute=static on existing EVPN routers.

        This maintenance method provisions the static route redistribution
        option on EVPN logical routers that were created before this feature
        was added. The option enables static routes to be advertised through
        EVPN, which is required for some EVPN deployments.

        This method queries all routers with EVPN instances, checks if they
        have the redistribute option set in OVN, and provisions it if missing.
        """

        context = n_context.get_admin_context()

        # Query all router IDs that have EVPN instances (optimized to avoid
        # loading joined VNIVLANMapping and Router relationships)
        router_ids = evpn_models.EVPNL3Instance.get_all_router_ids(context)

        if not router_ids:
            LOG.debug('No EVPN routers found, skipping maintenance task')
            raise periodics.NeverAgain()

        # Build all db_set commands for a single transaction
        options = {bgp_const.LR_OPTIONS_DYNAMIC_ROUTING_REDISTRIBUTE:
                   evpn_const.EVPN_LR_REDISTRIBUTE_OPTION}

        with self._nb_idl.transaction(check_error=True) as txn:
            for router_id in router_ids:
                lr_name = utils.ovn_name(router_id)
                txn.add(self._nb_idl.db_set(
                    'Logical_Router', lr_name, ('options', options)))

        LOG.info('Provisioned static route redistribution for %d EVPN '
                 'routers', len(router_ids))

        raise periodics.NeverAgain()

    # TODO(ichen): Remove this method in the I+4=M (2029.1) cycle (2nd next
    # SLURP release)
    # A static spacing value is used here, but this method will only run
    # once per lock due to the use of periodics.NeverAgain().
    @has_lock_periodic(
        periodic_run_limit=ovn_const.MAINTENANCE_TASK_RETRY_LIMIT,
        spacing=ovn_const.MAINTENANCE_ONE_RUN_TASK_SPACING,
        run_immediately=True)
    @log_maintenance_task(
        start_message='Provisioning static route redistribution on existing '
                      'EVPN LRPs.')
    def provision_evpn_lrp_static_route_redistribution(self):
        """Add static to dynamic-routing-redistribute on EVPN advertised LRPs.

        When a port-level dynamic-routing-redistribute is set (e.g.
        connected-as-host), it overrides the router-level default entirely.
        This means a static route whose nexthop resolves through that port
        will not be advertised unless 'static' is also present on the port.

        This method adds 'static' to the redistribute option on all LRPs
        that have EVPN advertisement enabled.
        """
        context = n_context.get_admin_context()

        # Query all port IDs that have EVPN host advertisement enabled
        port_ids = evpn_models.EVPNAdvertisedPort.get_all_port_ids(context)

        if not port_ids:
            LOG.debug('No EVPN advertised ports found, skipping '
                      'maintenance task')
            raise periodics.NeverAgain()

        options = {bgp_const.LR_OPTIONS_DYNAMIC_ROUTING_REDISTRIBUTE:
                   evpn_const.EVPN_LRP_REDISTRIBUTE_OPTION}

        with self._nb_idl.transaction(check_error=True) as txn:
            for port_id in port_ids:
                lrp_name = utils.ovn_lrouter_port_name(port_id)
                txn.add(self._nb_idl.db_set(
                    'Logical_Router_Port', lrp_name, ('options', options)))

        LOG.info('Provisioned static route redistribution for %d EVPN '
                 'LRPs', len(port_ids))

        raise periodics.NeverAgain()

    # TODO(hiento09): to remove in I+4=M (2029.1) cycle (2nd next SLURP
    # release)
    @has_lock_periodic(
        periodic_run_limit=ovn_const.MAINTENANCE_TASK_RETRY_LIMIT,
        spacing=ovn_const.MAINTENANCE_ONE_RUN_TASK_SPACING,
        run_immediately=True)
    @log_maintenance_task(
        start_message='Setting the network MTU on the metadata and OVN LB '
                      'health monitor localports.')
    def update_localport_mtu(self):
        """Store the network MTU on the metadata and OVN LB HM localports.

        The ``neutron:mtu`` external_id of these ports is read by the OVN
        metadata extension (and the OVN metadata agent) to configure the tap
        interfaces. Localports created before the MTU was stored on them
        carry an empty value (and some code paths wrote "None"); make all of
        them hold the MTU of their network.
        """
        ports = self._nb_idl.db_find_rows(
            'Logical_Switch_Port',
            ('type', '=', ovn_const.LSP_TYPE_LOCALPORT)
        ).execute(check_error=True)
        owners = (n_const.DEVICE_OWNER_DISTRIBUTED,
                  ovn_const.OVN_LB_HM_PORT_DISTRIBUTED)
        port_network = [
            (port, utils.get_neutron_name(port.external_ids.get(
                ovn_const.OVN_NETWORK_NAME_EXT_ID_KEY, '')))
            for port in ports
            if port.external_ids.get(
                ovn_const.OVN_DEVICE_OWNER_EXT_ID_KEY) in owners]
        if not port_network:
            raise periodics.NeverAgain()

        network_ids = list({net_id for _port, net_id in port_network})
        network_mtu = {
            net['id']: str(net['mtu']) for net in
            self._ovn_client._plugin.get_networks(
                n_context.get_admin_context(),
                filters={'id': network_ids}, fields=['id', 'mtu'])}

        updated = 0
        with self._nb_idl.transaction(check_error=True) as txn:
            for port, network_id in port_network:
                mtu = network_mtu.get(network_id)
                if (mtu is None or port.external_ids.get(
                        ovn_const.OVN_NETWORK_MTU_EXT_ID_KEY) == mtu):
                    continue
                txn.add(self._nb_idl.db_set(
                    'Logical_Switch_Port', port.uuid,
                    ('external_ids',
                     {ovn_const.OVN_NETWORK_MTU_EXT_ID_KEY: mtu})))
                updated += 1

        LOG.info('Updated the MTU of %d OVN localports', updated)
        raise periodics.NeverAgain()

    # TODO(cbuggy): Remove this method in the I+4=M (2029.1) cycle (2nd next
    # SLURP release)
    @has_lock_periodic(
        periodic_run_limit=ovn_const.MAINTENANCE_TASK_RETRY_LIMIT,
        spacing=ovn_const.MAINTENANCE_ONE_RUN_TASK_SPACING,
        run_immediately=True)
    @log_maintenance_task(
        start_message='Suppressing EVPN advertisement of gateway and '
                      'metadata addresses on existing advertise-host rows.')
    def suppress_evpn_gateway_and_metadata_advertisement(self):
        """Backfill dynamic-routing-advertise=false on advertise-host rows.

        See LP#2167570.
        """
        context = n_context.get_admin_context()
        network_ids = evpn_models.EVPNNetwork.get_all_network_ids(context)
        if not network_ids:
            LOG.debug('No EVPN advertise-host networks found, '
                      'skipping maintenance task')
            raise periodics.NeverAgain()
        port_ids = evpn_models.EVPNAdvertisedPort.get_port_ids_for_networks(
            context, network_ids)
        cmds = []
        for port_id in port_ids:
            lrp_name = utils.ovn_lrouter_port_name(port_id)
            lrp = self._nb_idl.lookup(
                'Logical_Router_Port', lrp_name, default=None)
            if lrp is None:
                LOG.warning('OVN Logical_Router_Port %s not found while '
                            'backfilling dynamic-routing-advertise=false',
                            lrp_name)
                continue
            current = (lrp.options or {}).get(
                bgp_const.LRP_OPTIONS_DYNAMIC_ROUTING_ADVERTISE)
            if not strutils.bool_from_string(current, default=True):
                continue
            cmds.append(evpn_commands.SuppressRouterInterfaceAdvertiseCommand(
                self._nb_idl, port_id))
        for network_id in network_ids:
            metadata_port_ids = (
                ports_obj.Port.get_metadata_port_ids_by_network(
                    context, network_id))
            for metadata_port_id in metadata_port_ids:
                lsp = self._nb_idl.lookup(
                    'Logical_Switch_Port', metadata_port_id, default=None)
                if lsp is None:
                    LOG.warning(
                        'OVN Logical_Switch_Port %s not found while '
                        'backfilling dynamic-routing-advertise=false',
                        metadata_port_id)
                    continue
                current = (lsp.options or {}).get(
                    bgp_const.LRP_OPTIONS_DYNAMIC_ROUTING_ADVERTISE)
                if not strutils.bool_from_string(current, default=True):
                    continue
                cmds.append(
                    evpn_commands.SuppressMetadataAdvertiseCommand(
                        self._nb_idl, metadata_port_id))
        if cmds:
            with self._nb_idl.transaction(check_error=True) as txn:
                for cmd in cmds:
                    txn.add(cmd)

        raise periodics.NeverAgain()

    # TODO(ralonsoh): to remove in I+4=M (2029.1) cycle (2nd next SLURP
    # release)
    @has_lock_periodic(
        periodic_run_limit=ovn_const.MAINTENANCE_TASK_RETRY_LIMIT,
        spacing=ovn_const.MAINTENANCE_ONE_RUN_TASK_SPACING,
        run_immediately=True)
    @log_maintenance_task(
        start_message='Move legacy Neutron HA_Chassis_Group priorities '
                      'to the highest priority.')
    def update_ha_chassis_group_priorities(self):
        """Rewrite legacy Neutron HA_Chassis_Group priorities.

        Router gateway groups created before priorities moved to
        ``HA_CHASSIS_GROUP_HIGHEST_PRIORITY`` use values in
        ``MAX_GW_CHASSIS``..1. Reassign those chassis from the highest
        priority downward, keeping the current order so the active
        chassis does not change. A chassis left at priority 0 stays
        there. Groups that already use a higher priority, and EVPN or
        BGP groups, are left unchanged.
        """
        highest = ovn_const.HA_CHASSIS_GROUP_HIGHEST_PRIORITY
        low = ovn_const.HA_CHASSIS_GROUP_LOWEST_PRIORITY
        updates = []
        hcgs = self._nb_idl.db_list_rows(
            'HA_Chassis_Group').execute(check_error=True)
        for hcg in hcgs:
            name = getattr(hcg, 'name', '') or ''
            if not name.startswith(ovn_const.OVN_NAME_PREFIX):
                continue

            positive = [hc for hc in getattr(hcg, 'ha_chassis', [])
                        if hc.priority > low]
            if not positive:
                continue
            max_priority = max(hc.priority for hc in positive)
            if max_priority > ovn_const.MAX_GW_CHASSIS:
                continue

            # Highest current priority stays the active chassis.
            ordered = sorted(positive, key=lambda hc: hc.priority,
                             reverse=True)
            for index, hc in enumerate(ordered):
                new_priority = highest - index
                if hc.priority == new_priority:
                    continue
                updates.append((name, hc.chassis_name, new_priority))

        if not updates:
            LOG.debug('No HA_Chassis_Group registers updated')
            raise periodics.NeverAgain()

        with self._nb_idl.transaction(check_error=True) as txn:
            for name, chassis_name, priority in updates:
                txn.add(self._nb_idl.ha_chassis_group_add_chassis(
                    name, chassis_name, priority=priority))

        LOG.info('Updated HA_Chassis priorities in %d Neutron '
                 'HA_Chassis_Group register(s)',
                 len({name for name, _chassis, _priority in updates}))
        raise periodics.NeverAgain()


class HashRingHealthCheckPeriodics:

    def __init__(self, group, node_uuid):
        self._group = group
        self._node_uuid = node_uuid
        self.ctx = n_context.get_admin_context()
        self._api_workers = wsgi_utils.get_api_worker_count()

    @periodics.periodic(spacing=ovn_const.HASH_RING_TOUCH_INTERVAL)
    def touch_hash_ring_node(self):
        # NOTE(lucasagomes): Note that we do not rely on the OVSDB lock
        # here because we want the maintenance tasks from each instance to
        # execute this task.
        LOG.debug(
            'Touching Hash Ring node "%s" from periodic health check thread',
            self._node_uuid)
        hash_ring_db.touch_node(self.ctx, self._node_uuid)

        # Check the number of the nodes in the ring and log a message in
        # case they are out of sync. See LP #2024205 for more information
        # on this issue.
        num_nodes = hash_ring_db.count_nodes_from_host(self.ctx, self._group)

        if num_nodes > self._api_workers:
            LOG.critical(
                'The number of nodes in the Hash Ring (%d) is higher than '
                'the number of API workers (%d) for host "%s". Something is '
                'not right and OVSDB events could be missed because of this. '
                'Please check the status of the Neutron processes, this can '
                'happen when the API workers are killed and restarted. '
                'Restarting the service should fix the issue, see LP '
                '#2024205 for more information.',
                num_nodes, self._api_workers, cfg.CONF.host)
