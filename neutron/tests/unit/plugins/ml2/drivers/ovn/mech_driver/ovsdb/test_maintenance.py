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

import os
import threading
import time
from unittest import mock

from futurist import periodics
from neutron_lib.api.definitions import dns as dns_apidef
from neutron_lib.api.definitions import external_net
from neutron_lib import constants as n_const
from neutron_lib import context
from neutron_lib.db import api as db_api
from oslo_config import cfg
from ovs.db import idl as ovs_idl

from neutron.common.ovn import constants
from neutron.common.ovn import utils
from neutron.conf.plugins.ml2.drivers.ovn import ovn_conf
from neutron.db.models import ovn as ovn_models
from neutron.db import ovn_revision_numbers_db
from neutron.db import segments_db
from neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb import maintenance
from neutron.tests import base
from neutron.tests.unit.extensions import test_address_group as test_ag
from neutron.tests.unit import fake_resources as fakes
from neutron.tests.unit.plugins.ml2 import test_security_group as test_sg
from neutron.tests.unit import testlib_api


class TestMaintenanceOvnNbIdl(base.BaseTestCase):

    def setUp(self):
        super().setUp()
        ovn_conf.register_opts()
        self.check_start = mock.patch.object(
            maintenance.commands.CheckSyncStartCommand, 'execute',
            return_value=True).start()
        self.driver = mock.Mock()
        self.idl = maintenance.MaintenanceOvnNbIdl.from_server(
            'tcp:127.0.0.1:6641',
            ovs_idl.SchemaHelper(os.path.join(
                os.path.dirname(__file__), 'schemas', 'ovn-nb.ovsschema')),
            driver=self.driver)
        self.driver.nb_ovn.idl = self.idl
        self.addCleanup(self.idl.close)
        self.addCleanup(self.idl.notify_handler.notify_thread.join, 5)
        self.addCleanup(self.idl.notify_handler.shutdown)
        self.addCleanup(self.idl.notify_handler.sync_ready.set)

    def test_initial_lock_waits_for_sync_ready(self):
        self.assertEqual(constants.MAINTENANCE_NB_IDL_LOCK_NAME,
                         self.idl.lock_name)
        self.assertTrue(self.idl.leader_only)
        self.idl.has_lock = True
        waiting = threading.Event()
        wait = self.idl.notify_handler.sync_ready.wait

        def wait_for_sync():
            waiting.set()
            wait()

        with mock.patch.object(self.idl.notify_handler.sync_ready, 'wait',
                               side_effect=wait_for_sync):
            self.idl.notify_lock(self.idl.lock_name, True)
            self.assertTrue(waiting.wait(timeout=5))
            self.check_start.assert_not_called()
            self.idl.notify_handler.sync_ready.set()
            self.idl.notify_handler.notifications.join()

        self.check_start.assert_called_once_with(check_error=True)
        self.driver.nb_synchronizer.sync.assert_called_once_with(
            delay_seconds=0)
        self.driver.sb_synchronizer.sync.assert_called_once_with(
            delay_seconds=0)

    def test_first_nb_lock_starts_sync_once(self):
        self.idl.notify_handler.sync_ready.set()
        # An acquisition can be stale by the time it is dispatched.
        self.idl.notify_lock(self.idl.lock_name, True)
        self.idl.notify_handler.notifications.join()
        self.check_start.assert_not_called()
        self.driver.nb_synchronizer.sync.assert_not_called()
        self.driver.sb_synchronizer.sync.assert_not_called()

        self.idl.has_lock = True
        self.idl.notify_lock(self.idl.lock_name, True)
        self.idl.notify_handler.notifications.join()
        self.idl.has_lock = False
        self.idl.notify_lock(self.idl.lock_name, False)
        self.idl.notify_handler.notifications.join()
        self.idl.has_lock = True
        self.idl.notify_lock(self.idl.lock_name, True)
        self.idl.notify_handler.notifications.join()
        self.check_start.assert_called_once_with(check_error=True)
        self.driver.nb_synchronizer.sync.assert_called_once_with(
            delay_seconds=0)
        self.driver.sb_synchronizer.sync.assert_called_once_with(
            delay_seconds=0)

    def test_cooldown_skip_consumes_startup_opportunity(self):
        self.idl.notify_handler.sync_ready.set()
        self.check_start.return_value = False
        self.idl.has_lock = True
        self.idl.notify_lock(self.idl.lock_name, True)
        self.idl.notify_handler.notifications.join()

        # Even if the cooldown has expired, this process must not try again.
        self.check_start.return_value = True
        self.idl.has_lock = False
        self.idl.notify_lock(self.idl.lock_name, False)
        self.idl.notify_handler.notifications.join()
        self.idl.has_lock = True
        self.idl.notify_lock(self.idl.lock_name, True)
        self.idl.notify_handler.notifications.join()
        self.check_start.assert_called_once_with(check_error=True)
        self.driver.nb_synchronizer.sync.assert_not_called()
        self.driver.sb_synchronizer.sync.assert_not_called()


class TestMaintenanceThread(base.BaseTestCase):

    def test_start_bounds_thread_pool_executor(self):
        """Verify MaintenanceThread runs periodic tasks with one worker."""
        num_tasks = 5
        run_counter = [0] * num_tasks
        active_threads = []
        target_runs = 5

        class _PeriodicTask:
            def __init__(self, idx):
                self.idx = idx

            @periodics.periodic(spacing=0.05)
            def trivial_task(self):
                run_counter[self.idx] += 1
                active_threads.append(threading.active_count())
                time.sleep(0)
                if run_counter[self.idx] >= target_runs:
                    raise periodics.NeverAgain

        mt = maintenance.MaintenanceThread()
        for idx in range(num_tasks):
            mt.add_periodics(_PeriodicTask(idx))

        threads_before = threading.active_count()
        mt.start()
        threads_after_start = threading.active_count()
        self.assertGreater(threads_after_start, threads_before)

        executor = mt._worker._executor_factory()
        # Let some tasks be executed.
        time.sleep(2)
        threads_after_wait = threading.active_count()
        self.assertEqual(threads_after_wait, threads_after_start + 1)

        executor.shutdown(wait=False)
        mt._thread.join(timeout=3)
        threads_end = threading.active_count()
        self.assertEqual(threads_end, threads_after_wait)
        self.assertTrue(all(target_runs == _c for _c in run_counter))


class TestHasLockPeriodicDecorator(base.BaseTestCase):

    def test_decorator_no_limit_have_lock(self):
        run_counter = 0

        @maintenance.has_lock_periodic(
            periodic_run_limit=0, spacing=30)
        def test_maintenance_task(worker):
            nonlocal run_counter
            run_counter += 1

        worker_mock = mock.MagicMock()
        worker_mock.has_lock = True

        for _ in range(3):
            test_maintenance_task(worker_mock)
        self.assertEqual(3, run_counter)

    def test_decorator_no_lock_no_limit(self):
        run_counter = 0

        @maintenance.has_lock_periodic(
            periodic_run_limit=0, spacing=30)
        def test_maintenance_task(worker):
            nonlocal run_counter
            run_counter += 1

        worker_mock = mock.MagicMock()
        has_lock_values = [False, False, True]

        for has_lock in has_lock_values:
            worker_mock.has_lock = has_lock
            test_maintenance_task(worker_mock)
        self.assertEqual(1, run_counter)

    def test_decorator_no_lock_with_limit(self):
        run_counter = 0

        @maintenance.has_lock_periodic(
            periodic_run_limit=1, spacing=30)
        def test_maintenance_task(worker):
            nonlocal run_counter
            run_counter += 1

        worker_mock = mock.MagicMock()

        worker_mock.has_lock = False
        test_maintenance_task(worker_mock)
        self.assertEqual(0, run_counter)

        worker_mock.has_lock = False
        self.assertRaises(periodics.NeverAgain,
                          test_maintenance_task, worker_mock)
        self.assertEqual(0, run_counter)


class TestSchemaAwarePeriodicsBase(testlib_api.SqlTestCaseLight):

    def test__set_schema_aware_periodics(self):

        class TestClass(maintenance.SchemaAwarePeriodicsBase):
            @periodics.periodic(spacing=1)
            @maintenance.rerun_on_schema_updates
            def test_method_0(self):
                pass

            @periodics.periodic(spacing=1)
            def test_method_1(self):
                pass

            @periodics.periodic(spacing=1)
            @maintenance.rerun_on_schema_updates
            def test_method_2(self):
                pass

        obj = TestClass(mock.Mock())
        # Assert that test_method_0 and test_method_2 are schema
        # aware periodics
        self.assertEqual([obj.test_method_0, obj.test_method_2],
                         obj._schema_aware_periodics)

    @mock.patch.object(maintenance.SchemaAwarePeriodicsBase,
                       'get_ovn_nbdb_version')
    def test_nbdb_schema_updated_hook(self, mock_get_ver):
        initial_ver = '1.0.0'
        obj = mock.Mock()
        obj.get_ovn_nbdb_version.side_effect = (initial_ver, '1.1.0')
        obj_evt = maintenance.OVNNBDBReconnectionEvent(obj, initial_ver)

        # First run() will be called with the initial version (see
        # side_effect), so the hook should not be invoked since the
        # versions didn't change
        obj_evt.run('update', mock.Mock(), mock.Mock())
        self.assertFalse(obj.nbdb_schema_updated_hook.called)

        # Second run() will be called with a different version, the
        # hook should now be invoked
        obj_evt.run('update', mock.Mock(), mock.Mock())
        self.assertTrue(obj.nbdb_schema_updated_hook.called)


@mock.patch.object(maintenance.DBInconsistenciesPeriodics,
                   'has_lock', mock.PropertyMock(return_value=True))
class TestDBInconsistenciesPeriodics(testlib_api.SqlTestCaseLight,
                                     test_sg.Ml2SecurityGroupsTestCase,
                                     test_ag.AddressGroupTestCase):

    def setUp(self):
        ovn_conf.register_opts()
        super().setUp()
        self.net = self._make_network(
            self.fmt, name='net1', admin_state_up=True)['network']
        self.port = self._make_port(
            self.fmt, self.net['id'], name='port1')['port']
        self.ag = self.deserialize(
            self.fmt, self._create_address_group(
                **{'name': 'ag1'}))['address_group']
        self.fake_ovn_client = mock.MagicMock()
        self.periodic = maintenance.DBInconsistenciesPeriodics(
            self.fake_ovn_client)
        self.ctx = context.get_admin_context()

    @mock.patch.object(maintenance.DBInconsistenciesPeriodics,
                       '_fix_create_update')
    @mock.patch.object(ovn_revision_numbers_db, 'get_inconsistent_resources')
    def test_check_for_inconsistencies(self, mock_get_incon_res, mock_fix_net):
        fake_row = mock.Mock(resource_type=constants.TYPE_NETWORKS)
        mock_get_incon_res.return_value = [fake_row, ]
        self.periodic.check_for_inconsistencies()
        mock_fix_net.assert_called_once_with(mock.ANY, fake_row)

    def _test_fix_create_update_network(self, ovn_rev, neutron_rev):
        with db_api.CONTEXT_WRITER.using(self.ctx):
            self.net['revision_number'] = neutron_rev

            # Create an entry to the revision_numbers table and assert the
            # initial revision_number for our test object is the expected
            ovn_revision_numbers_db.create_initial_revision(
                self.ctx, self.net['id'], constants.TYPE_NETWORKS,
                revision_number=ovn_rev)
            row = ovn_revision_numbers_db.get_revision_row(self.ctx,
                                                           self.net['id'])
            self.assertEqual(ovn_rev, row.revision_number)

            if ovn_rev < 0:
                self.fake_ovn_client._nb_idl.get_lswitch.return_value = None
            else:
                fake_ls = mock.Mock(external_ids={
                    constants.OVN_REV_NUM_EXT_ID_KEY: ovn_rev})
                self.fake_ovn_client._nb_idl.get_lswitch.return_value = fake_ls

            self.fake_ovn_client._plugin.get_network.return_value = self.net
            self.periodic._fix_create_update(self.ctx, row)

            # Since the revision number was < 0, make sure create_network()
            # is invoked with the latest version of the object in the neutron
            # database
            if ovn_rev < 0:
                self.fake_ovn_client.create_network.assert_called_once_with(
                    self.ctx, self.net)
            # If the revision number is > 0 it means that the object already
            # exist and we just need to update to match the latest in the
            # neutron database so, update_network() should be called.
            else:
                self.fake_ovn_client.update_network.assert_called_once_with(
                    self.ctx, self.net)

    def test_fix_network_create(self):
        self._test_fix_create_update_network(ovn_rev=-1, neutron_rev=2)

    def test_fix_network_update(self):
        self._test_fix_create_update_network(ovn_rev=5, neutron_rev=7)

    def _test_fix_create_update_port(self, ovn_rev, neutron_rev):
        _nb_idl = self.fake_ovn_client._nb_idl
        with db_api.CONTEXT_WRITER.using(self.ctx):
            self.port['revision_number'] = neutron_rev

            # Create an entry to the revision_numbers table and assert the
            # initial revision_number for our test object is the expected
            ovn_revision_numbers_db.create_initial_revision(
                self.ctx, self.port['id'], constants.TYPE_PORTS,
                revision_number=ovn_rev)
            row = ovn_revision_numbers_db.get_revision_row(self.ctx,
                                                           self.port['id'])
            self.assertEqual(ovn_rev, row.revision_number)

            if ovn_rev < 0:
                _nb_idl.get_lswitch_port.return_value = None
            else:
                fake_lsp = mock.Mock(external_ids={
                    constants.OVN_REV_NUM_EXT_ID_KEY: ovn_rev})
                _nb_idl.get_lswitch_port.return_value = fake_lsp

            self.fake_ovn_client._plugin.get_port.return_value = self.port
            self.periodic._fix_create_update(self.ctx, row)

            # Since the revision number was < 0, make sure create_port()
            # is invoked with the latest version of the object in the neutron
            # database
            if ovn_rev < 0:
                self.fake_ovn_client.create_port.assert_called_once_with(
                    self.ctx, self.port)
            # If the revision number is > 0 it means that the object already
            # exist and we just need to update to match the latest in the
            # neutron database so, update_port() should be called.
            else:
                self.fake_ovn_client.update_port.assert_called_once_with(
                    self.ctx, self.port)

    def test_fix_port_create(self):
        self._test_fix_create_update_port(ovn_rev=-1, neutron_rev=2)

    def test_fix_port_update(self):
        self._test_fix_create_update_port(ovn_rev=5, neutron_rev=7)

    @mock.patch.object(ovn_revision_numbers_db, 'bump_revision')
    def _test_fix_security_group_create(self, mock_bump, revision_number):
        with db_api.CONTEXT_WRITER.using(self.ctx):
            sg_name = utils.ovn_addrset_name('fake_id', 'ip4')
            sg = self._make_security_group(
                self.fmt, sg_name, '')['security_group']

            ovn_revision_numbers_db.create_initial_revision(
                self.ctx, sg['id'], constants.TYPE_SECURITY_GROUPS,
                revision_number=revision_number)
            row = ovn_revision_numbers_db.get_revision_row(self.ctx, sg['id'])
            self.assertEqual(revision_number, row.revision_number)

        if revision_number < 0:
            self.fake_ovn_client._nb_idl.get_address_set.return_value = None
            self.fake_ovn_client._nb_idl.get_port_group.return_value = None
        else:
            self.fake_ovn_client._nb_idl.get_address_set.return_value = (
                mock.sentinel.AddressSet)

        self.fake_ovn_client._plugin.get_security_group.return_value = sg
        self.periodic._fix_create_update(self.ctx, row)

        if revision_number < 0:
            self.fake_ovn_client.create_security_group.assert_called_once_with(
                self.ctx, sg)
        else:
            # If the object already exist let's make sure we just bump
            # the revision number in the ovn_revision_numbers table
            self.assertFalse(self.fake_ovn_client.create_security_group.called)
            mock_bump.assert_called_once_with(
                self.ctx, sg, constants.TYPE_SECURITY_GROUPS)

    def test_fix_security_group_create_doesnt_exist(self):
        self._test_fix_security_group_create(revision_number=-1)

    def test_fix_security_group_create_version_mismatch(self):
        self._test_fix_security_group_create(revision_number=2)

    def _test_fix_create_update_address_group(self, ovn_rev, neutron_rev):
        _nb_idl = self.fake_ovn_client._nb_idl
        with db_api.CONTEXT_WRITER.using(self.ctx):
            self.ag['revision_number'] = neutron_rev

            # Create an entry to the revision_numbers table and assert the
            # initial revision_number for our test object is the expected
            ovn_revision_numbers_db.create_initial_revision(
                self.ctx, self.ag['id'], constants.TYPE_ADDRESS_GROUPS,
                revision_number=ovn_rev)
            row = ovn_revision_numbers_db.get_revision_row(self.ctx,
                                                           self.ag['id'])
            self.assertEqual(ovn_rev, row.revision_number)

            if ovn_rev < 0:
                _nb_idl.get_address_set.return_value = None, None
            else:
                fake_as_v4 = mock.Mock(external_ids={
                    constants.OVN_REV_NUM_EXT_ID_KEY: ovn_rev})
                fake_as_v6 = mock.Mock(external_ids={
                    constants.OVN_REV_NUM_EXT_ID_KEY: ovn_rev})
                _nb_idl.get_address_set.return_value = fake_as_v4, fake_as_v6

            self.fake_ovn_client._plugin.get_address_group.return_value = \
                self.ag
            self.periodic._fix_create_update(self.ctx, row)

            # Since the revision number was < 0, make sure
            # create_address_group() is invoked with the latest
            # version of the object in the neutron database
            if ovn_rev < 0:
                self.fake_ovn_client.create_address_group.\
                    assert_called_once_with(self.ctx, self.ag)
            # If the revision number is > 0 it means that the object already
            # exist and we just need to update to match the latest in the
            # neutron database so, update_address_group() should be called.
            else:
                self.fake_ovn_client.update_address_group.\
                    assert_called_once_with(self.ctx, self.ag)

    def test_fix_address_group_create(self):
        self._test_fix_create_update_address_group(ovn_rev=-1, neutron_rev=2)

    def test_fix_address_group_update(self):
        self._test_fix_create_update_address_group(ovn_rev=5, neutron_rev=7)

    @mock.patch.object(maintenance, 'LOG')
    def test__fix_create_update_no_sttd_attr(self, mock_log):
        row_net = ovn_models.OVNRevisionNumbers(
            standard_attr_id=1, resource_uuid=2,
            resource_type=constants.TYPE_NETWORKS)
        self.fake_ovn_client._plugin.get_network.return_value = {
            'id': 'net_id', 'revision_number': 1}
        self.periodic._fix_create_update(self.ctx, row_net)
        mock_log.error.assert_called_once_with(
            'Standard attribute ID not found for object ID %s', 'net_id')

    def test__create_lrouter_port(self):
        port = {'id': 'port-id',
                'device_id': 'router-id'}
        self.periodic._create_lrouter_port(self.ctx, port)
        ovn_client_mock = self.periodic._ovn_client
        ovn_client_mock.create_router_port.assert_called_once_with(
            self.ctx, port['device_id'], mock.ANY)

    @mock.patch.object(maintenance.LOG, 'debug')
    def test__log_maintenance_inconsistencies(self, mock_log):
        ovn_conf.cfg.CONF.set_override('debug', True)

        # Create fake inconsistencies: 2 networks, 4 subnets and 8 ports
        incst = []
        incst += [mock.Mock(resource_type=constants.TYPE_NETWORKS)] * 2
        incst += [mock.Mock(resource_type=constants.TYPE_SUBNETS)] * 4
        incst += [mock.Mock(resource_type=constants.TYPE_PORTS)] * 8

        # Create fake inconsistencies for delete: 3 routers and 6 router ports
        incst_del = []
        incst_del += [mock.Mock(resource_type=constants.TYPE_ROUTERS)] * 3
        incst_del += [mock.Mock(resource_type=constants.TYPE_ROUTER_PORTS)] * 6

        self.periodic._log_maintenance_inconsistencies(incst, incst_del)

        # Assert LOG.debug was called twice
        self.assertEqual(2, len(mock_log.call_args_list))

        # Assert the log matches the number of inconsistencies
        fail_str_create_update = mock_log.call_args_list[0][0][1]['fail_str']
        self.assertIn('networks=2', fail_str_create_update)
        self.assertIn('subnets=4', fail_str_create_update)
        self.assertIn('ports=8', fail_str_create_update)

        fail_str_delete = mock_log.call_args_list[1][0][1]['fail_str']
        self.assertIn('routers=3', fail_str_delete)
        self.assertIn('router_ports=6', fail_str_delete)

    @mock.patch.object(maintenance.LOG, 'debug')
    def test__log_maintenance_inconsistencies_debug_disabled(self, mock_log):
        ovn_conf.cfg.CONF.set_override('debug', False)

        incst = [mock.Mock(resource_type=constants.TYPE_NETWORKS)] * 2
        self.periodic._log_maintenance_inconsistencies(incst, [])
        self.assertFalse(mock_log.called)

    def test_check_for_igmp_snoop_support(self):
        cfg.CONF.set_override('igmp_snooping_enable', True, group='OVS')
        nb_idl = self.fake_ovn_client._nb_idl
        ls0 = fakes.FakeOvsdbRow.create_one_ovsdb_row(
            attrs={'name': 'ls0',
                   'other_config': {
                       constants.MCAST_SNOOP: 'false',
                       constants.MCAST_FLOOD_UNREGISTERED: 'false'},
                   'external_ids': {
                       constants.OVN_NETWORK_NAME_EXT_ID_KEY: 'port0'}})
        ls1 = fakes.FakeOvsdbRow.create_one_ovsdb_row(
            attrs={'name': 'ls1',
                   'other_config': {},
                   'external_ids': {
                       constants.OVN_NETWORK_NAME_EXT_ID_KEY: 'port1'}})
        ls2 = fakes.FakeOvsdbRow.create_one_ovsdb_row(
            attrs={'name': 'ls2',
                   'other_config': {
                       constants.MCAST_SNOOP: 'true',
                       constants.MCAST_FLOOD_UNREGISTERED: 'false'},
                   'external_ids': {
                       constants.OVN_NETWORK_NAME_EXT_ID_KEY: 'port2'}})
        ls3 = fakes.FakeOvsdbRow.create_one_ovsdb_row(
            attrs={'name': '',
                   'other_config': {},
                   'external_ids': {
                       constants.OVN_NETWORK_NAME_EXT_ID_KEY: 'port3'}})
        ls4 = fakes.FakeOvsdbRow.create_one_ovsdb_row(
            attrs={'name': '',
                   'other_config': {constants.MCAST_SNOOP: 'false'},
                   'external_ids': {
                       constants.OVN_NETWORK_NAME_EXT_ID_KEY: 'port4'}})
        ls5 = fakes.FakeOvsdbRow.create_one_ovsdb_row(
            attrs={'name': 'ls5',
                   'other_config': {},
                   'external_ids': {}})
        nb_idl.ls_list.return_value.execute.return_value = [ls0, ls1, ls2, ls3,
                                                            ls4, ls5]

        self.assertRaises(periodics.NeverAgain,
                          self.periodic.check_for_igmp_snoop_support)

        # "ls2" is not part of the transaction because it already
        # have the right value set; "ls3" and "ls4" do not have a name set;
        # "ls5" is not managed by neutron.
        expected_calls = [
            mock.call('Logical_Switch', 'ls0',
                      ('other_config', {
                           constants.MCAST_SNOOP: 'true',
                           constants.MCAST_FLOOD_UNREGISTERED: 'false'})),
            mock.call('Logical_Switch', 'ls1',
                      ('other_config', {
                           constants.MCAST_SNOOP: 'true',
                           constants.MCAST_FLOOD_UNREGISTERED: 'false'})),
        ]
        nb_idl.db_set.assert_has_calls(expected_calls)

    def test_check_localnet_port_has_learn_fdb(self):
        cfg.CONF.set_override('localnet_learn_fdb', 'True',
                              group='ovn')
        nb_idl = self.fake_ovn_client._nb_idl

        # Already has the learn fdb option enabled
        lsp0 = fakes.FakeOvsdbRow.create_one_ovsdb_row(
            attrs={
                "name": "lsp0",
                "options": {
                    constants.LSP_OPTIONS_LOCALNET_LEARN_FDB: "true",
                },
            }
        )

        # learn fdb option missing, needs update
        lsp1 = fakes.FakeOvsdbRow.create_one_ovsdb_row(
            attrs={
                "name": "lsp1",
                "options": {},
            }
        )

        # learn fdb option set to false, needs update
        lsp2 = fakes.FakeOvsdbRow.create_one_ovsdb_row(
            attrs={
                "name": "lsp2",
                "options": {
                    constants.LSP_OPTIONS_LOCALNET_LEARN_FDB: "false",
                },
            }
        )

        nb_idl.db_find_rows.return_value.execute.return_value = [
            lsp0,
            lsp1,
            lsp2,
        ]

        self.assertRaises(
            periodics.NeverAgain,
            self.periodic.check_localnet_port_has_learn_fdb)

        options = {constants.LSP_OPTIONS_LOCALNET_LEARN_FDB: 'true'}
        expected_calls = [mock.call('Logical_Switch_Port', 'lsp1',
                                    ('options', options)),
                          mock.call('Logical_Switch_Port', 'lsp2',
                                    ('options', options))]
        nb_idl.db_set.assert_has_calls(expected_calls)

    def test_check_localnet_port_has_learn_fdb_disabled(self):
        nb_idl = self.fake_ovn_client._nb_idl

        # learn fdb option enabled, needs update
        lsp0 = fakes.FakeOvsdbRow.create_one_ovsdb_row(
            attrs={
                "name": "lsp0",
                "options": {
                    constants.LSP_OPTIONS_LOCALNET_LEARN_FDB: "true",
                },
            }
        )

        # learn fdb option missing, no update needed
        lsp1 = fakes.FakeOvsdbRow.create_one_ovsdb_row(
            attrs={
                "name": "lsp1",
                "options": {},
            }
        )

        # learn fdb option set to false, no update needed
        lsp2 = fakes.FakeOvsdbRow.create_one_ovsdb_row(
            attrs={
                "name": "lsp2",
                "options": {
                    constants.LSP_OPTIONS_LOCALNET_LEARN_FDB: "false",
                },
            }
        )

        nb_idl.db_find_rows.return_value.execute.return_value = [
            lsp0,
            lsp1,
            lsp2,
        ]

        self.assertRaises(
            periodics.NeverAgain,
            self.periodic.check_localnet_port_has_learn_fdb)

        options = {constants.LSP_OPTIONS_LOCALNET_LEARN_FDB: 'false'}
        expected_calls = [mock.call('Logical_Switch_Port', 'lsp0',
                                    ('options', options))]
        nb_idl.db_set.assert_has_calls(expected_calls)

    @mock.patch.object(maintenance.utils, 'network_needs_lswitch',
                       return_value=True)
    @mock.patch.object(maintenance.network_obj.NetworkSegment, 'get_objects')
    def test_set_tag_request_on_localnet_ports(self, mock_get_objects,
                                               mock_needs_lswitch):
        nb_idl = self.fake_ovn_client._nb_idl

        # A VLAN segment with a segmentation ID, its localnet port needs
        # the tag back.
        seg1 = mock.Mock(id='seg1', network_id='net1', segmentation_id=100)
        # A flat segment, no segmentation ID, nothing to backfill.
        seg2 = mock.Mock(id='seg2', network_id='net2', segmentation_id=None)
        mock_get_objects.return_value = [seg1, seg2]

        # Localnet port matching seg1, missing ``tag_request``.
        lsp1 = fakes.FakeOvsdbRow.create_one_ovsdb_row(
            attrs={'name': utils.ovn_provnet_port_name('seg1'),
                   'type': constants.LSP_TYPE_LOCALNET,
                   'tag': [100],
                   'tag_request': []})

        # Localnet port matching a VLAN segment but already migrated.
        lsp2 = fakes.FakeOvsdbRow.create_one_ovsdb_row(
            attrs={'name': utils.ovn_provnet_port_name('seg2'),
                   'type': constants.LSP_TYPE_LOCALNET,
                   'tag': [222],
                   'tag_request': [222]})

        # Localnet port not owned by Neutron, must not be touched.
        lsp3 = fakes.FakeOvsdbRow.create_one_ovsdb_row(
            attrs={'name': 'provnet-not-neutron',
                   'type': constants.LSP_TYPE_LOCALNET,
                   'tag': [333],
                   'tag_request': []})

        nb_idl.db_find_rows.return_value.execute.return_value = [
            lsp1, lsp2, lsp3]

        self.assertRaises(
            periodics.NeverAgain,
            self.periodic.set_tag_request_on_localnet_ports)

        expected_calls = [
            mock.call('Logical_Switch_Port',
                      utils.ovn_provnet_port_name('seg1'),
                      ('tag_request', [100]))]
        nb_idl.db_set.assert_has_calls(expected_calls)
        self.assertEqual(1, nb_idl.db_set.call_count)

    @mock.patch.object(maintenance.utils, 'network_needs_lswitch',
                       return_value=False)
    @mock.patch.object(maintenance.network_obj.NetworkSegment, 'get_objects')
    def test_set_tag_request_on_localnet_ports_routed(self, mock_get_objects,
                                                      mock_needs_lswitch):
        # In routed networks with per-VLAN-segment logical switches, the
        # localnet ports must not get a ``tag_request``.
        nb_idl = self.fake_ovn_client._nb_idl

        seg1 = mock.Mock(id='seg1', network_id='net1', segmentation_id=100)
        mock_get_objects.return_value = [seg1]

        lsp1 = fakes.FakeOvsdbRow.create_one_ovsdb_row(
            attrs={'name': utils.ovn_provnet_port_name('seg1'),
                   'type': constants.LSP_TYPE_LOCALNET,
                   'tag': [100],
                   'tag_request': []})

        nb_idl.db_find_rows.return_value.execute.return_value = [lsp1]

        self.assertRaises(
            periodics.NeverAgain,
            self.periodic.set_tag_request_on_localnet_ports)

        nb_idl.db_set.assert_not_called()

    @mock.patch.object(maintenance.ports_obj.PortBinding, 'get_profiles')
    @mock.patch.object(maintenance.trunk_obj.SubPort, 'get_objects')
    def test_set_tag_request_on_child_ports(self, mock_subports,
                                            mock_profiles):
        nb_idl = self.fake_ovn_client._nb_idl
        mock_subports.return_value = [
            mock.Mock(port_id='sp_legacy', segmentation_id=101),
            mock.Mock(port_id='sp_done', segmentation_id=102),
            mock.Mock(port_id='sp_mismatch', segmentation_id=105)]
        mock_profiles.return_value = [
            ('nested1', {}),
            ('nested1', {'parent_name': 'parent', 'tag': 201}),
            ('orphan', {})]

        def lsp(name, parent, tag, tag_request):
            return fakes.FakeOvsdbRow.create_one_ovsdb_row(
                attrs={'name': name, 'parent_name': parent, 'tag': tag,
                       'tag_request': tag_request})

        nb_idl.db_find_rows.return_value.execute.return_value = [
            lsp('sp_legacy', 'parent', [101], []),
            lsp('sp_done', 'parent', [102], [102]),
            lsp('nested1', 'parent', [201], []),
            lsp('orphan', 'parent', [301], []),
            lsp('plain', [], [], []),
            lsp('sp_mismatch', 'parent', [999], []),
        ]

        with mock.patch.object(maintenance.LOG, 'warning') as mock_warn:
            self.assertRaises(
                periodics.NeverAgain,
                self.periodic.set_tag_request_on_child_ports)

        nb_idl.db_set.assert_has_calls([
            mock.call('Logical_Switch_Port', 'sp_legacy',
                      ('tag_request', [101])),
            mock.call('Logical_Switch_Port', 'nested1',
                      ('tag_request', [201])),
            mock.call('Logical_Switch_Port', 'sp_mismatch',
                      ('tag_request', [105]))])
        self.assertEqual(3, nb_idl.db_set.call_count)
        mock_subports.assert_called_once_with(
            mock.ANY, segmentation_type='vlan')
        mock_profiles.assert_called_once_with(mock.ANY, ['nested1', 'orphan'])
        mock_warn.assert_called_once()

    @mock.patch.object(maintenance.ports_obj.PortBinding, 'get_profiles')
    @mock.patch.object(maintenance.trunk_obj.SubPort, 'get_objects',
                       return_value=[])
    def test_set_tag_request_on_child_ports_nothing_to_do(
            self, _, mock_profiles):
        nb_idl = self.fake_ovn_client._nb_idl
        nb_idl.db_find_rows.return_value.execute.return_value = [
            fakes.FakeOvsdbRow.create_one_ovsdb_row(
                attrs={'name': 'sp_done', 'parent_name': 'parent',
                       'tag': [101], 'tag_request': [101]})]

        self.assertRaises(
            periodics.NeverAgain,
            self.periodic.set_tag_request_on_child_ports)

        mock_profiles.assert_not_called()
        nb_idl.db_set.assert_not_called()
        nb_idl.transaction.assert_not_called()

    def _test_check_redirect_type_router_gateway_ports(self, networks,
                                                       redirect_value,
                                                       flavored_router=False):
        self.fake_ovn_client._plugin.get_ports.return_value = [{
            'device_owner': n_const.DEVICE_OWNER_ROUTER_GW,
            'id': 'fake-id',
            'device_id': 'fake-device-id'}]
        self.fake_ovn_client._get_router_ports.return_value = []
        self.fake_ovn_client._plugin.get_networks.return_value = networks
        if flavored_router:
            self.fake_ovn_client._l3_plugin.get_router.return_value = {
                'id': 'fake-id',
                'flavor_id': 'fake-flavor-id'}
        else:
            self.fake_ovn_client._l3_plugin.get_router.return_value = {
                'id': 'fake-id',
                'flavor_id': None}

        lrp_redirect = fakes.FakeOvsdbRow.create_one_ovsdb_row(
            attrs={
                'options': {constants.LRP_OPTIONS_REDIRECT_TYPE: "bridged"}})
        lrp_no_redirect = fakes.FakeOvsdbRow.create_one_ovsdb_row(
            attrs={
                'options': {}})

        # set the opossite so that the value is changed
        if redirect_value:
            self.fake_ovn_client._nb_idl.get_lrouter_port.return_value = (
                lrp_no_redirect)
        else:
            self.fake_ovn_client._nb_idl.get_lrouter_port.return_value = (
                lrp_redirect)

        self.assertRaises(
            periodics.NeverAgain,
            self.periodic.check_redirect_type_router_gateway_ports)

        if flavored_router:
            self.fake_ovn_client._nb_idl.db_set.assert_not_called()
            self.fake_ovn_client._nb_idl.db_remove.assert_not_called()
        else:
            if redirect_value:
                expected_calls = [
                    mock.call.db_set('Logical_Router_Port',
                                     mock.ANY,
                                     ('options', {'redirect-type': 'bridged'}))
                ]
                self.fake_ovn_client._nb_idl.db_set.assert_has_calls(
                    expected_calls)
            else:
                expected_calls = [
                    mock.call.db_remove('Logical_Router_Port', mock.ANY,
                                        'options', 'redirect-type')
                ]
                self.fake_ovn_client._nb_idl.db_remove.assert_has_calls(
                    expected_calls)

    def test_check_redirect_type_router_gateway_ports_enable_redirect(self):
        cfg.CONF.set_override('enable_distributed_floating_ip', 'True',
                              group='ovn')
        networks = [{'network_id': 'foo',
                     'provider:network_type': n_const.TYPE_VLAN}]
        self._test_check_redirect_type_router_gateway_ports(networks, True)

    def test_check_redirect_type_router_gateway_ports_disable_redirect(self):
        cfg.CONF.set_override('enable_distributed_floating_ip', 'True',
                              group='ovn')
        networks = [{'network_id': 'foo',
                     'provider:network_type': n_const.TYPE_GENEVE}]
        self._test_check_redirect_type_router_gateway_ports(networks, False)

    def test_check_redirect_type_router_gateway_ports_flavored_router(self):
        cfg.CONF.set_override('enable_distributed_floating_ip', 'True',
                              group='ovn')
        networks = [{'network_id': 'foo',
                     'provider:network_type': n_const.TYPE_VLAN}]
        self._test_check_redirect_type_router_gateway_ports(
            networks, True, flavored_router=True)
        networks = [{'network_id': 'foo',
                     'provider:network_type': n_const.TYPE_GENEVE}]
        self._test_check_redirect_type_router_gateway_ports(
            networks, False, flavored_router=True)

    def _test_check_provider_distributed_ports(self, opt_value=None,
                                               flavor_router=False):
        fake_net0 = {'id': 'net0'}
        fake_net1 = {'id': 'net1'}
        fake_port0 = {'id': 'port0', 'device_id': 'device0'}
        fake_port1 = {'id': 'port1', 'device_id': 'device1'}

        self.fake_ovn_client._plugin.get_networks.return_value = [
            fake_net0, fake_net1]
        self.fake_ovn_client._plugin.get_ports.return_value = [
            fake_port0, fake_port1]
        (self.fake_ovn_client._get_reside_redir_for_gateway_port
             .return_value) = 'true'

        if flavor_router:
            fake_lrp = None
        else:
            fake_lrp = fakes.FakeOvsdbRow.create_one_ovsdb_row(
                attrs={'name': 'lrp',
                       'options': {
                           constants.LRP_OPTIONS_RESIDE_REDIR_CH: opt_value}})
        self.fake_ovn_client._nb_idl.get_lrouter_port.return_value = fake_lrp

        # Invoke the periodic method, it meant to run only once at startup
        # so NeverAgain will be raised at the end
        self.assertRaises(periodics.NeverAgain,
                          self.periodic.check_provider_distributed_ports)

    def test_check_provider_distributed_ports_expected_value(self):
        self._test_check_provider_distributed_ports(opt_value='true')

        # If the "reside-on-redirect-chassis" option value do match
        # the expected value, assert we do not update the database
        self.assertFalse(
            self.fake_ovn_client._nb_idl.db_set.called)

    def test_check_provider_distributed_ports_non_expected_value(self):
        self._test_check_provider_distributed_ports(opt_value='false')

        # If the "reside-on-redirect-chassis" option value does not match
        # the expected value, assert we update the database
        opt = {constants.LRP_OPTIONS_RESIDE_REDIR_CH: 'true'}
        expected_calls = [
            mock.call('Logical_Router_Port', 'lrp-port0', ('options', opt)),
            mock.call('Logical_Router_Port', 'lrp-port1', ('options', opt))]
        self.fake_ovn_client._nb_idl.db_set.assert_has_calls(
            expected_calls)

    def test_check_provider_distributed_ports_flavor_router(self):
        self._test_check_provider_distributed_ports(opt_value=mock.ANY,
                                                    flavor_router=True)
        # No LRPs are created, not LRP ``db_set`` can be done.
        self.fake_ovn_client._nb_idl.db_set.assert_not_called()

    def _test_check_baremetal_ports_dhcp_options(self, dhcp_disabled=False):
        cfg.CONF.set_override('disable_ovn_dhcp_for_baremetal_ports',
                              dhcp_disabled, group='ovn')
        nb_idl = self.fake_ovn_client._nb_idl
        self.fake_ovn_client._get_port_options.return_value = 'fake-port-opts'

        port0 = {'id': 'port0'}
        port1 = {'id': 'port1'}
        port2 = {'id': 'port2'}
        port3 = {'id': 'port3'}

        self.fake_ovn_client._plugin.get_ports.return_value = [
            port0, port1, port2, port3]

        lsp0 = fakes.FakeOvsdbRow.create_one_ovsdb_row(
            attrs={'type': constants.LSP_TYPE_EXTERNAL,
                   'name': 'lsp0',
                   'dhcpv4_options': ['fake-uuid'],
                   'dhcpv6_options': []})
        lsp1 = fakes.FakeOvsdbRow.create_one_ovsdb_row(
            attrs={'type': constants.LSP_TYPE_EXTERNAL,
                   'name': 'lsp1',
                   'dhcpv4_options': [],
                   'dhcpv6_options': []})
        lsp2 = fakes.FakeOvsdbRow.create_one_ovsdb_row(
            attrs={'type': constants.LSP_TYPE_EXTERNAL,
                   'name': 'lsp2',
                   'dhcpv4_options': [],
                   'dhcpv6_options': ['fake-uuid']})
        lsp3 = fakes.FakeOvsdbRow.create_one_ovsdb_row(
            attrs={'type': constants.LSP_TYPE_EXTERNAL,
                   'name': 'lsp3',
                   'dhcpv4_options': ['fake-uuid'],
                   'dhcpv6_options': ['fake-uuid']})

        nb_idl.lsp_get.return_value.execute.side_effect = [
            lsp0, lsp1, lsp2, lsp3]

        self.fake_ovn_client.update_port_dhcp_options.side_effect = [
            (lsp0.dhcpv4_options, lsp0.dhcpv6_options),
            (lsp1.dhcpv4_options, lsp1.dhcpv6_options),
            (lsp2.dhcpv4_options, lsp2.dhcpv6_options),
            (lsp3.dhcpv4_options, lsp3.dhcpv6_options)]

        self.assertRaises(periodics.NeverAgain,
                          self.periodic.check_baremetal_ports_dhcp_options)

    def test_check_baremetal_ports_dhcp_options(self):
        self._test_check_baremetal_ports_dhcp_options()
        self.fake_ovn_client._nb_idl.set_lswitch_port.assert_called_once_with(
            lport_name='port1', dhcpv4_options=['fake-uuid'],
            dhcpv6_options=[], if_exists=False)

    def test_check_baremetal_ports_dhcp_options_dhcp_disabled(self):
        self._test_check_baremetal_ports_dhcp_options(dhcp_disabled=True)
        expected_calls = [
            mock.call(lport_name='port0',
                      dhcpv4_options=['fake-uuid'],
                      dhcpv6_options=[], if_exists=False),
            mock.call(lport_name='port2',
                      dhcpv4_options=[],
                      dhcpv6_options=[], if_exists=False),
            mock.call(lport_name='port3',
                      dhcpv4_options=[],
                      dhcpv6_options=['fake-uuid'], if_exists=False)]

        self.fake_ovn_client._nb_idl.set_lswitch_port.assert_has_calls(
            expected_calls)

    def test_check_router_default_route_empty_dst_ip(self):
        nb_idl = self.fake_ovn_client._nb_idl
        route0 = fakes.FakeOvsdbRow.create_one_ovsdb_row(
            attrs={'ip_prefix': n_const.IPv4_ANY,
                   'nexthop': '10.42.0.1'})
        route1 = fakes.FakeOvsdbRow.create_one_ovsdb_row(
            attrs={'ip_prefix': n_const.IPv4_ANY,
                   'nexthop': ''})
        route2 = fakes.FakeOvsdbRow.create_one_ovsdb_row(
            attrs={'ip_prefix': n_const.IPv6_ANY,
                   'nexthop': '2001:db8:42::1'})
        route3 = fakes.FakeOvsdbRow.create_one_ovsdb_row(
            attrs={'ip_prefix': n_const.IPv6_ANY,
                   'nexthop': ''})
        router0 = fakes.FakeOvsdbRow.create_one_ovsdb_row()
        router1 = fakes.FakeOvsdbRow.create_one_ovsdb_row(
                attrs={
                    'external_ids': {
                        constants.OVN_ROUTER_NAME_EXT_ID_KEY: 'router1'}
                })
        nb_idl.lr_list.return_value.execute.return_value = (router0, router1)
        nb_idl.lr_route_list.return_value.execute.return_value = (
            route0, route1, route2, route3)
        self.assertRaises(
            periodics.NeverAgain,
            self.periodic.check_router_default_route_empty_dst_ip)
        nb_idl.delete_static_routes.assert_has_calls([
            mock.call(router1.name, [(route1.ip_prefix, route1.nexthop),
                                     (route3.ip_prefix, route3.nexthop)]),
        ])
        self.assertEqual(
            1,
            nb_idl.delete_static_routes.call_count)

    def test_check_network_broadcast_arps_to_all_routers(self):
        cfg.CONF.set_override('broadcast_arps_to_all_routers', 'true',
                              group='ovn')
        networks = [{'id': 'foo', external_net.EXTERNAL: True}]
        self.fake_ovn_client._plugin.get_networks.return_value = networks
        fake_ls = mock.Mock(other_config={})
        self.fake_ovn_client._nb_idl.get_lswitch.return_value = fake_ls

        self.assertRaises(
            periodics.NeverAgain,
            self.periodic.check_network_broadcast_arps_to_all_routers)

        self.fake_ovn_client._nb_idl.db_set.assert_called_once_with(
            'Logical_Switch', 'neutron-foo',
            ('other_config',
             {constants.LS_OPTIONS_BROADCAST_ARPS_ROUTERS: str(True)}))

    def test_check_network_broadcast_arps_to_all_routers_already_set(self):
        cfg.CONF.set_override('broadcast_arps_to_all_routers', 'false',
                              group='ovn')
        networks = [{'id': 'foo', external_net.EXTERNAL: True}]
        self.fake_ovn_client._plugin.get_networks.return_value = networks
        fake_ls = mock.Mock(other_config={
            constants.LS_OPTIONS_BROADCAST_ARPS_ROUTERS: str(False)})
        self.fake_ovn_client._nb_idl.get_lswitch.return_value = fake_ls

        self.assertRaises(
            periodics.NeverAgain,
            self.periodic.check_network_broadcast_arps_to_all_routers)

        # Assert there was no transactions because the value was already set
        self.fake_ovn_client._nb_idl.db_set.assert_not_called()

    def _test_set_ovn_owned_dns_option(self, dns):
        nb_idl = self.fake_ovn_client._nb_idl
        nb_idl.dns_list.return_value.execute.return_value = [dns]

        self.assertRaises(
            periodics.NeverAgain,
            self.periodic.set_ovn_owned_dns_option)

    def test_set_ovn_owned_dns_option(self):
        cfg.CONF.set_override('dns_records_ovn_owned', 'true',
                              group='ovn')
        dns = fakes.FakeOvsdbRow.create_one_ovsdb_row(
            attrs={'external_ids': {'ls_name': 'neutron-foo'},
                   'options': {constants.OVN_OWNED: 'false'}})

        self._test_set_ovn_owned_dns_option(dns)

        ovn_owned = ('true' if ovn_conf.is_dns_records_ovn_owned()
                     else 'false')
        dns_options = {constants.OVN_OWNED: ovn_owned}

        self.fake_ovn_client._nb_idl.dns_set_options.assert_called_once_with(
            dns.uuid, **dns_options)

    @mock.patch.object(maintenance.LOG, 'error')
    def test_update_neutron_pg_drop_priority_missing_port_group(self, m_error):
        self.fake_ovn_client._nb_idl.lookup.return_value = None

        self.assertRaises(periodics.NeverAgain,
                          self.periodic.update_neutron_pg_drop_priority)

        self.fake_ovn_client._nb_idl.lookup.assert_called_once_with(
            'Port_Group', constants.OVN_DROP_PORT_GROUP_NAME, default=None)
        m_error.assert_called_once()
        self.fake_ovn_client._nb_idl.db_set.assert_not_called()

    def _make_localport(self, device_owner, network_id, mtu=None):
        external_ids = {
            constants.OVN_DEVICE_OWNER_EXT_ID_KEY: device_owner,
            constants.OVN_NETWORK_NAME_EXT_ID_KEY: 'neutron-' + network_id,
        }
        if mtu is not None:
            external_ids[constants.OVN_NETWORK_MTU_EXT_ID_KEY] = mtu
        return fakes.FakeOvsdbRow.create_one_ovsdb_row(
            attrs={'type': constants.LSP_TYPE_LOCALPORT,
                   'external_ids': external_ids})

    def test_update_localport_mtu(self):
        nb_idl = self.fake_ovn_client._nb_idl
        empty = self._make_localport(n_const.DEVICE_OWNER_DISTRIBUTED,
                                     'net1', mtu='')
        none = self._make_localport(constants.OVN_LB_HM_PORT_DISTRIBUTED,
                                    'net1', mtu='None')
        missing = self._make_localport(n_const.DEVICE_OWNER_DISTRIBUTED,
                                       'net2')
        good = self._make_localport(n_const.DEVICE_OWNER_DISTRIBUTED,
                                    'net2', mtu='1450')
        unknown_net = self._make_localport(n_const.DEVICE_OWNER_DISTRIBUTED,
                                           'net3', mtu='')
        vm_port = fakes.FakeOvsdbRow.create_one_ovsdb_row(
            attrs={'type': '',
                   'external_ids': {
                       constants.OVN_DEVICE_OWNER_EXT_ID_KEY: 'compute:nova',
                       constants.OVN_NETWORK_NAME_EXT_ID_KEY: 'neutron-net1',
                       constants.OVN_NETWORK_MTU_EXT_ID_KEY: ''}})
        # The NB query returns localports only; vm_port proves the owner
        # filter, in case a non metadata localport shows up.
        vm_port.type = constants.LSP_TYPE_LOCALPORT
        nb_idl.db_find_rows.return_value.execute.return_value = [
            empty, none, missing, good, unknown_net, vm_port]
        self.fake_ovn_client._plugin.get_networks.return_value = [
            {'id': 'net1', 'mtu': 8950}, {'id': 'net2', 'mtu': 1450}]

        self.assertRaises(periodics.NeverAgain,
                          self.periodic.update_localport_mtu)

        nb_idl.db_find_rows.assert_called_once_with(
            'Logical_Switch_Port', ('type', '=', constants.LSP_TYPE_LOCALPORT))
        # Only the networks of the metadata / LB HM localports are queried.
        kwargs = self.fake_ovn_client._plugin.get_networks.call_args.kwargs
        self.assertEqual(['id', 'mtu'], kwargs['fields'])
        self.assertCountEqual(['net1', 'net2', 'net3'],
                              kwargs['filters']['id'])
        mtu_key = constants.OVN_NETWORK_MTU_EXT_ID_KEY
        nb_idl.db_set.assert_has_calls([
            mock.call('Logical_Switch_Port', empty.uuid,
                      ('external_ids', {mtu_key: '8950'})),
            mock.call('Logical_Switch_Port', none.uuid,
                      ('external_ids', {mtu_key: '8950'})),
            mock.call('Logical_Switch_Port', missing.uuid,
                      ('external_ids', {mtu_key: '1450'})),
        ])
        # The port already right, the port of a network unknown to Neutron
        # and the non metadata localport are left alone.
        self.assertEqual(3, nb_idl.db_set.call_count)

    def test_update_localport_mtu_no_localports(self):
        nb_idl = self.fake_ovn_client._nb_idl
        nb_idl.db_find_rows.return_value.execute.return_value = []

        self.assertRaises(periodics.NeverAgain,
                          self.periodic.update_localport_mtu)

        self.fake_ovn_client._plugin.get_networks.assert_not_called()
        nb_idl.db_set.assert_not_called()

    def test_set_ovn_owned_dns_option_already_set(self):
        cfg.CONF.set_override('dns_records_ovn_owned', 'true',
                              group='ovn')
        dns = fakes.FakeOvsdbRow.create_one_ovsdb_row(
            attrs={'external_ids': {'ls_name': 'neutron-foo'},
                   'options': {constants.OVN_OWNED: 'true'}})

        self._test_set_ovn_owned_dns_option(dns)

        # Assert there was no transactions because the value was already set
        self.fake_ovn_client._nb_idl.dns_set_options.assert_not_called()

    def _test_remove_stale_dns_records(self, extension_aliases, dns_domain,
                                       dns_rows):
        self.fake_ovn_client._plugin.supported_extension_aliases = (
            extension_aliases)
        cfg.CONF.set_override('dns_domain', dns_domain)
        nb_idl = self.fake_ovn_client._nb_idl
        nb_idl.dns_list.return_value.execute.return_value = dns_rows
        nb_idl.is_table_present.return_value = True

        self.assertRaises(
            periodics.NeverAgain,
            self.periodic.remove_stale_dns_records)

    def test_remove_stale_dns_records(self):
        neutron_dns = fakes.FakeOvsdbRow.create_one_ovsdb_row(
            attrs={'external_ids': {'ls_name': 'neutron-foo'}})
        ovn_dns = fakes.FakeOvsdbRow.create_one_ovsdb_row(
            attrs={'external_ids': {'ovn_direct': 'ovn-foo'}})

        self._test_remove_stale_dns_records(
            [], n_const.DNS_DOMAIN_DEFAULT, [neutron_dns, ovn_dns])

        self.fake_ovn_client._nb_idl.dns_del.assert_called_once_with(
            neutron_dns.uuid)

    def test_remove_stale_dns_records_dns_integration_enabled(self):
        dns = fakes.FakeOvsdbRow.create_one_ovsdb_row(
            attrs={'external_ids': {'ls_name': 'neutron-foo'}})

        self._test_remove_stale_dns_records(
            [dns_apidef.ALIAS], 'example.org', [dns])

        self.fake_ovn_client._nb_idl.dns_list.assert_not_called()
        self.fake_ovn_client._nb_idl.dns_del.assert_not_called()

    def test_remove_stale_dns_records_default_domain(self):
        dns = fakes.FakeOvsdbRow.create_one_ovsdb_row(
            attrs={'external_ids': {'ls_name': 'neutron-foo'}})

        self._test_remove_stale_dns_records(
            [dns_apidef.ALIAS], n_const.DNS_DOMAIN_DEFAULT, [dns])

        self.fake_ovn_client._nb_idl.dns_del.assert_called_once_with(dns.uuid)

    def test_set_ovn_owned_dns_option_ovn_direct_record(self):
        dns = fakes.FakeOvsdbRow.create_one_ovsdb_row(
            attrs={'external_ids': {'ovn_direct': 'ovn-foo'},
                   'options': {constants.OVN_OWNED: 'true'}})

        self._test_set_ovn_owned_dns_option(dns)

        # Assert there was no transactions because the record directly
        # created in ovn i.e not created by neutron
        self.fake_ovn_client._nb_idl.dns_set_options.assert_not_called()

    def test_check_pvlan_plugin_status_plugin_disabled(self):
        # Plugin removed: all pvlan_* port groups must be deleted, others kept.
        self.fake_ovn_client.pvlan_driver = None
        nb_idl = self.fake_ovn_client._nb_idl

        pg1 = fakes.FakeOvsdbRow.create_one_ovsdb_row(
            attrs={'name': 'pvlan_pg_drop'})
        pg2 = fakes.FakeOvsdbRow.create_one_ovsdb_row(
            attrs={'name': 'pvlan_isolated_abc123'})
        pg_other = fakes.FakeOvsdbRow.create_one_ovsdb_row(
            attrs={'name': 'neutron_pg_drop'})
        nb_idl.tables['Port_Group'].rows.values.return_value = [
            pg1, pg2, pg_other]

        self.assertRaises(periodics.NeverAgain,
                          self.periodic.check_pvlan_plugin_status)
        nb_idl.pg_del.assert_has_calls([
            mock.call('pvlan_pg_drop', if_exists=True),
            mock.call('pvlan_isolated_abc123', if_exists=True),
        ], any_order=True)
        self.assertNotIn(
            mock.call('neutron_pg_drop', if_exists=True),
            nb_idl.pg_del.call_args_list)

    def test_check_pvlan_plugin_status_plugin_disabled_no_pgs(self):
        # Plugin removed, no pvlan PGs in OVN: transaction must still be
        # opened but pg_del must not be called.
        self.fake_ovn_client.pvlan_driver = None
        nb_idl = self.fake_ovn_client._nb_idl
        nb_idl.tables['Port_Group'].rows.values.return_value = []

        self.assertRaises(periodics.NeverAgain,
                          self.periodic.check_pvlan_plugin_status)
        nb_idl.pg_del.assert_not_called()

    @mock.patch('neutron.objects.pvlan.NetworkPVLAN.get_objects',
                return_value=[])
    def test_check_pvlan_plugin_status_no_pvlan_networks(self, _):
        # Plugin active but no network has pvlan enabled: nothing to do.
        nb_idl = self.fake_ovn_client._nb_idl

        self.assertRaises(periodics.NeverAgain,
                          self.periodic.check_pvlan_plugin_status)
        nb_idl.get_port_group.assert_not_called()
        self.fake_ovn_client.pvlan_driver\
            ._create_isolated_port_group.assert_not_called()

    @mock.patch('neutron.objects.pvlan.NetworkPVLAN.get_objects')
    def test_check_pvlan_plugin_status_pgs_present(self, mock_get):
        # Plugin active, both PGs already exist: no recreation.
        net_id = 'aaaa-bbbb-cccc'
        mock_get.return_value = [mock.MagicMock(network_id=net_id)]
        nb_idl = self.fake_ovn_client._nb_idl
        nb_idl.get_port_group.return_value = mock.MagicMock()

        self.assertRaises(periodics.NeverAgain,
                          self.periodic.check_pvlan_plugin_status)
        self.fake_ovn_client.pvlan_driver\
            ._create_isolated_port_group.assert_not_called()

    @mock.patch('neutron.objects.ports.Port.get_objects')
    @mock.patch('neutron.objects.pvlan.NetworkPVLAN.get_objects')
    def test_check_pvlan_plugin_status_pgs_missing(self, mock_net_get,
                                                   mock_port_get):
        # Plugin active, both PGs missing: recreate PGs and re-add ports.
        network_id = 'aabbccdd-1122-3344-5566-778899aabbcc'
        mock_net_get.return_value = [
            mock.MagicMock(network_id=network_id)]
        nb_idl = self.fake_ovn_client._nb_idl
        nb_idl.get_port_group.return_value = None

        fake_port = {'id': 'port-1', 'network_id': network_id,
                     'pvlan_type': 'isolated',
                     'pvlan_community': None}
        mock_port_get.return_value = [fake_port]

        pvlan_drv = self.fake_ovn_client.pvlan_driver
        self.assertRaises(periodics.NeverAgain,
                          self.periodic.check_pvlan_plugin_status)
        pvlan_drv._create_isolated_port_group\
            .assert_called_once_with(network_id, mock.ANY)
        pvlan_drv._create_promiscuous_port_group\
            .assert_called_once_with(network_id, mock.ANY)
        pvlan_drv.create_port\
            .assert_called_once_with(mock.ANY, mock.ANY,
                                     fake_port)

    # --- Segment maintenance tests ---

    def _make_fake_segment_row(self, seg_id):
        """Create a fake revision row for a segment resource."""
        return mock.Mock(resource_uuid=seg_id,
                         resource_type=constants.TYPE_SEGMENTS)

    @mock.patch.object(segments_db, 'get_segment_by_id')
    def test__fix_create_update_segment_create(self, mock_get_seg):
        """Segment lswitch doesn't exist: calls create_provnet_port."""
        segment = {'id': 'seg-1', 'network_id': self.net['id'],
                   'network_type': 'vlan', 'physical_network': 'physnet1',
                   'segmentation_id': 100}
        mock_get_seg.return_value = segment
        self.fake_ovn_client._nb_idl.get_lswitch.return_value = None

        row = self._make_fake_segment_row('seg-1')
        self.periodic._fix_create_update_segment(self.ctx, row)

        self.fake_ovn_client.create_provnet_port.assert_called_once_with(
            self.ctx, self.net['id'], segment)

    @mock.patch.object(segments_db, 'get_segment_by_id')
    def test__fix_create_update_segment_update(self, mock_get_seg):
        """Segment lswitch exists: calls update_network_vlan_segments."""
        segment = {'id': 'seg-1', 'network_id': self.net['id'],
                   'network_type': 'vlan', 'physical_network': 'physnet1',
                   'segmentation_id': 100}
        mock_get_seg.return_value = segment
        fake_ls = mock.Mock(external_ids={
            constants.OVN_REV_NUM_EXT_ID_KEY: 5})
        self.fake_ovn_client._nb_idl.get_lswitch.return_value = fake_ls
        self.fake_ovn_client._plugin.get_network.return_value = self.net

        row = self._make_fake_segment_row('seg-1')
        self.periodic._fix_create_update_segment(self.ctx, row)

        self.fake_ovn_client.update_network_vlan_segments \
            .assert_called_once_with(self.ctx, self.net, [segment])

    @mock.patch.object(segments_db, 'get_segment_by_id')
    def test__fix_create_update_segment_not_found(self, mock_get_seg):
        """Segment gone from Neutron DB: logs warning, does nothing."""
        mock_get_seg.return_value = None

        row = self._make_fake_segment_row('seg-gone')
        self.periodic._fix_create_update_segment(self.ctx, row)

        self.fake_ovn_client.create_provnet_port.assert_not_called()
        self.fake_ovn_client.update_network_vlan_segments \
            .assert_not_called()

    @mock.patch.object(segments_db, 'get_segment_by_id')
    def test__fix_delete_segment_ls_exists(self, mock_get_seg):
        """Segment lswitch exists + segment in DB: delete_provnet_port."""
        segment = {'id': 'seg-1', 'network_id': self.net['id'],
                   'network_type': 'vlan', 'physical_network': 'physnet1',
                   'segmentation_id': 100}
        mock_get_seg.return_value = segment
        fake_ls = mock.Mock()
        self.fake_ovn_client._nb_idl.get_lswitch.return_value = fake_ls

        row = self._make_fake_segment_row('seg-1')
        self.periodic._fix_delete_segment(self.ctx, row)

        self.fake_ovn_client.delete_provnet_port.assert_called_once_with(
            self.net['id'], segment)

    @mock.patch.object(ovn_revision_numbers_db, 'delete_revision')
    def test__fix_delete_segment_ls_gone(self, mock_del_rev):
        """Segment lswitch already gone: just cleans up revision row."""
        self.fake_ovn_client._nb_idl.get_lswitch.return_value = None

        row = self._make_fake_segment_row('seg-gone')
        self.periodic._fix_delete_segment(self.ctx, row)

        mock_del_rev.assert_called_once_with(
            self.ctx, 'seg-gone', constants.TYPE_SEGMENTS)
        self.fake_ovn_client.delete_provnet_port.assert_not_called()

    @mock.patch.object(segments_db, 'get_segment_by_id')
    def test__fix_delete_segment_ls_exists_segment_gone(self, mock_get_seg):
        """Segment lswitch exists but segment gone from DB: force delete."""
        mock_get_seg.return_value = None
        fake_ls = mock.Mock()
        self.fake_ovn_client._nb_idl.get_lswitch.return_value = fake_ls

        row = self._make_fake_segment_row('seg-orphan')
        self.periodic._fix_delete_segment(self.ctx, row)

        self.fake_ovn_client._nb_idl.ls_del.assert_called_once_with(
            utils.ovn_name('seg-orphan'))
        self.fake_ovn_client.delete_provnet_port.assert_not_called()

    def _hcg(self, name, chassis_priorities):
        ha_chassis = []
        for chassis_name, priority in chassis_priorities:
            hc = mock.Mock()
            hc.chassis_name = chassis_name
            hc.priority = priority
            ha_chassis.append(hc)
        hcg = mock.Mock()
        hcg.name = name
        hcg.ha_chassis = ha_chassis
        return hcg

    def test_update_ha_chassis_group_priorities_legacy(self):
        highest = constants.HA_CHASSIS_GROUP_HIGHEST_PRIORITY
        # Unsorted legacy priorities, including a demoted chassis at 0.
        hcg = self._hcg('neutron-router-1', [
            ('ch-b', 2), ('ch-a', 5), ('ch-c', 0), ('ch-d', 3)])
        nb_idl = self.fake_ovn_client._nb_idl
        nb_idl.db_list_rows.return_value.execute.return_value = [hcg]

        self.assertRaises(
            periodics.NeverAgain,
            self.periodic.update_ha_chassis_group_priorities)

        # Current order is kept: 5, 3, 2. Priority 0 is left in place.
        nb_idl.ha_chassis_group_add_chassis.assert_has_calls([
            mock.call('neutron-router-1', 'ch-a', priority=highest),
            mock.call('neutron-router-1', 'ch-d', priority=highest - 1),
            mock.call('neutron-router-1', 'ch-b', priority=highest - 2),
        ])
        updated = {
            call.args[1] for call in
            nb_idl.ha_chassis_group_add_chassis.call_args_list}
        self.assertNotIn('ch-c', updated)

    def test_update_ha_chassis_group_priorities_skips_unchanged(self):
        highest = constants.HA_CHASSIS_GROUP_HIGHEST_PRIORITY
        hcgs = [
            self._hcg('neutron-already', [
                ('ch-a', highest), ('ch-b', highest - 1)]),
            self._hcg('neutron-custom', [('ch-a', 100), ('ch-b', 50)]),
            self._hcg('evpn-hcg-router', [('ch-a', 3), ('ch-b', 2)]),
            self._hcg('bgp-hcg-chassis', [('ch-a', 3)]),
            self._hcg('neutron-demoted', [('ch-a', 0)]),
            self._hcg('', [('ch-a', 1)]),
        ]
        nb_idl = self.fake_ovn_client._nb_idl
        nb_idl.db_list_rows.return_value.execute.return_value = hcgs

        self.assertRaises(
            periodics.NeverAgain,
            self.periodic.update_ha_chassis_group_priorities)

        nb_idl.ha_chassis_group_add_chassis.assert_not_called()
        nb_idl.transaction.assert_not_called()

    @mock.patch.object(maintenance.DBInconsistenciesPeriodics,
                       '_fix_create_update_segment')
    @mock.patch.object(ovn_revision_numbers_db, 'get_inconsistent_resources')
    def test_inconsistencies_dispatches_segments(
            self, mock_get_incon, mock_fix_seg):
        """Main loop routes TYPE_SEGMENTS to _fix_create_update_segment."""
        fake_row = mock.Mock(resource_type=constants.TYPE_SEGMENTS)
        mock_get_incon.return_value = [fake_row]
        self.periodic.check_for_inconsistencies()
        mock_fix_seg.assert_called_once_with(mock.ANY, fake_row)
