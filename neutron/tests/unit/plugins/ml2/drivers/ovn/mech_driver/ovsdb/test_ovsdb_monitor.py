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

import copy
import datetime
import os
from unittest import mock
import uuid

from neutron_lib.exceptions import agent as agent_exc
from neutron_lib.plugins import constants as n_const
from neutron_lib.plugins import directory
from oslo_utils import timeutils
from oslo_utils import uuidutils
from ovs.db import idl as ovs_idl
from ovs import poller
from ovs.stream import Stream
from ovsdbapp.backend.ovs_idl import connection
from ovsdbapp.backend.ovs_idl import idlutils

from neutron.common.ovn import constants as ovn_const
from neutron.common.ovn import hash_ring_manager
from neutron.common.ovn import utils
from neutron.common import utils as n_utils
from neutron.conf.plugins.ml2.drivers.ovn import ovn_conf
from neutron.db import ovn_hash_ring_db
from neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb import impl_idl_ovn
from neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb import ovsdb_monitor
from neutron.services.ovn_l3 import plugin  # noqa
from neutron.services.portforwarding import constants as pf_const
from neutron.tests import base
from neutron.tests.unit import fake_resources as fakes
from neutron.tests.unit.plugins.ml2.drivers.ovn.mech_driver import \
    test_mech_driver


basedir = os.path.dirname(os.path.abspath(__file__))
schema_files = {
    'OVN_Northbound': os.path.join(basedir, 'schemas', 'ovn-nb.ovsschema'),
    'OVN_Southbound': os.path.join(basedir, 'schemas', 'ovn-sb.ovsschema'),
}

OVN_NB_SCHEMA = {
    "name": "OVN_Northbound", "version": "3.0.0",
    "tables": {
        "Logical_Switch_Port": {
            "columns": {
                "name": {"type": "string"},
                "type": {"type": "string"},
                "addresses": {"type": {"key": "string",
                                       "min": 0,
                                       "max": "unlimited"}},
                "port_security": {"type": {"key": "string",
                                           "min": 0,
                                           "max": "unlimited"}},
                "up": {"type": {"key": "boolean", "min": 0, "max": 1}},
                "enabled": {"type": {"key": "boolean", "min": 0, "max": 1}},
                "external_ids": {
                    "type": {"key": "string", "value": "string",
                             "min": 0, "max": "unlimited"}},
            },
            "indexes": [["name"]],
            "isRoot": False,
        },
        "Logical_Switch": {
            "columns": {"name": {"type": "string"}},
            "indexes": [["name"]],
            "isRoot": True,
        }
    }
}


OVN_SB_SCHEMA = {
    "name": "OVN_Southbound", "version": "1.3.0",
    "tables": {
        "Chassis": {
            "columns": {
                "name": {"type": "string"},
                "hostname": {"type": "string"},
                "external_ids": {
                    "type": {"key": "string", "value": "string",
                             "min": 0, "max": "unlimited"}},
                "other_config": {
                    "type": {"key": "string", "value": "string",
                             "min": 0, "max": "unlimited"}}},
            "isRoot": True,
            "indexes": [["name"]]
        }
    }
}


ROW_CREATE = ovsdb_monitor.row_event.RowEvent.ROW_CREATE
ROW_UPDATE = ovsdb_monitor.row_event.RowEvent.ROW_UPDATE


class TestOvnDbNotifyHandler(base.BaseTestCase):

    def setUp(self):
        super().setUp()
        self.handler = ovsdb_monitor.OvnDbNotifyHandler(mock.ANY)

    def test_watch_and_unwatch_events(self):
        expected_events = set()
        networking_event = mock.Mock(priority=1)
        ovn_event = mock.Mock(priority=2)
        unknown_event = mock.Mock(priority=3)

        self.assertCountEqual(set(), set(self.handler._watched_events))

        expected_events.add(networking_event)
        self.handler.watch_event(networking_event)
        self.assertCountEqual(expected_events,
                              set(self.handler._watched_events))

        expected_events.add(ovn_event)
        self.handler.watch_events([ovn_event])
        self.assertCountEqual(expected_events,
                              set(self.handler._watched_events))

        self.handler.unwatch_events([networking_event, ovn_event])
        self.handler.unwatch_event(unknown_event)
        self.handler.unwatch_events([unknown_event])
        self.assertCountEqual(set(), set(self.handler._watched_events))

    def test_shutdown(self):
        self.handler.shutdown()


# class TestOvnBaseConnection(base.TestCase):
#
# Each test is being deleted, but for reviewers sake I wanted to explain why:
#
#     @mock.patch.object(idlutils, 'get_schema_helper')
#     def testget_schema_helper_success(self, mock_gsh):
#
# 1. OvnBaseConnection and OvnConnection no longer exist
# 2. get_schema_helper is no longer a part of the Connection class
#
#     @mock.patch.object(idlutils, 'get_schema_helper')
#     def testget_schema_helper_initial_exception(self, mock_gsh):
#
#     @mock.patch.object(idlutils, 'get_schema_helper')
#     def testget_schema_helper_all_exception(self, mock_gsh):
#
# 3. The only reason get_schema_helper had a retry loop was for Neutron's
#    use case of trying to set the Manager to listen on ptcp:127.0.0.1:6640
#    if it wasn't already set up. Since that code being removed was the whole
#    reason to re-implement get_schema_helper here,the exception retry is not
#    needed and therefor is not a part of ovsdbapp's implementation of
#    idlutils.get_schema_helper which we now use directly in from_server()
# 4. These tests now would be testing the various from_server() calls, but
#    there is almost nothing to test in those except maybe SSL being set up
#    but that was done below.

class TestOvnConnection(base.BaseTestCase):

    def setUp(self):
        ovn_conf.register_opts()
        super().setUp()

    @mock.patch.object(idlutils, 'get_schema_helper')
    @mock.patch.object(idlutils, 'wait_for_change')
    def _test_connection_start(self, mock_wfc, mock_gsh,
                               idl_class, schema):
        mock_gsh.return_value = ovs_idl.SchemaHelper(
            location=schema_files[schema])
        impl_idl_ovn.Backend.schema = schema
        helper = impl_idl_ovn.OvsdbNbOvnIdl.schema_helper
        _idl = idl_class.from_server('punix:/fake', helper, mock.Mock())
        with mock.patch.object(connection, 'TransactionQueue'):
            self.ovn_connection = connection.Connection(_idl, mock.Mock())
        with mock.patch.object(poller, 'Poller'), \
                mock.patch('threading.Thread'):
            self.ovn_connection.start()
            # A second start attempt shouldn't re-register.
            self.ovn_connection.start()

        self.ovn_connection.thread.start.assert_called_once_with()

    def test_connection_nb_start(self):
        ovn_conf.cfg.CONF.set_override('ovn_nb_private_key', 'foo-key', 'ovn')
        mock.patch.object(Stream, 'ssl_set_private_key_file').start()
        mock.patch.object(Stream, 'ssl_set_certificate_file').start()
        mock.patch.object(Stream, 'ssl_set_ca_cert_file').start()

        self._test_connection_start(idl_class=ovsdb_monitor.OvnNbIdl,
                                    schema='OVN_Northbound')

        Stream.ssl_set_private_key_file.assert_called_once_with('foo-key')
        Stream.ssl_set_certificate_file.assert_not_called()
        Stream.ssl_set_ca_cert_file.assert_not_called()

    def test_connection_sb_start(self):
        self._test_connection_start(idl_class=ovsdb_monitor.OvnSbIdl,
                                    schema='OVN_Southbound')


class TestOvnIdlDistributedLock(base.BaseTestCase):

    def setUp(self):
        ovn_conf.register_opts()
        super().setUp()
        self.node_uuid = uuidutils.generate_uuid()
        self.fake_driver = mock.Mock()
        self.fake_driver.node_uuid = self.node_uuid
        self.fake_event = 'fake-event'
        self.fake_row = fakes.FakeOvsdbRow.create_one_ovsdb_row(
            attrs={'_table': mock.Mock(name='FakeTable')})
        helper = ovs_idl.SchemaHelper(schema_json=OVN_NB_SCHEMA)
        helper.register_all()

        with mock.patch.object(ovsdb_monitor, 'OvnDbNotifyHandler'):
            self.idl = ovsdb_monitor.OvnIdlDistributedLock(
                self.fake_driver, 'punix:/tmp/fake', helper)

        self.mock_get_node = mock.patch.object(
            hash_ring_manager.HashRingManager,
            'get_node',
            return_value=(self.node_uuid, timeutils.utcnow())).start()
        self.mock_update_tables = mock.patch.object(
            self.idl, 'update_tables').start()

    def _assert_has_notify_calls(self):
        self.idl.notify_handler.notify.assert_has_calls([
            mock.call(self.fake_event, self.fake_row, None, global_=True),
            mock.call(self.fake_event, self.fake_row, None)])
        self.assertEqual(2, len(self.idl.notify_handler.mock_calls))

    @mock.patch.object(ovn_hash_ring_db, 'touch_node')
    def test_notify_updated_node(self, mock_touch_node):
        self.idl.notify(self.fake_event, self.fake_row)
        mock_touch_node.assert_not_called()
        self._assert_has_notify_calls()

    @mock.patch.object(ovn_hash_ring_db, 'touch_node')
    def test_notify_not_updated_node(self, mock_touch_node):
        updated_at = timeutils.utcnow() - datetime.timedelta(
            seconds=ovn_const.HASH_RING_CACHE_TIMEOUT + 10)
        self.mock_get_node.return_value = (self.node_uuid, updated_at)
        self.idl.notify(self.fake_event, self.fake_row)
        mock_touch_node.assert_called_once_with(mock.ANY, self.node_uuid)
        self._assert_has_notify_calls()

    @mock.patch.object(ovn_hash_ring_db, 'touch_node')
    def test_notify_skip_touch_node(self, mock_touch_node):
        self.idl.notify(self.fake_event, self.fake_row)

        # Assert that touch_node() wasn't called
        self.assertFalse(mock_touch_node.called)
        self._assert_has_notify_calls()

    @mock.patch.object(ovn_hash_ring_db, 'touch_node')
    def test_notify_last_touch_expired(self, mock_touch_node):
        # make the node old enough to require a touch
        updated_at = timeutils.utcnow() - datetime.timedelta(
            seconds=ovn_const.HASH_RING_TOUCH_INTERVAL + 1)
        self.mock_get_node.return_value = (self.node_uuid, updated_at)

        self.idl.notify(self.fake_event, self.fake_row)

        # Assert that touch_node() was invoked
        mock_touch_node.assert_called_once_with(mock.ANY, self.node_uuid)
        self._assert_has_notify_calls()

    @mock.patch.object(ovsdb_monitor.LOG, 'exception')
    @mock.patch.object(ovn_hash_ring_db, 'touch_node')
    def test_notify_touch_node_exception(self, mock_touch_node, mock_log):
        updated_at = timeutils.utcnow() - datetime.timedelta(
            seconds=ovn_const.HASH_RING_CACHE_TIMEOUT + 10)
        self.mock_get_node.return_value = (self.node_uuid, updated_at)
        mock_touch_node.side_effect = Exception('BoOooOmmMmmMm')
        self.idl.notify(self.fake_event, self.fake_row)

        # Assert that in an eventual failure on touch_node() the event
        # will continue to be processed by notify_handler.notify()
        mock_touch_node.assert_called_once_with(mock.ANY, self.node_uuid)
        # Assert we are logging the exception
        self.assertTrue(mock_log.called)
        self._assert_has_notify_calls()

    def test_notify_different_node(self):
        self.mock_get_node.return_value = ('different-node-uuid',
                                           timeutils.utcnow())
        self.idl.notify('fake-event', self.fake_row)
        # Assert that notify() wasn't called for a different node uuid
        self.idl.notify_handler.notify.assert_called_once_with(
            self.fake_event, self.fake_row, None, global_=True)


class TestPortBindingChassisUpdateEvent(base.BaseTestCase):
    def setUp(self):
        super().setUp()
        self.driver = mock.Mock()
        self.event = ovsdb_monitor.PortBindingChassisUpdateEvent(self.driver)

    def _test_event(self, event, row, old, expected_match,
                    expected_status_up=None):
        # When an event matches, ovsdbapp logs the row via idlutils.row2str,
        # which needs a real UUID; FakeOvsdbRow defaults ``uuid`` to a string.
        row.uuid = uuid.uuid4()
        if old is not None:
            old.uuid = uuid.uuid4()
        # Assert the match decision explicitly so a positive case cannot
        # silently pass through the no-match branch (and vice versa).
        self.assertEqual(expected_match, self.event.matches(event, row, old))
        if expected_match:
            self.event.run(event, row, old)
        if expected_status_up is None:
            expected_status_up = expected_match
        if expected_status_up:
            self.driver.set_port_status_up.assert_called_once()
        else:
            self.driver.set_port_status_up.assert_not_called()
        self.driver.set_port_status_up.reset_mock()

    def test_event_matches(self):
        # NOTE(twilson) This primarily tests implementation details. If a
        # scenario test is written that handles shutting down a compute
        # node uncleanly and performing a 'host-evacuate', this can be removed
        pbtable = fakes.FakeOvsdbTable.create_one_ovsdb_table(
            attrs={'name': 'Port_Binding'})
        ovsdb_row = fakes.FakeOvsdbRow.create_one_ovsdb_row
        # NOTE: OVN stores the 'up' and 'enabled' columns as lists, so the LSP
        # must be expressed as [True] for is_lsp_up()/is_lsp_enabled() to
        # report the port as up and enabled.
        self.driver.nb_ovn.lookup.return_value = ovsdb_row(
            attrs={'up': [True], 'enabled': [True]})

        # Port binding moved between chassis: matches.
        self._test_event(
            self.event.ROW_UPDATE,
            ovsdb_row(attrs={'_table': pbtable, 'chassis': 'one',
                             'type': '_fake_', 'logical_port': 'foo',
                             'options': {}}),
            ovsdb_row(attrs={'_table': pbtable, 'chassis': 'two',
                             'type': '_fake_'}),
            expected_match=True)

        # Port binding change while a live migration is requested: the event
        # matches on the chassis change itself (the requested-chassis option is
        # not inspected here), so it still emits the port status update.
        options = {
            ovn_const.LSP_OPTIONS_REQUESTED_CHASSIS_KEY: 'chassis1,chassis2'}
        self._test_event(
            self.event.ROW_UPDATE,
            ovsdb_row(attrs={'_table': pbtable, 'chassis': 'one',
                             'type': '_fake_', 'logical_port': 'foo',
                             'options': options}),
            ovsdb_row(attrs={'_table': pbtable, 'chassis': 'two',
                             'type': '_fake_'}),
            expected_match=True)

    def test_event_matches_rebind_after_rebuild(self):
        # During an instance rebuild nova unplugs and quickly replugs the VIF
        # on the same chassis. OVN reports the Port_Binding chassis going from
        # unset back to a chassis while the LSP stays up, and the LSP never
        # transitions DOWN->UP. This must still emit set_port_status_up so nova
        # receives the network-vif-plugged event.
        pbtable = fakes.FakeOvsdbTable.create_one_ovsdb_table(
            attrs={'name': 'Port_Binding'})
        ovsdb_row = fakes.FakeOvsdbRow.create_one_ovsdb_row
        self.driver.nb_ovn.lookup.return_value = ovsdb_row(
            attrs={'up': [True], 'enabled': [True]})

        # Re-bind to a chassis (previous chassis was unset).
        self._test_event(
            self.event.ROW_UPDATE,
            ovsdb_row(attrs={'_table': pbtable, 'chassis': 'one',
                             'type': '_fake_', 'logical_port': 'foo',
                             'options': {}}),
            ovsdb_row(attrs={'_table': pbtable, 'chassis': [],
                             'type': '_fake_'}),
            expected_match=True)

    def test_event_no_match_chassis_unchanged(self):
        # An unrelated Port_Binding update where the chassis column did not
        # change (not present in ``old``) must not emit a status update.
        pbtable = fakes.FakeOvsdbTable.create_one_ovsdb_table(
            attrs={'name': 'Port_Binding'})
        ovsdb_row = fakes.FakeOvsdbRow.create_one_ovsdb_row
        self.driver.nb_ovn.lookup.return_value = ovsdb_row(
            attrs={'up': [True], 'enabled': [True]})

        self._test_event(
            self.event.ROW_UPDATE,
            ovsdb_row(attrs={'_table': pbtable, 'chassis': 'one',
                             'type': '_fake_', 'logical_port': 'foo',
                             'options': {}}),
            ovsdb_row(attrs={'_table': pbtable, 'type': '_fake_'}),
            expected_match=False)

    def test_event_no_status_up_lsp_down(self):
        # If the LSP is not up (e.g. a normal first bind where the port has not
        # come up yet) we must not prematurely emit set_port_status_up; the
        # LogicalSwitchPortUpdateUpEvent will handle the DOWN->UP transition.
        pbtable = fakes.FakeOvsdbTable.create_one_ovsdb_table(
            attrs={'name': 'Port_Binding'})
        ovsdb_row = fakes.FakeOvsdbRow.create_one_ovsdb_row
        self.driver.nb_ovn.lookup.return_value = ovsdb_row(
            attrs={'up': [False], 'enabled': [True]})

        self._test_event(
            self.event.ROW_UPDATE,
            ovsdb_row(attrs={'_table': pbtable, 'chassis': 'one',
                             'type': '_fake_', 'logical_port': 'foo',
                             'options': {}}),
            ovsdb_row(attrs={'_table': pbtable, 'chassis': [],
                             'type': '_fake_'}),
            expected_match=True, expected_status_up=False)

    def test_event_no_status_up_lsp_disabled(self):
        # An administratively disabled LSP (enabled=[False]) must not emit
        # set_port_status_up even when it is re-bound to a chassis.
        pbtable = fakes.FakeOvsdbTable.create_one_ovsdb_table(
            attrs={'name': 'Port_Binding'})
        ovsdb_row = fakes.FakeOvsdbRow.create_one_ovsdb_row
        self.driver.nb_ovn.lookup.return_value = ovsdb_row(
            attrs={'up': [True], 'enabled': [False]})

        self._test_event(
            self.event.ROW_UPDATE,
            ovsdb_row(attrs={'_table': pbtable, 'chassis': 'one',
                             'type': '_fake_', 'logical_port': 'foo',
                             'options': {}}),
            ovsdb_row(attrs={'_table': pbtable, 'chassis': [],
                             'type': '_fake_'}),
            expected_match=True, expected_status_up=False)

    def test_event_no_match_same_chassis(self):
        # A no-op Port_Binding update where the chassis column is present in
        # ``old`` but unchanged (same value) must not emit a status update,
        # even with the LSP up and enabled. This guards the
        # ``row.chassis == old_chassis`` clause of no_chassis_change.
        pbtable = fakes.FakeOvsdbTable.create_one_ovsdb_table(
            attrs={'name': 'Port_Binding'})
        ovsdb_row = fakes.FakeOvsdbRow.create_one_ovsdb_row
        self.driver.nb_ovn.lookup.return_value = ovsdb_row(
            attrs={'up': [True], 'enabled': [True]})

        self._test_event(
            self.event.ROW_UPDATE,
            ovsdb_row(attrs={'_table': pbtable, 'chassis': 'one',
                             'type': '_fake_', 'logical_port': 'foo',
                             'options': {}}),
            ovsdb_row(attrs={'_table': pbtable, 'chassis': 'one',
                             'type': '_fake_'}),
            expected_match=False)

    def test_event_matches_lsp_enabled_default(self):
        # Older OVN versions express an enabled-by-default LSP as enabled=[]
        # (is_lsp_enabled() treats an empty list as enabled). A re-bind of such
        # a port while it is up must still emit set_port_status_up.
        pbtable = fakes.FakeOvsdbTable.create_one_ovsdb_table(
            attrs={'name': 'Port_Binding'})
        ovsdb_row = fakes.FakeOvsdbRow.create_one_ovsdb_row
        self.driver.nb_ovn.lookup.return_value = ovsdb_row(
            attrs={'up': [True], 'enabled': []})

        self._test_event(
            self.event.ROW_UPDATE,
            ovsdb_row(attrs={'_table': pbtable, 'chassis': 'one',
                             'type': '_fake_', 'logical_port': 'foo',
                             'options': {}}),
            ovsdb_row(attrs={'_table': pbtable, 'chassis': [],
                             'type': '_fake_'}),
            expected_match=True)

    def test_event_matches_live_migration_claim(self):
        # When the destination ovn-controller claims a port during a live
        # migration it populates Port_Binding.additional_chassis (old value is
        # []), while the chassis column itself is unchanged. The event must
        # fire so nova is told via network-vif-plugged that migration can
        # continue. run() looks up the destination chassis datapath type;
        # anything other than "system" sets the port status up immediately.
        pbtable = fakes.FakeOvsdbTable.create_one_ovsdb_table(
            attrs={'name': 'Port_Binding'})
        ovsdb_row = fakes.FakeOvsdbRow.create_one_ovsdb_row
        self.driver.nb_ovn.lookup.return_value = ovsdb_row(
            attrs={'up': [True], 'enabled': [True]})
        dst_chassis = ovsdb_row(attrs={'name': 'dst'})
        self.driver.sb_ovn.db_find.return_value.execute.return_value = [
            {'other_config': {}}]

        self._test_event(
            self.event.ROW_UPDATE,
            ovsdb_row(attrs={'_table': pbtable, 'chassis': 'src',
                             'type': '_fake_', 'logical_port': 'foo',
                             'options': {},
                             'additional_chassis': [dst_chassis]}),
            ovsdb_row(attrs={'_table': pbtable,
                             'type': '_fake_', 'additional_chassis': []}),
            expected_match=True)

    def test_event_no_match_live_migration_cleanup(self):
        # When a live migration completes the destination becomes the chassis
        # and additional_chassis is cleared back to []. That cleanup must not
        # emit a (duplicate) status update.
        pbtable = fakes.FakeOvsdbTable.create_one_ovsdb_table(
            attrs={'name': 'Port_Binding'})
        ovsdb_row = fakes.FakeOvsdbRow.create_one_ovsdb_row
        self.driver.nb_ovn.lookup.return_value = ovsdb_row(
            attrs={'up': [True], 'enabled': [True]})

        self._test_event(
            self.event.ROW_UPDATE,
            ovsdb_row(attrs={'_table': pbtable, 'chassis': 'dst',
                             'type': '_fake_', 'logical_port': 'foo',
                             'options': {}, 'additional_chassis': []}),
            ovsdb_row(attrs={'_table': pbtable, 'chassis': 'src',
                             'type': '_fake_', 'additional_chassis': ['dst']}),
            expected_match=False)

    def test_event_lsp_deleted_before_run(self):
        # The NB port may disappear after the SB event is queued.
        pbtable = fakes.FakeOvsdbTable.create_one_ovsdb_table(
            attrs={'name': 'Port_Binding'})
        ovsdb_row = fakes.FakeOvsdbRow.create_one_ovsdb_row
        self.driver.nb_ovn.lookup.side_effect = idlutils.RowNotFound(
            table='Logical_Switch_Port', col='name', match='foo')
        self._test_event(
            self.event.ROW_UPDATE,
            ovsdb_row(attrs={'_table': pbtable, 'chassis': 'one',
                             'type': '', 'logical_port': 'foo'}),
            ovsdb_row(attrs={'_table': pbtable, 'chassis': []}),
            expected_match=True, expected_status_up=False)
        self.driver.nb_ovn.lookup.assert_called_once_with(
            'Logical_Switch_Port', 'foo')


class TestWaitForChassisNbCfgEvent(base.BaseTestCase):
    """Tests for the ``WaitForChassisNbCfgEvent.key`` override.

    The event is registered once per live migration and carries
    per-instance state (``port_id``, ``expected_nb_cfg``) that is not
    part of the ``RowEvent`` conditions. The ``key`` override makes two
    instances of the same class, e.g. two concurrent live migrations to
    the same destination chassis, distinct for the event handler, which
    registers both instead of silently dropping the second one.
    """

    def setUp(self):
        super().setUp()
        self.handler = ovsdb_monitor.OvnDbNotifyHandler(mock.ANY)

    @staticmethod
    def _create_event(port_id, expected_nb_cfg, chassis_name='dst-host'):
        return ovsdb_monitor.WaitForChassisNbCfgEvent(
            mock.Mock(), chassis_name, port_id, expected_nb_cfg)

    def _watched_wait_events(self):
        return [event for event in self.handler._watched_events
                if isinstance(event, ovsdb_monitor.WaitForChassisNbCfgEvent)]

    def test_key_reflects_per_instance_state(self):
        event1 = self._create_event('port-1', 101)
        event2 = self._create_event('port-2', 102)
        self.assertNotEqual(event1.key, event2.key)
        self.assertNotEqual(event1, event2)
        self.assertNotEqual(hash(event1), hash(event2))

    def test_watch_two_events_same_chassis(self):
        # Two concurrent live migrations to the same destination chassis
        # differ only in the per-instance state (``port_id``,
        # ``expected_nb_cfg``). Both events must be registered: with the
        # default ``RowEvent`` key the second registration would be
        # silently dropped and that port would never be set UP.
        event1 = self._create_event('port-1', 101)
        event2 = self._create_event('port-2', 102)
        self.handler.watch_events([event1, event2])
        self.assertEqual(2, len(self._watched_wait_events()))

    def test_watch_equal_event_is_idempotent(self):
        # Watching an equal event, e.g. a retry of the same live
        # migration, must not register a duplicate.
        event1 = self._create_event('port-1', 101)
        event2 = self._create_event('port-1', 101)
        self.assertEqual(event1, event2)
        self.handler.watch_events([event1, event2])
        self.assertEqual(1, len(self._watched_wait_events()))

    def test_unwatch_with_equal_event_removes_only_that_event(self):
        # ``TimedOnetimeEvent`` expiry and the one-shot cleanup in the
        # ovsdbapp notification loop call ``unwatch_event`` with the
        # registered instance. A newly created equal instance must
        # remove only that event, never a sibling registered for
        # another port. Unwatching again must not remove the sibling.
        event1 = self._create_event('port-1', 101)
        event2 = self._create_event('port-2', 102)
        self.handler.watch_events([event1, event2])
        standin = self._create_event('port-1', 101)
        self.handler.unwatch_event(standin)
        watched = self._watched_wait_events()
        self.assertEqual(1, len(watched))
        self.assertEqual(event2.key, watched[0].key)
        self.handler.unwatch_event(standin)
        self.assertEqual(1, len(self._watched_wait_events()))


class TestPortBindingUpdateVirtualPortsEvent(base.BaseTestCase):
    def setUp(self):
        super().setUp()
        self.event = ovsdb_monitor.PortBindingUpdateVirtualPortsEvent(None)

        self.pbtable = fakes.FakeOvsdbTable.create_one_ovsdb_table(
            attrs={'name': 'Port_Binding'})
        self.ovsdb_row = fakes.FakeOvsdbRow.create_one_ovsdb_row

        self.row = self.ovsdb_row(
            attrs={'_table': self.pbtable,
                   'chassis': 'newchassis',
                   'external_ids': {
                       ovn_const.OVN_PORT_NAME_EXT_ID_KEY: 'fake-port'},
                   'options': {
                       'virtual-parents': 'uuid1,uuid2'}})

    def test_delete_event_matches(self):
        # Delete event (only type virtual).
        self.assertFalse(self.event.match_fn(
            self.event.ROW_DELETE,
            self.ovsdb_row(attrs={'_table': self.pbtable, 'type': '_fake_'}),
            None))
        self.assertTrue(self.event.match_fn(
            self.event.ROW_DELETE,
            self.ovsdb_row(attrs={
                '_table': self.pbtable, 'type': 'virtual',
                'external_ids': {
                    ovn_const.OVN_PORT_NAME_EXT_ID_KEY: 'fake-port'}}),
            None))

    def test_delete_event_non_neutron_port_skipped(self):
        self.assertFalse(self.event.match_fn(
            self.event.ROW_DELETE,
            self.ovsdb_row(attrs={
                '_table': self.pbtable, 'type': 'virtual',
                'external_ids': {}}),
            None))

    def test_update_event_non_neutron_port_skipped(self):
        non_neutron_row = self.ovsdb_row(
            attrs={'_table': self.pbtable,
                   'chassis': 'newchassis',
                   'external_ids': {},
                   'options': {'virtual-parents': 'uuid1,uuid2'}})
        self.assertFalse(self.event.match_fn(
            self.event.ROW_UPDATE, non_neutron_row,
            self.ovsdb_row(attrs={'_table': self.pbtable,
                                  'chassis': 'oldchassis'})))

    def test_event_no_match_no_options(self):
        # Unrelated portbind change (no options in old, so no virtual parents)
        self.assertFalse(self.event.match_fn(
            self.event.ROW_UPDATE, self.row,
            self.ovsdb_row(attrs={'_table': self.pbtable,
                                  'name': 'somename'})))

    def test_event_no_match_other_options_change(self):
        # Non-virtual parent change, no chassis has changed
        old = self.ovsdb_row(
            attrs={'_table': self.pbtable,
                   'options': {
                       'virtual-parents': 'uuid1,uuid2',
                       'other-opt': '_fake_'}})

        self.assertFalse(self.event.match_fn(self.event.ROW_UPDATE,
                                             self.row, old))

    def test_event_match_chassis_change(self):
        # Port binding change (chassis changed, and marked in old)
        self.assertTrue(self.event.match_fn(
            self.event.ROW_UPDATE, self.row,
            self.ovsdb_row(attrs={'_table': self.pbtable,
                                  'chassis': 'fakechassis'})))

    def test_event_match_virtual_parent_change(self):
        # Virtual parent change
        old = self.ovsdb_row(attrs={'_table': self.pbtable,
                                    'options': {
                                        'virtual-parents': 'uuid1,uuid3'}})
        self.assertTrue(self.event.match_fn(self.event.ROW_UPDATE,
                                            self.row, old))

    def test_run_creates_fresh_admin_context(self):
        driver = mock.MagicMock()
        event = ovsdb_monitor.PortBindingUpdateVirtualPortsEvent(driver)
        self.assertFalse(hasattr(event, 'admin_context'))

        row = self.ovsdb_row(
            attrs={'_table': self.pbtable,
                   'chassis': [],
                   'options': {},
                   'logical_port': 'port-1'})
        with mock.patch('neutron_lib.context.get_admin_context') as ctx_mock:
            ctx_mock.return_value = mock.sentinel.fresh_ctx
            event.run(event.ROW_DELETE, row, None)
            ctx_mock.assert_called_once()
            driver._ovn_client.update_virtual_port_parent_host.\
                assert_called_once_with(
                    mock.sentinel.fresh_ctx, 'port-1', chassis_id=None)

    def test_run_creates_new_context_each_call(self):
        driver = mock.MagicMock()
        event = ovsdb_monitor.PortBindingUpdateVirtualPortsEvent(driver)

        row = self.ovsdb_row(
            attrs={'_table': self.pbtable,
                   'chassis': [],
                   'options': {},
                   'logical_port': 'port-1'})
        contexts = []
        with mock.patch('neutron_lib.context.get_admin_context') as ctx_mock:
            ctx_mock.side_effect = lambda: mock.MagicMock(
                name=f'ctx-{len(contexts)}')
            for _ in range(3):
                ctx = ctx_mock()
                contexts.append(ctx)
                event.run(event.ROW_DELETE, row, None)

        self.assertEqual(3, driver._ovn_client.
                         update_virtual_port_parent_host.call_count)
        call_contexts = [
            c.args[0] for c in
            driver._ovn_client.update_virtual_port_parent_host.call_args_list]
        self.assertEqual(len(set(id(c) for c in call_contexts)),
                         len(call_contexts))


class TestLogicalSwitchPortUpdateLogicalRouterPortEvent(base.BaseTestCase):

    def test_no_shared_admin_context(self):
        driver = mock.MagicMock()
        with mock.patch.object(directory, 'get_plugin'):
            event = (
                ovsdb_monitor.
                LogicalSwitchPortUpdateLogicalRouterPortEvent(driver))
        self.assertFalse(hasattr(event, 'admin_context'))

    def test_run_creates_fresh_admin_context(self):
        driver = mock.MagicMock()
        driver._plugin.get_ports.return_value = [{'id': 'port-1'}]
        with mock.patch.object(directory, 'get_plugin') as get_plugin:
            l3_plugin = mock.MagicMock()
            get_plugin.return_value = l3_plugin
            event = (
                ovsdb_monitor.
                LogicalSwitchPortUpdateLogicalRouterPortEvent(driver))

        table = fakes.FakeOvsdbTable.create_one_ovsdb_table(
            attrs={'name': 'Logical_Switch_Port'})
        row = fakes.FakeOvsdbRow.create_one_ovsdb_row(
            attrs={'_table': table, 'name': 'port-1'})

        with mock.patch('neutron_lib.context.get_admin_context') as ctx_mock:
            ctx_mock.return_value = mock.sentinel.fresh_ctx
            event.run(event.ROW_UPDATE, row, None)
            ctx_mock.assert_called_once()
            driver._plugin.get_ports.assert_called_once_with(
                mock.sentinel.fresh_ctx, filters={'id': ['port-1']})


class TestOvnNbIdlNotifyHandler(test_mech_driver.OVNMechanismDriverTestCase):

    def setUp(self):
        super().setUp()
        helper = ovs_idl.SchemaHelper(schema_json=OVN_NB_SCHEMA)
        helper.register_all()
        self.idl = ovsdb_monitor.OvnNbIdl(self.mech_driver, "remote", helper)
        self.lp_table = self.idl.tables.get('Logical_Switch_Port')
        self.mech_driver.set_port_status_up = mock.Mock()
        self.mech_driver.set_port_status_down = mock.Mock()
        self._mock_hash_ring = mock.patch.object(
            self.idl._hash_ring, 'get_node',
            return_value=(self.idl._node_uuid, timeutils.utcnow()))
        self._mock_hash_ring.start()

    def _test_lsp_helper(self, event, new_row_json, old_row_json=None,
                         table=None):
        row_uuid = uuid.UUID(uuidutils.generate_uuid())
        if not table:
            table = self.lp_table
        lp_row = ovs_idl.Row.from_json(self.idl, table,
                                       row_uuid, new_row_json)
        if old_row_json:
            old_row = ovs_idl.Row.from_json(self.idl, table,
                                            row_uuid, old_row_json)
        else:
            old_row = None
        self.idl.notify(event, lp_row, updates=old_row)
        # Add a STOP EVENT to the queue
        self.idl.notify_handler.shutdown()
        # Execute the notifications queued
        self.idl.notify_handler.notify_loop()

    def test_lsp_create_event(self):
        row_data = {
            'name': 'foo',
            'external_ids': [
                "map", [[ovn_const.OVN_PORT_NAME_EXT_ID_KEY, 'foo']]]}

        # up and enabled
        row_data.update({'up': True, 'enabled': True})
        self._test_lsp_helper('create', row_data)
        self.mech_driver.set_port_status_up.assert_called_once_with('foo')
        self.assertFalse(self.mech_driver.set_port_status_down.called)
        self.mech_driver.set_port_status_up.reset_mock()

        # up and disabled
        row_data.update({'up': True, 'enabled': False})
        self._test_lsp_helper('create', row_data)
        self.assertFalse(self.mech_driver.set_port_status_up.called)
        self.mech_driver.set_port_status_down.assert_called_once_with('foo')
        self.mech_driver.set_port_status_down.reset_mock()

        # down and enabled
        row_data.update({'up': False, 'enabled': True})
        self._test_lsp_helper('create', row_data)
        self.assertFalse(self.mech_driver.set_port_status_up.called)
        self.mech_driver.set_port_status_down.assert_called_once_with('foo')
        self.mech_driver.set_port_status_down.reset_mock()

        # down and disabled
        row_data.update({'up': False, 'enabled': False})
        self._test_lsp_helper('create', row_data)
        self.assertFalse(self.mech_driver.set_port_status_up.called)
        self.mech_driver.set_port_status_down.assert_called_once_with('foo')
        self.mech_driver.set_port_status_down.reset_mock()

        # Not set to up
        row_data.update({'up': ['set', []], 'enabled': True})
        self._test_lsp_helper('create', row_data)
        self.assertFalse(self.mech_driver.set_port_status_up.called)
        self.mech_driver.set_port_status_down.assert_called_once_with('foo')

    def test_lsp_create_event_non_neutron_port_skipped(self):
        row_data = {'name': 'foo', 'up': True, 'enabled': True,
                    'external_ids': ["map", []]}
        self._test_lsp_helper('create', row_data)
        self.assertFalse(self.mech_driver.set_port_status_up.called)
        self.assertFalse(self.mech_driver.set_port_status_down.called)

    def test_lsp_up_update_event(self):
        new_row_json = {
            'up': True, 'enabled': True, 'name': 'foo-name',
            'external_ids': [
                "map", [[ovn_const.OVN_PORT_NAME_EXT_ID_KEY, 'foo-name']]]}
        old_row_json = {"up": False}
        self._test_lsp_helper('update', new_row_json,
                              old_row_json=old_row_json)
        self.mech_driver.set_port_status_up.assert_called_once_with("foo-name")
        self.assertFalse(self.mech_driver.set_port_status_down.called)

    def test_lsp_up_update_event_non_neutron_port_skipped(self):
        new_row_json = {'up': True, 'enabled': True, 'name': 'foo-name',
                        'external_ids': ["map", []]}
        old_row_json = {"up": False}
        self._test_lsp_helper('update', new_row_json,
                              old_row_json=old_row_json)
        self.assertFalse(self.mech_driver.set_port_status_up.called)
        self.assertFalse(self.mech_driver.set_port_status_down.called)

    def test_lsp_down_update_event(self):
        new_row_json = {
            'up': False, 'enabled': False, 'name': 'foo-name',
            'external_ids':
                ["map", [[ovn_const.OVN_PORT_NAME_EXT_ID_KEY, 'foo-name']]]}
        old_row_json = {"up": True}
        self._test_lsp_helper('update', new_row_json,
                              old_row_json=old_row_json)
        self.mech_driver.set_port_status_down.assert_called_once_with(
            "foo-name")
        self.assertFalse(self.mech_driver.set_port_status_up.called)

    def test_lsp_down_update_event_non_neutron_port_skipped(self):
        new_row_json = {'up': False, 'enabled': False, 'name': 'foo-name'}
        old_row_json = {"up": True}
        self._test_lsp_helper('update', new_row_json,
                              old_row_json=old_row_json)
        self.assertFalse(self.mech_driver.set_port_status_up.called)
        self.assertFalse(self.mech_driver.set_port_status_down.called)

    def test_lsp_up_update_event_no_old_data(self):
        new_row_json = {
            'up': True, 'enabled': True, 'name': 'foo-name',
            'external_ids': [
                "map", [[ovn_const.OVN_PORT_NAME_EXT_ID_KEY, 'foo-name']]]}
        self._test_lsp_helper('update', new_row_json,
                              old_row_json=None)
        self.assertFalse(self.mech_driver.set_port_status_up.called)
        self.assertFalse(self.mech_driver.set_port_status_down.called)

    def test_lsp_down_update_event_no_old_data(self):
        new_row_json = {
            "up": False, "name": "foo-name",
            'external_ids': [
                "map", [[ovn_const.OVN_PORT_NAME_EXT_ID_KEY, 'foo-name']]]}
        self._test_lsp_helper('update', new_row_json,
                              old_row_json=None)
        self.assertFalse(self.mech_driver.set_port_status_up.called)
        self.assertFalse(self.mech_driver.set_port_status_down.called)

    def test_lsp_other_column_update_event(self):
        new_row_json = {
            "up": False, "name": "foo-name",
            "addresses": ["10.0.0.2"],
            'external_ids': [
                "map", [[ovn_const.OVN_PORT_NAME_EXT_ID_KEY, 'foo-name']]]}
        old_row_json = {"addresses": ["10.0.0.3"]}
        self._test_lsp_helper('update', new_row_json,
                              old_row_json=old_row_json)
        self.assertFalse(self.mech_driver.set_port_status_up.called)
        self.assertFalse(self.mech_driver.set_port_status_down.called)

    def test_notify_other_table(self):
        new_row_json = {"name": "foo-name"}
        self._test_lsp_helper('create', new_row_json,
                              table=self.idl.tables.get("Logical_Switch"))
        self.assertFalse(self.mech_driver.set_port_status_up.called)
        self.assertFalse(self.mech_driver.set_port_status_down.called)

    @mock.patch.object(hash_ring_manager.HashRingManager, 'get_node')
    def test_notify_different_target_node(self, mock_get_node):
        self._mock_hash_ring.stop()
        mock_get_node.return_value = 'this-is-a-different-node'
        row = fakes.FakeOvsdbRow.create_one_ovsdb_row()
        row._table = mock.Mock(name='table-name')
        self.idl.notify_handler.notify = mock.Mock()
        self.idl.notify("create", row)
        # Assert that if the target_node returned by the ring is different
        # than this driver's node_uuid, only global notify() won't be called
        self.idl.notify_handler.notify.assert_called_once_with(
            "create", row, None, global_=True)


class TestOvnSbIdlNotifyHandler(test_mech_driver.OVNMechanismDriverTestCase):

    l3_plugin = 'ovn-router'

    def setUp(self):
        super().setUp()
        sb_helper = ovs_idl.SchemaHelper(schema_json=OVN_SB_SCHEMA)
        sb_helper.register_table('Chassis')
        self.sb_idl = ovsdb_monitor.OvnSbIdl(self.mech_driver, "remote",
                                             sb_helper)
        self.sb_idl.post_connect()
        self.chassis_table = self.sb_idl.tables.get('Chassis')
        self.mech_driver.update_segment_host_mapping = mock.Mock()
        self.l3_plugin = directory.get_plugin(n_const.L3)
        self.l3_plugin.schedule_unhosted_gateways = mock.Mock()

        self.row_json = {
            "name": "fake-name",
            "hostname": "fake-hostname",
            "other_config": ['map', [["ovn-bridge-mappings",
                                      "fake-phynet1:fake-br1"]]],
            "external_ids": ['map', []],
        }
        self._mock_hash_ring = mock.patch.object(
            self.sb_idl._hash_ring, 'get_node',
            return_value=(self.sb_idl._node_uuid, timeutils.utcnow()))
        self._mock_hash_ring.start()

    def _test_chassis_helper(self, event, new_row_json, old_row_json=None):
        row_uuid = uuid.UUID(uuidutils.generate_uuid())
        table = self.chassis_table
        row = ovs_idl.Row.from_json(self.sb_idl, table, row_uuid, new_row_json)
        if old_row_json:
            old_row = ovs_idl.Row.from_json(self.sb_idl, table,
                                            row_uuid, old_row_json)
        else:
            old_row = None
        self.sb_idl.notify(event, row, updates=old_row)
        # Add a STOP EVENT to the queue
        self.sb_idl.notify_handler.shutdown()
        # The ``notify_handler.notify_loop()`` call is done by the
        # ``notify_handler.start()`` method, that is a ``OvnDbNotifyHandler``
        # instance class, inheriting from ``ovsdbapp.event.RowEventHandler``.

    def _wait_update_segment_host_mapping(self, *args):
        def called():
            try:
                (self.mech_driver.update_segment_host_mapping.
                 assert_called_once_with(*args))
                return True
            except AssertionError:
                return False

        n_utils.wait_until_true(called, timeout=10)

    def _wait_schedule_unhosted_gateways(self, *args, **kwargs):
        def called():
            try:
                (self.l3_plugin.schedule_unhosted_gateways.
                 assert_called_once_with(*args, **kwargs))
                return True
            except AssertionError:
                return False

        n_utils.wait_until_true(called, timeout=10)

    def test_chassis_create_event(self):
        old_row_json = {'other_config': ['map', []]}
        self._test_chassis_helper('create', self.row_json,
                                  old_row_json=old_row_json)
        self._wait_update_segment_host_mapping(
            'fake-hostname', ['fake-phynet1'])
        self._wait_schedule_unhosted_gateways(event_from_chassis=None)

    def test_chassis_delete_event(self):
        old_row_json = {'other_config': ['map', []]}
        self._test_chassis_helper('delete', self.row_json,
                                  old_row_json=old_row_json)
        self._wait_update_segment_host_mapping('fake-hostname', [])
        self._wait_schedule_unhosted_gateways(event_from_chassis='fake-name')

    def test_chassis_update_event(self):
        old_row_json = copy.deepcopy(self.row_json)
        old_row_json['other_config'][1][0][1] = (
            "fake-phynet2:fake-br2")
        self._test_chassis_helper('update', self.row_json, old_row_json)
        self._wait_update_segment_host_mapping(
            'fake-hostname', ['fake-phynet1'])
        self._wait_schedule_unhosted_gateways(event_from_chassis=None)

    def test_chassis_update_event_reschedule_not_needed(self):
        self.row_json['other_config'][1].append(['foo_field', 'foo_value_new'])
        old_row_json = copy.deepcopy(self.row_json)
        old_row_json['other_config'][1][1][1] = (
            "foo_value")
        self._test_chassis_helper('update', self.row_json, old_row_json)
        self.mech_driver.update_segment_host_mapping.assert_not_called()
        self.l3_plugin.schedule_unhosted_gateways.assert_not_called()

    def test_chassis_update_event_reschedule_lost_physnet(self):
        old_row_json = copy.deepcopy(self.row_json)
        self.row_json['other_config'][1][0][1] = ''
        self._test_chassis_helper('update', self.row_json, old_row_json)
        self._wait_schedule_unhosted_gateways(event_from_chassis='fake-name')

    def test_chassis_update_event_reschedule_add_physnet(self):
        old_row_json = copy.deepcopy(self.row_json)
        self.row_json['other_config'][1][0][1] += ',foo_physnet:foo_br'
        self._test_chassis_helper('update', self.row_json, old_row_json)
        self._wait_update_segment_host_mapping(
            'fake-hostname', ['fake-phynet1', 'foo_physnet'])
        self._wait_schedule_unhosted_gateways(event_from_chassis=None)

    def test_chassis_update_event_reschedule_add_and_remove_physnet(self):
        old_row_json = copy.deepcopy(self.row_json)
        self.row_json['other_config'][1][0][1] = 'foo_physnet:foo_br'
        self._test_chassis_helper('update', self.row_json, old_row_json)
        self._wait_update_segment_host_mapping(
            'fake-hostname', ['foo_physnet'])
        self._wait_schedule_unhosted_gateways(event_from_chassis=None)

    def test_chassis_update_empty_no_external_ids(self):
        old_row_json = copy.deepcopy(self.row_json)
        old_row_json.pop('other_config')
        with mock.patch(
            'neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb.'
            'ovsdb_monitor.ChassisEvent.'
                'handle_ha_chassis_group_changes') as mock_ha:
            self._test_chassis_helper('update', self.row_json, old_row_json)
            self.mech_driver.update_segment_host_mapping.assert_not_called()
            self.l3_plugin.schedule_unhosted_gateways.assert_not_called()
            mock_ha.assert_not_called()


class TestChassisEvent(base.BaseTestCase):

    def setUp(self):
        super().setUp()
        self.driver = mock.MagicMock()
        self.nb_ovn = self.driver.nb_ovn
        self.event = ovsdb_monitor.ChassisEvent(self.driver)
        self.is_gw_ch_mock = mock.patch.object(
            utils, 'is_gateway_chassis').start()
        self.is_gw_ch_mock.return_value = True

    def test_handle_ha_chassis_group_changes_create_not_gw(self):
        self.is_gw_ch_mock.return_value = False
        # Assert chassis is ignored because it's not a gateway chassis
        self.assertIsNone(self.event.handle_ha_chassis_group_changes(
            self.event.ROW_CREATE, mock.Mock(), mock.Mock()))
        self.assertFalse(self.nb_ovn.ha_chassis_group_add_chassis.called)
        self.assertFalse(self.nb_ovn.ha_chassis_group_del_chassis.called)

    def _test_handle_ha_chassis_group_changes_create(self, event):
        # Chassis
        other_config = {
            'ovn-cms-options': 'enable-chassis-as-gw,availability-zones=az-0'}
        row = fakes.FakeOvsdbTable.create_one_ovsdb_table(
            attrs={'name': 'SpongeBob', 'other_config': other_config})
        # HA Chassis
        ch0 = fakes.FakeOvsdbTable.create_one_ovsdb_table(
            attrs={'chassis_name': 'Patrick', 'priority': 10})
        ch1 = fakes.FakeOvsdbTable.create_one_ovsdb_table(
            attrs={'chassis_name': 'Squidward', 'priority': 9})
        ch2 = fakes.FakeOvsdbTable.create_one_ovsdb_table(
            attrs={'chassis_name': 'Sandy', 'priority': 10})
        # HA Chassis Groups
        ha_ch_grp0 = fakes.FakeOvsdbTable.create_one_ovsdb_table(
            attrs={'ha_chassis': [ch0, ch1], 'name': 'neutron-ha-ch-grp0',
                   'external_ids': {
                        ovn_const.OVN_AZ_HINTS_EXT_ID_KEY: 'az-0,az-1'}})
        ha_ch_grp1 = fakes.FakeOvsdbTable.create_one_ovsdb_table(
            attrs={'ha_chassis': [ch2], 'name': 'neutron-ha-ch-grp1',
                   'external_ids': {
                        ovn_const.OVN_AZ_HINTS_EXT_ID_KEY: 'az-2'}})

        self.nb_ovn.db_list_rows.return_value.execute.return_value = [
            ha_ch_grp0, ha_ch_grp1]
        self.event.handle_ha_chassis_group_changes(event, row, mock.Mock())
        # Assert the new chassis has been added to "neutron-ha-ch-grp0"
        # HA Chassis Group with the lowest priority
        self.nb_ovn.ha_chassis_group_add_chassis.assert_called_once_with(
            'neutron-ha-ch-grp0', 'SpongeBob', priority=8)

    def test_handle_ha_chassis_group_changes_create(self):
        self._test_handle_ha_chassis_group_changes_create(
            self.event.ROW_CREATE)

    def _test_handle_ha_chassis_group_changes_delete(self, event):
        # Chassis
        other_config = {
            'ovn-cms-options': 'enable-chassis-as-gw,availability-zones=az-0'}
        row = fakes.FakeOvsdbTable.create_one_ovsdb_table(
            attrs={'name': 'SpongeBob', 'other_config': other_config})
        # HA Chassis
        ha_ch = fakes.FakeOvsdbTable.create_one_ovsdb_table(
            attrs={'chassis_name': 'SpongeBob', 'priority': 10})
        # HA Chassis Group
        ha_ch_grp = fakes.FakeOvsdbTable.create_one_ovsdb_table(
            attrs={'ha_chassis': [ha_ch], 'name': 'neutron-ha-ch-grp',
                   'external_ids': {
                        ovn_const.OVN_AZ_HINTS_EXT_ID_KEY: 'az-0'}})
        self.nb_ovn.db_list_rows.return_value.execute.return_value = [
            ha_ch_grp]

        self.event.handle_ha_chassis_group_changes(event, row, mock.Mock())
        # Assert chassis was removed from the default group
        self.nb_ovn.ha_chassis_group_del_chassis.assert_called_once_with(
            'neutron-ha-ch-grp', 'SpongeBob', if_exists=True)

    def test_handle_ha_chassis_group_changes_delete(self):
        self._test_handle_ha_chassis_group_changes_delete(
            self.event.ROW_DELETE)

    def test_handle_ha_chassis_group_changes_update_no_changes(self):
        # Assert nothing was done because the update didn't
        # change the gateway chassis status or the availability zones
        other_config = {
            'ovn-cms-options': 'enable-chassis-as-gw,availability-zones=az-0'}
        new = fakes.FakeOvsdbTable.create_one_ovsdb_table(
            attrs={'name': 'SpongeBob', 'other_config': other_config})
        old = new
        self.assertIsNone(self.event.handle_ha_chassis_group_changes(
            self.event.ROW_UPDATE, new, old))
        self.assertFalse(self.nb_ovn.ha_chassis_group_add_chassis.called)
        self.assertFalse(self.nb_ovn.ha_chassis_group_del_chassis.called)

    def test_handle_ha_chassis_group_changes_update_no_longer_gw(self):
        self.is_gw_ch_mock.side_effect = (False, True)
        # Assert that the chassis was removed from the default group
        # after it's no longer being a Gateway chassis
        self._test_handle_ha_chassis_group_changes_delete(
            self.event.ROW_UPDATE)

    def test_handle_ha_chassis_group_changes_update_new_gw(self):
        self.is_gw_ch_mock.side_effect = (True, False)
        # Assert that the chassis was added to the default group
        # after it became a Gateway chassis
        self._test_handle_ha_chassis_group_changes_create(
            self.event.ROW_UPDATE)

    def _test_handle_ha_chassis_group_changes_create_already_member(
            self, event):
        # Chassis
        other_config = {
            'ovn-cms-options': 'enable-chassis-as-gw,availability-zones=az-0'}
        row = fakes.FakeOvsdbTable.create_one_ovsdb_table(
            attrs={'name': 'SpongeBob', 'other_config': other_config})
        # HA Chassis: the Chassis being handled is already a member of the
        # HA Chassis Group, with a priority assigned by the OVN L3
        # scheduler.
        ch0 = fakes.FakeOvsdbTable.create_one_ovsdb_table(
            attrs={'chassis_name': 'SpongeBob', 'priority': 1})
        ch1 = fakes.FakeOvsdbTable.create_one_ovsdb_table(
            attrs={'chassis_name': 'Patrick', 'priority': 2})
        ha_ch_grp = fakes.FakeOvsdbTable.create_one_ovsdb_table(
            attrs={'ha_chassis': [ch0, ch1], 'name': 'neutron-ha-ch-grp',
                   'external_ids': {
                        ovn_const.OVN_AZ_HINTS_EXT_ID_KEY: 'az-0'}})
        self.nb_ovn.db_list_rows.return_value.execute.return_value = [
            ha_ch_grp]

        self.event.handle_ha_chassis_group_changes(event, row, mock.Mock())
        # The scheduler-assigned priority of the present Chassis is kept;
        # it is not re-added with a lower priority.
        self.assertFalse(self.nb_ovn.ha_chassis_group_add_chassis.called)
        self.assertFalse(self.nb_ovn.ha_chassis_group_del_chassis.called)

    def test_handle_ha_chassis_group_changes_create_already_member(self):
        self._test_handle_ha_chassis_group_changes_create_already_member(
            self.event.ROW_CREATE)

    def test_handle_ha_chassis_group_changes_update_azs_already_member(self):
        # The Chassis now belongs to an AZ matching the HA Chassis Group;
        # it is already a member of the group though, so its priority is
        # kept.
        self.is_gw_ch_mock.return_value = True
        other_config = {
            'ovn-cms-options': 'enable-chassis-as-gw,availability-zones=az-0'}
        new = fakes.FakeOvsdbTable.create_one_ovsdb_table(
            attrs={'name': 'SpongeBob', 'other_config': other_config})
        old_other_config = {
            'ovn-cms-options': 'enable-chassis-as-gw,availability-zones=az-1'}
        old = fakes.FakeOvsdbTable.create_one_ovsdb_table(
            attrs={'name': 'SpongeBob', 'other_config': old_other_config})
        ch0 = fakes.FakeOvsdbTable.create_one_ovsdb_table(
            attrs={'chassis_name': 'SpongeBob', 'priority': 1})
        ch1 = fakes.FakeOvsdbTable.create_one_ovsdb_table(
            attrs={'chassis_name': 'Patrick', 'priority': 2})
        ha_ch_grp = fakes.FakeOvsdbTable.create_one_ovsdb_table(
            attrs={'ha_chassis': [ch0, ch1], 'name': 'neutron-ha-ch-grp',
                   'external_ids': {
                        ovn_const.OVN_AZ_HINTS_EXT_ID_KEY: 'az-0'}})
        self.nb_ovn.db_list_rows.return_value.execute.return_value = [
            ha_ch_grp]

        self.event.handle_ha_chassis_group_changes(
            self.event.ROW_UPDATE, new, old)
        self.assertFalse(self.nb_ovn.ha_chassis_group_add_chassis.called)
        self.assertFalse(self.nb_ovn.ha_chassis_group_del_chassis.called)

    def _create_chassis_row(self, azs=None):
        cms_options = 'enable-chassis-as-gw'
        if azs:
            cms_options += ',availability-zones=' + ':'.join(azs)
        return fakes.FakeOvsdbTable.create_one_ovsdb_table(
            attrs={'name': 'SpongeBob',
                   'other_config': {'ovn-cms-options': cms_options}})

    def _create_router_and_network_hcgs(self):
        # Router HA Chassis Group without AZ hints.
        hcg_router = fakes.FakeOvsdbTable.create_one_ovsdb_table(
            attrs={'ha_chassis': [], 'name': 'neutron-router',
                   'external_ids': {
                       ovn_const.OVN_AZ_HINTS_EXT_ID_KEY: '',
                       ovn_const.OVN_ROUTER_ID_EXT_ID_KEY: 'router'}})
        # Router HA Chassis Group with AZ hints.
        hcg_router_az = fakes.FakeOvsdbTable.create_one_ovsdb_table(
            attrs={'ha_chassis': [], 'name': 'neutron-router-az',
                   'external_ids': {
                       ovn_const.OVN_AZ_HINTS_EXT_ID_KEY: 'az-1',
                       ovn_const.OVN_ROUTER_ID_EXT_ID_KEY: 'router-az'}})
        # Network HA Chassis Group without AZ hints.
        hcg_net = fakes.FakeOvsdbTable.create_one_ovsdb_table(
            attrs={'ha_chassis': [], 'name': 'neutron-net',
                   'external_ids': {
                       ovn_const.OVN_AZ_HINTS_EXT_ID_KEY: '',
                       ovn_const.OVN_NETWORK_ID_EXT_ID_KEY: 'net'}})
        self.nb_ovn.db_list_rows.return_value.execute.return_value = [
            hcg_router, hcg_router_az, hcg_net]

    def test_handle_ha_chassis_group_changes_create_router_no_azs(self):
        # A new gateway chassis with AZs is added to the router HA Chassis
        # Group without AZ hints, but not to the network one.
        self._create_router_and_network_hcgs()
        row = self._create_chassis_row(azs=['az-0'])
        self.event.handle_ha_chassis_group_changes(
            self.event.ROW_CREATE, row, mock.Mock())
        self.nb_ovn.ha_chassis_group_add_chassis.assert_called_once_with(
            'neutron-router', 'SpongeBob',
            priority=ovn_const.HA_CHASSIS_GROUP_HIGHEST_PRIORITY - 1)

    def test_handle_ha_chassis_group_changes_delete_router_no_azs(self):
        self._create_router_and_network_hcgs()
        row = self._create_chassis_row(azs=['az-0'])
        self.event.handle_ha_chassis_group_changes(
            self.event.ROW_DELETE, row, mock.Mock())
        self.nb_ovn.ha_chassis_group_del_chassis.assert_called_once_with(
            'neutron-router', 'SpongeBob', if_exists=True)

    def test_handle_ha_chassis_group_changes_update_add_azs(self):
        # A gateway chassis now belongs to an AZ: it is removed from the
        # network HA Chassis Group without AZ hints but kept in the router
        # HA Chassis Group without AZ hints.
        self._create_router_and_network_hcgs()
        old = self._create_chassis_row()
        new = self._create_chassis_row(azs=['az-0'])
        self.event.handle_ha_chassis_group_changes(
            self.event.ROW_UPDATE, new, old)
        self.nb_ovn.ha_chassis_group_add_chassis.assert_not_called()
        self.nb_ovn.ha_chassis_group_del_chassis.assert_called_once_with(
            'neutron-net', 'SpongeBob', if_exists=True)

    def test_handle_ha_chassis_group_changes_update_remove_azs(self):
        # A gateway chassis no longer belongs to any AZ: it is added to the
        # network HA Chassis Group without AZ hints and removed from the
        # router HA Chassis Group with AZ hints. The router HA Chassis
        # Group without AZ hints is not modified.
        self._create_router_and_network_hcgs()
        old = self._create_chassis_row(azs=['az-1'])
        new = self._create_chassis_row()
        self.event.handle_ha_chassis_group_changes(
            self.event.ROW_UPDATE, new, old)
        self.nb_ovn.ha_chassis_group_add_chassis.assert_called_once_with(
            'neutron-net', 'SpongeBob',
            priority=ovn_const.HA_CHASSIS_GROUP_HIGHEST_PRIORITY - 1)
        self.nb_ovn.ha_chassis_group_del_chassis.assert_called_once_with(
            'neutron-router-az', 'SpongeBob', if_exists=True)

    def _create_router_hcg_with_priorities(self, priorities, az_hints=''):
        ha_chassis = [
            fakes.FakeOvsdbTable.create_one_ovsdb_table(
                attrs={'chassis_name': 'ch%s' % idx, 'priority': priority})
            for idx, priority in enumerate(priorities)]
        hcg_router = fakes.FakeOvsdbTable.create_one_ovsdb_table(
            attrs={'ha_chassis': ha_chassis, 'name': 'neutron-router',
                   'external_ids': {
                       ovn_const.OVN_AZ_HINTS_EXT_ID_KEY: az_hints,
                       ovn_const.OVN_ROUTER_ID_EXT_ID_KEY: 'router'}})
        self.nb_ovn.db_list_rows.return_value.execute.return_value = [
            hcg_router]
        return hcg_router

    def test_handle_ha_chassis_group_changes_router_full(self):
        # A router HA Chassis Group created by the OVN L3 scheduler for a
        # VLAN/flat gateway is created with the priorities
        # 1..MAX_GW_CHASSIS. It is already full, so it is not modified.
        self._create_router_hcg_with_priorities(
            list(range(ovn_const.MAX_GW_CHASSIS, 0, -1)))
        row = self._create_chassis_row(azs=['az-0'])
        self.event.handle_ha_chassis_group_changes(
            self.event.ROW_CREATE, row, mock.Mock())
        self.nb_ovn.ha_chassis_group_add_chassis.assert_not_called()
        self.nb_ovn.ha_chassis_group_del_chassis.assert_not_called()

    def test_handle_ha_chassis_group_changes_router_full_az_update(self):
        # Same as above but through the AZ update path, where the group was
        # emptied of AZ chassis and is filled again.
        self._create_router_hcg_with_priorities(
            list(range(ovn_const.MAX_GW_CHASSIS, 0, -1)), az_hints='az-0')
        old = self._create_chassis_row(azs=['az-1'])
        new = self._create_chassis_row(azs=['az-0'])
        self.event.handle_ha_chassis_group_changes(
            self.event.ROW_UPDATE, new, old)
        self.nb_ovn.ha_chassis_group_add_chassis.assert_not_called()

    def test_handle_ha_chassis_group_changes_no_priority_left(self):
        # The HA Chassis Group has less members than MAX_CHASSIS_IN_HA_GROUP
        # but its lowest priority is HA_CHASSIS_GROUP_LOWEST_PRIORITY. The
        # next priority would be -1, not accepted by the schema.
        hcg_router = self._create_router_hcg_with_priorities([2, 1, 0])
        self.assertEqual(ovn_const.HA_CHASSIS_GROUP_LOWEST_PRIORITY,
                         min(hc.priority for hc in hcg_router.ha_chassis))
        row = self._create_chassis_row(azs=['az-0'])
        self.event.handle_ha_chassis_group_changes(
            self.event.ROW_CREATE, row, mock.Mock())
        self.nb_ovn.ha_chassis_group_add_chassis.assert_not_called()

    def test_handle_ha_chassis_group_changes_router_not_full(self):
        # A router HA Chassis Group with room left accepts the Chassis with
        # the next lower priority.
        self._create_router_hcg_with_priorities([5, 4, 3])
        row = self._create_chassis_row(azs=['az-0'])
        self.event.handle_ha_chassis_group_changes(
            self.event.ROW_CREATE, row, mock.Mock())
        self.nb_ovn.ha_chassis_group_add_chassis.assert_called_once_with(
            'neutron-router', 'SpongeBob', priority=2)


class TestChassisAgentDownEvent(base.BaseTestCase):

    def setUp(self):
        super().setUp()
        self.driver = mock.MagicMock()
        self.event = ovsdb_monitor.ChassisAgentDownEvent(self.driver)
        self.row = fakes.FakeOvsdbRow.create_one_ovsdb_row()

    def test_run(self):
        self.event.run(self.event.ROW_DELETE, self.row, None)
        self.driver._plugin.update_agent.assert_called_once_with(
            mock.ANY, utils.get_controller_agent_id(self.row.name),
            {'agent': {'heartbeat_timestamp': datetime.datetime.min}})

    def test_run_agent_deleted(self):
        # Deleting an OVN controller agent deletes its Chassis_Private
        # register too; the agent is not present when the event is handled.
        self.driver._plugin.update_agent.side_effect = (
            agent_exc.AgentNotFound(
                id=utils.get_controller_agent_id(self.row.name)))
        self.event.run(self.event.ROW_DELETE, self.row, None)
        self.driver._plugin.update_agent.assert_called_once()


class TestChassisOVNAgentWriteEvent(base.BaseTestCase):

    def setUp(self):
        super().setUp()
        self.driver = mock.MagicMock()
        self.event = ovsdb_monitor.ChassisOVNAgentWriteEvent(self.driver)
        self.ovsdb_row = fakes.FakeOvsdbRow.create_one_ovsdb_row

    def test_match_fn_no_agent_id(self):
        # Should not match if no agent ID
        row = self.ovsdb_row(attrs={'external_ids': {}})
        self.assertFalse(self.event.match_fn(self.event.ROW_CREATE, row))

    def test_match_fn_create_event(self):
        # Should match CREATE events with valid agent ID and chassis
        row = self.ovsdb_row(
            attrs={'external_ids': {
                ovn_const.OVN_AGENT_NEUTRON_ID_KEY: 'neutron-123'},
                   'chassis': ['chassis-1']})
        self.assertTrue(self.event.match_fn(self.event.ROW_CREATE, row))

    def test_match_fn_create_no_chassis(self):
        # Should not match CREATE events for orphaned Chassis_Private rows
        row = self.ovsdb_row(
            attrs={'external_ids': {
                ovn_const.OVN_AGENT_NEUTRON_ID_KEY: 'neutron-123'},
                   'chassis': []})
        self.assertFalse(self.event.match_fn(self.event.ROW_CREATE, row))

    def test_match_fn_update_no_chassis(self):
        # Should not match UPDATE events if no chassis
        row = self.ovsdb_row(
            attrs={'external_ids': {
                ovn_const.OVN_AGENT_NEUTRON_ID_KEY: 'neutron-123'},
                   'chassis': None})
        old = self.ovsdb_row(attrs={'external_ids': {}})
        self.assertFalse(self.event.match_fn(self.event.ROW_UPDATE, row, old))

    def test_match_fn_update_no_old_external_ids(self):
        # Should not match UPDATE events if old row has no external_ids
        row = self.ovsdb_row(
            attrs={'external_ids': {
                ovn_const.OVN_AGENT_NEUTRON_ID_KEY: 'neutron-123'},
                   'chassis': 'chassis-1'})
        old = self.ovsdb_row(attrs={})
        self.assertFalse(self.event.match_fn(self.event.ROW_UPDATE, row, old))

    def test_match_fn_update_sb_cfg_changed(self):
        # Should match UPDATE events when sb_cfg changes
        row = self.ovsdb_row(
            attrs={'external_ids': {
                ovn_const.OVN_AGENT_NEUTRON_ID_KEY: 'neutron-123',
                ovn_const.OVN_AGENT_NEUTRON_SB_CFG_KEY: '456'},
                   'chassis': 'chassis-1'})
        old = self.ovsdb_row(
            attrs={'external_ids': {
                ovn_const.OVN_AGENT_NEUTRON_ID_KEY: 'neutron-123',
                ovn_const.OVN_AGENT_NEUTRON_SB_CFG_KEY: '123'}})
        self.assertTrue(self.event.match_fn(self.event.ROW_UPDATE, row, old))

    def test_match_fn_update_sb_cfg_unchanged(self):
        # Should not match UPDATE events when sb_cfg is unchanged
        row = self.ovsdb_row(
            attrs={'external_ids': {
                ovn_const.OVN_AGENT_NEUTRON_ID_KEY: 'neutron-123',
                ovn_const.OVN_AGENT_NEUTRON_SB_CFG_KEY: '123'},
                   'chassis': 'chassis-1'})
        old = self.ovsdb_row(
            attrs={'external_ids': {
                ovn_const.OVN_AGENT_NEUTRON_ID_KEY: 'neutron-123',
                ovn_const.OVN_AGENT_NEUTRON_SB_CFG_KEY: '123'}})
        self.assertFalse(self.event.match_fn(self.event.ROW_UPDATE, row, old))

    def test_run_ovn_neutron_agent(self):
        chassis = self.ovsdb_row(
            attrs={'hostname': 'test-host', 'other_config': {}})
        row = self.ovsdb_row(
            attrs={'external_ids': {
                       ovn_const.OVN_AGENT_NEUTRON_ID_KEY: 'neutron-123'},
                   'chassis': [chassis]})
        self.event.run(self.event.ROW_CREATE, row, None)
        self.driver._plugin.create_or_update_agent.assert_called_once()
        state = self.driver._plugin.create_or_update_agent.call_args[0][1]
        self.assertEqual(ovn_const.OVN_NEUTRON_AGENT, state['agent_type'])


class TestChassisAgentEvents(base.BaseTestCase):
    """ovn-controller agent events, for any OVN Chassis name.

    The OVN Chassis name (the OVS "system-id") is not required to be a UUID,
    e.g. it can be the hostname, but the agent ID must be.
    """

    CHASSIS_NAMES = (uuidutils.generate_uuid(), 'compute-0',
                     'compute-0.example.org')

    def setUp(self):
        super().setUp()
        self.driver = mock.MagicMock()

    @staticmethod
    def _make_chassis_private(name):
        chassis = fakes.FakeOvsdbRow.create_one_ovsdb_row(
            attrs={'name': name, 'hostname': name, 'external_ids': {},
                   'other_config': {}})
        return fakes.FakeOvsdbRow.create_one_ovsdb_row(
            attrs={'name': name, 'chassis': [chassis], 'external_ids': {}})

    def test_agent_write_event_match_fn(self):
        event = ovsdb_monitor.ChassisAgentWriteEvent(self.driver)
        chassis_row = self._make_chassis_private('compute-0')
        orphan_row = fakes.FakeOvsdbRow.create_one_ovsdb_row(
            attrs={'name': 'compute-0', 'chassis': [], 'external_ids': {}})

        self.assertTrue(event.match_fn(event.ROW_CREATE, chassis_row))
        self.assertFalse(event.match_fn(event.ROW_CREATE, orphan_row))

        old_nb_cfg = fakes.FakeOvsdbRow.create_one_ovsdb_row(
            attrs={'nb_cfg': 0})
        self.assertTrue(
            event.match_fn(event.ROW_UPDATE, chassis_row, old_nb_cfg))
        self.assertFalse(
            event.match_fn(event.ROW_UPDATE, orphan_row, old_nb_cfg))

        old_empty_chassis = fakes.FakeOvsdbRow.create_one_ovsdb_row(
            attrs={'chassis': []})
        self.assertTrue(
            event.match_fn(event.ROW_UPDATE, chassis_row, old_empty_chassis))
        self.assertFalse(
            event.match_fn(event.ROW_UPDATE, orphan_row, old_empty_chassis))

    def test_agent_write_event(self):
        event = ovsdb_monitor.ChassisAgentWriteEvent(self.driver)
        for name in self.CHASSIS_NAMES:
            with self.subTest(name=name):
                self.driver.reset_mock()
                event.run(event.ROW_CREATE, self._make_chassis_private(name),
                          None)
                state = (self.driver._plugin.create_or_update_agent.
                         call_args[0][1])
                self.assertTrue(uuidutils.is_uuid_like(state['id']))
                self.assertEqual(utils.get_controller_agent_id(name),
                                 state['id'])
                self.assertEqual(name,
                                 state['configurations']['chassis_name'])

    def test_agent_down_event(self):
        event = ovsdb_monitor.ChassisAgentDownEvent(self.driver)
        for name in self.CHASSIS_NAMES:
            with self.subTest(name=name):
                self.driver.reset_mock()
                event.run(event.ROW_DELETE, self._make_chassis_private(name),
                          None)
                agent_id = self.driver._plugin.update_agent.call_args[0][1]
                self.assertEqual(utils.get_controller_agent_id(name),
                                 agent_id)


class TestFIPAddDeleteEvent(base.BaseTestCase):

    def setUp(self):
        super().setUp()
        self.driver = mock.Mock()
        self.event = ovsdb_monitor.FIPAddDeleteEvent(self.driver)
        self.ovsdb_row = fakes.FakeOvsdbRow.create_one_ovsdb_row

    def test_match_fn_neutron_fip(self):
        row = self.ovsdb_row(
            attrs={'external_ids': {
                ovn_const.OVN_FIP_EXT_ID_KEY: 'fip-uuid-123'},
                   'external_ip': '1.2.3.4'})
        self.assertTrue(self.event.match_fn(self.event.ROW_CREATE, row))

    def test_match_fn_non_neutron_nat_skipped(self):
        row = self.ovsdb_row(
            attrs={'external_ids': {},
                   'external_ip': '1.2.3.4'})
        self.assertFalse(self.event.match_fn(self.event.ROW_CREATE, row))

    def test_match_fn_delete_neutron_fip(self):
        row = self.ovsdb_row(
            attrs={'external_ids': {
                ovn_const.OVN_FIP_EXT_ID_KEY: 'fip-uuid-123'},
                   'external_ip': '1.2.3.4'})
        self.assertTrue(self.event.match_fn(self.event.ROW_DELETE, row))

    def test_match_fn_delete_non_neutron_nat_skipped(self):
        row = self.ovsdb_row(
            attrs={'external_ids': {},
                   'external_ip': '1.2.3.4'})
        self.assertFalse(self.event.match_fn(self.event.ROW_DELETE, row))

    def test_run_create_deletes_mac_binding(self):
        row = self.ovsdb_row(
            attrs={'external_ids': {
                ovn_const.OVN_FIP_EXT_ID_KEY: 'fip-uuid-123'},
                   'external_ip': '1.2.3.4'})
        self.event.run(self.event.ROW_CREATE, row, None)
        self.driver.delete_mac_binding_entries.assert_called_once_with(
            '1.2.3.4')

    def _fip_row(self, external_mac):
        return self.ovsdb_row(
            attrs={'external_ids': {
                ovn_const.OVN_FIP_EXT_ID_KEY: 'fip-uuid-123'},
                   'external_ip': '198.51.100.17',
                   'external_mac': external_mac})

    def test_match_fn_update_setting_external_mac(self):
        row = self._fip_row(['fa:16:3e:fc:39:29'])
        old = mock.Mock(spec=['external_mac'])
        old.external_mac = []
        self.assertTrue(
            self.event.match_fn(self.event.ROW_UPDATE, row, old))

    def test_match_fn_update_clearing_external_mac(self):
        row = self._fip_row([])
        old = mock.Mock(spec=['external_mac'])
        old.external_mac = ['fa:16:3e:fc:39:29']
        self.assertTrue(
            self.event.match_fn(self.event.ROW_UPDATE, row, old))

    def test_match_fn_update_same_external_mac(self):
        mac = ['fa:16:3e:fc:39:29']
        row = self._fip_row(mac)
        old = mock.Mock(spec=['external_mac'])
        old.external_mac = list(mac)
        self.assertFalse(
            self.event.match_fn(self.event.ROW_UPDATE, row, old))

    def test_match_fn_update_ignores_other_columns(self):
        row = self.ovsdb_row(
            attrs={'external_ids': {
                ovn_const.OVN_FIP_EXT_ID_KEY: 'fip-uuid-123'},
                   'external_ip': '1.2.3.4',
                   'external_mac': ['fa:16:3e:fc:39:29']})
        old = mock.Mock(spec=[])
        self.assertFalse(
            self.event.match_fn(self.event.ROW_UPDATE, row, old))

    def test_run_update_deletes_mac_binding(self):
        row = self._fip_row(['fa:16:3e:fc:39:29'])
        old = mock.Mock(spec=['external_mac'])
        old.external_mac = []
        self.event.run(self.event.ROW_UPDATE, row, old)
        self.driver.delete_mac_binding_entries.assert_called_once_with(
            '198.51.100.17')


class TestPortForwardingLBAddDeleteEvent(base.BaseTestCase):

    def setUp(self):
        super().setUp()
        self.driver = mock.Mock()
        self.event = ovsdb_monitor.PortForwardingLBAddDeleteEvent(
            self.driver)
        self.ovsdb_row = fakes.FakeOvsdbRow.create_one_ovsdb_row

    def _lb_row(self, vips, device_owner=pf_const.PORT_FORWARDING_PLUGIN):
        external_ids = {}
        if device_owner:
            external_ids[ovn_const.OVN_DEVICE_OWNER_EXT_ID_KEY] = (
                device_owner)
        return self.ovsdb_row(attrs={'external_ids': external_ids,
                                     'vips': vips})

    def test_match_fn_port_forwarding_lb(self):
        row = self._lb_row({'192.0.2.10:22': '10.0.0.5:22'})
        for event in (self.event.ROW_CREATE, self.event.ROW_DELETE):
            self.assertTrue(self.event.match_fn(event, row))

    def test_match_fn_other_lb_skipped(self):
        row = self._lb_row({'192.0.2.10:80': '10.0.0.5:80'},
                           device_owner='octavia')
        self.assertFalse(self.event.match_fn(self.event.ROW_CREATE, row))

    def test_match_fn_no_device_owner_skipped(self):
        row = self._lb_row({'192.0.2.10:80': '10.0.0.5:80'},
                           device_owner=None)
        self.assertFalse(self.event.match_fn(self.event.ROW_CREATE, row))

    def test_run_deletes_mac_binding_once_per_address(self):
        row = self._lb_row({'192.0.2.10:22': '10.0.0.5:22',
                            '192.0.2.10:443': '10.0.0.5:443'})
        self.event.run(self.event.ROW_CREATE, row, None)
        self.driver.delete_mac_binding_entries.assert_called_once_with(
            '192.0.2.10')

    def test_run_delete_deletes_mac_binding(self):
        row = self._lb_row({'192.0.2.10:22': '10.0.0.5:22'})
        self.event.run(self.event.ROW_DELETE, row, None)
        self.driver.delete_mac_binding_entries.assert_called_once_with(
            '192.0.2.10')

    def test_run_ipv6_vip(self):
        row = self._lb_row({'[2001:db8::10]:22': '[fd00::5]:22'})
        self.event.run(self.event.ROW_CREATE, row, None)
        self.driver.delete_mac_binding_entries.assert_called_once_with(
            '2001:db8::10')

    def test_run_no_vips(self):
        row = self._lb_row({})
        self.event.run(self.event.ROW_CREATE, row, None)
        self.driver.delete_mac_binding_entries.assert_not_called()


class TestLogicalRouterGatewayPortDeleteEvent(base.BaseTestCase):

    def setUp(self):
        super().setUp()
        self.driver = mock.Mock()
        self.event = ovsdb_monitor.LogicalRouterGatewayPortDeleteEvent(
            self.driver)
        self.ovsdb_row = fakes.FakeOvsdbRow.create_one_ovsdb_row

    def _lrp_row(self, is_ext_gw='True', mac='fa:16:3e:af:c1:2a'):
        external_ids = {}
        if is_ext_gw is not None:
            external_ids[ovn_const.OVN_ROUTER_IS_EXT_GW] = is_ext_gw
        return self.ovsdb_row(attrs={'external_ids': external_ids,
                                     'mac': mac,
                                     'networks': ['192.0.2.10/24']})

    def test_match_fn_gateway_port(self):
        self.assertTrue(self.event.match_fn(self.event.ROW_DELETE,
                                            self._lrp_row()))

    def test_match_fn_not_gateway_port(self):
        self.assertFalse(self.event.match_fn(self.event.ROW_DELETE,
                                             self._lrp_row('False')))

    def test_match_fn_no_ext_gw_key(self):
        self.assertFalse(self.event.match_fn(self.event.ROW_DELETE,
                                             self._lrp_row(None)))

    def test_match_fn_no_mac(self):
        self.assertFalse(self.event.match_fn(self.event.ROW_DELETE,
                                             self._lrp_row(mac='')))

    def test_run_deletes_mac_binding_by_mac(self):
        self.event.run(self.event.ROW_DELETE, self._lrp_row(), None)
        (self.driver._ovn_client.delete_mac_binding_entries_by_mac.
         assert_called_once_with('fa:16:3e:af:c1:2a'))


class TestFIPAddExternalMacEvent(base.BaseTestCase):

    def setUp(self):
        super().setUp()
        self.driver = mock.Mock()
        self.event = ovsdb_monitor.FIPAddExternalMacEvent(self.driver)
        self.ovsdb_row = fakes.FakeOvsdbRow.create_one_ovsdb_row

    def _make_row(self, external_mac=None, logical_port=None,
                  fip_ext_mac='fa:16:3e:aa:bb:cc'):
        external_ids = {ovn_const.OVN_FIP_EXT_ID_KEY: 'fip-uuid-123'}
        if fip_ext_mac is not None:
            external_ids[ovn_const.OVN_FIP_EXT_MAC_KEY] = fip_ext_mac
        attrs = {
            'external_ids': external_ids,
            'external_ip': '1.2.3.4',
            'external_mac': [external_mac] if external_mac else [],
            'logical_port': [logical_port] if logical_port else [],
        }
        return self.ovsdb_row(attrs=attrs)

    @mock.patch.object(ovn_conf, 'is_ovn_distributed_floating_ip',
                       return_value=True)
    def test_match_fn_dvr_no_external_mac(self, *args):
        row = self._make_row(logical_port='port-1')
        self.assertTrue(
            self.event.match_fn(self.event.ROW_CREATE, row))

    @mock.patch.object(ovn_conf, 'is_ovn_distributed_floating_ip',
                       return_value=False)
    def test_match_fn_no_dvr(self, *args):
        row = self._make_row(logical_port='port-1')
        self.assertFalse(
            self.event.match_fn(self.event.ROW_CREATE, row))

    @mock.patch.object(ovn_conf, 'is_ovn_distributed_floating_ip',
                       return_value=True)
    def test_match_fn_no_fip_ext_mac_key(self, *args):
        row = self._make_row(logical_port='port-1', fip_ext_mac=None)
        self.assertFalse(
            self.event.match_fn(self.event.ROW_CREATE, row))

    @mock.patch.object(ovn_conf, 'is_ovn_distributed_floating_ip',
                       return_value=True)
    def test_match_fn_no_logical_port(self, *args):
        row = self._make_row()
        self.assertFalse(
            self.event.match_fn(self.event.ROW_CREATE, row))

    def test_run_lsp_up_no_external_mac(self):
        row = self._make_row(logical_port='port-1')
        lsp = mock.Mock()
        lsp.up = [True]
        self.driver.nb_ovn.lookup.return_value = lsp
        self.event.run(self.event.ROW_CREATE, row, None)
        self.driver.nb_ovn.db_set.assert_called_once_with(
            'NAT', row.uuid, ('external_mac', 'fa:16:3e:aa:bb:cc'))

    def test_run_lsp_up_external_mac_mismatch(self):
        row = self._make_row(external_mac='fa:16:3e:00:00:00',
                             logical_port='port-1')
        lsp = mock.Mock()
        lsp.up = [True]
        self.driver.nb_ovn.lookup.return_value = lsp
        self.event.run(self.event.ROW_CREATE, row, None)
        self.driver.nb_ovn.db_set.assert_called_once_with(
            'NAT', row.uuid, ('external_mac', 'fa:16:3e:aa:bb:cc'))

    def test_run_lsp_up_external_mac_matches(self):
        row = self._make_row(external_mac='fa:16:3e:aa:bb:cc',
                             logical_port='port-1')
        lsp = mock.Mock()
        lsp.up = [True]
        self.driver.nb_ovn.lookup.return_value = lsp
        self.event.run(self.event.ROW_CREATE, row, None)
        self.driver.nb_ovn.db_set.assert_not_called()

    def test_run_lsp_down(self):
        row = self._make_row(logical_port='port-1')
        lsp = mock.Mock()
        lsp.up = [False]
        self.driver.nb_ovn.lookup.return_value = lsp
        self.event.run(self.event.ROW_CREATE, row, None)
        self.driver.nb_ovn.db_set.assert_not_called()


class TestPortBindingChassisEvent(base.BaseTestCase):
    # Unit tests for PortBindingChassisEvent match_fn and run().

    def setUp(self):
        super().setUp()
        self.driver = mock.Mock()
        self.event = ovsdb_monitor.PortBindingChassisEvent(self.driver)
        self.l3_plugin = mock.Mock()
        self.event.l3_plugin = self.l3_plugin

    def _make_pb_row(self, attrs=None):
        """Return a fake chassisredirect Port_Binding row."""
        logical_port = utils.ovn_cr_lrouter_port_name('uuid')
        defaults = {
            'type': ovn_const.OVN_CHASSIS_REDIRECT,
            'external_ids': {
                ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY: 'neutron-router-id'},
            'logical_port': logical_port,
            'chassis': [],
        }
        if attrs:
            defaults.update(attrs)
        return fakes.FakeOvsdbRow.create_one_ovsdb_row(attrs=defaults)

    def _make_old(self, changed_columns):
        """Return a fake 'old' row with only the given columns in _data."""

        old = mock.Mock()
        old._data = changed_columns
        old.chassis = changed_columns.get('chassis', [])
        return old

    @mock.patch('neutron.common.ovn.utils.is_ovn_l3', return_value=True)
    def test_match_fn_chassis_change_matches(self, _):
        row = self._make_pb_row()
        old = self._make_old({'chassis': []})
        self.assertTrue(self.event.match_fn(self.event.ROW_UPDATE, row, old))

    def test_match_fn_no_router_key_skipped(self):
        row = self._make_pb_row(
            attrs={'external_ids': {}})
        old = self._make_old({'chassis': []})
        self.assertFalse(self.event.match_fn(self.event.ROW_UPDATE, row, old))

    def test_match_fn_wrong_type_skipped(self):
        row = self._make_pb_row(attrs={'type': 'patch'})
        old = self._make_old({'chassis': []})
        self.assertFalse(self.event.match_fn(self.event.ROW_UPDATE, row, old))

    @mock.patch('neutron.common.ovn.utils.is_ovn_l3', return_value=True)
    def test_match_fn_no_chassis_change_skipped(self, _):
        row = self._make_pb_row()
        # chassis is NOT in old._data — binding changed for some other reason
        old = self._make_old({'external_ids': {'key': 'value'}})
        self.assertFalse(self.event.match_fn(self.event.ROW_UPDATE, row, old))

    @mock.patch('neutron.common.ovn.utils.is_ovn_l3', return_value=True)
    def test_match_fn_external_ids_only_skipped(self, _):
        """External-ids-only updates are skipped (chassis not in old._data)."""
        row = self._make_pb_row()
        old = self._make_old({'external_ids': {'changed': 'value'}})
        self.assertFalse(self.event.match_fn(self.event.ROW_UPDATE, row, old))

    @mock.patch('neutron.common.ovn.utils.is_ovn_l3', return_value=False)
    def test_match_fn_non_ovn_l3_skipped(self, _):
        row = self._make_pb_row()
        old = self._make_old({'chassis': []})
        self.assertFalse(self.event.match_fn(self.event.ROW_UPDATE, row, old))

    @mock.patch('neutron.conf.plugins.ml2.drivers.ovn.ovn_conf.'
                'is_reset_crashed_chassis_priority_enabled',
                return_value=True)
    def test_run_calls_demote_crashed_chassis_on_failover(self, _):
        active_chassis = mock.Mock()
        active_chassis.name = 'active-chassis-uuid'
        active_chassis.hostname = 'active-host'

        crashed_chassis = mock.Mock()
        crashed_chassis.name = 'crashed-chassis-uuid'

        row = self._make_pb_row(attrs={
            'chassis': [active_chassis],
            'datapath': mock.Mock(
                external_ids={'name': 'neutron-router-id'}),
        })
        # old._data['chassis'] is non-empty → genuine failover; its .name is
        # the crashed chassis that just lost the binding.
        old = self._make_old({'chassis': [crashed_chassis]})

        self.event.run(self.event.ROW_UPDATE, row, old)

        (self.l3_plugin.demote_crashed_chassis_on_failover.
         assert_called_once_with(row, 'crashed-chassis-uuid'))
        (self.l3_plugin.update_router_gateway_port_bindings.
         assert_called_once_with('router-id', 'active-host'))

    def test_run_does_not_demote_when_config_disabled(self):
        active_chassis = mock.Mock()
        active_chassis.name = 'active-chassis-uuid'
        active_chassis.hostname = 'active-host'

        crashed_chassis = mock.Mock()
        crashed_chassis.name = 'crashed-chassis-uuid'

        row = self._make_pb_row(attrs={
            'chassis': [active_chassis],
            'datapath': mock.Mock(
                external_ids={'name': 'neutron-router-id'}),
        })
        old = self._make_old({'chassis': [crashed_chassis]})

        self.event.run(self.event.ROW_UPDATE, row, old)

        (self.l3_plugin.demote_crashed_chassis_on_failover.
         assert_not_called())
        (self.l3_plugin.update_router_gateway_port_bindings.
         assert_called_once_with('router-id', 'active-host'))

    def test_run_initial_bind_no_prev_chassis(self):
        # Initial bind or deleted "Chassis" register (old.chassis is empty)
        # must not trigger any demotion.
        active_chassis = mock.Mock()
        active_chassis.name = 'active-chassis-uuid'
        active_chassis.hostname = 'active-host'

        row = self._make_pb_row(attrs={
            'chassis': [active_chassis],
            'datapath': mock.Mock(
                external_ids={'name': 'neutron-router-id'}),
        })
        # old._data['chassis'] is empty → initial bind, skip demotion
        old = self._make_old({'chassis': []})

        self.event.run(self.event.ROW_UPDATE, row, old)

        (self.l3_plugin.demote_crashed_chassis_on_failover.
         assert_not_called())
        (self.l3_plugin.update_router_gateway_port_bindings.
         assert_called_once_with('router-id', 'active-host'))

    def test_run_unbound_port_marks_gateway_down(self):
        # When chassis is empty (port unbound), only the affected gateway is
        # marked DOWN; demotion and binding updates are not called.
        row = self._make_pb_row(attrs={'chassis': []})
        old = self._make_old({'chassis': [mock.Mock()]})

        self.event.run(self.event.ROW_UPDATE, row, old)

        (self.l3_plugin.set_router_gateway_port_down.
         assert_called_once_with('uuid'))
        (self.l3_plugin.demote_crashed_chassis_on_failover.
         assert_not_called())
        (self.l3_plugin.update_router_gateway_port_bindings.
         assert_not_called())

    @mock.patch('neutron.common.ovn.utils.is_ovn_l3', return_value=True)
    def test_run_deleted_chassis_marks_gateway_down(self, _):
        # The old reference cannot resolve after the Chassis row is deleted.
        row = self._make_pb_row(attrs={'chassis': []})
        old = self._make_old({'chassis': []})

        self.assertTrue(self.event.match_fn(self.event.ROW_UPDATE, row, old))
        self.event.run(self.event.ROW_UPDATE, row, old)

        (self.l3_plugin.set_router_gateway_port_down.
         assert_called_once_with('uuid'))
        (self.l3_plugin.update_router_gateway_port_bindings.
         assert_not_called())

    @mock.patch('neutron.conf.plugins.ml2.drivers.ovn.ovn_conf.'
                'is_reset_crashed_chassis_priority_enabled',
                return_value=True)
    def test_run_remove_exception_does_not_block_binding_update(self, _):
        # A failure in demote_crashed_chassis must not prevent binding update.
        active_chassis = mock.Mock()
        active_chassis.name = 'active-chassis-uuid'
        active_chassis.hostname = 'active-host'

        row = self._make_pb_row(attrs={
            'chassis': [active_chassis],
            'datapath': mock.Mock(
                external_ids={'name': 'neutron-router-id'}),
        })
        # non-empty old._data['chassis'] triggers demotion call
        old = self._make_old({'chassis': [mock.Mock()]})

        self.l3_plugin.demote_crashed_chassis_on_failover.side_effect = (
            Exception("NB transaction failed"))

        self.event.run(self.event.ROW_UPDATE, row, old)

        (self.l3_plugin.update_router_gateway_port_bindings.
         assert_called_once_with('router-id', 'active-host'))
