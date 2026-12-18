# Copyright 2022 Red Hat, Inc.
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

import threading

import ddt
from neutron_lib.api.definitions import external_net
from neutron_lib.api.definitions import portbindings
from neutron_lib.api.definitions import provider_net
from oslo_log import log as logging
from oslo_utils import uuidutils
from ovsdbapp.backend.ovs_idl import event
from ovsdbapp.backend.ovs_idl import idlutils
import testtools

from neutron.common.ovn import constants as ovn_const
from neutron.common.ovn import utils
from neutron.common import utils as n_utils
from neutron.tests.functional import base


LOG = logging.getLogger(__name__)


class WaitForPortGroupDropEvent(event.WaitEvent):
    event_name = 'WaitForPortGroupDropEvent'

    def __init__(self):
        table = 'Port_Group'
        events = (self.ROW_CREATE, self.ROW_UPDATE)
        conditions = (('name', '=', ovn_const.OVN_DROP_PORT_GROUP_NAME),)
        super().__init__(events, table, conditions, timeout=5)


class WaitForChassisCreate(event.WaitEvent):
    event_name = 'WaitForChassisCreate'

    def __init__(self, hostname):
        table = 'Chassis'
        events = (self.ROW_CREATE, )
        conditions = (('hostname', '=', hostname),)
        super().__init__(events, table, conditions, timeout=5)


class TestCreateNeutronPgDrop(base.TestOVNFunctionalBase):
    def _create_and_check_pg_drop(self, wait_event=True):
        pg_event = WaitForPortGroupDropEvent()
        self.mech_driver.nb_ovn.idl.notify_handler.watch_event(pg_event)
        utils.create_neutron_pg_drop()
        if wait_event:
            self.assertTrue(pg_event.wait())
        pg = self.nb_api.pg_get(ovn_const.OVN_DROP_PORT_GROUP_NAME).execute()
        self.assertIsNotNone(pg)
        return pg

    def test_already_existing(self):
        # Make sure pre-fork initialize created the table
        existing_pg = self.nb_api.pg_get(
            ovn_const.OVN_DROP_PORT_GROUP_NAME).execute()
        self.assertIsNotNone(existing_pg)

        # make an attempt to create it again
        pg = self._create_and_check_pg_drop(wait_event=False)
        self.assertEqual(existing_pg.uuid, pg.uuid)

    def test_non_existing(self):
        # Delete the neutron_pg_drop created by pre-fork initialize
        self.nb_api.pg_del(ovn_const.OVN_DROP_PORT_GROUP_NAME).execute()
        pg = self.nb_api.pg_get(ovn_const.OVN_DROP_PORT_GROUP_NAME).execute()
        self.assertIsNone(pg)

        pg = self._create_and_check_pg_drop()

        directions = ['to-lport', 'from-lport']
        matches = ['outport == @neutron_pg_drop && ip',
                   'inport == @neutron_pg_drop && ip']

        # Make sure ACLs are correct
        self.assertEqual(2, len(pg.acls))
        acl1, acl2 = pg.acls

        self.assertEqual('drop', acl1.action)
        self.assertIn(acl1.direction, directions)
        directions.remove(acl1.direction)
        self.assertIn(acl1.match, matches)
        matches.remove(acl1.match)

        self.assertEqual(directions[0], acl2.direction)
        self.assertEqual('drop', acl2.action)
        self.assertEqual(matches[0], acl2.match)


@ddt.ddt
class TestSyncHaChassisGroup(base.TestOVNFunctionalBase):

    def _create_external_port(self, network_id, host=None):
        port_data = {
            'port': {'network_id': network_id,
                     'project_id': self._project_id,
                     portbindings.VNIC_TYPE: portbindings.VNIC_DIRECT}}
        if host:
            port_data['port'][portbindings.HOST_ID] = host
        port_req = self.new_create_request('ports', port_data, self.fmt,
                                           as_admin=True)
        port_res = port_req.get_response(self.api)
        return self.deserialize(self.fmt, port_res)['port']

    def _get_ha_chassis_priorities(self, hcg_name):
        hcg = self.nb_api.ha_chassis_group_get(hcg_name).execute(
            check_error=True)
        return {hc.chassis_name: hc.priority for hc in hcg.ha_chassis}

    def _add_fake_chassis_and_wait(self, hostnames,
                                   enable_chassis_as_gw=None,
                                   enable_chassis_as_extport=None,
                                   other_config=None):
        ch_list = []
        for idx, hostname in enumerate(hostnames):
            # NOTE(ralonsoh): wait until the "Chassis" are created and the
            # event received, to avoid the "HA_Chassis_Group" mangling done in
            # ``ovsdb_monitor.ChassisEvent`` during the next operations.
            ch_event = WaitForChassisCreate(hostname)
            self.sb_api.idl.notify_handler.watch_event(ch_event)
            kwargs = {'azs': []}
            if enable_chassis_as_gw and enable_chassis_as_gw[idx]:
                kwargs['enable_chassis_as_gw'] = True
            if enable_chassis_as_extport and enable_chassis_as_extport[idx]:
                kwargs['enable_chassis_as_extport'] = True
            if other_config and other_config[idx]:
                kwargs['other_config'] = other_config[idx]
            ch_list.append(
                self.add_fake_chassis(hostname, **kwargs))
            ch_event.wait()

        return ch_list

    def test_sync_ha_chassis_group_network(self):
        net = self._make_network(self.fmt, 'n1', True)['network']
        port_id = 'fake-port-id'
        hcg_name = utils.ovn_name(net['id'])
        ch_list = self._add_fake_chassis_and_wait(
            ('host1', 'host2', 'host3'),
            enable_chassis_as_gw=[True, True, False])

        with self.nb_api.transaction(check_error=True) as txn:
            utils.sync_ha_chassis_group_network(
                self.context, self.nb_api, self.sb_api,
                port_id, net['id'], txn)

        ha_chassis = self.nb_api.db_find('HA_Chassis').execute(
            check_error=True)
        ha_chassis_names = [hc['chassis_name'] for hc in ha_chassis]
        self.assertEqual(2, len(ha_chassis))
        self.assertEqual(sorted([ch_list[0], ch_list[1]]),
                         sorted(ha_chassis_names))

        hcg = self.nb_api.ha_chassis_group_get(hcg_name).execute(
            check_error=True)
        self.assertEqual(hcg_name, hcg.name)
        ha_chassis_exp = sorted([str(hc['_uuid']) for hc in ha_chassis])
        ha_chassis_ret = sorted([str(hc.uuid) for hc in hcg.ha_chassis])
        self.assertEqual(ha_chassis_exp, ha_chassis_ret)

        # Delete one GW chassis and resync the HA chassis group associated to
        # the same network. The method will now not create again the existing
        # HA Chassis Group register but will update the "ha_chassis" list.
        self.del_fake_chassis(ch_list[1])
        with self.nb_api.transaction(check_error=True) as txn:
            utils.sync_ha_chassis_group_network(
                self.context, self.nb_api, self.sb_api, port_id,
                net['id'], txn)

        ha_chassis = self.nb_api.db_find('HA_Chassis').execute(
            check_error=True)
        ha_chassis_names = [hc['chassis_name'] for hc in ha_chassis]
        self.assertEqual(1, len(ha_chassis))
        self.assertEqual([ch_list[0]], ha_chassis_names)

        hcg = self.nb_api.ha_chassis_group_get(hcg_name).execute(
            check_error=True)
        self.assertEqual(hcg_name, hcg.name)
        ha_chassis_exp = str(ha_chassis[0]['_uuid'])
        ha_chassis_ret = str(hcg.ha_chassis[0].uuid)
        self.assertEqual(ha_chassis_exp, ha_chassis_ret)

    def test_sync_ha_chassis_group_network_extport(self):
        # Create a network and an external port
        net = self._make_network(self.fmt, 'n1', True)['network']
        port_data = {
            'port': {'network_id': net['id'],
                     'project_id': self._project_id,
                     portbindings.VNIC_TYPE: portbindings.VNIC_DIRECT}}
        port_req = self.new_create_request('ports', port_data, self.fmt)
        port_res = port_req.get_response(self.api)
        port = self.deserialize(self.fmt, port_res)['port']

        # Add 3 chassis, two eligible for hosting the external port
        ch_list = self._add_fake_chassis_and_wait(
            ('host1', 'host2', 'host3'),
            enable_chassis_as_extport=[True, True, False])

        # Invoke the sync method
        with self.nb_api.transaction(check_error=True) as txn:
            hcg, _ = utils.sync_ha_chassis_group_network(
                self.context, self.nb_api, self.sb_api, port['id'],
                net['id'], txn)
            # It is needed to assign the HCG to the LSP. When the port is
            # deleted, the external port HCG associated will be deleted too.
            txn.add(
                self.nb_api.set_lswitch_port(port['id'], ha_chassis_group=hcg))

        # Assert only the eligible chassis are present in HA Chassis
        ha_chassis = self.nb_api.db_find('HA_Chassis').execute(
            check_error=True)
        ha_chassis_names = [hc['chassis_name'] for hc in ha_chassis]
        self.assertEqual(2, len(ha_chassis))
        self.assertEqual(sorted([ch_list[0], ch_list[1]]),
                         sorted(ha_chassis_names))

        # Assert the HA Chassis Group has the correct name and the
        # eligible chassis are included in it
        hcg_name = utils.ovn_extport_chassis_group_name(port['id'])
        hcg = self.nb_api.ha_chassis_group_get(hcg_name).execute(
            check_error=True)
        self.assertEqual(hcg_name, hcg.name)
        ha_chassis_exp = sorted([str(hc['_uuid']) for hc in ha_chassis])
        ha_chassis_ret = sorted([str(hc.uuid) for hc in hcg.ha_chassis])
        self.assertEqual(ha_chassis_exp, ha_chassis_ret)

        # Delete one eligible Chassis and resync the HA chassis group
        # associated to the external port. The method should not re-create
        # the existing HA Chassis Group but only update the "ha_chassis" list
        self.del_fake_chassis(ch_list[1])
        with self.nb_api.transaction(check_error=True) as txn:
            utils.sync_ha_chassis_group_network(
                self.context, self.nb_api, self.sb_api, port['id'],
                net['id'], txn)

        # Assert the chassis deletion reflects in the HA Chassis and
        # HA Chassis Group
        ha_chassis = self.nb_api.db_find('HA_Chassis').execute(
            check_error=True)
        ha_chassis_names = [hc['chassis_name'] for hc in ha_chassis]
        self.assertEqual(1, len(ha_chassis))
        self.assertEqual([ch_list[0]], ha_chassis_names)

        hcg = self.nb_api.ha_chassis_group_get(hcg_name).execute(
            check_error=True)
        self.assertEqual(hcg_name, hcg.name)
        ha_chassis_exp = str(ha_chassis[0]['_uuid'])
        ha_chassis_ret = str(hcg.ha_chassis[0].uuid)
        self.assertEqual(ha_chassis_exp, ha_chassis_ret)

        # Delete the external port, assert that the HA Chassis and HA Chassis
        # Group were also deleted
        self.plugin.delete_port(self.context, port['id'])
        ha_chassis = self.nb_api.db_find('HA_Chassis').execute(
            check_error=True)
        self.assertEqual(0, len(ha_chassis))
        self.assertRaises(
            idlutils.RowNotFound,
            self.nb_api.ha_chassis_group_get(hcg_name).execute,
            check_error=True)

    @ddt.data(1, 2)
    def test_sync_ha_chassis_group_network_extport_keep_ovn_chassis(
            self, num_chassis):
        net = self._make_network(self.fmt, 'n1', True)['network']
        ch_list = self._add_fake_chassis_and_wait(
            ['host%d' % idx for idx in range(num_chassis)],
            enable_chassis_as_extport=[True] * num_chassis)
        port = self._create_external_port(net['id'])
        hcg_name = utils.ovn_extport_chassis_group_name(port['id'])
        ch_prio = self._get_ha_chassis_priorities(hcg_name)
        self.assertEqual(sorted(ch_list), sorted(ch_prio))

        # Bind the external port to the highest priority chassis, as
        # ovn-controller does when it claims it, and re-sync the HCG (as
        # done when OVN reports the port as up).
        n_utils.wait_until_true(
            lambda: self.sb_api.db_find_rows(
                'Port_Binding', ('logical_port', '=', port['id'])).execute(
                    check_error=True),
            timeout=10)
        bound_chassis = max(ch_prio, key=ch_prio.get)
        self.sb_api.lsp_bind(port['id'], bound_chassis,
                             may_exist=True).execute(check_error=True)
        with self.nb_api.transaction(check_error=True) as txn:
            utils.sync_ha_chassis_group_network(
                self.context, self.nb_api, self.sb_api, port['id'],
                net['id'], txn)

        # The chassis bound to the external port is not removed from the HCG.
        self.assertEqual(ch_prio, self._get_ha_chassis_priorities(hcg_name))

    def test_sync_ha_chassis_group_network_extport_ignore_port_host(self):
        net = self._make_network(self.fmt, 'n1', True)['network']
        ch_list = self._add_fake_chassis_and_wait(
            ('host1', 'host2', 'host3'),
            enable_chassis_as_extport=[True, True, False])

        # The port is bound to "host1", that is an external port chassis.
        port = self._create_external_port(net['id'], host='host1')
        hcg_name = utils.ovn_extport_chassis_group_name(port['id'])
        self.assertEqual([ch_list[1]],
                         list(self._get_ha_chassis_priorities(hcg_name)))

        # The port is bound to "host3", that is not an external port chassis.
        port_data = {'port': {portbindings.HOST_ID: 'host3'}}
        port_req = self.new_update_request('ports', port_data, port['id'],
                                           self.fmt, as_admin=True)
        port_req.get_response(self.api)
        self.assertEqual(sorted(ch_list[:2]),
                         sorted(self._get_ha_chassis_priorities(hcg_name)))

    def _test_sync_unify_ha_chassis_group_network(self, create_hcg=False):
        def print_error(hcg):
            LOG.error('HA_Chassis in HCG %s', hcg.name)
            for hc in hcg.ha_chassis:
                LOG.error('  - Chassis name: %s, priority: %s',
                          hc.chassis_name, hc.priority)

        physnet = 'physnet1'
        net_ext_args = {provider_net.NETWORK_TYPE: 'vlan',
                        provider_net.PHYSICAL_NETWORK: physnet,
                        external_net.EXTERNAL: True}
        net_ext = self._make_network(self.fmt, 'test-ext-net', True,
                                     as_admin=True,
                                     arg_list=tuple(net_ext_args.keys()),
                                     **net_ext_args)['network']
        other_config = {'ovn-bridge-mappings': physnet + ':br-ex'}
        ch_list = self._add_fake_chassis_and_wait(
            ('host1', 'host2', 'host3'),
            enable_chassis_as_gw=[True, True, True],
            other_config=[other_config, other_config, None])

        # Create a pre-existing HCG.
        group_name = utils.ovn_name(net_ext['id'])
        if create_hcg:
            chassis_list = [self.sb_api.lookup('Chassis', ch_list[1])]
            hcg_info = utils.HAChassisGroupInfo(
                group_name=group_name, chassis_list=chassis_list,
                az_hints=[], ignore_chassis=set(), external_ids={})
            with self.nb_api.transaction(check_error=True) as txn:
                utils._sync_ha_chassis_group(self.nb_api, hcg_info, txn)
            hcg = self.nb_api.lookup('HA_Chassis_Group', group_name)
            try:
                self.assertEqual(1, len(hcg.ha_chassis))
                self.assertEqual(ovn_const.HA_CHASSIS_GROUP_HIGHEST_PRIORITY,
                                 hcg.ha_chassis[0].priority)
            except AssertionError as exc:
                print_error(hcg)
                raise exc

        # Invoke the sync method
        chassis_prio = {ch_list[0]: 10, ch_list[1]: 20, ch_list[2]: 30}
        with self.nb_api.transaction(check_error=True) as txn:
            utils.sync_ha_chassis_group_network_unified(
                self.context, self.nb_api, self.sb_api, net_ext['id'],
                'router-id', chassis_prio, txn)

        hcg = self.nb_api.lookup('HA_Chassis_Group', group_name)
        try:
            self.assertEqual(3, len(hcg.ha_chassis))
            for hc in hcg.ha_chassis:
                self.assertEqual(chassis_prio[hc.chassis_name], hc.priority)
        except AssertionError as exc:
            print_error(hcg)
            raise exc

    def test_sync_unify_ha_chassis_group_network_no_hcg(self):
        self._test_sync_unify_ha_chassis_group_network()

    def test_sync_unify_ha_chassis_group_network_existing_hcg(self):
        self._test_sync_unify_ha_chassis_group_network(create_hcg=True)


@utils.ovn_context()
def method_with_idl_and_default_txn(ls_name, idl, txn=None):
    txn.add(idl.ls_add(ls_name))


@utils.ovn_context()
def method_with_txn_and_default_idl(ls_name, txn, idl=None):
    # NOTE(ralonsoh): the test with the default "idl" cannot be executed. A
    # default value should be provided in a non-testing implementation.
    txn.add(idl.ls_add(ls_name))


@utils.ovn_context()
def method_with_idl_and_txn(ls_name, idl, txn):
    txn.add(idl.ls_add(ls_name))


@utils.ovn_context(txn_var_name='custom_txn', idl_var_name='custom_idl')
def method_with_custom_idl_and_custom_txn(ls_name, custom_idl, custom_txn):
    custom_txn.add(custom_idl.ls_add(ls_name))


@utils.ovn_context()
def update_ls(ls_name, idl, txn):
    txn.add(idl.db_set('Logical_Switch', ls_name,
                       ('external_ids', {'random_key': 'random_value'})
                       )
            )


@ddt.ddt()
class TestOvnContext(base.TestOVNFunctionalBase):

    scenarios = (
        {'name': 'idl_and_default_txn',
         'method': method_with_idl_and_default_txn,
         '_args': ['ls_name', 'idl'], '_kwargs': ['txn']},
        {'name': 'idl_and_default_txn__positional_txn',
         'method': method_with_idl_and_default_txn,
         '_args': ['ls_name', 'idl', 'txn'], '_kwargs': []},
        {'name': 'idl_and_default_txn__default_txn',
         'method': method_with_idl_and_default_txn,
         '_args': ['ls_name', 'idl'], '_kwargs': []},

        {'name': 'txn_and_default_idl',
         'method': method_with_txn_and_default_idl,
         '_args': ['ls_name', 'txn'], '_kwargs': ['idl']},
        {'name': 'txn_and_default_idl__positional_idl',
         'method': method_with_txn_and_default_idl,
         '_args': ['ls_name', 'txn', 'idl'], '_kwargs': []},

        {'name': 'txn_and_idl',
         'method': method_with_idl_and_txn,
         '_args': ['ls_name', 'idl', 'txn'], '_kwargs': []},

        {'name': 'custom_idl_and_custom_txn',
         'method': method_with_custom_idl_and_custom_txn,
         '_args': ['ls_name', 'custom_idl', 'custom_txn'], '_kwargs': []},
    )

    scenarios2 = (
        {'name': method_with_idl_and_default_txn.__name__,
         'method': method_with_idl_and_default_txn},
        {'name': method_with_txn_and_default_idl.__name__,
         'method': method_with_txn_and_default_idl},
        {'name': method_with_idl_and_txn.__name__,
         'method': method_with_idl_and_txn},
        {'name': method_with_custom_idl_and_custom_txn.__name__,
         'method': method_with_custom_idl_and_custom_txn},
    )

    @ddt.unpack
    @ddt.named_data(*scenarios)
    def test_with_transaction(self, method, _args, _kwargs):
        ls_name = uuidutils.generate_uuid()
        custom_idl = idl = self.nb_api
        with self.nb_api.transaction(check_error=True) as txn:
            custom_txn = txn
            _locals = locals()
            args = [_locals[_arg] for _arg in _args]
            kwargs = {_kwarg: _locals[_kwarg] for _kwarg in _kwargs}
            # Create a LS and update it.
            method(*args, **kwargs)
            update_ls(ls_name, self.nb_api, txn)

        ls = self.nb_api.lookup('Logical_Switch', ls_name)
        self.assertEqual('random_value', ls.external_ids['random_key'])

    @ddt.unpack
    @ddt.named_data(*scenarios)
    def test_without_transaction(self, method, _args, _kwargs):
        ls_name = uuidutils.generate_uuid()
        custom_idl = idl = self.nb_api
        custom_txn = txn = None
        _locals = locals()
        args = [_locals[_arg] for _arg in _args]
        kwargs = {_kwarg: _locals[_kwarg] for _kwarg in _kwargs}
        # Create a LS and update it.
        method(*args, **kwargs)
        update_ls(ls_name, self.nb_api, txn)

        ls = self.nb_api.lookup('Logical_Switch', ls_name)
        self.assertEqual('random_value', ls.external_ids['random_key'])

    @ddt.unpack
    @ddt.named_data(*scenarios2)
    def test_needed_parameters(self, method):
        self.assertRaises(RuntimeError, method, uuidutils.generate_uuid(),
                          None, None)


class TestGetDatapathType(base.TestOVNFunctionalBase):

    def test_get_datapath_type_by_hostname(self):
        hostname = 'host-%s' % uuidutils.generate_uuid()[:8]
        other_config = {'datapath-type': 'netdev'}
        self.add_fake_chassis(hostname, azs=[], other_config=other_config)
        dp_type = utils.get_datapath_type(self.sb_api, hostname=hostname)
        self.assertEqual('netdev', dp_type)

    def test_get_datapath_type_by_hostname_no_match(self):
        dp_type = utils.get_datapath_type(self.sb_api, hostname='nohost')
        self.assertEqual('', dp_type)

    def test_get_datapath_type_by_hostname_no_datapath_type(self):
        hostname = 'host-%s' % uuidutils.generate_uuid()[:8]
        self.add_fake_chassis(hostname, azs=[])
        dp_type = utils.get_datapath_type(self.sb_api, hostname=hostname)
        self.assertEqual('', dp_type)

    def test_get_datapath_type_by_uuid(self):
        hostname = 'host-%s' % uuidutils.generate_uuid()[:8]
        other_config = {'datapath-type': 'netdev'}
        name = self.add_fake_chassis(hostname, azs=[],
                                     other_config=other_config)
        chassis = self.sb_api.lookup('Chassis', name)
        dp_type = utils.get_datapath_type(self.sb_api, _uuid=chassis.uuid)
        self.assertEqual('netdev', dp_type)

    def test_get_datapath_type_by_uuid_no_match(self):
        dp_type = utils.get_datapath_type(
            self.sb_api, _uuid=uuidutils.generate_uuid())
        self.assertEqual('', dp_type)

    def test_get_datapath_type_by_uuid_no_datapath_type(self):
        hostname = 'host-%s' % uuidutils.generate_uuid()[:8]
        name = self.add_fake_chassis(hostname, azs=[])
        chassis = self.sb_api.lookup('Chassis', name)
        dp_type = utils.get_datapath_type(self.sb_api, _uuid=chassis.uuid)
        self.assertEqual('', dp_type)


class TestGetLogicalRouterPortHAChassis(base.TestOVNFunctionalBase):
    def _create_network_and_port(self):
        kwargs = {external_net.EXTERNAL: True, 'as_admin': True}
        net = self._make_network(self.fmt, 'n1', True, **kwargs)['network']
        port_data = {'port': {'network_id': net['id'],
                              'project_id': self._project_id}}
        port_req = self.new_create_request('ports', port_data, self.fmt)
        port_res = port_req.get_response(self.api)
        return self.deserialize(self.fmt, port_res)['port']

    def _create_gw_chassis(self, num_chassis):
        chassis = []
        for _ in range(num_chassis):
            chassis.append(self.add_fake_chassis(
                uuidutils.generate_uuid(), azs=[],
                enable_chassis_as_gw=True))
        return chassis

    def _create_router(self, network_id):
        gw_info = {'network_id': network_id}
        router = {'router': {'name': uuidutils.generate_uuid(),
                             'admin_state_up': True,
                             'project_id': self._project_id,
                             'external_gateway_info': gw_info}}
        return self.l3_plugin.create_router(self.context, router)

    def _set_lrp_hcg(self, gw_port_id, hcg):
        lrp_name = utils.ovn_lrouter_port_name(gw_port_id)
        self.nb_api.db_set(
            'Logical_Router_Port', lrp_name,
            ('ha_chassis_group', hcg.uuid)).execute()
        return self.nb_api.lookup('Logical_Router_Port', lrp_name)

    def _get_router_hcg(self, router_id):
        hcg_name = utils.ovn_name(router_id)
        return self.nb_api.lookup('HA_Chassis_Group', hcg_name)

    def _check_chassis(self, ha_chassis, expected_chassis, priorities=None):
        length = len(priorities) if priorities else len(expected_chassis)
        self.assertEqual(length, len(ha_chassis))
        ch_priorities = set([])
        for hc in ha_chassis:
            self.assertIn(hc[0], expected_chassis)
            ch_priorities.add(hc[1])
        self.assertEqual(length, len(ch_priorities))
        if priorities:
            for ch_priority in ch_priorities:
                self.assertIn(ch_priority, priorities)

    def test_get_ha_chassis(self):
        port = self._create_network_and_port()
        ch_list = self._create_gw_chassis(5)
        router = self._create_router(port['network_id'])
        hcg = self._get_router_hcg(router['id'])
        lrp = self._set_lrp_hcg(router['gw_port_id'], hcg)

        ha_chassis = utils.get_logical_router_port_ha_chassis(self.nb_api, lrp)
        self._check_chassis(ha_chassis, ch_list)

    def test_get_ha_chassis_priorities(self):
        port = self._create_network_and_port()
        ch_list = self._create_gw_chassis(5)
        router = self._create_router(port['network_id'])
        hcg = self._get_router_hcg(router['id'])
        lrp = self._set_lrp_hcg(router['gw_port_id'], hcg)

        prio = [ovn_const.HA_CHASSIS_GROUP_HIGHEST_PRIORITY,
                ovn_const.HA_CHASSIS_GROUP_HIGHEST_PRIORITY - 1]
        ha_chassis = utils.get_logical_router_port_ha_chassis(
            self.nb_api, lrp, priorities=prio)
        self._check_chassis(ha_chassis, ch_list, priorities=prio)


class ChassisPrivateNbCfgEvent(utils.TimedOnetimeEvent):
    """Fires when a Chassis_Private row gets its nb_cfg updated."""

    def __init__(self, chassis_name, expected_nb_cfg, timeout=None):
        super().__init__(
            events=(self.ROW_UPDATE,),
            table='Chassis_Private',
            conditions=(('name', '=', chassis_name),),
            timeout=timeout,
        )
        self.expected_nb_cfg = expected_nb_cfg
        self.triggered = threading.Event()

    def match_fn(self, event, row, old):
        if not hasattr(old, 'nb_cfg'):
            return False
        return row.nb_cfg >= self.expected_nb_cfg

    def run(self, event, row, old):
        super().run(event, row, old)
        self.triggered.set()


class TestTimedOnetimeEvent(base.TestOVNFunctionalBase):
    def setUp(self, **kwargs):
        super().setUp(**kwargs)
        self.handler = self.sb_api.idl.notify_handler

    def _create_chassis(self, count):
        chassis_names = []
        for i in range(count):
            name = self.add_fake_chassis(
                f'host-{uuidutils.generate_uuid()[:8]}',
                azs=[])
            chassis_names.append(name)
        return chassis_names

    def _get_nb_cfg(self):
        return self.nb_api.db_get(
            'NB_Global', '.', 'nb_cfg').execute(check_error=True)

    def _bump_nb_cfg(self, target_value):
        self.nb_api.db_set(
            'NB_Global', '.', ('nb_cfg', target_value)
        ).execute(check_error=True)

    def _set_chassis_private_nb_cfg(self, chassis_name, nb_cfg):
        self.sb_api.db_set(
            'Chassis_Private', chassis_name, ('nb_cfg', nb_cfg)
        ).execute(check_error=True)

    def test_chassis_private_nb_cfg_updated(self):
        chassis_names = self._create_chassis(3)
        target_nb_cfg = self._get_nb_cfg() + 100
        events = []
        for name in chassis_names:
            ev = ChassisPrivateNbCfgEvent(name, target_nb_cfg, timeout=10)
            ev.watch(self.handler)
            events.append(ev)

        self._bump_nb_cfg(target_nb_cfg)
        for name in chassis_names:
            self._set_chassis_private_nb_cfg(name, target_nb_cfg)

        for ev in events:
            self.assertTrue(
                ev.triggered.wait(timeout=5),
                "Event for chassis did not fire")
            self.assertNotIn(ev, list(self.handler._watched_events))

    def test_non_existing_chassis_expires(self):
        ev = ChassisPrivateNbCfgEvent(
            'non-existing-chassis', 9999, timeout=1)
        ev.watch(self.handler)

        self.assertIn(ev, list(self.handler._watched_events))

        n_utils.wait_until_true(
            lambda: ev not in list(self.handler._watched_events),
            sleep=0.3,
            timeout=5,
            exception=Exception(
                "Event was not unwatched after timeout expired"))
        self.assertFalse(ev.triggered.is_set())

    def test_timer_cancelled_when_event_fires(self):
        chassis_names = self._create_chassis(1)
        target_nb_cfg = self._get_nb_cfg() + 100
        self._bump_nb_cfg(target_nb_cfg)

        ev = ChassisPrivateNbCfgEvent(
            chassis_names[0], target_nb_cfg, timeout=30)
        ev.watch(self.handler)

        self._set_chassis_private_nb_cfg(chassis_names[0], target_nb_cfg)
        self.assertTrue(ev.triggered.wait(timeout=5))
        ev._timer.join(timeout=5)
        self.assertFalse(ev._timer.is_alive())

    def test_event_fires_only_once(self):
        chassis_names = self._create_chassis(1)

        target_nb_cfg = self._get_nb_cfg() + 100
        self._bump_nb_cfg(target_nb_cfg)

        ev = ChassisPrivateNbCfgEvent(chassis_names[0], target_nb_cfg,
                                      timeout=10)
        ev.watch(self.handler)

        self._set_chassis_private_nb_cfg(chassis_names[0], target_nb_cfg)
        self.assertTrue(ev.triggered.wait(timeout=5))

        # Further updates should not re-trigger the event
        self._set_chassis_private_nb_cfg(chassis_names[0], target_nb_cfg + 1)
        self._set_chassis_private_nb_cfg(chassis_names[0], target_nb_cfg + 2)

        with testtools.ExpectedException(Exception):
            n_utils.wait_until_true(
                lambda: ev in list(self.handler._watched_events),
                sleep=0.3,
                timeout=2,
                exception=Exception("good - event not re-watched"))
        self.assertNotIn(ev, list(self.handler._watched_events))

    def test_manual_unwatch_event(self):
        chassis_names = self._create_chassis(1)

        target_nb_cfg = self._get_nb_cfg() + 100
        ev = ChassisPrivateNbCfgEvent(
            chassis_names[0], target_nb_cfg, timeout=30)
        ev.watch(self.handler)

        self.assertIn(ev, list(self.handler._watched_events))
        self.handler.unwatch_event(ev)
        self.assertNotIn(ev, list(self.handler._watched_events))

        # Trigger the condition - event should NOT fire since we unwatched
        self._bump_nb_cfg(target_nb_cfg)
        self._set_chassis_private_nb_cfg(chassis_names[0], target_nb_cfg)

        with testtools.ExpectedException(Exception):
            n_utils.wait_until_true(
                lambda: ev.triggered.is_set(),
                sleep=0.3,
                timeout=2,
                exception=Exception("good - event did not fire"))
        self.assertFalse(ev.triggered.is_set())
        ev._timer.cancel()
