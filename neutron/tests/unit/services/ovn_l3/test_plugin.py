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

import copy
from unittest import mock

from neutron_lib.api.definitions import external_net
from neutron_lib.api.definitions import l3 as l3_def
from neutron_lib.api.definitions import portbindings
from neutron_lib.api.definitions import provider_net as pnet
from neutron_lib.callbacks import events
from neutron_lib.callbacks import registry
from neutron_lib.callbacks import resources
from neutron_lib import constants
from neutron_lib import context as n_context
from neutron_lib import exceptions as n_exc
from neutron_lib.exceptions import agent as agent_exc
from neutron_lib.exceptions import availability_zone as az_exc
from neutron_lib.exceptions import l3 as l3_exc
from neutron_lib.plugins import constants as plugin_constants
from neutron_lib.plugins import directory
from neutron_lib.services.qos import constants as qos_consts
from oslo_config import cfg
from oslo_utils import uuidutils

from neutron.api.v2 import router as api_router
from neutron.common.ovn import constants as ovn_const
from neutron.common.ovn import exceptions as ovn_exc
from neutron.common.ovn import utils
from neutron.conf.plugins.ml2.drivers import driver_type as driver_type_conf
from neutron.conf.plugins.ml2.drivers.ovn import ovn_conf as config
from neutron.db import agents_db
from neutron.db import extraroute_db
from neutron.db.models import l3 as l3_models
from neutron.db.models import ovn as ovn_models
from neutron.extensions import l3agentscheduler
from neutron import manager as neutron_manager
from neutron.plugins.ml2 import managers
from neutron.services.ovn_l3 import exceptions as ovn_l3_exc
from neutron.services.revisions import revision_plugin
from neutron.tests.unit.api import test_extensions
from neutron.tests.unit.extensions import test_extraroute
from neutron.tests.unit.extensions import test_l3
from neutron.tests.unit.extensions import test_l3_ext_gw_mode as test_l3_gw
from neutron.tests.unit import fake_resources
from neutron.tests.unit.plugins.ml2 import test_plugin as test_mech_driver


class BaseTestOVNL3RouterPluginMixin:

    _mechanism_drivers = ['ovn']
    l3_plugin = 'neutron.services.ovn_l3.plugin.OVNL3RouterPlugin'

    def _start_mock(self, path, return_value=None, new_callable=None,
                    side_effect=None):
        patcher = mock.patch(path, return_value=return_value,
                             new_callable=new_callable,
                             side_effect=side_effect)
        patch = patcher.start()
        self.addCleanup(patcher.stop)
        return patch

    def setUp(self):
        mock.patch('neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb.'
                   'impl_idl_ovn.Backend.schema_helper').start()
        driver_type_conf.register_ml2_drivers_geneve_opts(cfg=cfg.CONF)
        cfg.CONF.set_override('max_header_size', 38, group='ml2_type_geneve')
        super().setUp()
        revision_plugin.RevisionPlugin()
        # MTU needs to be 1442 instead of 1500 because GENEVE headers size
        # must be at least 38 when using OVN
        default_mtu = 1442
        network_attrs = {external_net.EXTERNAL: True, 'mtu': default_mtu}
        self.fake_network = \
            fake_resources.FakeNetwork.create_one_network(
                attrs=network_attrs).info()
        network_attrs.update({'provider:network_type': 'vlan',
                              'provider:physical_network': 'physnet1'})
        self.fake_ext_network = fake_resources.FakeNetwork.create_one_network(
            attrs=network_attrs).info()

        self.fake_router_port = {'device_id': '',
                                 'network_id': self.fake_network['id'],
                                 'project_id': 'project-id',
                                 'device_owner': 'network:router_interface',
                                 'mac_address': 'aa:aa:aa:aa:aa:aa',
                                 'status': constants.PORT_STATUS_ACTIVE,
                                 'fixed_ips': [{'ip_address': '10.0.0.100',
                                                'subnet_id': 'subnet-id'}],
                                 'id': 'router-port-id'}
        self.fake_router_port_assert = {
            'lrouter': 'neutron-router-id',
            'mac': 'aa:aa:aa:aa:aa:aa',
            'name': 'lrp-router-port-id',
            'may_exist': True,
            'networks': ['10.0.0.100/24'],
            'options': {},
            'external_ids': {
                ovn_const.OVN_SUBNET_EXT_IDS_KEY: 'subnet-id',
                ovn_const.OVN_REV_NUM_EXT_ID_KEY: '1',
                ovn_const.OVN_NETWORK_NAME_EXT_ID_KEY:
                utils.ovn_name(self.fake_network['id']),
                ovn_const.OVN_ROUTER_IS_EXT_GW: 'False',
                ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY:
                utils.ovn_name('router-id'),
            }
        }
        self.fake_router_ports = [self.fake_router_port]
        self.fake_subnet = {'id': 'subnet-id',
                            'ip_version': 4,
                            'cidr': '10.0.0.0/24'}
        self.fake_router = {'id': 'router-id',
                            'name': 'router',
                            'admin_state_up': False,
                            'flavor_id': None,
                            'enable_snat': True,
                            'routes': [{'destination': '1.1.1.0/24',
                                        'nexthop': '10.0.0.2',
                                        'external_ids':
                                        {'neutron:is_static_route': 'true'}}]}
        self.fake_router_interface_info = {
            'port_id': 'router-port-id',
            'device_id': '',
            'mac_address': 'aa:aa:aa:aa:aa:aa',
            'subnet_id': 'subnet-id',
            'subnet_ids': ['subnet-id'],
            'fixed_ips': [{'ip_address': '10.0.0.100',
                           'subnet_id': 'subnet-id'}],
            'id': 'router-port-id'}
        self.fake_external_fixed_ips = {
            'network_id': 'ext-network-id',
            'external_fixed_ips': [{'ip_address': '192.168.1.1',
                                    'subnet_id': 'ext-subnet-id'}]}
        self.fake_router_with_ext_gw = {
            'id': 'router-id',
            'name': 'router',
            'admin_state_up': True,
            'flavor_id': None,
            'enable_snat': True,
            'external_gateway_info': self.fake_external_fixed_ips,
            'external_gateways': [self.fake_external_fixed_ips],
            'gw_port_id': 'gw-port-id'
        }
        self.fake_router_without_ext_gw = {
            'id': 'router-id',
            'name': 'router',
            'admin_state_up': True,
            'enable_snat': True,
        }
        self.fake_ext_subnet = {'id': 'ext-subnet-id',
                                'ip_version': 4,
                                'cidr': '192.168.1.0/24',
                                'gateway_ip': '192.168.1.254'}
        self.fake_ext_gw_port = {'device_id': '',
                                 'device_owner': 'network:router_gateway',
                                 'fixed_ips': [{'ip_address': '192.168.1.1',
                                                'subnet_id': 'ext-subnet-id'}],
                                 'mac_address': '00:00:00:02:04:06',
                                 'network_id': 'ext-network-id',
                                 'id': 'gw-port-id'}
        self.fake_ext_gw_ports = [self.fake_ext_gw_port]
        self.fake_ext_gw_port_assert = {
            'lrouter': 'neutron-router-id',
            'mac': '00:00:00:02:04:06',
            'name': 'lrp-gw-port-id',
            'networks': ['192.168.1.1/24'],
            'may_exist': True,
            'external_ids': {
                ovn_const.OVN_SUBNET_EXT_IDS_KEY: 'ext-subnet-id',
                ovn_const.OVN_REV_NUM_EXT_ID_KEY: '1',
                ovn_const.OVN_NETWORK_NAME_EXT_ID_KEY:
                utils.ovn_name('ext-network-id'),
                ovn_const.OVN_ROUTER_IS_EXT_GW: 'True',
                ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY:
                utils.ovn_name('router-id'),
            },
            'options': {
                ovn_const.OVN_ROUTER_PORT_GW_MTU_OPTION: str(default_mtu),
                ovn_const.LRP_OPTIONS_CENTRALIZE_ROUTING: 'true',
            }
        }
        self.fake_floating_ip_attrs = {'floating_ip_address': '192.168.0.10',
                                       'fixed_ip_address': '10.0.0.10'}
        self.fake_floating_ip = fake_resources.FakeFloatingIp.create_one_fip(
            attrs=self.fake_floating_ip_attrs)
        self.fake_floating_ip_new_attrs = {
            'router_id': 'new-router-id',
            'floating_ip_address': '192.168.0.10',
            'fixed_ip_address': '10.10.10.10',
            'port_id': 'new-port_id'}
        self.fake_floating_ip_new = (
            fake_resources.FakeFloatingIp.create_one_fip(
                attrs=self.fake_floating_ip_new_attrs))
        self.fake_ovn_nat_rule = (
            fake_resources.FakeOvsdbRow.create_one_ovsdb_row({
                'logical_ip': self.fake_floating_ip['fixed_ip_address'],
                'external_ip': self.fake_floating_ip['floating_ip_address'],
                'type': 'dnat_and_snat',
                'external_ids': {
                    ovn_const.OVN_FIP_EXT_ID_KEY: self.fake_floating_ip['id'],
                    ovn_const.OVN_FIP_PORT_EXT_ID_KEY:
                        self.fake_floating_ip['port_id'],
                    ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY: utils.ovn_name(
                        self.fake_floating_ip['router_id'])},
            }))
        self.l3_inst = directory.get_plugin(plugin_constants.L3)
        ovn_provider = self.l3_inst.l3_driver_controller.default_provider
        self.ovn_drv = self.l3_inst.l3_driver_controller.drivers[ovn_provider]
        self.lb_id = uuidutils.generate_uuid()
        self.member_subnet = {'id': 'subnet-id',
                              'ip_version': 4,
                              'cidr': '10.0.0.0/24',
                              'network_id': self.fake_network['id']}
        self.member_id = uuidutils.generate_uuid()
        self.member_port_id = uuidutils.generate_uuid()
        self.member_address = '10.0.0.10'
        self.member_l4_port = '80'
        self.member_port = {
            'network_id': self.fake_network['id'],
            'mac_address': 'aa:aa:aa:aa:aa:aa',
            'fixed_ips': [{'ip_address': self.member_address,
                           'subnet_id': self.member_subnet['id']}],
            'id': 'fake-port-id'}
        self.member_lsp = fake_resources.FakeOvsdbRow.create_one_ovsdb_row(
            attrs={
                'addresses': ['10.0.0.10 ff:ff:ff:ff:ff:ff'],
                'uuid': self.member_port['id']})
        self.listener_id = uuidutils.generate_uuid()
        self.pool_id = uuidutils.generate_uuid()
        self.ovn_lb = mock.MagicMock()
        self.ovn_lb.protocol = ['tcp']
        self.ovn_lb.uuid = uuidutils.generate_uuid()
        self.member_line = (
            'member_%s_%s:%s_%s' %
            (self.member_id, self.member_address,
             self.member_l4_port, self.member_subnet['id']))
        self.ovn_lb.external_ids = {
            ovn_const.LB_EXT_IDS_VIP_KEY: '10.22.33.4',
            ovn_const.LB_EXT_IDS_VIP_FIP_KEY: '123.123.123.123',
            ovn_const.LB_EXT_IDS_VIP_PORT_ID_KEY: 'foo_port',
            'enabled': True,
            'pool_%s' % self.pool_id: self.member_line,
            'listener_%s' % self.listener_id: '80:pool_%s' % self.pool_id}
        self.lb_vip_lsp = fake_resources.FakeOvsdbRow.create_one_ovsdb_row(
            attrs={'external_ids': {ovn_const.OVN_PORT_NAME_EXT_ID_KEY:
                                    '{}{}'.format(ovn_const.LB_VIP_PORT_PREFIX,
                                                  self.ovn_lb.uuid)},
                   'name': uuidutils.generate_uuid(),
                   'addresses': ['10.0.0.100 ff:ff:ff:ff:ff:ee'],
                   'uuid': uuidutils.generate_uuid()})
        self.lb_network = fake_resources.FakeOvsdbRow.create_one_ovsdb_row(
            attrs={'load_balancer': [self.ovn_lb],
                   'name': 'neutron-%s' % self.fake_network['id'],
                   'ports': [self.lb_vip_lsp, self.member_lsp],
                   'uuid': self.fake_network['id']})
        self.nb_idl = self._start_mock(
            'neutron.services.ovn_l3.plugin.OVNL3RouterPlugin._nb_ovn',
            new_callable=mock.PropertyMock,
            return_value=fake_resources.FakeOvsdbNbOvnIdl())
        self.sb_idl = self._start_mock(
            'neutron.services.ovn_l3.plugin.OVNL3RouterPlugin._sb_ovn',
            new_callable=mock.PropertyMock,
            return_value=fake_resources.FakeOvsdbSbOvnIdl())
        self._get_network = self._start_mock(
            'neutron.plugins.ml2.plugin.Ml2Plugin.get_network',
            return_value=self.fake_network)
        self._get_networks = self._start_mock(
            'neutron.plugins.ml2.plugin.Ml2Plugin.get_networks',
            return_value=[self.fake_network])
        self.get_port = self._start_mock(
            'neutron.db.db_base_plugin_v2.NeutronDbPluginV2.get_port',
            return_value=self.fake_router_port)
        self.get_subnet = self._start_mock(
            'neutron.db.db_base_plugin_v2.NeutronDbPluginV2.get_subnet',
            return_value=self.fake_subnet)

        def _get_subnets_from_get_subnet(ctx, filters=None, **kwargs):
            subnet_ids = (filters or {}).get('id', [])
            subnets = []
            for sid in subnet_ids:
                subnet = self.get_subnet(ctx, sid)
                if subnet is not None:
                    # get_subnet mocks often ignore ``sid``; bulk lookup keys
                    # results by the requested id.
                    subnet = dict(subnet)
                    subnet['id'] = sid
                    subnets.append(subnet)
            return subnets

        self.get_subnets = self._start_mock(
            'neutron.db.db_base_plugin_v2.NeutronDbPluginV2.get_subnets',
            side_effect=_get_subnets_from_get_subnet)
        self.get_subnets_by_network = self._start_mock(
            'neutron.db.db_base_plugin_v2.NeutronDbPluginV2.'
            'get_subnets_by_network',
            side_effect=lambda _, x: {
                self.fake_network['id']: [self.fake_subnet],
                'ext-network-id': [self.fake_ext_subnet],
            }[x])
        self.get_router = self._start_mock(
            'neutron.db.l3_db.L3_NAT_dbonly_mixin.get_router',
            return_value=self.fake_router)
        self._start_mock(
            'neutron.db.extraroute_db.ExtraRoute_dbonly_mixin.update_router',
            return_value=self.fake_router)
        self._start_mock(
            'neutron.db.l3_db.L3_NAT_dbonly_mixin.remove_router_interface',
            return_value=self.fake_router_interface_info)
        self._start_mock(
            'neutron.db.l3_db.L3_NAT_dbonly_mixin.create_router',
            return_value=self.fake_router_with_ext_gw)
        self._start_mock(
            'neutron.db.l3_db.L3_NAT_dbonly_mixin.delete_router',
            return_value={})
        self.mock_candidates = self._start_mock(
            'neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb.ovn_client.'
            'OVNClient.get_candidates_for_scheduling',
            return_value=[])
        self.mock_schedule = self._start_mock(
            'neutron.scheduler.l3_ovn_scheduler.'
            'OVNGatewayLeastLoadedScheduler._schedule_gateway',
            return_value=['hv1'])
        # FIXME(lucasagomes): We shouldn't be mocking the creation of
        # floating IPs here, that makes the FIP to not be registered in
        # the standardattributes table and therefore we also need to mock
        # bump_revision.
        self._start_mock(
            'neutron.db.l3_db.L3_NAT_dbonly_mixin.create_floatingip',
            return_value=self.fake_floating_ip)
        self._get_floatingip = self._start_mock(
            'neutron.db.l3_db.L3_NAT_dbonly_mixin._get_floatingip',
            return_value=self.fake_floating_ip)
        self._start_mock(
            'neutron.db.l3_db.L3_NAT_dbonly_mixin.update_floatingip_status',
            return_value=None)
        self._start_mock(
            'neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb.ovn_client.'
            'OVNClient.update_floatingip_status',
            return_value=None)
        self.bump_rev_p = self._start_mock(
            'neutron.db.ovn_revision_numbers_db.bump_revision',
            return_value=None)
        self.del_rev_p = self._start_mock(
            'neutron.db.ovn_revision_numbers_db.delete_revision',
            return_value=None)
        self.get_rev_p = self._start_mock(
            'neutron.common.ovn.utils.get_revision_number',
            return_value=1)
        self.get_rev_row_p = self._start_mock(
            'neutron.db.ovn_revision_numbers_db.get_revision_row',
            return_value=ovn_models.OVNRevisionNumbers(revision_number=1))
        self.admin_context = mock.Mock()
        self._start_mock(
            'neutron_lib.context.get_admin_context',
            return_value=self.admin_context)
        self.mock_is_lb_member_fip = mock.patch(
            'neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb.ovn_client'
            '.OVNClient._is_lb_member_fip',
            return_value=False)
        self.mock_is_lb_member_fip.start()
        self._start_mock(
            'neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb.ovn_client.'
            'OVNClient.delete_mac_binding_entries_by_mac',
            return_value=1)
        self._get_router_gw_ports = self._start_mock(
            'neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb.ovn_client.'
            'OVNClient._get_router_gw_ports',
            return_value=self.fake_ext_gw_ports)
        ext_ids = {
            ovn_const.OVN_NETTYPE_EXT_ID_KEY: constants.TYPE_GENEVE,
            ovn_const.OVN_NETWORK_MTU_EXT_ID_KEY: 9000,
        }
        self.l3_inst._nb_ovn.ls_get.return_value.execute.return_value = (
            mock.Mock(external_ids=ext_ids))

    def test__plugin_driver(self):
        # No valid mech drivers should raise an exception.
        self._mechanism_drivers = None
        self.l3_inst._plugin.mechanism_manager.mech_drivers = {}
        self.l3_inst._mech = None
        self.assertRaises(n_exc.NotFound, lambda: self.l3_inst._plugin_driver)
        # Populate the mechanism driver map with keys the code under test looks
        # for and validate it finds them.
        fake_mech_driver = mock.MagicMock()
        for driver in ('ovn', 'ovn-sync'):
            self.l3_inst._plugin.mechanism_manager.mech_drivers[
                driver] = fake_mech_driver
            result = self.l3_inst._plugin_driver
            self.l3_inst._plugin.mechanism_manager.mech_drivers.pop(
                driver, None)
            self.assertEqual(fake_mech_driver.obj, result)

    def _create_payload_for_router_interface(self, router_id,
                                             pass_subnet=True):
        router_obj = l3_models.Router(id=router_id, flavor_id=None)
        metadata = {'port': self.fake_router_port}
        if pass_subnet:
            metadata['subnets'] = [self.fake_subnet]
        else:
            metadata['subnet_ids'] = [self.fake_subnet['id']]
        return events.DBEventPayload(self.context, metadata=metadata,
                                     states=(router_obj,),
                                     resource_id=router_id)

    @mock.patch('neutron.db.l3_db.L3_NAT_dbonly_mixin.add_router_interface')
    def test_add_router_interface(self, func):
        router_id = 'router-id'
        func.return_value = self.fake_router_interface_info
        payload = self._create_payload_for_router_interface(router_id)
        self.ovn_drv._process_add_router_interface(resources.ROUTER_INTERFACE,
                                                   events.AFTER_CREATE,
                                                   self, payload)
        self.l3_inst._nb_ovn.add_lrouter_port.assert_called_once_with(
            **self.fake_router_port_assert)
        self.l3_inst._nb_ovn.set_lrouter_port_in_lswitch_port.\
            assert_called_once_with(
                'router-port-id', 'lrp-router-port-id', is_gw_port=False,
                lsp_address=ovn_const.DEFAULT_ADDR_FOR_LSP_WITH_PEER)
        self.bump_rev_p.assert_called_once_with(
            mock.ANY, self.fake_router_port,
            ovn_const.TYPE_ROUTER_PORTS)

    @mock.patch('neutron.db.l3_db.L3_NAT_dbonly_mixin.add_router_interface')
    def test_add_router_interface_update_lrouter_port(self, func):
        router_id = 'router-id'
        func.return_value = {'id': router_id,
                             'port_id': 'router-port-id',
                             'subnet_id': 'subnet-id1',
                             'subnet_ids': ['subnet-id1'],
                             'fixed_ips': [
                                 {'ip_address': '2001:db8::1',
                                  'subnet_id': 'subnet-id1'},
                                 {'ip_address': '2001:dba::1',
                                  'subnet_id': 'subnet-id2'}],
                             'mac_address': 'aa:aa:aa:aa:aa:aa'
                             }
        self.get_port.return_value = {
            'id': 'router-port-id',
            'fixed_ips': [
                {'ip_address': '2001:db8::1', 'subnet_id': 'subnet-id1'},
                {'ip_address': '2001:dba::1', 'subnet_id': 'subnet-id2'}],
            'mac_address': 'aa:aa:aa:aa:aa:aa',
            'network_id': 'network-id1'}
        fake_rtr_intf_networks = ['2001:db8::1/24', '2001:dba::1/24']
        payload = self._create_payload_for_router_interface(router_id)
        self.l3_inst._nb_ovn.db_get.return_value.execute.return_value = {
            ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY:
            utils.ovn_name('router-id')}
        self.ovn_drv._process_add_router_interface(resources.ROUTER_INTERFACE,
                                                   events.AFTER_CREATE,
                                                   self, payload)
        called_args_dict = (
            self.l3_inst._nb_ovn.update_lrouter_port.call_args_list[0][1])

        self.assertEqual(1,
                         self.l3_inst._nb_ovn.update_lrouter_port.call_count)
        self.assertCountEqual(fake_rtr_intf_networks,
                              called_args_dict.get('networks', []))
        self.l3_inst._nb_ovn.set_lrouter_port_in_lswitch_port.\
            assert_called_once_with(
                'router-port-id', 'lrp-router-port-id', is_gw_port=False,
                lsp_address=ovn_const.DEFAULT_ADDR_FOR_LSP_WITH_PEER)

    def test_remove_router_interface(self):
        router_id = 'router-id'
        self.l3_inst._nb_ovn.lookup.return_value = mock.Mock(
            external_ids={ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY:
                          utils.ovn_name(router_id)})
        self.get_port.side_effect = n_exc.PortNotFound(
                                        port_id='router-port-id')

        payload = self._create_payload_for_router_interface(router_id,
                                                            pass_subnet=False)
        self.ovn_drv._process_remove_router_interface(
            resources.ROUTER_INTERFACE, events.AFTER_DELETE, self, payload)

        self.l3_inst._nb_ovn.lrp_del.assert_called_once_with(
            'lrp-router-port-id', 'neutron-router-id', if_exists=True)
        self.del_rev_p.assert_called_once_with(
            self.context, 'router-port-id', ovn_const.TYPE_ROUTER_PORTS)

    def test_remove_router_interface_lrp_delete_not_committed(self):
        router_id = 'router-id'
        self.l3_inst._nb_ovn.lookup.return_value = mock.Mock(
            external_ids={ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY:
                          utils.ovn_name(router_id)})
        self.get_port.side_effect = n_exc.PortNotFound(
                                        port_id='router-port-id')

        payload = self._create_payload_for_router_interface(router_id,
                                                            pass_subnet=False)
        interface_info = {'subnet_id': self.fake_subnet['id']}
        payload.metadata['interface_info'] = interface_info
        with mock.patch.object(
                self.l3_inst._ovn_client, 'delete_mac_binding_entries_by_mac',
                side_effect=RuntimeError), \
                mock.patch.object(self.l3_inst,
                                  'add_router_interface') as add_ri:
            self.assertRaises(
                RuntimeError, self.ovn_drv._process_remove_router_interface,
                resources.ROUTER_INTERFACE, events.AFTER_DELETE, self,
                payload)

        self.l3_inst._nb_ovn.lrp_del.assert_called_once_with(
            'lrp-router-port-id', 'neutron-router-id', if_exists=True)
        self.del_rev_p.assert_not_called()
        add_ri.assert_called_once_with(self.context, router_id,
                                       interface_info)

    def test_remove_router_interface_update_lrouter_port(self):
        router_id = 'router-id'
        self.l3_inst._nb_ovn.db_get.return_value.execute.return_value = {
            ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY: utils.ovn_name(router_id)}
        self.l3_inst._nb_ovn.lookup.return_value = mock.Mock(
            external_ids={'neutron:router_name': router_id})
        payload = self._create_payload_for_router_interface(router_id,
                                                            pass_subnet=False)
        self.ovn_drv._process_remove_router_interface(
            resources.ROUTER_INTERFACE, events.AFTER_DELETE, self, payload)

        self.l3_inst._nb_ovn.update_lrouter_port.assert_called_once_with(
            if_exists=False, name='lrp-router-port-id',
            ipv6_ra_configs={},
            networks=['10.0.0.100/24'],
            options={ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY:
                    utils.ovn_name(router_id)},
            external_ids={
                ovn_const.OVN_SUBNET_EXT_IDS_KEY: 'subnet-id',
                ovn_const.OVN_REV_NUM_EXT_ID_KEY: '1',
                ovn_const.OVN_NETWORK_NAME_EXT_ID_KEY:
                utils.ovn_name(self.fake_network['id']),
                ovn_const.OVN_ROUTER_IS_EXT_GW: 'False',
                ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY:
                utils.ovn_name(router_id)
            })

    def test_remove_router_interface_router_not_found(self):
        router_id = 'router-id'
        self.l3_inst._nb_ovn.lookup.return_value = mock.Mock(
            external_ids={ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY:
                          utils.ovn_name(router_id)})
        self.get_port.side_effect = n_exc.PortNotFound(
                                        port_id='router-port-id')
        self.get_router.side_effect = l3_exc.RouterNotFound(
            router_id='neutron-router-id')

        payload = self._create_payload_for_router_interface(router_id,
                                                            pass_subnet=False)
        self.ovn_drv._process_remove_router_interface(
            resources.ROUTER_INTERFACE, events.AFTER_DELETE, self, payload)

        self.get_router.assert_called_once_with(self.context, 'router-id')
        self.l3_inst._nb_ovn.lrp_del.assert_called_once_with(
            'lrp-router-port-id', 'neutron-router-id', if_exists=True)
        self.del_rev_p.assert_called_once_with(
            self.context, 'router-port-id', ovn_const.TYPE_ROUTER_PORTS)

    @mock.patch('neutron.db.extraroute_db.ExtraRoute_dbonly_mixin.'
                'update_router')
    def test_update_router_admin_state_change(self, func):
        new_router = self.fake_router.copy()
        updated_data = {'admin_state_up': True}
        new_router.update(updated_data)
        func.return_value = new_router
        payload = self._create_payload_for_router_update(self.fake_router,
                                                         new_router)
        self.ovn_drv._process_router_update(resources.ROUTER,
                                            events.AFTER_UPDATE,
                                            self, payload)
        self.l3_inst._nb_ovn.update_lrouter.assert_called_once_with(
            'neutron-router-id', enabled=True, external_ids={
                ovn_const.OVN_REV_NUM_EXT_ID_KEY: '1',
                ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY: 'router',
                ovn_const.OVN_AZ_HINTS_EXT_ID_KEY: ''})

    def _create_payload_for_router_update(self, original, updated):
        return events.DBEventPayload(self.context,
                                     states=(original, updated),
                                     resource_id=original['id'])

    @mock.patch('neutron.db.extraroute_db.ExtraRoute_dbonly_mixin.'
                'update_router')
    def test_update_router_name_change(self, func):
        new_router = self.fake_router.copy()
        updated_data = {'name': 'test'}
        new_router.update(updated_data)
        func.return_value = new_router
        payload = self._create_payload_for_router_update(self.fake_router,
                                                         new_router)
        self.ovn_drv._process_router_update(resources.ROUTER,
                                            events.AFTER_UPDATE,
                                            self, payload)
        self.l3_inst._nb_ovn.update_lrouter.assert_called_once_with(
            'neutron-router-id', enabled=False,
            external_ids={ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY: 'test',
                          ovn_const.OVN_REV_NUM_EXT_ID_KEY: '1',
                          ovn_const.OVN_AZ_HINTS_EXT_ID_KEY: ''})

    @mock.patch.object(utils, 'get_lrouter_non_gw_routes')
    @mock.patch('neutron.db.l3_db.L3_NAT_dbonly_mixin.update_router')
    @mock.patch('neutron.db.l3_db.L3_NAT_dbonly_mixin._get_router')
    @mock.patch('neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb'
                '.ovn_client.OVNClient._get_v4_network_of_all_router_ports')
    def test_update_router_static_route_no_change(self, getv4nets, get_r, func,
                                                  mock_routes):
        router_id = 'router-id'
        getv4nets.return_value = [
            {'device_id': '',
             'device_owner': 'network:router_interface',
             'mac_address': 'aa:aa:aa:aa:aa:aa',
             'fixed_ips': [
                 {'ip_address': '10.0.0.100',
                  'subnet_id': 'subnet-id'}
             ],
             'id': 'router-port-id'}
        ]
        mock_routes.return_value = self.fake_router['routes']
        update_data = {'router': {'routes': [{'destination': '1.1.1.0/24',
                                              'nexthop': '10.0.0.2'}]}}
        self.l3_inst.update_router(self.context, router_id, update_data)
        self.assertFalse(self.l3_inst._nb_ovn.add_static_route.called)
        self.assertFalse(self.l3_inst._nb_ovn.delete_static_routes.called)

    @mock.patch.object(utils, 'get_lrouter_non_gw_routes')
    @mock.patch('neutron.db.extraroute_db.ExtraRoute_dbonly_mixin.'
                'update_router')
    @mock.patch('neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb.'
                'ovn_client.OVNClient._get_v4_network_of_all_router_ports')
    def test_update_router_static_route_change(self, getv4nets, func,
                                               mock_routes):
        getv4nets.return_value = [
            {'device_id': '',
             'device_owner': 'network:router_interface',
             'mac_address': 'aa:aa:aa:aa:aa:aa',
             'fixed_ips': [
                 {'ip_address': '10.0.0.100',
                  'subnet_id': 'subnet-id'}
             ],
             'id': 'router-port-id'}
        ]

        mock_routes.return_value = self.fake_router['routes']
        new_router = self.fake_router.copy()
        updated_data = {'routes': [{'destination': '2.2.2.0/24',
                                    'nexthop': '10.0.0.3',
                                    'external_ids':
                                        {'neutron:is_static_route': 'true'}}]}
        new_router.update(updated_data)
        func.return_value = new_router
        payload = self._create_payload_for_router_update(self.fake_router,
                                                         new_router)
        self.ovn_drv._process_router_update(resources.ROUTER,
                                            events.AFTER_UPDATE,
                                            self, payload)
        self.l3_inst._nb_ovn.add_static_route.assert_called_once_with(
            'neutron-router-id',
            ip_prefix='2.2.2.0/24', nexthop='10.0.0.3',
            external_ids={'neutron:is_static_route': 'true'})
        self.l3_inst._nb_ovn.delete_static_routes.assert_called_once_with(
            'neutron-router-id', [('1.1.1.0/24', '10.0.0.2')],
            route_filter=utils.is_lrouter_extra_route)

    @mock.patch.object(utils, 'get_lrouter_non_gw_routes')
    @mock.patch('neutron.db.extraroute_db.ExtraRoute_dbonly_mixin.'
                'update_router')
    @mock.patch('neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb.'
                'ovn_client.OVNClient._get_v4_network_of_all_router_ports')
    def test_update_router_static_route_clear(self, getv4nets, func,
                                              mock_routes):
        getv4nets.return_value = [
            {'device_id': '',
             'device_owner': 'network:router_interface',
             'mac_address': 'aa:aa:aa:aa:aa:aa',
             'fixed_ips': [{'ip_address': '10.0.0.100',
                            'subnet_id': 'subnet-id'}],
             'id': 'router-port-id'}
        ]

        mock_routes.return_value = self.fake_router['routes']
        new_router = self.fake_router.copy()
        updated_data = {'routes': []}
        new_router.update(updated_data)
        func.return_value = new_router
        payload = self._create_payload_for_router_update(self.fake_router,
                                                         new_router)
        self.ovn_drv._process_router_update(resources.ROUTER,
                                            events.AFTER_UPDATE,
                                            self, payload)
        self.l3_inst._nb_ovn.add_static_route.assert_not_called()
        self.l3_inst._nb_ovn.delete_static_routes.assert_called_once_with(
            'neutron-router-id', [('1.1.1.0/24', '10.0.0.2')],
            route_filter=utils.is_lrouter_extra_route)

    @mock.patch('neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb.'
                'ovn_client.OVNClient._get_v4_network_of_all_router_ports')
    @mock.patch('neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb.ovn_client'
                '.OVNClient._get_router_ports')
    def test_create_router_with_ext_gw(self, getv4nets, get_rps):
        getv4nets.return_value = self.fake_router_ports
        self._get_network.return_value = self.fake_ext_network
        self.l3_inst._nb_ovn.is_col_present.return_value = True
        self.get_subnet.return_value = self.fake_ext_subnet
        self.get_port.return_value = self.fake_ext_gw_port
        get_rps.return_value = self.fake_ext_subnet['cidr']

        payload = events.DBEventPayload(self.context,
                                        states=(self.fake_router_with_ext_gw,))
        self.ovn_drv._process_router_create(resources.ROUTER,
                                            events.AFTER_CREATE, self, payload)

        external_ids = {ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY: 'router',
                        ovn_const.OVN_REV_NUM_EXT_ID_KEY: '1',
                        ovn_const.OVN_AZ_HINTS_EXT_ID_KEY: ''}
        self.l3_inst._nb_ovn.lr_add.assert_called_once_with(
            router='neutron-router-id', may_exist=True,
            external_ids=external_ids, enabled=True,
            options={'always_learn_from_arp_request': 'false',
                     'dynamic_neigh_routers': 'true',
                     ovn_const.LR_OPTIONS_MAC_AGE_LIMIT:
                     config.get_ovn_mac_binding_age_threshold()})
        self.l3_inst._nb_ovn.add_lrouter_port.assert_called_once_with(
            **self.fake_ext_gw_port_assert)
        expected_calls = [
            mock.call('neutron-router-id', ip_prefix=constants.IPv4_ANY,
                      nexthop='192.168.1.254',
                      maintain_bfd=False,
                      external_ids={
                          ovn_const.OVN_ROUTER_IS_EXT_GW: 'true',
                          ovn_const.OVN_SUBNET_EXT_ID_KEY: 'ext-subnet-id',
                          ovn_const.OVN_LRSR_EXT_ID_KEY: 'true'})]
        self.l3_inst._nb_ovn.set_lrouter_port_in_lswitch_port.\
            assert_called_once_with(
                'gw-port-id', 'lrp-gw-port-id', is_gw_port=True,
                lsp_address=ovn_const.DEFAULT_ADDR_FOR_LSP_WITH_PEER)
        self.l3_inst._nb_ovn.add_static_route.assert_has_calls(expected_calls)

        bump_rev_calls = [mock.call(mock.ANY, self.fake_ext_gw_port,
                                    ovn_const.TYPE_ROUTER_PORTS),
                          mock.call(mock.ANY,
                                    self.fake_router_with_ext_gw,
                                    ovn_const.TYPE_ROUTERS),
                          ]

        self.assertEqual(len(bump_rev_calls), self.bump_rev_p.call_count)
        self.bump_rev_p.assert_has_calls(bump_rev_calls, any_order=False)

    @mock.patch('neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb.ovn_client'
                '.OVNClient._get_router_ports')
    def test_delete_router_with_ext_gw(self, gprs):
        self.get_router.return_value = self.fake_router_with_ext_gw
        self.get_subnet.return_value = self.fake_ext_subnet
        self.l3_inst._nb_ovn.get_lrouter.return_value = (
            fake_resources.FakeOVNRouter.from_neutron_router(
                self.fake_router_with_ext_gw))

        payload = events.DBEventPayload(
            self.context, states=(self.fake_router_with_ext_gw,),
            resource_id=self.fake_router_with_ext_gw['id'])
        self.ovn_drv._process_router_delete(resources.ROUTER,
                                            events.AFTER_DELETE,
                                            self, payload)

        self.l3_inst._nb_ovn.lr_del.assert_called_once_with(
            'neutron-router-id', if_exists=True)

    @mock.patch('neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb.ovn_client'
                '.OVNClient._get_router_ports')
    @mock.patch('neutron.db.l3_db.L3_NAT_dbonly_mixin.add_router_interface')
    def _test_add_router_interface_with_gateway_set(self, snat, ari, grps):
        router_id = 'router-id'
        ari.return_value = self.fake_router_interface_info
        self.get_router.return_value = self.fake_router_with_ext_gw

        payload = self._create_payload_for_router_interface(router_id)
        self.ovn_drv._process_add_router_interface(resources.ROUTER_INTERFACE,
                                                   events.AFTER_CREATE,
                                                   self, payload)

        self.l3_inst._nb_ovn.add_lrouter_port.assert_called_once_with(
            **self.fake_router_port_assert)
        self.l3_inst._nb_ovn.set_lrouter_port_in_lswitch_port.\
            assert_called_once_with(
                'router-port-id', 'lrp-router-port-id', is_gw_port=False,
                lsp_address=ovn_const.DEFAULT_ADDR_FOR_LSP_WITH_PEER)
        add_lrouter = self.l3_inst._nb_ovn.add_nat_rule_in_lrouter
        if snat:
            add_lrouter.assert_not_called()
        else:
            add_lrouter.assert_called_once_with(
                'neutron-router-id', logical_ip='10.0.0.0/24',
                external_ip='192.168.1.1', type='snat')
        self.bump_rev_p.assert_called_with(
            mock.ANY, self.fake_router_port,
            ovn_const.TYPE_ROUTER_PORTS)

    def test_add_router_interface_with_gateway_set_snat(self):
        # ovn_router_indirect_snat default is True
        self._test_add_router_interface_with_gateway_set(True)

    def test_add_router_interface_with_gateway_set_no_snat(self):
        config.cfg.CONF.set_override('ovn_router_indirect_snat', False, 'ovn')
        self._test_add_router_interface_with_gateway_set(False)

    @mock.patch('neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb.ovn_client'
                '.OVNClient._get_router_ports')
    @mock.patch('neutron.db.l3_db.L3_NAT_dbonly_mixin.add_router_interface')
    def test_add_router_interface_with_gateway_set_and_snat_disabled(
            self, ari, grps):
        router_id = 'router-id'
        ari.return_value = self.fake_router_interface_info
        get_router = copy.deepcopy(self.fake_router_with_ext_gw)
        get_router['enable_snat'] = False
        self.get_router.return_value = get_router

        payload = self._create_payload_for_router_interface(router_id)
        self.ovn_drv._process_add_router_interface(resources.ROUTER_INTERFACE,
                                                   events.AFTER_CREATE,
                                                   self, payload)

        self.l3_inst._nb_ovn.add_lrouter_port.assert_called_once_with(
            **self.fake_router_port_assert)
        self.l3_inst._nb_ovn.set_lrouter_port_in_lswitch_port.\
            assert_called_once_with(
                'router-port-id', 'lrp-router-port-id', is_gw_port=False,
                lsp_address=ovn_const.DEFAULT_ADDR_FOR_LSP_WITH_PEER)
        self.l3_inst._nb_ovn.add_nat_rule_in_lrouter.assert_not_called()

    @mock.patch('neutron.db.db_base_plugin_v2.NeutronDbPluginV2.get_network')
    @mock.patch('neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb.ovn_client'
                '.OVNClient._get_router_ports')
    @mock.patch('neutron.db.l3_db.L3_NAT_dbonly_mixin.add_router_interface')
    def _test_add_router_interface_vlan_network(self, snat, ari, grps, gn):
        router_id = 'router-id'
        ari.return_value = self.fake_router_interface_info
        self.get_router.return_value = self.fake_router_with_ext_gw

        # Set the type to be VLAN
        fake_network_vlan = self.fake_network
        fake_network_vlan[pnet.NETWORK_TYPE] = constants.TYPE_VLAN
        gn.return_value = fake_network_vlan
        ext_ids = {
            ovn_const.OVN_NETTYPE_EXT_ID_KEY: constants.TYPE_VLAN,
            ovn_const.OVN_NETWORK_MTU_EXT_ID_KEY: 1500,
        }
        self.l3_inst._nb_ovn.ls_get.return_value.execute.return_value = (
            mock.Mock(external_ids=ext_ids))

        payload = self._create_payload_for_router_interface(router_id)
        self.ovn_drv._process_add_router_interface(resources.ROUTER_INTERFACE,
                                                   events.AFTER_CREATE,
                                                   self, payload)

        # Make sure that the "reside-on-redirect-chassis" option was
        # set to the new router port
        fake_router_port_assert = self.fake_router_port_assert
        fake_router_port_assert['options'] = {
            'reside-on-redirect-chassis': 'true'}

        self.l3_inst._nb_ovn.add_lrouter_port.assert_called_once_with(
            **fake_router_port_assert)
        self.l3_inst._nb_ovn.set_lrouter_port_in_lswitch_port.\
            assert_called_once_with(
                'router-port-id', 'lrp-router-port-id', is_gw_port=False,
                lsp_address=ovn_const.DEFAULT_ADDR_FOR_LSP_WITH_PEER)
        add_lrouter = self.l3_inst._nb_ovn.add_nat_rule_in_lrouter
        if snat:
            add_lrouter.assert_not_called()
        else:
            add_lrouter.assert_called_once_with(
                'neutron-router-id', logical_ip='10.0.0.0/24',
                external_ip='192.168.1.1', type='snat')

        self.bump_rev_p.assert_called_with(
            mock.ANY, self.fake_router_port,
            ovn_const.TYPE_ROUTER_PORTS)

    def test_add_router_interface_vlan_network_snat(self):
        # ovn_router_indirect_snat default is True
        self._test_add_router_interface_vlan_network(True)

    def test_add_router_interface_vlan_network_no_snat(self):
        config.cfg.CONF.set_override('ovn_router_indirect_snat', False, 'ovn')
        self._test_add_router_interface_vlan_network(False)

    def _test_remove_router_interface_with_gateway_set(self, snat):
        router_id = 'router-id'
        self.l3_inst._nb_ovn.lookup.return_value = mock.Mock(
            external_ids={ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY: router_id})
        self.get_router.return_value = self.fake_router_with_ext_gw
        self.get_port.side_effect = n_exc.PortNotFound(
                                        port_id='router-port-id')
        payload = self._create_payload_for_router_interface(router_id,
                                                            pass_subnet=False)
        self.ovn_drv._process_remove_router_interface(
            resources.ROUTER_INTERFACE, events.AFTER_DELETE, self, payload)
        nb_ovn = self.l3_inst._nb_ovn
        nb_ovn.lrp_del.assert_called_once_with(
            'lrp-router-port-id', 'neutron-router-id', if_exists=True)
        if snat:
            nb_ovn.delete_nat_rule_in_lrouter.assert_not_called()
        else:
            nb_ovn.delete_nat_rule_in_lrouter.assert_called_once_with(
                'neutron-router-id', logical_ip='10.0.0.0/24',
                external_ip='192.168.1.1', type='snat')
        self.del_rev_p.assert_called_with(
            self.context, 'router-port-id', ovn_const.TYPE_ROUTER_PORTS)

    def test_remove_router_interface_with_gateway_set_snat(self):
        # ovn_router_indirect_snat default is True
        self._test_remove_router_interface_with_gateway_set(True)

    def test_remove_router_interface_with_gateway_set_no_snat(self):
        config.cfg.CONF.set_override('ovn_router_indirect_snat', False, 'ovn')
        self._test_remove_router_interface_with_gateway_set(False)

    def _remove_subnet_from_dual_stack_router_port(self, removed, remaining):
        config.cfg.CONF.set_override('ovn_router_indirect_snat', False, 'ovn')
        router_id = 'router-id'
        subnets = {
            'subnet-v4': {'id': 'subnet-v4', 'ip_version': 4,
                          'cidr': '10.0.0.0/24'},
            'subnet-v6': {'id': 'subnet-v6', 'ip_version': 6,
                          'cidr': 'fd00::/64'}}
        addresses = {'subnet-v4': '10.0.0.1', 'subnet-v6': 'fd00::1'}
        self.get_subnet.side_effect = lambda ctx, sid: subnets[sid]
        self.l3_inst._nb_ovn.lookup.return_value = mock.Mock(
            external_ids={
                ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY: router_id,
                ovn_const.OVN_SUBNET_EXT_IDS_KEY: 'subnet-v4 subnet-v6'})
        self.l3_inst._nb_ovn.db_get.return_value.execute.return_value = {
            ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY: utils.ovn_name(router_id)}
        self.get_router.return_value = self.fake_router_with_ext_gw
        port = copy.deepcopy(self.fake_router_port)
        port['fixed_ips'] = [{'ip_address': addresses[remaining],
                              'subnet_id': remaining}]
        self.get_port.return_value = port
        payload = self._create_payload_for_router_interface(router_id,
                                                            pass_subnet=False)
        payload.metadata['subnet_ids'] = [removed]
        self.ovn_drv._process_remove_router_interface(
            resources.ROUTER_INTERFACE, events.AFTER_DELETE, self, payload)
        return self.l3_inst._nb_ovn.delete_nat_rule_in_lrouter

    def test_remove_ipv6_subnet_from_router_port_keeps_ipv4_snat(self):
        delete_nat = self._remove_subnet_from_dual_stack_router_port(
            removed='subnet-v6', remaining='subnet-v4')
        delete_nat.assert_not_called()

    def test_remove_ipv4_subnet_from_router_port_removes_its_snat(self):
        delete_nat = self._remove_subnet_from_dual_stack_router_port(
            removed='subnet-v4', remaining='subnet-v6')
        delete_nat.assert_called_once_with(
            'neutron-router-id', logical_ip='10.0.0.0/24',
            external_ip='192.168.1.1', type='snat')

    @mock.patch('neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb.ovn_client'
                '.OVNClient._get_router_ports')
    @mock.patch('neutron.db.extraroute_db.ExtraRoute_dbonly_mixin.'
                'update_router')
    def test_update_router_with_ext_gw(self, ur, grps):
        self._get_network.return_value = self.fake_ext_network
        self.l3_inst._nb_ovn.is_col_present.return_value = True
        ur.return_value = self.fake_router_with_ext_gw
        self.get_subnet.side_effect = lambda ctx, sid: {
            'ext-subnet-id': self.fake_ext_subnet}.get(sid, self.fake_subnet)
        self.get_port.return_value = self.fake_ext_gw_port
        grps.return_value = self.fake_router_ports

        payload = self._create_payload_for_router_update(
            self.fake_router_without_ext_gw, self.fake_router_with_ext_gw)
        self.ovn_drv._process_router_update(resources.ROUTER,
                                            events.AFTER_UPDATE,
                                            self, payload)

        self.l3_inst._nb_ovn.add_lrouter_port.assert_called_once_with(
            **self.fake_ext_gw_port_assert)
        self.l3_inst._nb_ovn.set_lrouter_port_in_lswitch_port.\
            assert_called_once_with(
                'gw-port-id', 'lrp-gw-port-id', is_gw_port=True,
                lsp_address=ovn_const.DEFAULT_ADDR_FOR_LSP_WITH_PEER)
        self.l3_inst._nb_ovn.add_static_route.assert_called_once_with(
            'neutron-router-id', ip_prefix=constants.IPv4_ANY,
            maintain_bfd=False,
            external_ids={ovn_const.OVN_ROUTER_IS_EXT_GW: 'true',
                          ovn_const.OVN_SUBNET_EXT_ID_KEY: 'ext-subnet-id',
                          ovn_const.OVN_LRSR_EXT_ID_KEY: 'true'},
            nexthop='192.168.1.254')
        self.l3_inst._nb_ovn.add_nat_rule_in_lrouter.assert_called_once_with(
            'neutron-router-id', type='snat',
            logical_ip='0.0.0.0/0', external_ip='192.168.1.1')
        self.bump_rev_p.assert_called_with(
            mock.ANY, self.fake_ext_gw_port,
            ovn_const.TYPE_ROUTER_PORTS)

    @mock.patch.object(utils, 'get_lrouter_ext_gw_static_route')
    @mock.patch('neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb.ovn_client'
                '.OVNClient._get_router_ports')
    @mock.patch('neutron.db.extraroute_db.ExtraRoute_dbonly_mixin.'
                'update_router')
    def test_update_router_ext_gw_change_subnet(self, ur,
                                                grps, mock_get_gw):
        self._get_network.return_value = self.fake_ext_network
        self.l3_inst._nb_ovn.is_col_present.return_value = True
        mock_get_gw.return_value = [mock.sentinel.GwRoute]
        fake_old_ext_subnet = {'id': 'old-ext-subnet-id',
                               'ip_version': 4,
                               'cidr': '192.168.2.0/24',
                               'gateway_ip': '192.168.2.254'}
        # Old gateway info with same network and different subnet
        self.get_router.return_value = (
            self.fake_router_with_ext_gw |
            {
                'external_gateway_info': {
                    'network_id': 'ext-network-id',
                    'external_fixed_ips': [
                        {'ip_address': '192.168.2.1',
                         'subnet_id': 'old-ext-subnet-id'}
                    ]
                },
                'gw_port_id': 'old-gw-port-id'
            }
        )
        ur.return_value = self.fake_router_with_ext_gw
        self.get_subnet.side_effect = lambda ctx, sid: {
            'ext-subnet-id': self.fake_ext_subnet,
            'old-ext-subnet-id': fake_old_ext_subnet}.get(sid,
                                                          self.fake_subnet)
        self.get_port.return_value = self.fake_ext_gw_port
        grps.return_value = self.fake_router_ports
        fake_old_ext_gw_port = self.fake_ext_gw_port.copy()
        fake_old_ext_gw_port['id'] = 'old-gw-port-id'
        self._get_router_gw_ports.return_value = None
        self._get_router_gw_ports.side_effect = [
            [fake_old_ext_gw_port],
            [fake_old_ext_gw_port],
            [self.fake_ext_gw_port],
            [self.fake_ext_gw_port],
        ]
        self.l3_inst._nb_ovn.get_lrouter.return_value = (
            fake_resources.FakeOVNRouter.from_neutron_router(
                self.fake_router_with_ext_gw))

        payload = self._create_payload_for_router_update(
            self.get_router.return_value, self.fake_router_with_ext_gw)
        self.ovn_drv._process_router_update(resources.ROUTER,
                                            events.AFTER_UPDATE,
                                            self, payload)

        # Check deleting old router gateway
        self.l3_inst._nb_ovn.delete_lrouter_ext_gw.assert_called_once_with(
            'neutron-router-id')

        # Check adding new router gateway
        self.l3_inst._nb_ovn.add_lrouter_port.assert_called_once_with(
            **self.fake_ext_gw_port_assert)
        self.l3_inst._nb_ovn.set_lrouter_port_in_lswitch_port.\
            assert_called_once_with(
                'gw-port-id', 'lrp-gw-port-id', is_gw_port=True,
                lsp_address=ovn_const.DEFAULT_ADDR_FOR_LSP_WITH_PEER)
        self.l3_inst._nb_ovn.add_static_route.assert_called_once_with(
            'neutron-router-id', ip_prefix=constants.IPv4_ANY,
            nexthop='192.168.1.254',
            maintain_bfd=False,
            external_ids={ovn_const.OVN_ROUTER_IS_EXT_GW: 'true',
                          ovn_const.OVN_SUBNET_EXT_ID_KEY: 'ext-subnet-id',
                          ovn_const.OVN_LRSR_EXT_ID_KEY: 'true'})
        self.l3_inst._nb_ovn.add_nat_rule_in_lrouter.assert_called_once_with(
            'neutron-router-id', type='snat', logical_ip='0.0.0.0/0',
            external_ip='192.168.1.1')

        self.bump_rev_p.assert_called_with(
            mock.ANY, self.fake_ext_gw_port,
            ovn_const.TYPE_ROUTER_PORTS)
        self.del_rev_p.assert_called_once_with(
            mock.ANY, 'old-gw-port-id', ovn_const.TYPE_ROUTER_PORTS)

    @mock.patch.object(utils, 'get_lrouter_ext_gw_static_route')
    @mock.patch('neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb.ovn_client.'
                'OVNClient._get_router_ports')
    @mock.patch('neutron.db.extraroute_db.ExtraRoute_dbonly_mixin.'
                'update_router')
    def test_update_router_ext_gw_change_ip_address(self, ur,
                                                    grps, mock_get_gw):
        self._get_network.return_value = self.fake_ext_network
        self.l3_inst._nb_ovn.is_col_present.return_value = True
        mock_get_gw.return_value = [mock.sentinel.GwRoute]
        # Old gateway info with same subnet and different ip address
        gr_value = copy.deepcopy(self.fake_router_with_ext_gw)
        gr_value['external_gateway_info'][
            'external_fixed_ips'][0]['ip_address'] = '192.168.1.2'
        gr_value['gw_port_id'] = 'old-gw-port-id'
        self.get_router.return_value = gr_value
        ur.return_value = self.fake_router_with_ext_gw
        self.get_subnet.side_effect = lambda ctx, sid: {
            'ext-subnet-id': self.fake_ext_subnet}.get(sid, self.fake_subnet)
        self.get_port.return_value = self.fake_ext_gw_port
        grps.return_value = self.fake_router_ports

        payload = self._create_payload_for_router_update(
            gr_value, self.fake_router_with_ext_gw)
        self.ovn_drv._process_router_update(resources.ROUTER,
                                            events.AFTER_UPDATE,
                                            self, payload)

        # Check deleting old router gateway
        self.l3_inst._nb_ovn.delete_lrouter_ext_gw.assert_called_once_with(
            'neutron-router-id')
        # Check adding new router gateway
        self.l3_inst._nb_ovn.add_lrouter_port.assert_called_once_with(
            **self.fake_ext_gw_port_assert)
        self.l3_inst._nb_ovn.set_lrouter_port_in_lswitch_port.\
            assert_called_once_with(
                'gw-port-id', 'lrp-gw-port-id', is_gw_port=True,
                lsp_address=ovn_const.DEFAULT_ADDR_FOR_LSP_WITH_PEER)
        self.l3_inst._nb_ovn.add_static_route.assert_called_once_with(
            'neutron-router-id', ip_prefix=constants.IPv4_ANY,
            nexthop='192.168.1.254',
            maintain_bfd=False,
            external_ids={ovn_const.OVN_ROUTER_IS_EXT_GW: 'true',
                          ovn_const.OVN_SUBNET_EXT_ID_KEY: 'ext-subnet-id',
                          ovn_const.OVN_LRSR_EXT_ID_KEY: 'true'})
        self.l3_inst._nb_ovn.add_nat_rule_in_lrouter.assert_called_once_with(
            'neutron-router-id', type='snat', logical_ip='0.0.0.0/0',
            external_ip='192.168.1.1')

    @mock.patch('neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb.'
                'ovn_client.OVNClient._get_v4_network_of_all_router_ports')
    @mock.patch('neutron.db.extraroute_db.ExtraRoute_dbonly_mixin.'
                'update_router')
    def test_update_router_ext_gw_no_change(self, ur, get_rps):
        router = {'router': {'name': 'router'}}
        nb_ovn = self.l3_inst._nb_ovn
        self.get_router.return_value = self.fake_router_with_ext_gw
        ur.return_value = self.fake_router_with_ext_gw
        nb_ovn.get_lrouter.return_value = (
            fake_resources.FakeOVNRouter.from_neutron_router(
                self.fake_router_with_ext_gw))

        self.l3_inst.update_router(self.context, 'router-id', router)

        nb_ovn.lrp_del.assert_not_called()
        nb_ovn.delete_static_routes.assert_not_called()
        nb_ovn.delete_nat_rule_in_lrouter.assert_not_called()
        nb_ovn.add_lrouter_port.assert_not_called()
        nb_ovn.set_lrouter_port_in_lswitch_port.assert_not_called()
        nb_ovn.add_static_route.assert_not_called()
        nb_ovn.add_nat_rule_in_lrouter.assert_not_called()

    @mock.patch('neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb.ovn_client'
                '.OVNClient._get_v4_network_of_all_router_ports')
    @mock.patch('neutron.db.extraroute_db.ExtraRoute_dbonly_mixin.'
                'update_router')
    @mock.patch('neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb.ovn_client'
                '.OVNClient._get_router_ports')
    def test_update_router_with_ext_gw_and_disabled_snat(self, grps, ur,
                                                         getv4nets):
        self.l3_inst._nb_ovn.is_col_present.return_value = True
        grps.return_value = self.fake_router_ports
        ur.return_value = self.fake_router_with_ext_gw
        ur.return_value['enable_snat'] = False
        self.get_subnet.side_effect = lambda ctx, sid: {
            'ext-subnet-id': self.fake_ext_subnet}.get(sid, self.fake_subnet)
        self.get_port.return_value = self.fake_ext_gw_port
        getv4nets.return_value = self.fake_router_ports
        self.nb_idl().ha_chassis_group_get.return_value.execute.\
            return_value = None

        payload = self._create_payload_for_router_update(
            self.fake_router_without_ext_gw, self.fake_router_with_ext_gw)

        self.ovn_drv._process_router_update(resources.ROUTER,
                                            events.AFTER_UPDATE,
                                            self, payload)

        # Need not check lsp and lrp here, it has been tested in other cases
        self.l3_inst._nb_ovn.add_static_route.assert_called_once_with(
            'neutron-router-id', ip_prefix=constants.IPv4_ANY,
            maintain_bfd=False,
            external_ids={ovn_const.OVN_ROUTER_IS_EXT_GW: 'true',
                          ovn_const.OVN_SUBNET_EXT_ID_KEY: 'ext-subnet-id',
                          ovn_const.OVN_LRSR_EXT_ID_KEY: 'true'},
            nexthop='192.168.1.254')
        self.l3_inst._nb_ovn.add_nat_rule_in_lrouter.assert_not_called()

    @mock.patch('neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb.ovn_client'
                '.OVNClient._get_router_ports')
    @mock.patch('neutron.db.extraroute_db.ExtraRoute_dbonly_mixin.'
                'update_router')
    def test_enable_snat(self, ur, grps):
        gr_value = copy.deepcopy(self.fake_router_with_ext_gw)
        gr_value['external_gateway_info']['enable_snat'] = False
        self.get_router.return_value = gr_value
        ur.return_value = self.fake_router_with_ext_gw
        self.l3_inst._nb_ovn.get_lrouter.return_value = (
            fake_resources.FakeOVNRouter.from_neutron_router(
                self.fake_router_with_ext_gw))
        self.get_subnet.side_effect = lambda ctx, sid: {
            'ext-subnet-id': self.fake_ext_subnet}.get(sid, self.fake_subnet)
        self.get_port.return_value = self.fake_ext_gw_port
        grps.return_value = self.fake_router_ports

        payload = self._create_payload_for_router_update(
            self.fake_router_with_ext_gw, ur.return_value)
        self.ovn_drv._process_router_update(resources.ROUTER,
                                            events.AFTER_UPDATE,
                                            self, payload)

        self.l3_inst._nb_ovn.delete_static_routes.assert_not_called()
        self.l3_inst._nb_ovn.delete_nat_rule_in_lrouter.assert_not_called()
        self.l3_inst._nb_ovn.add_static_route.assert_not_called()
        self.l3_inst._nb_ovn.add_nat_rule_in_lrouter.assert_called_once_with(
            'neutron-router-id', type='snat', logical_ip='0.0.0.0/0',
            external_ip='192.168.1.1')

    @mock.patch('neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb.'
                'ovn_client.OVNClient._check_external_ips_changed')
    @mock.patch.object(utils, 'get_lrouter_snats')
    @mock.patch.object(utils, 'get_lrouter_ext_gw_static_route')
    @mock.patch('neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb.'
                'ovn_client.OVNClient._get_router_ports')
    @mock.patch('neutron.db.extraroute_db.ExtraRoute_dbonly_mixin.'
                'update_router')
    def test_disable_snat(self, ur, grps, mock_get_gw, mock_snats,
                          mock_ext_ips):
        mock_get_gw.return_value = [mock.sentinel.GwRoute]
        mock_snats.return_value = [mock.sentinel.NAT]
        mock_ext_ips.return_value = False
        self.get_router.return_value = self.fake_router_with_ext_gw
        ur.return_value = copy.deepcopy(self.fake_router_with_ext_gw)
        ur.return_value['enable_snat'] = False
        self.get_subnet.side_effect = lambda ctx, sid: {
            'ext-subnet-id': self.fake_ext_subnet}.get(sid, self.fake_subnet)
        self.get_port.return_value = self.fake_ext_gw_port
        grps.return_value = self.fake_router_ports
        self.l3_inst._nb_ovn.get_lrouter.return_value = (
            fake_resources.FakeOVNRouter.from_neutron_router(
                self.fake_router_with_ext_gw))

        payload = self._create_payload_for_router_update(
            self.fake_router_with_ext_gw, ur.return_value)
        self.ovn_drv._process_router_update(resources.ROUTER,
                                            events.AFTER_UPDATE,
                                            self, payload)

        nb_ovn = self.l3_inst._nb_ovn
        nb_ovn.delete_static_routes.assert_not_called()
        nb_ovn.delete_nat_rule_in_lrouter.assert_called_once_with(
            'neutron-router-id', type='snat', logical_ip='0.0.0.0/0',
            external_ip='192.168.1.1')
        nb_ovn.add_static_route.assert_not_called()
        nb_ovn.add_nat_rule_in_lrouter.assert_not_called()

    def test_create_floatingip(self):
        self.l3_inst._nb_ovn.is_col_present.return_value = True
        self._get_floatingip.return_value = {'floating_port_id': 'fip-port-id'}
        payload = events.DBEventPayload(
            self.context, states=(self.fake_floating_ip,),
            resource_id=self.fake_floating_ip['id'],
            request_body={'floatingip': self.fake_floating_ip})
        self.ovn_drv._process_floatingip_create(resources.FLOATING_IP,
                                                events.AFTER_CREATE,
                                                self, payload)
        expected_ext_ids = {
            ovn_const.OVN_FIP_EXT_ID_KEY: self.fake_floating_ip['id'],
            ovn_const.OVN_REV_NUM_EXT_ID_KEY: '1',
            ovn_const.OVN_FIP_PORT_EXT_ID_KEY:
                self.fake_floating_ip['port_id'],
            ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY: utils.ovn_name(
                self.fake_floating_ip['router_id']),
            ovn_const.OVN_FIP_EXT_MAC_KEY: 'aa:aa:aa:aa:aa:aa',
            ovn_const.OVN_FIP_NET_ID:
                self.fake_floating_ip['floating_network_id']}
        self.l3_inst._nb_ovn.add_nat_rule_in_lrouter.assert_called_once_with(
            'neutron-router-id',
            nat_uuid=self.fake_floating_ip['id'],
            type='dnat_and_snat',
            logical_ip='10.0.0.10',
            external_ip='192.168.0.10',
            logical_port='port_id',
            external_ids=expected_ext_ids,
            options={'stateless': 'false'},
        )

    def test_create_floatingip_distributed(self):
        self.l3_inst._nb_ovn.is_col_present.return_value = True
        self.get_port.return_value = {'mac_address': '00:01:02:03:04:05',
                                      'network_id': 'port-network-id'}
        self._get_floatingip.return_value = {'floating_port_id': 'fip-port-id'}
        config.cfg.CONF.set_override(
            'enable_distributed_floating_ip', True, group='ovn')
        payload = events.DBEventPayload(
            self.context, states=(self.fake_floating_ip,),
            resource_id=self.fake_floating_ip['id'],
            request_body={'floatingip': self.fake_floating_ip})
        self.ovn_drv._process_floatingip_create(resources.FLOATING_IP,
                                                events.AFTER_CREATE,
                                                self, payload)
        expected_ext_ids = {
            ovn_const.OVN_FIP_EXT_ID_KEY: self.fake_floating_ip['id'],
            ovn_const.OVN_REV_NUM_EXT_ID_KEY: '1',
            ovn_const.OVN_FIP_PORT_EXT_ID_KEY:
                self.fake_floating_ip['port_id'],
            ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY: utils.ovn_name(
                self.fake_floating_ip['router_id']),
            ovn_const.OVN_FIP_EXT_MAC_KEY: '00:01:02:03:04:05',
            ovn_const.OVN_FIP_NET_ID:
                self.fake_floating_ip['floating_network_id']}
        self.l3_inst._nb_ovn.add_nat_rule_in_lrouter.assert_called_once_with(
            'neutron-router-id',
            nat_uuid=self.fake_floating_ip['id'],
            type='dnat_and_snat', logical_ip='10.0.0.10',
            external_ip='192.168.0.10', external_mac='00:01:02:03:04:05',
            logical_port='port_id',
            external_ids=expected_ext_ids,
            gateway_port=mock.ANY,
            options={'stateless': 'false'},
        )

    def test_create_floatingip_distributed_logical_port_down(self):
        # Check that when the port is down, the external_mac field is not
        # populated. This falls back to centralized routing for ports that
        # are not bound to a chassis.
        self.l3_inst._nb_ovn.is_col_present.return_value = True
        self.l3_inst._nb_ovn.lsp_get_up.return_value.execute.return_value = (
            False)
        self.get_port.return_value = {'mac_address': '00:01:02:03:04:05'}
        self._get_floatingip.return_value = {'floating_port_id': 'fip-port-id'}
        config.cfg.CONF.set_override(
            'enable_distributed_floating_ip', True, group='ovn')
        payload = events.DBEventPayload(
            self.context, states=(self.fake_floating_ip,),
            resource_id=self.fake_floating_ip['id'],
            request_body={'floatingip': self.fake_floating_ip})
        self.ovn_drv._process_floatingip_create(resources.FLOATING_IP,
                                                events.AFTER_CREATE,
                                                self, payload)
        expected_ext_ids = {
            ovn_const.OVN_FIP_EXT_ID_KEY: self.fake_floating_ip['id'],
            ovn_const.OVN_REV_NUM_EXT_ID_KEY: '1',
            ovn_const.OVN_FIP_PORT_EXT_ID_KEY:
                self.fake_floating_ip['port_id'],
            ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY: utils.ovn_name(
                self.fake_floating_ip['router_id']),
            ovn_const.OVN_FIP_EXT_MAC_KEY: '00:01:02:03:04:05',
            ovn_const.OVN_FIP_NET_ID:
                self.fake_floating_ip['floating_network_id']}
        self.l3_inst._nb_ovn.add_nat_rule_in_lrouter.assert_called_once_with(
            'neutron-router-id',
            nat_uuid=self.fake_floating_ip['id'],
            type='dnat_and_snat', logical_ip='10.0.0.10',
            external_ip='192.168.0.10',
            logical_port='port_id',
            external_ids=expected_ext_ids,
            gateway_port=mock.ANY,
            options={'stateless': 'false'},
        )

    def test_create_floatingip_external_ip_present_in_nat_rule(self):
        self.l3_inst._nb_ovn.is_col_present.return_value = True
        self._get_floatingip.return_value = {'floating_port_id': 'fip-port-id'}
        self.l3_inst._nb_ovn.get_lrouter_nat_rules.return_value = [
            {'external_ip': '192.168.0.10', 'logical_ip': '10.0.0.6',
             'type': 'dnat_and_snat', 'uuid': 'uuid1'}]
        payload = events.DBEventPayload(
            self.context, states=(self.fake_floating_ip,),
            resource_id=self.fake_floating_ip['id'],
            request_body={'floatingip': self.fake_floating_ip})
        self.ovn_drv._process_floatingip_create(resources.FLOATING_IP,
                                                events.AFTER_CREATE,
                                                self, payload)
        expected_ext_ids = {
            ovn_const.OVN_FIP_EXT_ID_KEY: self.fake_floating_ip['id'],
            ovn_const.OVN_REV_NUM_EXT_ID_KEY: '1',
            ovn_const.OVN_FIP_PORT_EXT_ID_KEY:
                self.fake_floating_ip['port_id'],
            ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY: utils.ovn_name(
                self.fake_floating_ip['router_id']),
            ovn_const.OVN_FIP_EXT_MAC_KEY: 'aa:aa:aa:aa:aa:aa',
            ovn_const.OVN_FIP_NET_ID:
                self.fake_floating_ip['floating_network_id']}
        self.l3_inst._nb_ovn.add_nat_rule_in_lrouter.assert_called_once_with(
            'neutron-router-id',
            nat_uuid=self.fake_floating_ip['id'],
            type='dnat_and_snat',
            logical_ip='10.0.0.10',
            external_ip='192.168.0.10',
            logical_port='port_id',
            external_ids=expected_ext_ids,
            options={'stateless': 'false'},
        )

    def test_create_floatingip_external_ip_present_type_snat(self):
        self.l3_inst._nb_ovn.is_col_present.return_value = True
        self._get_floatingip.return_value = {'floating_port_id': 'fip-port-id'}
        self.l3_inst._nb_ovn.get_lrouter_nat_rules.return_value = [
            {'external_ip': '192.168.0.10', 'logical_ip': '10.0.0.0/24',
             'type': 'snat', 'uuid': 'uuid1'}]
        payload = events.DBEventPayload(
            self.context, states=(self.fake_floating_ip,),
            resource_id=self.fake_floating_ip['id'],
            request_body={'floatingip': self.fake_floating_ip})
        self.ovn_drv._process_floatingip_create(resources.FLOATING_IP,
                                                events.AFTER_CREATE,
                                                self, payload)
        self.l3_inst._nb_ovn.set_nat_rule_in_lrouter.assert_not_called()
        expected_ext_ids = {
            ovn_const.OVN_FIP_EXT_ID_KEY: self.fake_floating_ip['id'],
            ovn_const.OVN_REV_NUM_EXT_ID_KEY: '1',
            ovn_const.OVN_FIP_PORT_EXT_ID_KEY:
                self.fake_floating_ip['port_id'],
            ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY: utils.ovn_name(
                self.fake_floating_ip['router_id']),
            ovn_const.OVN_FIP_EXT_MAC_KEY: 'aa:aa:aa:aa:aa:aa',
            ovn_const.OVN_FIP_NET_ID:
                self.fake_floating_ip['floating_network_id']}
        self.l3_inst._nb_ovn.add_nat_rule_in_lrouter.assert_called_once_with(
            'neutron-router-id',
            nat_uuid=self.fake_floating_ip['id'],
            type='dnat_and_snat',
            logical_ip='10.0.0.10',
            external_ip='192.168.0.10',
            logical_port='port_id',
            external_ids=expected_ext_ids,
            options={'stateless': 'false'},
        )

    def test_create_floatingip_lsp_external_id(self):
        foo_lport = fake_resources.FakeOvsdbRow.create_one_ovsdb_row()
        foo_lport.uuid = 'foo-port'
        self.l3_inst._nb_ovn.get_lswitch_port.return_value = foo_lport
        payload = events.DBEventPayload(
            self.context, states=(self.fake_floating_ip,),
            resource_id=self.fake_floating_ip['id'],
            request_body={'floatingip': self.fake_floating_ip})
        self.ovn_drv._process_floatingip_create(resources.FLOATING_IP,
                                                events.AFTER_CREATE,
                                                self, payload)
        calls = [mock.call(
            'Logical_Switch_Port',
            'foo-port',
            ('external_ids', {ovn_const.OVN_PORT_FIP_EXT_ID_KEY:
                              '192.168.0.10'}))]
        self.l3_inst._nb_ovn.db_set.assert_has_calls(calls)

    def test_create_floatingip_lb_member_fip(self):
        config.cfg.CONF.set_override(
            'enable_distributed_floating_ip', True, group='ovn')
        # Stop this mock.
        self.mock_is_lb_member_fip.stop()
        self.get_port.return_value = self.member_port
        self.l3_inst._nb_ovn.is_col_present.return_value = True
        self.l3_inst._nb_ovn.lookup.return_value = self.lb_network
        self.l3_inst._nb_ovn.get_lswitch_port.return_value = self.member_lsp
        payload = events.DBEventPayload(
            self.context, states=(self.fake_floating_ip,),
            resource_id=self.fake_floating_ip['id'],
            request_body={'floatingip': self.fake_floating_ip})
        self.ovn_drv._process_floatingip_create(resources.FLOATING_IP,
                                                events.AFTER_CREATE,
                                                self, payload)
        fip = self.fake_floating_ip
        # Validate that there is no external_mac and logical_port while
        # setting the NAT entry.
        expected_ext_ids = {
              ovn_const.OVN_FIP_EXT_ID_KEY: fip['id'],
              ovn_const.OVN_REV_NUM_EXT_ID_KEY: mock.ANY,
              ovn_const.OVN_FIP_PORT_EXT_ID_KEY: fip['port_id'],
              ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY: 'neutron-router-id',
              ovn_const.OVN_FIP_EXT_MAC_KEY: self.member_port['mac_address'],
              ovn_const.OVN_FIP_NET_ID: fip['floating_network_id']}
        self.l3_inst._nb_ovn.add_nat_rule_in_lrouter.assert_called_once_with(
            'neutron-router-id',
            nat_uuid=self.fake_floating_ip['id'],
            external_ip='192.168.0.10',
            logical_ip='10.0.0.10',
            type='dnat_and_snat',
            external_ids=expected_ext_ids,
            gateway_port=mock.ANY,
            options={'stateless': 'false'},
        )

    def test_create_floatingip_lb_vip_fip(self):
        config.cfg.CONF.set_override(
            'enable_distributed_floating_ip', True, group='ovn')
        self.get_subnet.return_value = self.member_subnet
        self.l3_inst._nb_ovn.is_col_present.return_value = True
        self.l3_inst._nb_ovn.get_lswitch_port.return_value = self.lb_vip_lsp
        self.l3_inst._nb_ovn.db_find_rows.return_value.execute.side_effect = [
            [self.ovn_lb],
            [self.lb_network],
            [self.fake_ovn_nat_rule],
        ]
        self.l3_inst._nb_ovn.lookup.return_value = self.lb_network
        payload = events.DBEventPayload(
            self.context, states=(self.fake_floating_ip,),
            resource_id=self.fake_floating_ip['id'],
            request_body={'floatingip': self.fake_floating_ip})
        self.ovn_drv._process_floatingip_create(resources.FLOATING_IP,
                                                events.AFTER_CREATE,
                                                self, payload)
        fip = self.fake_floating_ip
        expected_ext_ids = {
              ovn_const.OVN_FIP_EXT_ID_KEY: fip['id'],
              ovn_const.OVN_REV_NUM_EXT_ID_KEY: mock.ANY,
              ovn_const.OVN_FIP_PORT_EXT_ID_KEY: fip['port_id'],
              ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY: 'neutron-router-id',
              ovn_const.OVN_FIP_EXT_MAC_KEY: self.member_port['mac_address'],
              ovn_const.OVN_FIP_NET_ID: fip['floating_network_id']}

        self.l3_inst._nb_ovn.add_nat_rule_in_lrouter.assert_called_once_with(
            'neutron-router-id',
            nat_uuid=self.fake_floating_ip['id'],
            external_ip='192.168.0.10',
            external_mac='aa:aa:aa:aa:aa:aa',
            logical_ip='10.0.0.10',
            logical_port='port_id',
            type='dnat_and_snat',
            external_ids=expected_ext_ids,
            gateway_port=mock.ANY,
            options={'stateless': 'false'},
        )
        self.l3_inst._nb_ovn.db_find_rows.assert_called_with(
            'NAT', ('external_ids', '=', {ovn_const.OVN_FIP_PORT_EXT_ID_KEY:
                                          self.member_lsp.name}))
        # Validate that it clears external_mac/logical_port for member NAT.
        self.l3_inst._nb_ovn.db_clear.assert_has_calls([
            mock.call('NAT', self.fake_ovn_nat_rule.uuid, 'external_mac'),
            mock.call('NAT', self.fake_ovn_nat_rule.uuid, 'logical_port')])

    def _test_create_floatingip_gateway_port_option(
            self, distributed_fip, has_hcg=False):
        _nb_ovn = self.l3_inst._nb_ovn
        _nb_ovn.is_col_present.return_value = True
        self._get_floatingip.return_value = {'floating_port_id': 'fip-port-id'}
        _nb_ovn.get_lrouter_nat_rules.return_value = [
            {'external_ip': '192.168.0.10', 'logical_ip': '10.0.0.0/24',
             'type': 'snat', 'uuid': 'uuid1'}]
        ha_chassis_group = ['fake-hcg-uuid'] if has_hcg else []
        lrp = fake_resources.FakeOvsdbRow.create_one_ovsdb_row(
            attrs={'options': {},
                   'ha_chassis_group': ha_chassis_group})
        _nb_ovn.get_lrouter_port.return_value = lrp
        self.l3_inst.get_router.return_value = self.fake_router_with_ext_gw

        payload = events.DBEventPayload(
            self.context, states=(self.fake_floating_ip,),
            resource_id=self.fake_floating_ip['id'],
            request_body={'floatingip': self.fake_floating_ip})
        with mock.patch(
                'neutron.conf.plugins.ml2.drivers.ovn.ovn_conf.'
                'is_ovn_distributed_floating_ip',
                return_value=distributed_fip):
            self.ovn_drv._process_floatingip_create(resources.FLOATING_IP,
                                                    events.AFTER_CREATE,
                                                    self, payload)
        _nb_ovn.set_nat_rule_in_lrouter.assert_not_called()

        expected_ext_ids = {
            ovn_const.OVN_FIP_EXT_ID_KEY: self.fake_floating_ip['id'],
            ovn_const.OVN_REV_NUM_EXT_ID_KEY: '1',
            ovn_const.OVN_FIP_PORT_EXT_ID_KEY:
                self.fake_floating_ip['port_id'],
            ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY: utils.ovn_name(
                self.fake_floating_ip['router_id']),
            ovn_const.OVN_FIP_EXT_MAC_KEY: 'aa:aa:aa:aa:aa:aa',
            ovn_const.OVN_FIP_NET_ID:
                self.fake_floating_ip['floating_network_id']}

        expected_kwargs = {
            'nat_uuid': self.fake_floating_ip['id'],
            'type': 'dnat_and_snat',
            'logical_ip': '10.0.0.10',
            'external_ip': '192.168.0.10',
            'logical_port': 'port_id',
            'external_ids': expected_ext_ids,
            'options': {'stateless': 'false'},
        }
        if distributed_fip and has_hcg:
            expected_kwargs['gateway_port'] = lrp.uuid
        if distributed_fip:
            expected_kwargs['external_mac'] = 'aa:aa:aa:aa:aa:aa'
        _nb_ovn.add_nat_rule_in_lrouter.assert_called_once_with(
            'neutron-router-id', **expected_kwargs)

    def test_create_floatingip_with_gateway_port(self):
        self._test_create_floatingip_gateway_port_option(
            distributed_fip=True, has_hcg=True)

    def test_create_floatingip_without_gateway_port(self):
        self._test_create_floatingip_gateway_port_option(
            distributed_fip=False)

    def test_create_floatingip_no_gateway_port_dfip_without_hcg(self):
        self._test_create_floatingip_gateway_port_option(
            distributed_fip=True, has_hcg=False)

    @mock.patch('neutron.db.l3_db.L3_NAT_dbonly_mixin._delete_floatingip')
    def test_delete_floatingip(self, df):
        def _delete_and_publish(context, fip_id):
            registry.publish(
                resources.FLOATING_IP, events.AFTER_DELETE, self,
                payload=events.DBEventPayload(
                    context,
                    states=(self.fake_floating_ip,),
                    resource_id=fip_id))
            return self.fake_floating_ip
        df.side_effect = _delete_and_publish
        nb_ovn = self.l3_inst._nb_ovn
        nb_ovn.get_floatingip.return_value = (
            self.fake_ovn_nat_rule)
        self.l3_inst.delete_floatingip(self.context, 'floatingip-id')
        nb_ovn.delete_nat_rule_in_lrouter.assert_called_once_with(
            'neutron-router-id',
            type='dnat_and_snat',
            logical_ip='10.0.0.10',
            external_ip='192.168.0.10')

    @mock.patch('neutron.db.l3_db.L3_NAT_dbonly_mixin._delete_floatingip')
    def test_delete_floatingip_lb_vip_fip(self, df):
        def _delete_and_publish(context, fip_id):
            registry.publish(
                resources.FLOATING_IP, events.AFTER_DELETE, self,
                payload=events.DBEventPayload(
                    context,
                    states=(self.fake_floating_ip,),
                    resource_id=fip_id))
            return self.fake_floating_ip
        df.side_effect = _delete_and_publish
        config.cfg.CONF.set_override(
            'enable_distributed_floating_ip', True, group='ovn')
        self.get_subnet.return_value = self.member_subnet
        nb_ovn = self.l3_inst._nb_ovn
        nb_ovn.get_floatingip.return_value = (
            self.fake_ovn_nat_rule)
        nb_ovn.get_lswitch_port.return_value = self.lb_vip_lsp
        nb_ovn.db_find_rows.return_value.execute.side_effect = [
            [self.ovn_lb],
            [self.lb_network],
            [self.fake_ovn_nat_rule],
        ]
        nb_ovn.lookup.return_value = self.lb_network
        fip_mac = 'fa:16:3e:fc:39:29'
        self.fake_ovn_nat_rule.external_ids[
            ovn_const.OVN_FIP_EXT_MAC_KEY] = fip_mac

        self.l3_inst.delete_floatingip(self.context, 'floatingip-id')
        nb_ovn.delete_nat_rule_in_lrouter.assert_called_once_with(
            'neutron-router-id',
            type='dnat_and_snat',
            logical_ip='10.0.0.10',
            external_ip='192.168.0.10')
        nb_ovn.db_find_rows.assert_called_with(
            'NAT', ('external_ids', '=',
                    {ovn_const.OVN_FIP_PORT_EXT_ID_KEY: self.member_lsp.name}))
        self.l3_inst._plugin.get_port.assert_called_once_with(
            mock.ANY, self.member_lsp.name)
        # Validate that it adds external_mac/logical_port back.
        nb_ovn.db_set.assert_has_calls([
            mock.call('NAT', self.fake_ovn_nat_rule.uuid,
                      ('logical_port', self.member_lsp.name)),
            mock.call('NAT', self.fake_ovn_nat_rule.uuid,
                      ('external_mac', fip_mac))])

    @mock.patch('neutron.db.l3_db.L3_NAT_dbonly_mixin._delete_floatingip')
    def test_delete_floatingip_lsp_external_id(self, df):
        def _delete_and_publish(context, fip_id):
            registry.publish(
                resources.FLOATING_IP, events.AFTER_DELETE, self,
                payload=events.DBEventPayload(
                    context,
                    states=(self.fake_floating_ip,),
                    resource_id=fip_id))
            return self.fake_floating_ip
        df.side_effect = _delete_and_publish
        self.l3_inst._nb_ovn.get_floatingip.return_value = (
            self.fake_ovn_nat_rule)

        foo_lport = fake_resources.FakeOvsdbRow.create_one_ovsdb_row()
        foo_lport.uuid = 'foo-port'
        foo_lport.external_ids = {
            ovn_const.OVN_PORT_FIP_EXT_ID_KEY: 'foo-port'}
        self.l3_inst._nb_ovn.get_lswitch_port.return_value = foo_lport

        self.l3_inst.delete_floatingip(self.context, 'floatingip-id')
        calls = [mock.call(
            'Logical_Switch_Port', 'foo-port',
            'external_ids', ovn_const.OVN_PORT_FIP_EXT_ID_KEY)]
        self.l3_inst._nb_ovn.db_remove.assert_has_calls(calls)

    @mock.patch('neutron.db.l3_db.L3_NAT_dbonly_mixin._delete_floatingip')
    def test_delete_floatingip_no_lsp_external_id(self, df):
        def _delete_and_publish(context, fip_id):
            registry.publish(
                resources.FLOATING_IP, events.AFTER_DELETE, self,
                payload=events.DBEventPayload(
                    context,
                    states=(self.fake_floating_ip,),
                    resource_id=fip_id))
            return self.fake_floating_ip
        df.side_effect = _delete_and_publish
        self.l3_inst._nb_ovn.get_floatingip.return_value = (
            self.fake_ovn_nat_rule)
        self.l3_inst._nb_ovn.get_lswitch_port.return_value = None
        self.l3_inst.delete_floatingip(self.context, 'floatingip-id')
        self.l3_inst._nb_ovn.db_remove.assert_not_called()

    @mock.patch('neutron.db.extraroute_db.ExtraRoute_dbonly_mixin.'
                'update_floatingip')
    def test_update_floatingip(self, uf):
        nb_ovn = self.l3_inst._nb_ovn
        nb_ovn.is_col_present.return_value = True
        uf.return_value = self.fake_floating_ip_new
        nb_ovn.get_floatingip.return_value = (
            self.fake_ovn_nat_rule)
        fip = {l3_def.FLOATINGIP: {'port_id': 'port1'}}
        payload = events.DBEventPayload(
            self.context,
            states=(self.fake_floating_ip_new, self.fake_floating_ip_new),
            resource_id=self.fake_floating_ip_new['id'],
            request_body=fip)
        self.ovn_drv._process_floatingip_update(resources.FLOATING_IP,
                                                events.AFTER_UPDATE,
                                                self, payload)
        nb_ovn.delete_nat_rule_in_lrouter.assert_called_once_with(
            'neutron-router-id',
            type='dnat_and_snat',
            logical_ip='10.0.0.10',
            external_ip='192.168.0.10')
        expected_ext_ids = {
            ovn_const.OVN_FIP_EXT_ID_KEY: self.fake_floating_ip_new['id'],
            ovn_const.OVN_REV_NUM_EXT_ID_KEY: '1',
            ovn_const.OVN_FIP_PORT_EXT_ID_KEY:
                self.fake_floating_ip_new['port_id'],
            ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY: utils.ovn_name(
                self.fake_floating_ip_new['router_id']),
            ovn_const.OVN_FIP_EXT_MAC_KEY: 'aa:aa:aa:aa:aa:aa',
            ovn_const.OVN_FIP_NET_ID:
                self.fake_floating_ip['floating_network_id']}
        self.l3_inst._nb_ovn.add_nat_rule_in_lrouter.assert_called_once_with(
            'neutron-new-router-id',
            nat_uuid=self.fake_floating_ip_new['id'],
            type='dnat_and_snat',
            logical_ip='10.10.10.10',
            external_ip='192.168.0.10',
            logical_port='new-port_id',
            external_ids=expected_ext_ids,
            options={'stateless': 'false'},
        )

    @mock.patch.object(extraroute_db.ExtraRoute_dbonly_mixin,
                       'update_floatingip')
    def test_update_floatingip_qos(self, uf):
        nb_ovn = self.l3_inst._nb_ovn
        nb_ovn.is_col_present.return_value = True
        uf.return_value = self.fake_floating_ip_new
        nb_ovn.get_floatingip.return_value = (
            self.fake_ovn_nat_rule)
        fip = {l3_def.FLOATINGIP: {qos_consts.QOS_POLICY_ID: 'qos_id_1'}}
        payload = events.DBEventPayload(
            self.context,
            states=(self.fake_floating_ip_new, self.fake_floating_ip_new),
            resource_id=self.fake_floating_ip_new['id'],
            request_body=fip)
        with mock.patch.object(self.l3_inst._ovn_client._qos_driver,
                               'update_floatingip') as ufip:
            self.ovn_drv._process_floatingip_update(resources.FLOATING_IP,
                                                    events.AFTER_UPDATE,
                                                    self, payload)
        nb_ovn.delete_nat_rule_in_lrouter.assert_not_called()
        nb_ovn.add_nat_rule_in_lrouter.assert_not_called()
        ufip.assert_called_once_with(
            mock.ANY, mock.ANY, self.fake_floating_ip_new)

    @mock.patch('neutron.db.extraroute_db.ExtraRoute_dbonly_mixin.'
                'update_floatingip')
    def test_update_floatingip_associate(self, uf):
        self.l3_inst._nb_ovn.is_col_present.return_value = True
        self.fake_floating_ip.update({'fixed_port_id': None})
        uf.return_value = self.fake_floating_ip_new
        fip = {l3_def.FLOATINGIP: {'port_id': 'port1'}}
        payload = events.DBEventPayload(
            self.context,
            states=(self.fake_floating_ip_new, self.fake_floating_ip_new),
            resource_id=self.fake_floating_ip_new['id'],
            request_body=fip)
        self.ovn_drv._process_floatingip_update(resources.FLOATING_IP,
                                                events.AFTER_UPDATE,
                                                self, payload)
        self.l3_inst._nb_ovn.delete_nat_rule_in_lrouter.assert_not_called()
        expected_ext_ids = {
            ovn_const.OVN_FIP_EXT_ID_KEY: self.fake_floating_ip_new['id'],
            ovn_const.OVN_REV_NUM_EXT_ID_KEY: '1',
            ovn_const.OVN_FIP_PORT_EXT_ID_KEY:
                self.fake_floating_ip_new['port_id'],
            ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY: utils.ovn_name(
                self.fake_floating_ip_new['router_id']),
            ovn_const.OVN_FIP_EXT_MAC_KEY: 'aa:aa:aa:aa:aa:aa',
            ovn_const.OVN_FIP_NET_ID:
                self.fake_floating_ip['floating_network_id']}
        self.l3_inst._nb_ovn.add_nat_rule_in_lrouter.assert_called_once_with(
            'neutron-new-router-id',
            nat_uuid=self.fake_floating_ip_new['id'],
            type='dnat_and_snat',
            logical_ip='10.10.10.10',
            external_ip='192.168.0.10',
            logical_port='new-port_id',
            external_ids=expected_ext_ids,
            options={'stateless': 'false'},
        )

    @mock.patch('neutron.db.db_base_plugin_v2.NeutronDbPluginV2.get_network')
    @mock.patch('neutron.db.extraroute_db.ExtraRoute_dbonly_mixin.'
                'update_floatingip')
    def test_update_floatingip_associate_distributed(self, uf, gn):
        self.l3_inst._nb_ovn.is_col_present.return_value = True
        self.fake_floating_ip.update({'fixed_port_id': None})
        self.get_port.return_value = {'mac_address': '00:01:02:03:04:05',
                                      'network_id': 'port-network-id'}
        uf.return_value = self.fake_floating_ip_new

        fake_network_vlan = self.fake_network
        fake_network_vlan[pnet.NETWORK_TYPE] = constants.TYPE_FLAT
        gn.return_value = fake_network_vlan

        config.cfg.CONF.set_override(
            'enable_distributed_floating_ip', True, group='ovn')
        fip = {l3_def.FLOATINGIP: {'port_id': 'port1'}}
        payload = events.DBEventPayload(
            self.context,
            states=(self.fake_floating_ip_new, self.fake_floating_ip_new),
            resource_id=self.fake_floating_ip_new['id'],
            request_body=fip)
        self.ovn_drv._process_floatingip_update(resources.FLOATING_IP,
                                                events.AFTER_UPDATE,
                                                self, payload)
        self.l3_inst._nb_ovn.delete_nat_rule_in_lrouter.assert_not_called()
        expected_ext_ids = {
            ovn_const.OVN_FIP_EXT_ID_KEY: self.fake_floating_ip_new['id'],
            ovn_const.OVN_REV_NUM_EXT_ID_KEY: '1',
            ovn_const.OVN_FIP_PORT_EXT_ID_KEY:
                self.fake_floating_ip_new['port_id'],
            ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY: utils.ovn_name(
                self.fake_floating_ip_new['router_id']),
            ovn_const.OVN_FIP_EXT_MAC_KEY: '00:01:02:03:04:05',
            ovn_const.OVN_FIP_NET_ID:
                self.fake_floating_ip['floating_network_id']}
        self.l3_inst._nb_ovn.add_nat_rule_in_lrouter.assert_called_once_with(
            'neutron-new-router-id',
            nat_uuid=self.fake_floating_ip_new['id'],
            type='dnat_and_snat',
            logical_ip='10.10.10.10', external_ip='192.168.0.10',
            external_mac='00:01:02:03:04:05', logical_port='new-port_id',
            external_ids=expected_ext_ids,
            gateway_port=mock.ANY,
            options={'stateless': 'false'},
        )

    @mock.patch('neutron.db.extraroute_db.ExtraRoute_dbonly_mixin.'
                'update_floatingip')
    def test_update_floatingip_association_empty_update(self, uf):
        nb_ovn = self.l3_inst._nb_ovn
        nb_ovn.is_col_present.return_value = True
        nb_ovn.get_floatingip.return_value = (
            self.fake_ovn_nat_rule)
        self.fake_floating_ip.update({'fixed_port_id': 'foo'})
        self.fake_floating_ip_new.update({'port_id': 'foo'})
        uf.return_value = self.fake_floating_ip_new
        fip = {l3_def.FLOATINGIP: {'port_id': 'port1'}}
        payload = events.DBEventPayload(
            self.context,
            states=(self.fake_floating_ip_new, self.fake_floating_ip_new),
            resource_id=self.fake_floating_ip_new['id'],
            request_body=fip)
        self.ovn_drv._process_floatingip_update(resources.FLOATING_IP,
                                                events.AFTER_UPDATE,
                                                self, payload)
        nb_ovn.delete_nat_rule_in_lrouter.assert_called_once_with(
            'neutron-router-id',
            type='dnat_and_snat',
            logical_ip='10.0.0.10',
            external_ip='192.168.0.10')
        expected_ext_ids = {
            ovn_const.OVN_FIP_EXT_ID_KEY: self.fake_floating_ip_new['id'],
            ovn_const.OVN_REV_NUM_EXT_ID_KEY: '1',
            ovn_const.OVN_FIP_PORT_EXT_ID_KEY:
                self.fake_floating_ip_new['port_id'],
            ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY: utils.ovn_name(
                self.fake_floating_ip_new['router_id']),
            ovn_const.OVN_FIP_EXT_MAC_KEY: 'aa:aa:aa:aa:aa:aa',
            ovn_const.OVN_FIP_NET_ID:
                self.fake_floating_ip['floating_network_id']}
        self.l3_inst._nb_ovn.add_nat_rule_in_lrouter.assert_called_once_with(
            'neutron-new-router-id',
            nat_uuid=self.fake_floating_ip_new['id'],
            type='dnat_and_snat',
            logical_ip='10.10.10.10',
            external_ip='192.168.0.10',
            logical_port='foo',
            external_ids=expected_ext_ids,
            options={'stateless': 'false'},
        )

    @mock.patch('neutron.db.extraroute_db.ExtraRoute_dbonly_mixin.'
                'update_floatingip')
    def test_update_floatingip_reassociate_to_same_port_diff_fixed_ip(
            self, uf):
        nb_ovn = self.l3_inst._nb_ovn
        nb_ovn.is_col_present.return_value = True
        nb_ovn.get_floatingip.return_value = (
            self.fake_ovn_nat_rule)
        self.fake_floating_ip_new.update({'port_id': 'port_id',
                                          'fixed_port_id': 'port_id'})
        uf.return_value = self.fake_floating_ip_new
        fip = {l3_def.FLOATINGIP: {'port_id': 'port1'}}
        payload = events.DBEventPayload(
            self.context,
            states=(self.fake_floating_ip_new, self.fake_floating_ip_new),
            resource_id=self.fake_floating_ip_new['id'],
            request_body=fip)
        self.ovn_drv._process_floatingip_update(resources.FLOATING_IP,
                                                events.AFTER_UPDATE,
                                                self, payload)

        nb_ovn.delete_nat_rule_in_lrouter.assert_called_once_with(
            'neutron-router-id',
            type='dnat_and_snat',
            logical_ip='10.0.0.10',
            external_ip='192.168.0.10')
        expected_ext_ids = {
            ovn_const.OVN_FIP_EXT_ID_KEY: self.fake_floating_ip_new['id'],
            ovn_const.OVN_REV_NUM_EXT_ID_KEY: '1',
            ovn_const.OVN_FIP_PORT_EXT_ID_KEY:
                self.fake_floating_ip_new['port_id'],
            ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY: utils.ovn_name(
                self.fake_floating_ip_new['router_id']),
            ovn_const.OVN_FIP_EXT_MAC_KEY: 'aa:aa:aa:aa:aa:aa',
            ovn_const.OVN_FIP_NET_ID:
                self.fake_floating_ip['floating_network_id']}
        self.l3_inst._nb_ovn.add_nat_rule_in_lrouter.assert_called_once_with(
            'neutron-new-router-id',
            nat_uuid=self.fake_floating_ip_new['id'],
            type='dnat_and_snat',
            logical_ip='10.10.10.10',
            external_ip='192.168.0.10',
            logical_port='port_id',
            external_ids=expected_ext_ids,
            options={'stateless': 'false'},
        )

    @mock.patch('neutron.services.ovn_l3.plugin.OVNL3RouterPlugin.'
                'update_floatingip_status')
    def test_disassociate_floatingips(self, status_upd_mock):
        old_fips = [{'id': 'fip-id1',
                     'floating_ip_address': '192.168.0.10',
                     'router_id': 'router-id',
                     'port_id': 'port_id',
                     'floating_port_id': 'fip-port-id1',
                     'fixed_ip_address': '10.0.0.10',
                     'floating_network_id': 'net1'},
                    {'id': 'fip-id2',
                     'floating_ip_address': '192.167.0.10',
                     'router_id': 'router-id',
                     'port_id': 'port_id',
                     'floating_port_id': 'fip-port-id2',
                     'fixed_ip_address': '10.0.0.11',
                     'floating_network_id': 'net2'}]
        for fip in old_fips:
            payload = events.DBEventPayload(
                self.context, states=(fip, self.fake_floating_ip_new),
                resource_id=self.fake_floating_ip_new['id'])
            self.ovn_drv._process_floatingip_update(resources.FLOATING_IP,
                                                    events.AFTER_UPDATE,
                                                    self, payload)

        delete_nat_calls = [mock.call('neutron-router-id',
                                      type='dnat_and_snat',
                                      logical_ip=fip['fixed_ip_address'],
                                      external_ip=fip['floating_ip_address'])
                            for fip in old_fips]
        self.assertEqual(
            len(delete_nat_calls),
            self.l3_inst._nb_ovn.delete_nat_rule_in_lrouter.call_count)
        self.l3_inst._nb_ovn.delete_nat_rule_in_lrouter.assert_has_calls(
            delete_nat_calls, any_order=True)
        self.assertEqual(len(delete_nat_calls), status_upd_mock.call_count)

    @mock.patch('neutron.db.l3_db.L3_NAT_dbonly_mixin.get_router')
    def test_port_update_before_update_router_port_without_ip(self, gr):
        context = 'fake_context'
        port = {'device_owner': constants.DEVICE_OWNER_ROUTER_INTF,
                'fixed_ips': [],
                'id': 'port-id',
                'device_id': 'router_id'}
        gr.return_value = {'flavor_id': None}
        self.assertRaises(
            n_exc.ServicePortInUse,
            self.l3_inst._port_update,
            resources.PORT,
            events.BEFORE_UPDATE,
            None,
            payload=events.DBEventPayload(
                                        context,
                                        states=(port,))
        )

    @mock.patch('neutron.plugins.ml2.plugin.Ml2Plugin.update_port_status')
    @mock.patch('neutron.plugins.ml2.plugin.Ml2Plugin.update_port')
    @mock.patch('neutron.db.db_base_plugin_v2.NeutronDbPluginV2.get_ports')
    def test_update_router_gateway_port_bindings_active(
            self, mock_get_port, mock_updt_port, mock_updt_status):
        fake_host = 'fake-host'
        fake_router = 'fake-router'
        fake_port_id = 'fake-port-id'
        mock_get_port.return_value = [{
            'id': fake_port_id,
            'status': constants.PORT_STATUS_DOWN}]
        mock_updt_port.return_value = {
            'id': fake_port_id,
            'status': constants.PORT_STATUS_DOWN
        }
        self.l3_inst.update_router_gateway_port_bindings(
            fake_router, fake_host)

        # Assert that the port is being bound
        expected_update = {'port': {portbindings.HOST_ID: fake_host}}
        mock_updt_port.assert_called_once_with(
            mock.ANY, fake_port_id, expected_update)

        # Assert that the port status is being set to ACTIVE
        mock_updt_status.assert_called_once_with(
            mock.ANY, fake_port_id, constants.PORT_STATUS_ACTIVE)

    @mock.patch('neutron.plugins.ml2.plugin.Ml2Plugin.update_port_status')
    @mock.patch('neutron.db.db_base_plugin_v2.NeutronDbPluginV2.get_ports')
    def test_update_router_gateway_port_bindings_down(
            self, mock_get_port, mock_updt_status):
        fake_port_id = 'fake-port-id'
        mock_get_port.return_value = [{
            'id': fake_port_id,
            'status': constants.PORT_STATUS_ACTIVE}]
        self.l3_inst.update_router_gateway_port_bindings(None, None)

        # Assert that the port status is being set to DOWN
        mock_updt_status.assert_called_once_with(
            mock.ANY, fake_port_id, constants.PORT_STATUS_DOWN)

    def _make_hcg(self, name, chassis_priorities):
        # Build a fake HA_Chassis_Group with given {chassis_name: priority}.
        ha_chassis = []
        for chassis_name, priority in chassis_priorities.items():
            hc = mock.Mock()
            hc.chassis_name = chassis_name
            hc.priority = priority
            ha_chassis.append(hc)
        hcg = mock.Mock()
        hcg.name = name
        hcg.ha_chassis = ha_chassis
        return hcg

    def _make_port_binding(self, logical_port=None):
        logical_port = (logical_port or
            utils.ovn_cr_lrouter_port_name(uuidutils.generate_uuid()))
        pb = mock.Mock()
        pb.logical_port = logical_port
        return pb

    def test_demote_crashed_chassis_on_failover(self):
        # The crashed chassis is demoted in place to the lowest HCG
        # priority (no remove and reschedule round-trip).
        hcg = self._make_hcg('fake-hcg', {'chassis-crashed': 3,
                                          'chassis-active': 2,
                                          'chassis-standby': 1})
        self.nb_idl().get_ha_chassis_group_from_chassis.return_value = [hcg]

        with mock.patch.object(self.l3_inst, '_reschedule_lrps') as mock_rs:
            self.l3_inst.demote_crashed_chassis_on_failover(
                self._make_port_binding(), 'chassis-crashed')

        # The crashed chassis is re-added at the lowest priority; no deletion
        # and no reschedule (others keep their priorities).
        self.nb_idl().ha_chassis_group_add_chassis.assert_called_once_with(
            'fake-hcg', 'chassis-crashed',
            priority=ovn_const.HA_CHASSIS_GROUP_LOWEST_PRIORITY)
        self.nb_idl().ha_chassis_group_del_chassis.assert_not_called()
        mock_rs.assert_not_called()

    def test_demote_crashed_chassis_on_failover_all_hcgs(self):
        # When the chassis belongs to several HCGs (several gateway ports),
        # all of them must be demoted in a single transaction.
        hcg1 = self._make_hcg('hcg-router-1', {'chassis-crashed': 3,
                                               'chassis-b': 1})
        hcg2 = self._make_hcg('hcg-router-2', {'chassis-crashed': 5,
                                               'chassis-c': 3})
        self.nb_idl().get_ha_chassis_group_from_chassis.return_value = [
            hcg1, hcg2]

        self.l3_inst.demote_crashed_chassis_on_failover(
            self._make_port_binding(), 'chassis-crashed')

        calls = self.nb_idl().ha_chassis_group_add_chassis.call_args_list
        demoted = {c.args[0]: c.kwargs['priority'] for c in calls}
        self.assertEqual({
            'hcg-router-1': ovn_const.HA_CHASSIS_GROUP_LOWEST_PRIORITY,
            'hcg-router-2': ovn_const.HA_CHASSIS_GROUP_LOWEST_PRIORITY,
        }, demoted)
        self.nb_idl().ha_chassis_group_del_chassis.assert_not_called()

    def test_demote_crashed_chassis_on_failover_no_hcg(self):
        # The chassis does not belong to any HCG (for example, it was
        # deleted); nothing to demote.
        self.nb_idl().get_ha_chassis_group_from_chassis.return_value = []

        self.l3_inst.demote_crashed_chassis_on_failover(
            self._make_port_binding(), 'chassis-crashed')

        self.nb_idl().ha_chassis_group_add_chassis.assert_not_called()
        self.nb_idl().ha_chassis_group_del_chassis.assert_not_called()

    @mock.patch('neutron.db.segments_db.get_network_segments')
    def test_get_gateway_port_physnet_mapping_single_segment(
            self, mock_get_segs):
        net_id = self.fake_ext_network['id']
        port_id = 'gw-port-1'
        router_id = 'router-1'
        self._get_networks.return_value = [self.fake_ext_network]
        self.get_port.return_value = {
            'id': port_id,
            'network_id': net_id,
            'device_id': router_id,
            'device_owner': constants.DEVICE_OWNER_ROUTER_GW,
            'fixed_ips': [{'subnet_id': 'ext-subnet-id',
                           'ip_address': '192.168.1.1'}]}
        mock.patch(
            'neutron.db.db_base_plugin_v2.NeutronDbPluginV2.get_ports',
            return_value=[self.get_port.return_value]).start()
        mock.patch(
            'neutron.common.ovn.utils.is_ovn_provider_router',
            return_value=True).start()
        result = self.l3_inst._get_gateway_port_physnet_mapping()
        self.assertEqual({port_id: 'physnet1'}, result)
        mock_get_segs.assert_not_called()

    @mock.patch('neutron.db.segments_db.get_network_segments')
    def test_get_gateway_port_physnet_mapping_multi_segment(
            self, mock_get_segs):
        net_id = 'multi-seg-net-id'
        port_id = 'gw-port-1'
        router_id = 'router-1'
        multi_seg_net = {
            'id': net_id,
            'name': 'multi-seg-net',
            'router:external': True,
            'segments': [
                {'provider:network_type': 'flat',
                 'provider:physical_network': 'physnet1',
                 'provider:segmentation_id': None},
                {'provider:network_type': 'flat',
                 'provider:physical_network': 'physnet2',
                 'provider:segmentation_id': None}]}
        self._get_networks.return_value = [multi_seg_net]
        mock_get_segs.return_value = [
            {'id': 'seg-1', 'network_type': 'flat',
             'physical_network': 'physnet1',
             'network_id': net_id},
            {'id': 'seg-2', 'network_type': 'flat',
             'physical_network': 'physnet2',
             'network_id': net_id}]
        gw_port = {
            'id': port_id,
            'network_id': net_id,
            'device_id': router_id,
            'device_owner': constants.DEVICE_OWNER_ROUTER_GW,
            'fixed_ips': [{'subnet_id': 'subnet-on-seg2',
                           'ip_address': '10.0.0.5'}]}
        mock.patch(
            'neutron.db.db_base_plugin_v2.NeutronDbPluginV2.get_ports',
            return_value=[gw_port]).start()
        mock.patch(
            'neutron.common.ovn.utils.is_ovn_provider_router',
            return_value=True).start()
        self.get_subnets.side_effect = None
        self.get_subnets.return_value = [
            {'id': 'subnet-on-seg2', 'segment_id': 'seg-2'}]
        result = self.l3_inst._get_gateway_port_physnet_mapping()
        self.assertEqual({port_id: 'physnet2'}, result)

    @mock.patch('neutron.services.ovn_l3.plugin.OVNL3RouterPlugin.'
                '_get_gateway_port_physnet_mapping')
    def test_schedule_unhosted_gateways_no_gateways(self, get_gppm):
        get_gppm.return_value = {}
        self.nb_idl().get_unhosted_gateways.return_value = []
        self.l3_inst.schedule_unhosted_gateways()
        self.nb_idl().update_lrouter_port.assert_not_called()

    @mock.patch('neutron.plugins.ml2.drivers.ovn.mech_driver.mech_driver.'
                'OVNMechanismDriver.list_availability_zones', lambda *_: [])
    @mock.patch('neutron.services.ovn_l3.plugin.OVNL3RouterPlugin.'
                '_get_gateway_port_physnet_mapping')
    def test_schedule_unhosted_gateways(self, get_gppm):
        unhosted_gws = ['lrp-foo-1', 'lrp-foo-2', 'lrp-foo-3']
        get_gppm.return_value = {k[len(ovn_const.LRP_PREFIX):]: 'physnet1'
                                 for k in unhosted_gws}
        chassis_mappings = {
            'chassis1': ['physnet1'],
            'chassis2': ['physnet1'],
            'chassis3': ['physnet1']}
        chassis = ['chassis1', 'chassis2', 'chassis3']
        self.sb_idl().get_chassis_and_physnets.return_value = (
            chassis_mappings)
        self.sb_idl().get_gateway_chassis_from_cms_options.return_value = (
            chassis)
        self.nb_idl().get_unhosted_gateways.return_value = unhosted_gws
        # 1. port has 2 gateway chassis
        # 2. port has only chassis2
        # 3. port is not bound
        existing_port_bindings = [
            ['chassis1', 'chassis2'],
            ['chassis2'],
            []]
        self.nb_idl().get_gateway_chassis_binding.side_effect = (
            existing_port_bindings)
        # for 1. port schedule untouched, add only 3'rd chassis
        # for 2. port primary scheduler somewhere else
        # for 3. port schedule all
        self.mock_schedule.side_effect = [
            ['chassis1', 'chassis2', 'chassis3'],
            ['chassis1', 'chassis2', 'chassis3'],
            ['chassis3', 'chassis2', 'chassis1']]

        self.l3_inst.schedule_unhosted_gateways()

        self.nb_idl().schedule_unhosted_gateways.assert_has_calls([
            mock.call('lrp-foo-1',
                      mock.ANY,
                      mock.ANY,
                      {'foo-1': 'physnet1',
                       'foo-2': 'physnet1',
                       'foo-3': 'physnet1'},
                      ['chassis1', 'chassis2', 'chassis3'],
                      {'chassis1': ['physnet1'],
                       'chassis2': ['physnet1'],
                       'chassis3': ['physnet1']},
                      {}),
            mock.call('lrp-foo-2',
                      mock.ANY,
                      mock.ANY,
                      {'foo-1': 'physnet1',
                       'foo-2': 'physnet1',
                       'foo-3': 'physnet1'},
                      ['chassis1', 'chassis2', 'chassis3'],
                      {'chassis1': ['physnet1'],
                       'chassis2': ['physnet1'],
                       'chassis3': ['physnet1']},
                      {}),
            mock.call('lrp-foo-3',
                      mock.ANY,
                      mock.ANY,
                      {'foo-1': 'physnet1',
                       'foo-2': 'physnet1',
                       'foo-3': 'physnet1'},
                      ['chassis1', 'chassis2', 'chassis3'],
                      {'chassis1': ['physnet1'],
                       'chassis2': ['physnet1'],
                       'chassis3': ['physnet1']},
                      {}),
        ])

    @mock.patch('neutron.services.ovn_l3.plugin.OVNL3RouterPlugin.'
                '_get_gateway_port_physnet_mapping')
    def test_schedule_unhosted_gateways_on_event_no_gw_chassis(self, get_gppm):
        # When no HCG LRPs found for chassis (old-style deployment), return
        # early without rescheduling — the BFD path already handled demotion.
        unhosted_gws = ['lrp-foo-1', 'lrp-foo-2', 'lrp-foo-3']
        get_gppm.return_value = {k[len(ovn_const.LRP_PREFIX):]: 'physnet1'
                                 for k in unhosted_gws}
        # get_lrp_from_ha_chassis_group returns []
        # by default (FakeOvsdbNbOvnIdl)
        self.l3_inst.schedule_unhosted_gateways(event_from_chassis='chassis4')
        self.nb_idl().get_unhosted_gateways.assert_not_called()

    @mock.patch('neutron.services.ovn_l3.plugin.OVNL3RouterPlugin.'
                '_get_gateway_port_physnet_mapping')
    def test_schedule_unhosted_gateways_on_event(self, get_gppm):
        unhosted_gws = ['lrp-foo-1', 'lrp-foo-2', 'lrp-foo-3']
        get_gppm.return_value = {k[len(ovn_const.LRP_PREFIX):]: 'physnet1'
                                 for k in unhosted_gws}
        foo_gw = fake_resources.FakeOvsdbRow.create_one_ovsdb_row(
            attrs={'name': 'lrp-foo-1_chassis1',
                   'chassis_name': 'chassis1'})
        self.nb_idl().get_chassis_gateways.return_value = [
            foo_gw]
        self.nb_idl().get_unhosted_gateways.return_value = []
        foo_lrp = fake_resources.FakeOvsdbRow.create_one_ovsdb_row(
            attrs={'name': 'lrp-foo-1'})
        self.nb_idl().get_lrp_from_ha_chassis_group.return_value = [foo_lrp]
        # Fake that rescheduling is executed on chassis event
        self.l3_inst.schedule_unhosted_gateways(event_from_chassis='chassis1')
        # Validate that only foo-1 port is beign rescheduled.
        self.nb_idl().get_unhosted_gateways.assert_called_once_with(
            {'foo-1': 'physnet1'}, mock.ANY, mock.ANY, mock.ANY)

    @mock.patch('neutron.plugins.ml2.plugin.Ml2Plugin.get_network')
    @mock.patch('neutron.plugins.ml2.plugin.Ml2Plugin.get_networks')
    @mock.patch('neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb.'
                'ovn_client.OVNClient._get_router_ports')
    @mock.patch('neutron.db.l3_db.L3_NAT_dbonly_mixin.add_router_interface')
    def test_add_router_interface_then_remove(self, ari, grps, gns, gn):
        router_id = 'router-id'
        ari.return_value = self.fake_router_interface_info
        # If we remove the router halfway the return value of
        # _get_routers_ports will be RouterNotFound
        grps.side_effect = l3_exc.RouterNotFound(router_id=router_id)
        self.get_router.return_value = self.fake_router_with_ext_gw
        network_attrs = {'id': 'prov-net', 'mtu': 1200,
                         'provider:network_type': 'vlan',
                         'provider:physical_network': 'physnet1'}
        prov_net = fake_resources.FakeNetwork.create_one_network(
                attrs=network_attrs).info()
        self.fake_router_port['device_owner'] = (
            constants.DEVICE_OWNER_ROUTER_GW)
        gn.return_value = prov_net
        gns.return_value = [self.fake_network]

        payload = self._create_payload_for_router_interface(router_id)
        self.ovn_drv._process_add_router_interface(resources.ROUTER_INTERFACE,
                                                   events.AFTER_CREATE,
                                                   self, payload)

        # Make sure that the "gateway_mtu" option was set to the router port
        fake_router_port_assert = copy.deepcopy(self.fake_router_port_assert)
        # NOTE(ralonsoh): this test is reusing the fake port as a GW port.
        # Because it is in a geneve network, it must have
        # `centralize_routing=True`.
        fake_router_port_assert['options'] = {
            ovn_const.LRP_OPTIONS_CENTRALIZE_ROUTING: 'true'}
        fake_router_port_assert['external_ids'][
            ovn_const.OVN_ROUTER_IS_EXT_GW] = 'True'

        self.l3_inst._nb_ovn.add_lrouter_port.assert_called_once_with(
            **fake_router_port_assert)
        # Since if_exists = True it will safely return
        self.l3_inst._nb_ovn.lrp_set_options(
            name='lrp-router-port-id', if_exists=True,
            options=fake_router_port_assert)
        # If no if_exists is provided, it is defaulted to true, so this
        # operation is safe.
        self.l3_inst._nb_ovn.set_lrouter_port_in_lswitch_port.\
            assert_called_once_with(
                'router-port-id', 'lrp-router-port-id', is_gw_port=True,
                lsp_address=ovn_const.DEFAULT_ADDR_FOR_LSP_WITH_PEER)

    def _test_get_router_availability_zones(self, azs, expected):
        lr = fake_resources.FakeOvsdbRow.create_one_ovsdb_row(
            attrs={'id': 'fake-router', 'external_ids': {
                ovn_const.OVN_AZ_HINTS_EXT_ID_KEY: azs}})
        self.l3_inst._nb_ovn.get_lrouter.return_value = lr
        azs_list = self.l3_inst.get_router_availability_zones(lr)
        self.assertEqual(sorted(expected), sorted(azs_list))

    def test_get_router_availability_zones_one(self):
        self._test_get_router_availability_zones('az0', ['az0'])

    def test_get_router_availability_zones_multiple(self):
        self._test_get_router_availability_zones(
            'az0,az1,az2', ['az0', 'az1', 'az2'])

    def test_get_router_availability_zones_none(self):
        self._test_get_router_availability_zones('', [])

    @mock.patch('neutron.plugins.ml2.drivers.ovn.mech_driver.mech_driver.'
                'OVNMechanismDriver.list_availability_zones')
    def test_validate_availability_zones(self, mock_list_azs):
        mock_list_azs.return_value = {'az0': {'name': 'az0'},
                                      'az1': {'name': 'az1'},
                                      'az2': {'name': 'az2'}}
        self.assertIsNone(
            self.l3_inst.validate_availability_zones(
                self.context, 'router', ['az0', 'az2']))

    @mock.patch('neutron.plugins.ml2.drivers.ovn.mech_driver.mech_driver.'
                'OVNMechanismDriver.list_availability_zones')
    def test_validate_availability_zones_fail_non_exist(self, mock_list_azs):
        mock_list_azs.return_value = {'az0': {'name': 'az0'},
                                      'az1': {'name': 'az1'},
                                      'az2': {'name': 'az2'}}
        # Fails validation if the az does not exist
        self.assertRaises(
            az_exc.AvailabilityZoneNotFound,
            self.l3_inst.validate_availability_zones, self.context, 'router',
            ['az0', 'non-existent'])

    @mock.patch('neutron.plugins.ml2.drivers.ovn.mech_driver.mech_driver.'
                'OVNMechanismDriver.list_availability_zones')
    def test_validate_availability_zones_no_azs(self, mock_list_azs):
        # When no AZs are requested validation should just succeed
        self.assertIsNone(
            self.l3_inst.validate_availability_zones(
                self.context, 'router', []))
        mock_list_azs.assert_not_called()

    @mock.patch('neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb.'
                'ovn_client.OVNClient._get_v4_network_of_all_router_ports')
    @mock.patch('neutron.db.extraroute_db.ExtraRoute_dbonly_mixin.'
                'update_router')
    def test_update_router_az_hints_reschedule(self, ur, getv4nets):
        """AZ hints change triggers gateway rescheduling."""
        new_router = copy.deepcopy(self.fake_router_with_ext_gw)
        new_router['availability_zone_hints'] = ['az1']
        ur.return_value = new_router
        self.get_router.return_value = self.fake_router_with_ext_gw
        ovn_router = fake_resources.FakeOVNRouter.from_neutron_router(
            self.fake_router_with_ext_gw)
        ovn_router.external_ids[ovn_const.OVN_AZ_HINTS_EXT_ID_KEY] = 'az0'
        self.l3_inst._nb_ovn.get_lrouter.return_value = ovn_router
        self._get_network.return_value = self.fake_ext_network

        payload = self._create_payload_for_router_update(
            self.fake_router_with_ext_gw, new_router)
        self.ovn_drv._process_router_update(resources.ROUTER,
                                            events.AFTER_UPDATE,
                                            self, payload)

        self.l3_inst._nb_ovn.reschedule_gateway.assert_called_once()

    @mock.patch('neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb.'
                'ovn_client.OVNClient._get_v4_network_of_all_router_ports')
    @mock.patch('neutron.db.extraroute_db.ExtraRoute_dbonly_mixin.'
                'update_router')
    def test_update_router_az_hints_no_candidates_conflict(self, ur,
                                                           getv4nets):
        """AZ hints change with no candidates raises Conflict."""
        new_router = copy.deepcopy(self.fake_router_with_ext_gw)
        new_router['availability_zone_hints'] = ['az-nonexistent']
        ur.return_value = new_router
        self.get_router.return_value = self.fake_router_with_ext_gw
        ovn_router = fake_resources.FakeOVNRouter.from_neutron_router(
            self.fake_router_with_ext_gw)
        ovn_router.external_ids[ovn_const.OVN_AZ_HINTS_EXT_ID_KEY] = 'az0'
        self.l3_inst._nb_ovn.get_lrouter.return_value = ovn_router
        self._get_network.return_value = self.fake_ext_network
        transaction = self.l3_inst._nb_ovn.transaction.return_value
        transaction.__exit__.side_effect = ovn_exc.NoGatewayChassisCandidates(
            router_id=self.fake_router_with_ext_gw['id'],
            az_hints='az-nonexistent', physnet='physnet1')

        payload = self._create_payload_for_router_update(
            self.fake_router_with_ext_gw, new_router)
        self.assertRaises(
            ovn_exc.NoGatewayChassisCandidates,
            self.ovn_drv._process_router_update,
            resources.ROUTER, events.AFTER_UPDATE, self, payload)

    @mock.patch('neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb.'
                'ovn_client.OVNClient._get_v4_network_of_all_router_ports')
    @mock.patch('neutron.db.extraroute_db.ExtraRoute_dbonly_mixin.'
                'update_router')
    def test_update_router_az_hints_no_change_no_reschedule(self, ur,
                                                            getv4nets):
        """AZ hints not changed should not trigger rescheduling."""
        new_router = copy.deepcopy(self.fake_router_with_ext_gw)
        new_router['availability_zone_hints'] = ['az0']
        ur.return_value = new_router
        self.get_router.return_value = self.fake_router_with_ext_gw
        ovn_router = fake_resources.FakeOVNRouter.from_neutron_router(
            self.fake_router_with_ext_gw)
        ovn_router.external_ids[ovn_const.OVN_AZ_HINTS_EXT_ID_KEY] = 'az0'
        self.l3_inst._nb_ovn.get_lrouter.return_value = ovn_router
        self._get_network.return_value = self.fake_ext_network

        payload = self._create_payload_for_router_update(
            self.fake_router_with_ext_gw, new_router)
        self.ovn_drv._process_router_update(resources.ROUTER,
                                            events.AFTER_UPDATE,
                                            self, payload)

        self.l3_inst._nb_ovn.reschedule_gateway.assert_not_called()

    @mock.patch('neutron.common.ovn.utils.sync_ha_chassis_group_router')
    @mock.patch('neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb.'
                'ovn_client.OVNClient._get_physnet')
    @mock.patch('neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb.'
                'ovn_client.OVNClient._get_v4_network_of_all_router_ports')
    @mock.patch('neutron.db.extraroute_db.ExtraRoute_dbonly_mixin.'
                'update_router')
    def test_update_router_az_hints_tunnelled_network(self, ur, getv4nets,
                                                      mock_get_physnet,
                                                      mock_sync_hcg):
        """AZ hints change on tunnelled network calls sync_ha_chassis_group."""
        new_router = copy.deepcopy(self.fake_router_with_ext_gw)
        new_router['availability_zone_hints'] = ['az1']
        ur.return_value = new_router
        self.get_router.return_value = self.fake_router_with_ext_gw
        ovn_router = fake_resources.FakeOVNRouter.from_neutron_router(
            self.fake_router_with_ext_gw)
        ovn_router.external_ids[ovn_const.OVN_AZ_HINTS_EXT_ID_KEY] = 'az0'
        self.l3_inst._nb_ovn.get_lrouter.return_value = ovn_router
        self._get_network.return_value = self.fake_network
        # Return None to simulate a tunnelled network (no physnet)
        mock_get_physnet.return_value = None

        payload = self._create_payload_for_router_update(
            self.fake_router_with_ext_gw, new_router)
        self.ovn_drv._process_router_update(resources.ROUTER,
                                            events.AFTER_UPDATE,
                                            self, payload)

        mock_sync_hcg.assert_called_once()
        self.l3_inst._nb_ovn.reschedule_gateway.assert_not_called()

    @mock.patch('neutron.common.ovn.utils.sync_ha_chassis_group_router')
    @mock.patch('neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb.'
                'ovn_client.OVNClient._get_physnet')
    @mock.patch('neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb.'
                'ovn_client.OVNClient._get_v4_network_of_all_router_ports')
    @mock.patch('neutron.db.extraroute_db.ExtraRoute_dbonly_mixin.'
                'update_router')
    def test_update_router_az_hints_mixed_gateway_networks(
            self, ur, getv4nets, mock_get_physnet, mock_sync_hcg):
        """AZ hints change with tunnelled and physnet gateway ports.

        The router HA_Chassis_Group is synchronized once for all the
        tunnelled gateway ports, and the gateway ports in a physical network
        are rescheduled even if they come after a tunnelled one.
        """
        new_router = copy.deepcopy(self.fake_router_with_ext_gw)
        new_router['availability_zone_hints'] = ['az1']
        ur.return_value = new_router
        self.get_router.return_value = self.fake_router_with_ext_gw
        ovn_router = fake_resources.FakeOVNRouter.from_neutron_router(
            self.fake_router_with_ext_gw)
        ovn_router.external_ids[ovn_const.OVN_AZ_HINTS_EXT_ID_KEY] = 'az0'
        self.l3_inst._nb_ovn.get_lrouter.return_value = ovn_router
        self._get_network.return_value = self.fake_network
        gw_ports = []
        for port_id in ('gw-port-tun-1', 'gw-port-phys', 'gw-port-tun-2'):
            gw_port = copy.deepcopy(self.fake_ext_gw_port)
            gw_port['id'] = port_id
            gw_ports.append(gw_port)
        self._get_router_gw_ports.return_value = gw_ports
        mock_get_physnet.side_effect = [None, 'physnet1', None]

        payload = self._create_payload_for_router_update(
            self.fake_router_with_ext_gw, new_router)
        self.ovn_drv._process_router_update(resources.ROUTER,
                                            events.AFTER_UPDATE,
                                            self, payload)

        mock_sync_hcg.assert_called_once()
        self.l3_inst._nb_ovn.reschedule_gateway.assert_called_once_with(
            utils.ovn_lrouter_port_name('gw-port-phys'), mock.ANY,
            utils.ovn_name(self.fake_router_with_ext_gw['id']), mock.ANY,
            'physnet1', ['az1'])

    @mock.patch('neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb.'
                'ovn_client.OVNClient._get_v4_network_of_all_router_ports')
    @mock.patch('neutron.db.extraroute_db.ExtraRoute_dbonly_mixin.'
                'update_router')
    def test_update_router_no_gw_no_reschedule(self, ur, getv4nets):
        """Router without GW should not trigger rescheduling on AZ change."""
        new_router = copy.deepcopy(self.fake_router)
        new_router['availability_zone_hints'] = ['az1']
        ur.return_value = new_router
        self.get_router.return_value = self.fake_router
        ovn_router = fake_resources.FakeOVNRouter.from_neutron_router(
            self.fake_router)
        ovn_router.external_ids[ovn_const.OVN_AZ_HINTS_EXT_ID_KEY] = 'az0'
        self.l3_inst._nb_ovn.get_lrouter.return_value = ovn_router
        self._get_router_gw_ports.return_value = []

        payload = self._create_payload_for_router_update(
            self.fake_router, new_router)
        self.ovn_drv._process_router_update(resources.ROUTER,
                                            events.AFTER_UPDATE,
                                            self, payload)

        self.l3_inst._nb_ovn.reschedule_gateway.assert_not_called()

    @mock.patch('neutron.plugins.ml2.drivers.ovn.mech_driver.mech_driver.'
                'OVNMechanismDriver.list_availability_zones')
    def test_validate_router_az_update_no_candidates_conflict(
            self, mock_list_azs):
        """PRECOMMIT_UPDATE rejects AZ change when no candidates exist."""
        mock_list_azs.return_value = {'az0': {'name': 'az0'}}
        self._get_network.return_value = self.fake_ext_network
        self.mock_candidates.return_value = []

        request_body = {'availability_zone_hints': ['az0']}
        payload = events.DBEventPayload(
            self.context,
            request_body=request_body,
            states=(self.fake_router_with_ext_gw,),
            resource_id=self.fake_router_with_ext_gw['id'])
        exc = self.assertRaises(
            ovn_exc.NoGatewayChassisCandidates,
            self.ovn_drv._validate_router_az_update,
            resources.ROUTER, events.PRECOMMIT_UPDATE, self, payload)
        self.assertIsInstance(exc, n_exc.Conflict)
        self.assertIn('az0', str(exc))

    def test_validate_router_az_update_clear_hints_no_candidates(self):
        """Clearing the AZ hints is rejected when no candidates exist."""
        self._get_network.return_value = self.fake_ext_network
        self.mock_candidates.return_value = []
        old_router = copy.deepcopy(self.fake_router_with_ext_gw)
        old_router['availability_zone_hints'] = ['az0']

        request_body = {'availability_zone_hints': []}
        payload = events.DBEventPayload(
            self.context,
            request_body=request_body,
            states=(old_router,),
            resource_id=self.fake_router_with_ext_gw['id'])
        exc = self.assertRaises(
            ovn_exc.NoGatewayChassisCandidates,
            self.ovn_drv._validate_router_az_update,
            resources.ROUTER, events.PRECOMMIT_UPDATE, self, payload)
        self.assertIn('none', str(exc))
        self.mock_candidates.assert_called_once_with(
            mock.ANY, availability_zone_hints=[])

    def test_validate_router_az_update_clear_hints(self):
        """Clearing the AZ hints is accepted when candidates exist."""
        self._get_network.return_value = self.fake_ext_network
        self.mock_candidates.return_value = ['chassis1']
        old_router = copy.deepcopy(self.fake_router_with_ext_gw)
        old_router['availability_zone_hints'] = ['az0']

        request_body = {'availability_zone_hints': []}
        payload = events.DBEventPayload(
            self.context,
            request_body=request_body,
            states=(old_router,),
            resource_id=self.fake_router_with_ext_gw['id'])
        self.ovn_drv._validate_router_az_update(
            resources.ROUTER, events.PRECOMMIT_UPDATE, self, payload)
        self.mock_candidates.assert_called_once_with(
            mock.ANY, availability_zone_hints=[])

    @mock.patch('neutron.plugins.ml2.drivers.ovn.mech_driver.mech_driver.'
                'OVNMechanismDriver.list_availability_zones')
    def test_validate_router_az_update_unchanged_hints_skipped(
            self, mock_list_azs):
        """Unchanged AZ hints are not validated again."""
        mock_list_azs.return_value = {}
        self._get_network.return_value = self.fake_ext_network
        self.mock_candidates.return_value = []
        old_router = copy.deepcopy(self.fake_router_with_ext_gw)
        old_router['availability_zone_hints'] = ['az0']

        request_body = {'availability_zone_hints': ['az0']}
        payload = events.DBEventPayload(
            self.context,
            request_body=request_body,
            states=(old_router,),
            resource_id=self.fake_router_with_ext_gw['id'])
        self.ovn_drv._validate_router_az_update(
            resources.ROUTER, events.PRECOMMIT_UPDATE, self, payload)
        mock_list_azs.assert_not_called()
        self.mock_candidates.assert_not_called()

    def test_process_router_update_revert_unchanged_az_hints(self):
        """The revert of a non AZ update does not include the AZ hints."""
        original = copy.deepcopy(self.fake_router)
        original['availability_zone_hints'] = ['az0']
        updated = copy.deepcopy(original)
        updated['name'] = 'new-name'
        payload = self._create_payload_for_router_update(original, updated)
        with mock.patch.object(
                self.l3_inst._ovn_client, 'update_router',
                side_effect=RuntimeError), \
                mock.patch.object(self.l3_inst, 'update_router') as mock_ur, \
                mock.patch.object(self.ovn_drv,
                                  '_restore_router_az_hints') as mock_restore:
            self.assertRaises(
                RuntimeError, self.ovn_drv._process_router_update,
                resources.ROUTER, events.AFTER_UPDATE, self, payload)

        mock_restore.assert_not_called()
        revert_router = copy.deepcopy(original)
        revert_router.pop('availability_zone_hints')
        mock_ur.assert_called_once_with(mock.ANY, original['id'],
                                        {'router': revert_router})

    def test_process_router_update_revert_changed_az_hints(self):
        """The previous AZ hints are restored without validation."""
        original = copy.deepcopy(self.fake_router)
        original['availability_zone_hints'] = ['az0']
        updated = copy.deepcopy(original)
        updated['availability_zone_hints'] = ['az1']
        payload = self._create_payload_for_router_update(original, updated)
        with mock.patch.object(
                self.l3_inst._ovn_client, 'update_router',
                side_effect=RuntimeError), \
                mock.patch.object(self.l3_inst, 'update_router') as mock_ur, \
                mock.patch.object(self.ovn_drv,
                                  '_restore_router_az_hints') as mock_restore:
            self.assertRaises(
                RuntimeError, self.ovn_drv._process_router_update,
                resources.ROUTER, events.AFTER_UPDATE, self, payload)

        mock_restore.assert_called_once_with(mock.ANY, original['id'],
                                             ['az0'])
        revert_router = copy.deepcopy(original)
        revert_router.pop('availability_zone_hints')
        mock_ur.assert_called_once_with(mock.ANY, original['id'],
                                        {'router': revert_router})

    @mock.patch('neutron.plugins.ml2.drivers.ovn.mech_driver.mech_driver.'
                'OVNMechanismDriver.list_availability_zones')
    def test_validate_router_az_update_unknown_az_skipped(self,
                                                          mock_list_azs):
        """Unknown AZs are left to the generic AZ validator (404)."""
        mock_list_azs.return_value = {'az0': {'name': 'az0'}}
        self._get_network.return_value = self.fake_ext_network
        self.mock_candidates.return_value = []

        request_body = {'availability_zone_hints': ['az-nonexistent']}
        payload = events.DBEventPayload(
            self.context,
            request_body=request_body,
            states=(self.fake_router_with_ext_gw,),
            resource_id=self.fake_router_with_ext_gw['id'])
        self.ovn_drv._validate_router_az_update(
            resources.ROUTER, events.PRECOMMIT_UPDATE, self, payload)
        self.mock_candidates.assert_not_called()

    def _validate_router_az_update_tunnelled(self, gw_chassis, new_az_hints,
                                             old_az_hints=None,
                                             physnets=None):
        self.sb_idl().get_gateway_chassis_from_cms_options.return_value = (
            gw_chassis)
        old_router = copy.deepcopy(self.fake_router_with_ext_gw)
        old_router['availability_zone_hints'] = old_az_hints or []
        payload = events.DBEventPayload(
            self.context,
            request_body={'availability_zone_hints': new_az_hints},
            states=(old_router,),
            resource_id=old_router['id'])
        with mock.patch('neutron.plugins.ml2.drivers.ovn.mech_driver.'
                        'mech_driver.OVNMechanismDriver.'
                        'list_availability_zones',
                        return_value={'az0': {'name': 'az0'},
                                      'az1': {'name': 'az1'}}), \
                mock.patch('neutron.plugins.ml2.drivers.ovn.mech_driver.'
                           'ovsdb.ovn_client.OVNClient._get_physnet',
                           side_effect=physnets or [None]):
            self.ovn_drv._validate_router_az_update(
                resources.ROUTER, events.PRECOMMIT_UPDATE, self, payload)

    def test_validate_router_az_update_tunnelled_no_candidates(self):
        """Tunnelled GW: AZ without gateway chassis is rejected."""
        gw_chassis = [fake_resources.FakeChassis.create(
            az_list=['az0'], chassis_as_gw=True)]

        exc = self.assertRaises(
            ovn_exc.NoTunnelledGatewayChassisCandidates,
            self._validate_router_az_update_tunnelled,
            gw_chassis, ['az1'], old_az_hints=['az0'])
        self.assertIsInstance(exc, n_exc.Conflict)
        self.assertIn('az1', str(exc))
        self.sb_idl().get_gateway_chassis_from_cms_options.\
            assert_called_once_with(name_only=False)
        self.mock_candidates.assert_not_called()

    def test_validate_router_az_update_tunnelled_candidates(self):
        """Tunnelled GW: AZ with gateway chassis is accepted."""
        gw_chassis = [
            fake_resources.FakeChassis.create(az_list=['az0'],
                                              chassis_as_gw=True),
            fake_resources.FakeChassis.create(az_list=['az1'],
                                              chassis_as_gw=True)]

        self._validate_router_az_update_tunnelled(
            gw_chassis, ['az1'], old_az_hints=['az0'])
        self.mock_candidates.assert_not_called()

    def test_validate_router_az_update_tunnelled_clear_hints_az_chassis(
            self):
        """Tunnelled GW: clearing hints is allowed when GW chassis exist.

        Without AZ hints a router HA_Chassis_Group may use any gateway
        chassis, including those that belong to an availability zone.
        """
        gw_chassis = [fake_resources.FakeChassis.create(
            az_list=['az0'], chassis_as_gw=True)]

        self._validate_router_az_update_tunnelled(
            gw_chassis, [], old_az_hints=['az0'])

    def test_validate_router_az_update_tunnelled_clear_hints_no_candidates(
            self):
        """Tunnelled GW: clearing the hints without gateway chassis fails.

        There is no gateway chassis at all, so the router HA_Chassis_Group
        would be left empty, regardless of the AZs.
        """
        exc = self.assertRaises(
            ovn_exc.NoTunnelledGatewayChassisCandidates,
            self._validate_router_az_update_tunnelled,
            [], [], old_az_hints=['az0'])
        self.assertIn('none', str(exc))

    def test_validate_router_az_update_tunnelled_clear_hints(self):
        """Tunnelled GW: clearing the hints with non AZ chassis is accepted."""
        gw_chassis = [
            fake_resources.FakeChassis.create(az_list=['az0'],
                                              chassis_as_gw=True),
            fake_resources.FakeChassis.create(chassis_as_gw=True)]

        self._validate_router_az_update_tunnelled(
            gw_chassis, [], old_az_hints=['az0'])

    def test_validate_router_az_update_mixed_gateway_networks(self):
        """Tunnelled GWs are checked once, the physnet GWs are checked too."""
        gw_ports = []
        for port_id in ('gw-port-tun-1', 'gw-port-phys', 'gw-port-tun-2'):
            gw_port = copy.deepcopy(self.fake_ext_gw_port)
            gw_port['id'] = port_id
            gw_ports.append(gw_port)
        self._get_router_gw_ports.return_value = gw_ports
        self.mock_candidates.return_value = ['chassis1']
        gw_chassis = [fake_resources.FakeChassis.create(
            az_list=['az1'], chassis_as_gw=True)]

        self._validate_router_az_update_tunnelled(
            gw_chassis, ['az1'], old_az_hints=['az0'],
            physnets=[None, 'physnet1', None])
        self.sb_idl().get_gateway_chassis_from_cms_options.\
            assert_called_once_with(name_only=False)
        self.mock_candidates.assert_called_once_with(
            'physnet1', availability_zone_hints=['az1'])

    def test_get_ha_chassis_priority_for_router(self):
        router_id = 'fake-router-id'
        hc1 = mock.Mock(chassis_name='chassis-1', priority=5)
        hc2 = mock.Mock(chassis_name='chassis-2', priority=3)
        hc3 = mock.Mock(chassis_name='chassis-3', priority=1)
        hcg = mock.Mock(ha_chassis=[hc1, hc2, hc3])
        self.l3_inst._nb_ovn.lookup.return_value = hcg

        result = self.l3_inst._get_ha_chassis_priority_for_router(router_id)

        self.assertEqual({'chassis-1': 5, 'chassis-2': 3, 'chassis-3': 1},
                         result)

    def test_get_ha_chassis_priority_for_router_no_hcg(self):
        router_id = 'fake-router-id'
        self.l3_inst._nb_ovn.lookup.return_value = None

        result = self.l3_inst._get_ha_chassis_priority_for_router(router_id)

        self.assertEqual({}, result)

    def test_get_ha_chassis_priority_for_router_empty_ha_chassis(self):
        router_id = 'fake-router-id'
        hcg = mock.Mock(ha_chassis=[])
        self.l3_inst._nb_ovn.lookup.return_value = hcg

        result = self.l3_inst._get_ha_chassis_priority_for_router(router_id)

        self.assertEqual({}, result)

    def _add_router_with_chassis_priorities(self, chassis_priorities):
        router_id = 'fake-router-id'
        self.l3_inst._nb_ovn.get_lrouter_gw_ports.return_value = []
        with mock.patch.object(
                self.l3_inst, 'get_router',
                return_value={'availability_zone_hints': []}), \
                mock.patch.object(
                    self.l3_inst, '_get_l3_agent_chassis_name',
                    return_value='chassis-new'), \
                mock.patch.object(
                    self.l3_inst, '_get_ha_chassis_priority_for_router',
                    return_value=chassis_priorities):
            self.l3_inst.add_router_to_l3_agent(
                self.admin_context, 'agent-id', router_id)
        return router_id

    def test_add_router_to_l3_agent_default_highest_priority(self):
        router_id = self._add_router_with_chassis_priorities({})
        self.l3_inst._nb_ovn.ha_chassis_group_add_chassis.\
            assert_called_once_with(
                utils.ovn_name(router_id), 'chassis-new',
                priority=ovn_const.HA_CHASSIS_GROUP_HIGHEST_PRIORITY)

    def test_add_router_to_l3_agent_default_below_existing(self):
        high = ovn_const.HA_CHASSIS_GROUP_HIGHEST_PRIORITY
        router_id = self._add_router_with_chassis_priorities(
            {'chassis-1': high, 'chassis-2': high - 1})
        self.l3_inst._nb_ovn.ha_chassis_group_add_chassis.\
            assert_called_once_with(
                utils.ovn_name(router_id), 'chassis-new', priority=high - 2)

    def test_add_router_to_l3_agent_default_below_legacy_priority(self):
        # A pre-upgrade group stays in order: the new chassis is placed
        # under the current lowest priority and does not preempt it.
        router_id = self._add_router_with_chassis_priorities(
            {'chassis-1': 5, 'chassis-2': 4})
        self.l3_inst._nb_ovn.ha_chassis_group_add_chassis.\
            assert_called_once_with(
                utils.ovn_name(router_id), 'chassis-new', priority=3)

    def test_add_router_to_l3_agent_default_priority_exhausted(self):
        self.l3_inst._nb_ovn.get_lrouter_gw_ports.return_value = []
        with mock.patch.object(
                self.l3_inst, 'get_router',
                return_value={'availability_zone_hints': []}), \
                mock.patch.object(
                    self.l3_inst, '_get_l3_agent_chassis_name',
                    return_value='chassis-new'), \
                mock.patch.object(
                    self.l3_inst, '_get_ha_chassis_priority_for_router',
                    return_value={'chassis-1': 0}):
            self.assertRaises(
                l3agentscheduler.InvalidHAChassisPriority,
                self.l3_inst.add_router_to_l3_agent,
                self.admin_context, 'agent-id', 'fake-router-id')

    @staticmethod
    def _fake_gw_agent(chassis_name, host=None):
        return {'id': utils.get_controller_agent_id(chassis_name),
                'host': host or chassis_name,
                'configurations': {'chassis_name': chassis_name}}

    @mock.patch.object(agents_db.AgentDbMixin, 'get_agents')
    def test_list_l3_agents_hosting_router_with_priorities(
            self, mock_get_agents):
        router_id = 'fake-router-id'
        # The Chassis name can be a UUID or any other string.
        chassis3 = uuidutils.generate_uuid()
        hc1 = mock.Mock(chassis_name='chassis-1', priority=5)
        hc2 = mock.Mock(chassis_name='chassis-2', priority=3)
        hc3 = mock.Mock(chassis_name=chassis3, priority=1)
        hcg = mock.Mock(ha_chassis=[hc1, hc2, hc3])
        self.l3_inst._nb_ovn.lookup.return_value = hcg

        fake_agents = [
            self._fake_gw_agent('chassis-1'),
            self._fake_gw_agent('chassis-2'),
            self._fake_gw_agent(chassis3, host='chassis-3'),
        ]
        mock_get_agents.return_value = fake_agents

        result = self.l3_inst.list_l3_agents_hosting_router(
            self.admin_context, router_id)

        mock_get_agents.assert_called_once_with(
            self.admin_context,
            filters={'id': [a['id'] for a in fake_agents],
                     'agent_type': ovn_const.OVN_CONTROLLER_GW_AGENT})
        self.assertEqual(chassis3, fake_agents[2]['id'])
        agents = result['agents']
        self.assertEqual(3, len(agents))
        priorities = {a['host']: a['ha_chassis_priority'] for a in agents}
        self.assertEqual(5, priorities['chassis-1'])
        self.assertEqual(3, priorities['chassis-2'])
        self.assertEqual(1, priorities['chassis-3'])

    def test_list_l3_agents_hosting_router_no_hcg(self):
        router_id = 'fake-router-id'
        self.l3_inst._nb_ovn.lookup.return_value = None

        result = self.l3_inst.list_l3_agents_hosting_router(
            self.admin_context, router_id)

        agents = result['agents']
        self.assertEqual(0, len(agents))

    def test_update_router_in_l3_agent(self):
        router_id = 'fake-router-id'
        agent = self._fake_gw_agent('chassis-1')
        hc1 = mock.Mock(chassis_name='chassis-1', priority=5)
        hcg = mock.Mock(ha_chassis=[hc1])
        self.l3_inst._nb_ovn.lookup.return_value = hcg

        with mock.patch.object(self.l3_inst._plugin, 'get_agent',
                               return_value=agent):
            self.l3_inst.update_router_in_l3_agent(
                self.admin_context, agent['id'], router_id,
                ha_chassis_priority=100)

        self.l3_inst._nb_ovn.ha_chassis_group_add_chassis.\
            assert_called_once_with(
                utils.ovn_name(router_id), 'chassis-1', priority=100)

    def test_update_router_in_l3_agent_not_hosted(self):
        router_id = 'fake-router-id'
        agent = self._fake_gw_agent('chassis-99')
        agent_id = agent['id']
        hc1 = mock.Mock(chassis_name='chassis-1', priority=5)
        hcg = mock.Mock(ha_chassis=[hc1])
        self.l3_inst._nb_ovn.lookup.return_value = hcg

        with mock.patch.object(self.l3_inst._plugin, 'get_agent',
                               return_value=agent):
            self.assertRaises(
                l3agentscheduler.RouterNotHostedByL3Agent,
                self.l3_inst.update_router_in_l3_agent,
                self.admin_context, agent_id, router_id,
                100)

    def test_update_router_in_l3_agent_invalid_priority(self):
        router_id = 'fake-router-id'
        agent = self._fake_gw_agent('chassis-1')
        agent_id = agent['id']
        hc1 = mock.Mock(chassis_name='chassis-1', priority=5)
        hcg = mock.Mock(ha_chassis=[hc1])
        self.l3_inst._nb_ovn.lookup.return_value = hcg

        with mock.patch.object(self.l3_inst._plugin, 'get_agent',
                               return_value=agent):
            self.assertRaises(
                n_exc.BadRequest,
                self.l3_inst.update_router_in_l3_agent,
                self.admin_context, agent_id, router_id,
                -1)

            self.assertRaises(
                n_exc.BadRequest,
                self.l3_inst.update_router_in_l3_agent,
                self.admin_context, agent_id, router_id,
                40000)

    def test_update_router_in_l3_agent_no_priority(self):
        router_id = 'fake-router-id'
        agent = self._fake_gw_agent('chassis-1')
        hc1 = mock.Mock(chassis_name='chassis-1', priority=5)
        hcg = mock.Mock(ha_chassis=[hc1])
        self.l3_inst._nb_ovn.lookup.return_value = hcg

        with mock.patch.object(self.l3_inst._plugin, 'get_agent',
                               return_value=agent):
            self.l3_inst.update_router_in_l3_agent(
                self.admin_context, agent['id'], router_id)

        self.l3_inst._nb_ovn.ha_chassis_group_add_chassis.\
            assert_not_called()

    def test_get_l3_agent_chassis_name(self):
        agent = self._fake_gw_agent('chassis-1')
        with mock.patch.object(self.l3_inst._plugin, 'get_agent',
                               return_value=agent):
            self.assertEqual(
                'chassis-1',
                self.l3_inst._get_l3_agent_chassis_name(
                    self.admin_context, agent['id']))

    def test_get_l3_agent_chassis_name_agent_not_found(self):
        agent_id = uuidutils.generate_uuid()
        with mock.patch.object(
                self.l3_inst._plugin, 'get_agent',
                side_effect=agent_exc.AgentNotFound(id=agent_id)):
            self.assertRaises(
                l3agentscheduler.InvalidL3Agent,
                self.l3_inst._get_l3_agent_chassis_name,
                self.admin_context, agent_id)

    def test_list_routers_on_l3_agent(self):
        router_id = uuidutils.generate_uuid()
        agent = self._fake_gw_agent('chassis-1')
        lrp = mock.Mock(external_ids={
            ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY: utils.ovn_name(router_id)})
        self.l3_inst._nb_ovn.get_all_chassis_gateway_bindings.return_value = {
            'chassis-1': [('lrp-fake', 1)]}
        self.l3_inst._nb_ovn.lookup.return_value = lrp

        with mock.patch.object(self.l3_inst._plugin, 'get_agent',
                               return_value=agent), \
                mock.patch.object(self.l3_inst, 'get_routers',
                                  return_value=[{'id': router_id}]) as m_gr:
            result = self.l3_inst.list_routers_on_l3_agent(
                self.admin_context, agent['id'])

        self.l3_inst._nb_ovn.get_all_chassis_gateway_bindings.\
            assert_called_once_with(chassis_candidate_list=['chassis-1'])
        m_gr.assert_called_once_with(
            self.admin_context, filters={'id': [router_id]})
        self.assertEqual([{'id': router_id}], result['routers'])

    def test_remove_router_from_l3_agent(self):
        router_id = 'fake-router-id'
        agent = self._fake_gw_agent('chassis-1')
        hc1 = mock.Mock(chassis_name='chassis-1', priority=5)
        hcg = mock.Mock(ha_chassis=[hc1])
        self.l3_inst._nb_ovn.lookup.return_value = hcg

        with mock.patch.object(self.l3_inst._plugin, 'get_agent',
                               return_value=agent):
            self.l3_inst.remove_router_from_l3_agent(
                self.admin_context, agent['id'], router_id)

        self.l3_inst._nb_ovn.ha_chassis_group_del_chassis.\
            assert_called_once_with(
                utils.ovn_name(router_id), 'chassis-1', if_exists=True)

    def test_remove_router_from_l3_agent_not_hosted(self):
        router_id = 'fake-router-id'
        agent = self._fake_gw_agent('chassis-99')
        hc1 = mock.Mock(chassis_name='chassis-1', priority=5)
        hcg = mock.Mock(ha_chassis=[hc1])
        self.l3_inst._nb_ovn.lookup.return_value = hcg

        with mock.patch.object(self.l3_inst._plugin, 'get_agent',
                               return_value=agent):
            self.assertRaises(
                l3agentscheduler.RouterNotHostedByL3Agent,
                self.l3_inst.remove_router_from_l3_agent,
                self.admin_context, agent['id'], router_id)

    def test_ovn_l3_router_plugin_without_ovn_mech_driver(self):
        cfg.CONF.set_override('mechanism_drivers', [], group='ml2')
        neutron_manager.NeutronManager._instance = None
        with mock.patch.object(managers.TypeManager, 'initialize'):
            self.assertRaises(ovn_l3_exc.MechanismDriverNotFound,
                              api_router.APIRouter)


# TODO(mjozefcz): Find out a way to not inherit from Ml2PluginV2TestCase.
class TestOVNL3RouterPlugin(BaseTestOVNL3RouterPluginMixin,
                            test_mech_driver.Ml2PluginV2TestCase):

    @mock.patch('neutron.plugins.ml2.plugin.Ml2Plugin.get_network')
    @mock.patch('neutron.plugins.ml2.plugin.Ml2Plugin.get_networks')
    @mock.patch('neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb.'
                'ovn_client.OVNClient._get_router_ports')
    @mock.patch('neutron.db.l3_db.L3_NAT_dbonly_mixin.add_router_interface')
    def _test_add_router_interface_need_to_frag(self, snat, ari, grps,
            gns, gn):
        router_id = 'router-id'
        interface_info = {'port_id': 'router-port-id',
                          'network_id': 'priv-net'}
        ari.return_value = self.fake_router_interface_info
        grps.return_value = [interface_info]
        self.get_router.return_value = self.fake_router_with_ext_gw
        mtu = 1200
        network_attrs = {'id': 'prov-net', 'mtu': 1200,
                         'provider:network_type': 'vlan',
                         'provider:physical_network': 'physnet1'}
        prov_net = fake_resources.FakeNetwork.create_one_network(
                attrs=network_attrs).info()
        self.fake_router_port['device_owner'] = (
            constants.DEVICE_OWNER_ROUTER_GW)
        gn.return_value = prov_net
        gns.return_value = [self.fake_network, prov_net]
        ext_ids = {
            ovn_const.OVN_NETTYPE_EXT_ID_KEY: constants.TYPE_GENEVE,
            ovn_const.OVN_NETWORK_MTU_EXT_ID_KEY: mtu,
        }
        self.l3_inst._nb_ovn.ls_get.return_value.execute.return_value = (
            mock.Mock(external_ids=ext_ids))

        payload = self._create_payload_for_router_interface(router_id)
        self.ovn_drv._process_add_router_interface(resources.ROUTER_INTERFACE,
                                                   events.AFTER_CREATE,
                                                   self, payload)

        # Make sure that the "gateway_mtu" option was set to the router port
        # NOTE(ralonsoh): this test is reusing the fake port as a GW port.
        # Because it is in a geneve network, it must have
        # `centralize_routing=True`.
        fake_router_port_assert = copy.deepcopy(self.fake_router_port_assert)
        fake_router_port_assert['options'] = {
            ovn_const.LRP_OPTIONS_CENTRALIZE_ROUTING: 'true',
            ovn_const.OVN_ROUTER_PORT_GW_MTU_OPTION:
            str(prov_net['mtu']),
        }
        fake_router_port_assert['external_ids'][
            ovn_const.OVN_ROUTER_IS_EXT_GW] = 'True'

        self.l3_inst._nb_ovn.add_lrouter_port.assert_called_once_with(
            **fake_router_port_assert)
        self.l3_inst._nb_ovn.set_lrouter_port_in_lswitch_port.\
            assert_called_once_with(
                'router-port-id', 'lrp-router-port-id', is_gw_port=True,
                lsp_address=ovn_const.DEFAULT_ADDR_FOR_LSP_WITH_PEER)
        add_lrouter = self.l3_inst._nb_ovn.add_nat_rule_in_lrouter
        if snat:
            add_lrouter.assert_not_called()
        else:
            add_lrouter.assert_called_once_with(
                'neutron-router-id', logical_ip='10.0.0.0/24',
                external_ip='192.168.1.1', type='snat')

        self.bump_rev_p.assert_called_with(
            mock.ANY, self.fake_router_port,
            ovn_const.TYPE_ROUTER_PORTS)

    def test_add_router_interface_need_to_frag_snat(self):
        # ovn_router_indirect_snat default is True
        self._test_add_router_interface_need_to_frag(True)

    def test_add_router_interface_need_to_frag_no_snat(self):
        config.cfg.CONF.set_override('ovn_router_indirect_snat', False, 'ovn')
        self._test_add_router_interface_need_to_frag(False)


class OVNL3ExtrarouteTests(test_l3_gw.ExtGwModeIntTestCase,
                           test_l3.L3BaseForIntTests,
                           test_l3.L3NatTestCaseBase,
                           test_extraroute.ExtraRouteDBTestCaseBase):

    # TODO(lucasagomes): Ideally, this method should be moved to a base
    # class which all tests classes in networking-ovn inherits from but,
    # this base class doesn't seem to exist for now so we need to duplicate
    # it here
    def _start_mock(self, path, return_value, new_callable=None):
        patcher = mock.patch(path, return_value=return_value,
                             new_callable=new_callable)
        patch = patcher.start()
        self.addCleanup(patcher.stop)
        return patch

    def setUp(self):
        plugin = 'neutron.tests.unit.extensions.test_l3.TestOVNL3Plugin'
        l3_plugin = 'neutron.services.ovn_l3.plugin.OVNL3RouterPlugin'
        service_plugins = {'l3_plugin_name': l3_plugin}
        config.register_opts()
        ext_mgr = test_extraroute.ExtraRouteTestExtensionManager()
        super(test_l3.L3BaseForIntTests, self).setUp(
            plugin=plugin, ext_mgr=ext_mgr,
            service_plugins=service_plugins)
        revision_plugin.RevisionPlugin()
        l3_gw_mgr = test_l3_gw.TestExtensionManager()
        test_extensions.setup_extensions_middleware(l3_gw_mgr)
        self.l3_inst = directory.get_plugin(plugin_constants.L3)
        self._start_mock(
            'neutron.services.ovn_l3.plugin.OVNL3RouterPlugin._nb_ovn',
            new_callable=mock.PropertyMock,
            return_value=fake_resources.FakeOvsdbNbOvnIdl())
        self._start_mock(
            'neutron.services.ovn_l3.plugin.OVNL3RouterPlugin._sb_ovn',
            new_callable=mock.PropertyMock,
            return_value=fake_resources.FakeOvsdbSbOvnIdl())
        self._start_mock(
            'neutron.scheduler.l3_ovn_scheduler.'
            'OVNGatewayScheduler._schedule_gateway',
            return_value='hv1')
        self._start_mock(
            'neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb.ovn_client.'
            'OVNClient.get_candidates_for_scheduling',
            return_value=[])
        self._start_mock(
            'neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb.ovn_client.'
            'OVNClient._get_v4_network_of_all_router_ports',
            return_value=[])
        self._start_mock(
            'neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb.ovn_client.'
            'OVNClient.update_floatingip_status',
            return_value=None)
        self._start_mock(
            'neutron.common.ovn.utils.get_revision_number',
            return_value=1)
        self._start_mock(
            'neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb.ovn_client.'
            'OVNClient.delete_mac_binding_entries_by_mac',
            return_value=1)
        self.setup_notification_driver()
        ext_ids = {ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY:
                   utils.ovn_name('router-id')}
        self.l3_inst._nb_ovn.db_get.return_value.execute.return_value = ext_ids
        self.l3_inst._nb_ovn.lookup.return_value = mock.Mock(
            external_ids=ext_ids)
        ext_ids = {
            ovn_const.OVN_NETTYPE_EXT_ID_KEY: constants.TYPE_GENEVE,
            ovn_const.OVN_NETWORK_MTU_EXT_ID_KEY: 9000,
        }
        self.l3_inst._nb_ovn.ls_get.return_value.execute.return_value = (
            mock.Mock(external_ids=ext_ids))

    # Note(dongj): According to bug #1657693, status of an unassociated
    # floating IP is set to DOWN. Revise expected_status to DOWN for related
    # test cases.
    def test_floatingip_update(
            self, expected_status=constants.FLOATINGIP_STATUS_DOWN):
        super().test_floatingip_update(
            expected_status)

    def test_floatingip_update_to_same_port_id_twice(
            self, expected_status=constants.FLOATINGIP_STATUS_DOWN):
        super().\
            test_floatingip_update_to_same_port_id_twice(expected_status)

    def test_floatingip_update_subnet_gateway_disabled(
            self, expected_status=constants.FLOATINGIP_STATUS_DOWN):
        super().\
            test_floatingip_update_subnet_gateway_disabled(expected_status)

    def test__notify_gateway_port_ip_changed(self):
        self.skipTest("OVN L3 plugin does not register RPC callbacks")

    def test__notify_gateway_port_ip_not_changed(self):
        self.skipTest("OVN L3 plugin does not register RPC callbacks")

    def test_create_floatingip_non_admin_context_agent_notification(self):
        self.skipTest("OVN L3 plugin does not register RPC callbacks")

    # Test function _subnet_update of L3 OVN plugin.
    @mock.patch('neutron.db.l3_db.L3_NAT_dbonly_mixin.get_router')
    def test_update_subnet_gateway_for_external_net(self, gr):
        gr.return_value = {'flavor_id': None}
        super(). \
            test_update_subnet_gateway_for_external_net()

        # Get the subnet_id from the gateway port created by the parent test
        ctx = n_context.get_admin_context()
        gw_ports = self.l3_inst._plugin.get_ports(
            ctx, filters={
                'device_owner': [constants.DEVICE_OWNER_ROUTER_GW],
                'device_id': ['fake_device']
            })
        subnet_id = \
            gw_ports[0]['fixed_ips'][0]['subnet_id'] if gw_ports else None

        self.l3_inst._nb_ovn.add_static_route.assert_called_once_with(
            'neutron-fake_device', ip_prefix=constants.IPv4_ANY,
            nexthop='120.0.0.2',
            external_ids={'neutron:is_ext_gw': 'true',
                          'neutron:subnet_id': subnet_id,
                          'neutron:is_static_route': 'true'})
        self.l3_inst._nb_ovn.delete_static_routes.assert_called_once_with(
            'neutron-fake_device', [(constants.IPv4_ANY, '120.0.0.1')],
            route_filter=utils.is_lrouter_gateway_route)

    def test_router_update_gateway_upon_subnet_create_max_ips_ipv6(self):
        # HA_Chassis_Group lookup.
        self.l3_inst._nb_ovn.lookup.return_value = None
        super(). \
            test_router_update_gateway_upon_subnet_create_max_ips_ipv6()
        expected_ext_ids = {
                ovn_const.OVN_ROUTER_IS_EXT_GW: 'true',
                ovn_const.OVN_SUBNET_EXT_ID_KEY: mock.ANY,
                ovn_const.OVN_LRSR_EXT_ID_KEY: 'true'}
        add_static_route_calls = [
            mock.call(mock.ANY, ip_prefix=constants.IPv4_ANY,
                      nexthop='10.0.0.1', maintain_bfd=False,
                      external_ids=expected_ext_ids),
            mock.call(mock.ANY, ip_prefix='::/0', nexthop='2001:db8::',
                      maintain_bfd=False, external_ids=expected_ext_ids)]
        self.l3_inst._nb_ovn.add_static_route.assert_has_calls(
            add_static_route_calls, any_order=True)

    def test_create_floatingip_with_assoc(self, **kwargs):
        self.l3_inst._nb_ovn.lookup.return_value = mock.Mock(load_balancer=[])
        super().test_create_floatingip_with_assoc(**kwargs)

    def test_route_update_with_external_route(self):
        # HA_Chassis_Group lookup.
        self.l3_inst._nb_ovn.lookup.return_value = None
        super().test_route_update_with_external_route()

    def _test_router_create_show_ext_gwinfo(self, snat_input_value,
                                            snat_expected_value):
        # HA_Chassis_Group lookup.
        self.l3_inst._nb_ovn.lookup.return_value = None
        super()._test_router_create_show_ext_gwinfo(snat_input_value,
                                                    snat_expected_value)
