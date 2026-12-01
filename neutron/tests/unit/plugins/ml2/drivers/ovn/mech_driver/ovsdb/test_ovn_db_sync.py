# Copyright 2019 Red Hat, Inc.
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

import collections
from unittest import mock

from neutron_lib.api.definitions import portbindings
from neutron_lib import constants as const
from neutron_lib import exceptions as n_exc
from neutron_lib.ovn import constants as n_lib_ovn_const
from neutron_lib.services.logapi import constants as log_const
from oslo_utils import uuidutils

from neutron.common.ovn import acl
from neutron.common.ovn import constants as ovn_const
from neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb import ovn_client
from neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb import ovn_db_sync
from neutron.services.ovn_l3 import plugin as ovn_plugin
from neutron.services.pvlan.drivers.ovn import driver as pvlan_ovn
from neutron.tests import base
from neutron.tests.unit import fake_resources as fakes
from neutron.tests.unit.plugins.ml2.drivers.ovn.mech_driver import \
    test_mech_driver
from neutron.tests.unit.services.logapi.drivers.ovn import test_driver

OvnPortInfo = collections.namedtuple('OvnPortInfo', ['name'])


class TestStartupSync(base.BaseTestCase):

    def test_do_sync_requires_nb_lock_only_in_maintenance(self):
        for cls in (ovn_db_sync.OvnNbSynchronizer,
                    ovn_db_sync.OvnSbSynchronizer):
            for is_maintenance, has_lock in ((False, False), (True, False),
                                             (True, True)):
                with self.subTest(synchronizer=cls.__name__,
                                  maintenance=is_maintenance,
                                  has_lock=has_lock):
                    synchronizer = mock.Mock(
                        is_maintenance=is_maintenance,
                        mode=n_lib_ovn_const.OVN_DB_SYNC_MODE_LOG)
                    synchronizer.ovn_nb_api.idl.has_lock = has_lock
                    synchronizer.ovn_sb_api.idl.has_lock = not has_lock
                    with mock.patch.object(ovn_db_sync.context,
                                           'get_admin_context') as get_context:
                        cls.do_sync(synchronizer)
                    self.assertEqual(not is_maintenance or has_lock,
                                     get_context.called)


class FakeACL:

    def __init__(self, **kwargs):
        for k, v in kwargs.items():
            setattr(self, k, v)


@mock.patch.object(ovn_plugin.OVNL3RouterPlugin, '_sb_ovn', mock.Mock())
class TestOvnNbSyncML2(test_mech_driver.OVNMechanismDriverTestCase):

    l3_plugin = 'ovn-router'

    def setUp(self):
        # We want metadata enabled to increase coverage
        super().setUp(enable_metadata=True)

        self.test_log_driver = test_driver.TestOVNDriver()
        self.subnet = {'cidr': '10.0.0.0/24',
                       'id': 'subnet1',
                       'subnetpool_id': None,
                       'name': 'private-subnet',
                       'enable_dhcp': True,
                       'network_id': 'n1',
                       'project_id': 'project1',
                       'gateway_ip': '10.0.0.1',
                       'ip_version': 4,
                       'shared': False}
        self.matches = ["", "", "", ""]

        self.networks = [{'id': 'n1',
                          'mtu': 1450,
                          'provider:physical_network': 'physnet1',
                          'provider:segmentation_id': 1000},
                         {'id': 'n2',
                          'mtu': 1450},
                         {'id': 'n4',
                          'mtu': 1450,
                          'provider:physical_network': 'physnet2'}]

        self.segments = [{'id': 'seg1',
                          'network_id': 'n1',
                          'physical_network': 'physnet1',
                          'network_type': 'vlan',
                          'segmentation_id': 1000},
                         {'id': 'seg2',
                          'network_id': 'n2',
                          'physical_network': None,
                          'network_type': 'geneve'},
                         {'id': 'seg4',
                          'network_id': 'n4',
                          'physical_network': 'physnet2',
                          'network_type': 'flat'}]
        self.segments_map = {
            k['network_id']: k
            for k in self.segments}

        self.subnets = [{'id': 'n1-s1',
                         'network_id': 'n1',
                         'enable_dhcp': True,
                         'cidr': '10.0.0.0/24',
                         'project_id': 'project1',
                         'gateway_ip': '10.0.0.1',
                         'dns_nameservers': [],
                         'host_routes': [],
                         'ip_version': 4},
                        {'id': 'n1-s2',
                         'network_id': 'n1',
                         'enable_dhcp': True,
                         'cidr': 'fd79:e1c:a55::/64',
                         'project_id': 'project1',
                         'gateway_ip': 'fd79:e1c:a55::1',
                         'dns_nameservers': [],
                         'host_routes': [],
                         'ip_version': 6},
                        {'id': 'n2',
                         'network_id': 'n2',
                         'enable_dhcp': True,
                         'cidr': '20.0.0.0/24',
                         'project_id': 'project1',
                         'gateway_ip': '20.0.0.1',
                         'dns_nameservers': [],
                         'host_routes': [],
                         'ip_version': 4},
                        # A subnet without a known network should be skipped,
                        # see bug #2045811
                        {'id': 'notfound',
                         'network_id': 'notfound',
                         'enable_dhcp': True,
                         'cidr': '30.0.0.0/24',
                         'project_id': 'project1',
                         'gateway_ip': '30.0.0.1',
                         'dns_nameservers': [],
                         'host_routes': [],
                         'ip_version': 4}]

        self.security_group_rules = [
            {
                'remote_group_id': None,
                'direction': 'ingress',
                'remote_ip_prefix': const.IPv4_ANY,
                'protocol': 'tcp',
                'ethertype': 'IPv4',
                'project_id': 'project1',
                'port_range_max': 65535,
                'port_range_min': 1,
                'id': 'ruleid1',
                'security_group_id': 'sg1',
                'normalized_cidr': ''
            }, {
                'remote_group_id': 'sg2',
                'direction': 'egress',
                'remote_ip_prefix': const.IPv4_ANY,
                'protocol': 'tcp',
                'ethertype': 'IPv4',
                'project_id': 'project1',
                'port_range_max': 65535,
                'port_range_min': 1,
                'id': 'ruleid2',
                'security_group_id': 'sg2',
                'normalized_cidr': ''
            },
        ]

        self.security_groups = [
            {'id': 'sg1', 'project_id': 'project1',
             'security_group_rules': [self.security_group_rules[0]],
             'name': 'all-tcp'},
            {'id': 'sg2', 'project_id': 'project1',
             'security_group_rules': [self.security_group_rules[1]],
             'name': 'all-tcpe'}]

        self.ports = [
            {'id': 'p1n1',
             'device_owner': 'compute:None',
             'fixed_ips':
                 [{'subnet_id': 'b142f5e3-d434-4740-8e88-75e8e5322a40',
                   'ip_address': '10.0.0.4'},
                  {'subnet_id': 'subnet1',
                   'ip_address': 'fd79:e1c:a55::816:eff:eff:ff2'}],
             'security_groups': ['sg1'],
             'network_id': 'n1'},
            {'id': 'p2n1',
             'device_owner': 'compute:None',
             'fixed_ips':
                 [{'subnet_id': 'b142f5e3-d434-4740-8e88-75e8e5322a40',
                   'ip_address': '10.0.0.4'},
                  {'subnet_id': 'subnet1',
                   'ip_address': 'fd79:e1c:a55::816:eff:eff:ff2'}],
             'security_groups': ['sg2'],
             'network_id': 'n1',
             'extra_dhcp_opts': [{'ip_version': 6,
                                  'opt_name': 'domain-search',
                                  'opt_value': 'foo-domain'}]},
            {'id': 'p1n2',
             'device_owner': 'compute:None',
             'fixed_ips':
                 [{'subnet_id': 'b142f5e3-d434-4740-8e88-75e8e5322a40',
                   'ip_address': '10.0.0.4'},
                  {'subnet_id': 'subnet1',
                   'ip_address': 'fd79:e1c:a55::816:eff:eff:ff2'}],
             'security_groups': ['sg1'],
             'network_id': 'n2',
             'extra_dhcp_opts': [{'ip_version': 4,
                                  'opt_name': 'tftp-server',
                                  'opt_value': '20.0.0.20'},
                                 {'ip_version': 4,
                                  'opt_name': 'dns-server',
                                  'opt_value': '8.8.8.8'},
                                 {'ip_version': 6,
                                  'opt_name': 'domain-search',
                                  'opt_value': 'foo-domain'}]},
            {'id': 'p2n2',
             'device_owner': 'compute:None',
             'fixed_ips':
                 [{'subnet_id': 'b142f5e3-d434-4740-8e88-75e8e5322a40',
                   'ip_address': '10.0.0.4'},
                  {'subnet_id': 'subnet1',
                   'ip_address': 'fd79:e1c:a55::816:eff:eff:ff2'}],
             'security_groups': ['sg2'],
             'network_id': 'n2'},
            {'id': 'fp1',
             'device_owner': 'network:floatingip',
             'fixed_ips':
                 [{'subnet_id': 'ext-subnet',
                   'ip_address': '90.0.0.10'}],
             'network_id': 'ext-net'}]

        self.sg_port_groups_ovn = [mock.Mock(), mock.Mock(), mock.Mock(),
                                   mock.Mock(), mock.Mock()]
        self.sg_port_groups_ovn[0].configure_mock(
            name='pg_sg1',
            external_ids={ovn_const.OVN_SG_EXT_ID_KEY: 'sg1'},
            ports=[],
            acls=[FakeACL(
                name=[],
                meter=[],
                severity=[],
                direction='to-lport',
                action='allow-related',
                log=False,
                priority=1002,
                match=('outport == @pg_sg1 && ip4 && tcp && '
                       'tcp.dst >= 1 && tcp.dst <= 65535'),
                external_ids={ovn_const.OVN_SG_RULE_EXT_ID_KEY: 'ruleid1'}
            )])
        self.sg_port_groups_ovn[1].configure_mock(
            name='pg_unknown_del',
            external_ids={ovn_const.OVN_SG_EXT_ID_KEY: 'sg2'},
            ports=[],
            acls=[])
        self.sg_port_groups_ovn[2].configure_mock(
            name=ovn_const.OVN_DROP_PORT_GROUP_NAME,
            external_ids={},
            ports=[],
            acls=[
                FakeACL(
                    name=[],
                    meter=[],
                    severity=[],
                    direction='to-lport',
                    action='drop',
                    log=False,
                    priority=ovn_const.ACL_PRIORITY_DROP,
                    match=('outport == @%s && ip' %
                           ovn_const.OVN_DROP_PORT_GROUP_NAME),
                    external_ids={}
                ),
                FakeACL(
                    name=[],
                    meter=[],
                    severity=[],
                    direction='from-lport',
                    action='drop',
                    log=False,
                    priority=ovn_const.ACL_PRIORITY_DROP,
                    match=('inport == @%s && ip' %
                           ovn_const.OVN_DROP_PORT_GROUP_NAME),
                    external_ids={}
                )
            ])
        self.sg_port_groups_ovn[3].configure_mock(
            name='pg_sg_stale',
            external_ids={ovn_const.OVN_SG_EXT_ID_KEY: 'sg_stale'},
            ports=[],
            acls=[FakeACL(
                name=[],
                meter=[],
                severity=[],
                direction='to-lport',
                action='allow-related',
                log=False,
                priority=1000,
                match='outport == @pg_sg_stale',
                external_ids={ovn_const.OVN_SG_RULE_EXT_ID_KEY: 'stale_rule'}
            )])
        self.sg_port_groups_ovn[4].configure_mock(
            name='external_pg',
            external_ids={'owner': 'not-owned-by-neutron'},
            ports=[],
            acls=[FakeACL(
                name=[],
                meter=[],
                severity=[],
                direction=[],
                action='allow-related',
                log=False,
                priority=1000,
                match='outport == @external_pg',
                external_ids={'owner': 'not-owned-by-neutron'}
            )])

        self.ports_ovn = [OvnPortInfo('p1n1'), OvnPortInfo('p1n2'),
                          OvnPortInfo('p2n1'), OvnPortInfo('p2n2'),
                          OvnPortInfo('p3n1'), OvnPortInfo('p3n3')]

        self.routers = [
            {'id': 'r1', 'routes': [
                {'nexthop': '20.0.0.100', 'destination': '11.0.0.0/24',
                 'external_ids': {ovn_const.OVN_LRSR_EXT_ID_KEY: 'true'}},
                {'nexthop': '20.0.0.101', 'destination': '12.0.0.0/24',
                 'external_ids': {ovn_const.OVN_LRSR_EXT_ID_KEY: 'true'}}],
             'gw_port_id': 'gpr1',
             'enable_snat': True,
             'external_gateway_info': {
                'network_id': "ext-net", 'enable_snat': True,
                'external_fixed_ips': [
                    {'subnet_id': 'ext-subnet', 'ip_address': '90.0.0.2'}]}},
            {'id': 'r2', 'routes': [
                {'nexthop': '40.0.0.100', 'destination': '30.0.0.0/24',
                 'external_ids': {ovn_const.OVN_LRSR_EXT_ID_KEY: 'true'}}],
             'gw_port_id': 'gpr2',
             'enable_snat': True,
             'external_gateway_info': {
                'network_id': "ext-net", 'enable_snat': True,
                'external_fixed_ips': [
                    {'subnet_id': 'ext-subnet', 'ip_address': '100.0.0.2'}]}},
            {'id': 'r4', 'routes': []},
            {'id': 'r5', 'routes': [], 'flavor_id': 'user-defined'}]

        self.get_sync_router_ports = [
            {'fixed_ips': [{'subnet_id': 'subnet1',
                            'ip_address': '192.168.1.1'}],
             'id': 'p1r1',
             'device_id': 'r1',
             'mac_address': 'fa:16:3e:d7:fd:5f'},
            {'fixed_ips': [{'subnet_id': 'subnet2',
                            'ip_address': '192.168.2.1'}],
             'id': 'p1r2',
             'device_id': 'r2',
             'mac_address': 'fa:16:3e:d6:8b:ce'},
            {'fixed_ips': [{'subnet_id': 'subnet4',
                            'ip_address': '192.168.4.1'}],
             'id': 'p1r4',
             'device_id': 'r4',
             'mac_address': 'fa:16:3e:12:34:56'}]

        self.floating_ips = [{'id': 'fip1', 'router_id': 'r1',
                              'floating_ip_address': '90.0.0.10',
                              'fixed_ip_address': '172.16.0.10'},
                             {'id': 'fip2', 'router_id': 'r1',
                              'floating_ip_address': '90.0.0.12',
                              'fixed_ip_address': '172.16.2.12'},
                             {'id': 'fip3', 'router_id': 'r2',
                              'floating_ip_address': '100.0.0.10',
                              'fixed_ip_address': '192.168.2.10'},
                             {'id': 'fip4', 'router_id': 'r2',
                              'floating_ip_address': '100.0.0.11',
                              'fixed_ip_address': '192.168.2.11'}]

        self.lrouters_with_rports = [{'name': 'r3',
                                      'ports': {'p1r3': ['fake']},
                                      'static_routes': [],
                                      'snats': [],
                                      'dnat_and_snats': []},
                                     {'name': 'r4',
                                      'ports': {'p1r4':
                                                ['fdad:123:456::1/64',
                                                 'fdad:789:abc::1/64']},
                                      'static_routes': [],
                                      'snats': [],
                                      'dnat_and_snats': []},
                                     {'name': 'r1',
                                      'ports': {'p3r1': ['fake']},
                                      'static_routes':
                                      [{'nexthop': '20.0.0.100',
                                        'destination': '11.0.0.0/24',
                                        'external_ids':
                                            {ovn_const.OVN_LRSR_EXT_ID_KEY:
                                             'true'}},
                                       {'nexthop': '20.0.0.100',
                                        'destination': '10.0.0.0/24',
                                        'external_ids':
                                            {ovn_const.OVN_LRSR_EXT_ID_KEY:
                                             'true'}}],
                                      'snats':
                                      [{'logical_ip': '172.16.0.0/24',
                                        'external_ip': '90.0.0.2',
                                        'type': 'snat'},
                                       {'logical_ip': '172.16.1.0/24',
                                        'external_ip': '90.0.0.2',
                                        'type': 'snat'}],
                                      'dnat_and_snats':
                                      [{'logical_ip': '172.16.0.10',
                                        'external_ip': '90.0.0.10',
                                        'type': 'dnat_and_snat'},
                                       {'logical_ip': '172.16.1.11',
                                        'external_ip': '90.0.0.11',
                                        'type': 'dnat_and_snat'},
                                       {'logical_ip': '192.168.2.11',
                                        'external_ip': '100.0.0.11',
                                        'type': 'dnat_and_snat',
                                        'external_mac': '01:02:03:04:05:06',
                                        'logical_port': 'vm1'}]}]

        self.lswitches_with_ports = [{'name': 'neutron-n1',
                                      'ports': ['p1n1', 'p3n1'],
                                      'provnet_ports': []},
                                     {'name': 'neutron-n3',
                                      'ports': ['p1n3', 'p2n3'],
                                      'provnet_ports': []},
                                     {'name': 'neutron-n4',
                                      'ports': [],
                                      'provnet_ports': [
                                          'provnet-seg4',
                                          'provnet-orphaned-segment']}]

        self.lrport_networks = ['fdad:123:456::1/64', 'fdad:cafe:a1b2::1/64']

    def get_additional_service_plugins(self):
        p = super().get_additional_service_plugins()
        p.update({'segments': 'neutron.services.segments.plugin.Plugin'})
        return p

    def _fake_get_ovn_dhcp_options(self, context, subnet, network,
                                   server_mac=None):
        if subnet['id'] == 'n1-s1':
            return {'cidr': '10.0.0.0/24',
                    'options': {'server_id': '10.0.0.1',
                                'server_mac': '01:02:03:04:05:06',
                                'lease_time': str(12 * 60 * 60),
                                'mtu': '1450',
                                'router': '10.0.0.1'},
                    'external_ids': {'subnet_id': 'n1-s1'}}
        return {'cidr': '', 'options': '', 'external_ids': {}}

    def _fake_get_gw_info(self, ctx, port):
        return {
            'p1r1': [ovn_client.GW_INFO(router_ip='90.0.0.2',
                                        gateway_ip='90.0.0.1',
                                        network_id='', subnet_id='ext-subnet',
                                        ip_version=4,
                                        ip_prefix=const.IPv4_ANY)],
            'p1r2': [ovn_client.GW_INFO(router_ip='100.0.0.2',
                                        gateway_ip='100.0.0.1',
                                        network_id='', subnet_id='ext-subnet',
                                        ip_version=4,
                                        ip_prefix=const.IPv4_ANY)]
        }.get(port['id'], [])

    def _fake_get_snat_cidrs_for_external_router(self, ctx, router_id):
        return {'r1': ['172.16.0.0/24', '172.16.2.0/24'],
                'r2': ['192.168.2.0/24']}.get(router_id, [])

    def _test_mocks_helper(self, ovn_nb_synchronizer, test_logging=False):
        core_plugin = ovn_nb_synchronizer.core_plugin
        ovn_api = ovn_nb_synchronizer.ovn_nb_api
        ovn_driver = ovn_nb_synchronizer.ovn_driver
        l3_plugin = ovn_nb_synchronizer.l3_plugin
        pf_plugin = ovn_nb_synchronizer.pf_plugin
        segments_plugin = ovn_nb_synchronizer.segments_plugin

        core_plugin.get_networks = mock.Mock()
        core_plugin.get_networks.return_value = self.networks
        core_plugin.get_subnets = mock.Mock()
        core_plugin.get_subnets.return_value = self.subnets

        def get_segments(self, filters):
            segs = []
            for segment in self.segments:
                if segment['network_id'] == filters['network_id'][0]:
                    segs.append(segment)
            return segs

        def get_ports():
            def wrapper(*args, **kwargs):
                # We need to do this since blindly returning self.ports
                # if caller specified a filter could lead to failed tests,
                # for example, it will not filter out non-metadata ports.
                filters = kwargs.get('filters')
                if not filters:
                    return self.ports
                ports = [port for port in self.ports if
                         all(port[k] in v for k, v in filters.items())]
                return ports

            return wrapper

        segments_plugin.get_segments = mock.Mock()
        segments_plugin.get_segments.side_effect = (
            lambda x, filters: get_segments(self, filters))

        # following block is used for acl syncing unit-test

        # With the given set of values in the unit testing,
        # 5 Port Groups are created in the OVN db,
        # 2 of them should be deleted as they are managed by Neutron SGs and
        # don't match any SG in the Neutron DB.
        # One of those Port Groups has also ACL which should be deleted.
        # One Port Group is missing (sg2) and should be created in OVN DB.
        # There is one ACL in that missing ACL which should be created in the
        # OVN DB too.

        core_plugin.get_ports = mock.Mock()
        core_plugin.get_ports.side_effect = get_ports()
        mock.patch.object(acl, '_get_subnet_from_cache',
                          return_value=self.subnet).start()
        mock.patch.object(acl, 'acl_remote_group_id',
                          side_effect=self.matches).start()
        if test_logging:
            log_objs = [self.test_log_driver._fake_log_obj(
                event=log_const.DROP_EVENT, resource_id=None, id='1111')]
            mock.patch.object(ovn_nb_synchronizer.ovn_log_driver, '_get_logs',
                              return_value=log_objs).start()
            mock.patch.object(ovn_nb_synchronizer.ovn_log_driver,
                              '_pgs_from_log_obj', return_value=[
                                  {'name': 'neutron_pg_drop',
                                   'external_ids': {},
                                   'acls': [uuidutils.generate_uuid()]}]
                              ).start()

        core_plugin.get_security_group = mock.MagicMock(
            side_effect=self.security_groups)
        core_plugin.get_security_groups = mock.MagicMock(
            return_value=self.security_groups)

        def get_security_group_rules(context, filters=None):
            rules = []
            for rule in self.security_group_rules:
                if filters['security_group_id'] == rule['security_group_id']:
                    rules.append(rule)
            return rules

        core_plugin.get_security_group_rules = mock.MagicMock(
            side_effect=get_security_group_rules)
        get_sg_port_groups = mock.MagicMock()
        if test_logging:
            for pg in self.sg_port_groups_ovn:
                for pg_acl in pg.acls:
                    if pg.name == ovn_const.OVN_DROP_PORT_GROUP_NAME:
                        pg_acl.log = True
                        pg_acl.name = ['neutron-1111']
                        pg_acl.severity = ['info']
                        pg_acl.meter = ['acl_log_meter']
        get_sg_port_groups.execute.return_value = self.sg_port_groups_ovn
        ovn_api.db_list_rows.return_value = get_sg_port_groups
        ovn_api.lsp_list.execute.return_value = self.ports_ovn

        # we need to mock ACL table schema to actually be able to search for
        # specific fields in the mocked ACL objects:
        mock.patch.dict(
            ovn_nb_synchronizer.ovn_nb_api._tables['ACL'].columns,
            {'name': mock.Mock(),
             'meter': mock.Mock(),
             'severity': mock.Mock(),
             'direction': mock.Mock(),
             'action': mock.Mock(),
             'priority': mock.Mock(),
             'match': mock.Mock(),
             'log': mock.Mock(),
             'external_ids': mock.Mock()}
        ).start()

        # end of acl-sync block

        # The following block is used for router and router port syncing tests
        # With the give set of values in the unit test,
        # The Neutron db has Routers r1 and r2 present.
        # The OVN db has Routers r1 and r3 present.
        # During the sync r2 will need to be created and r3 will need
        # to be deleted from the OVN db. When Router r3 is deleted, all LRouter
        # ports associated with r3 is deleted too.
        #
        # Neutron db has Router ports p1r1 in Router r1 and p1r2 in Router r2
        # OVN db has p1r3 in Router 3 and p3r1 in Router 1.
        # During the sync p1r1 and p1r2 will be added and p1r3 and p3r1
        # will be deleted from the OVN db
        l3_plugin.get_routers = mock.Mock()
        l3_plugin.get_routers.return_value = self.routers
        l3_plugin._get_sync_interfaces = mock.Mock()
        l3_plugin._get_sync_interfaces.return_value = (
            self.get_sync_router_ports)
        ovn_client = mock.Mock()
        ovn_nb_synchronizer._ovn_client = ovn_client
        ovn_client._get_nets_and_ipv6_ra_confs_for_router_port.return_value = (
                self.lrport_networks, {'fixed_ips': {}})
        ovn_client._get_snat_cidrs_for_external_router.side_effect = (
            self._fake_get_snat_cidrs_for_external_router)
        ovn_client._get_gw_info = mock.Mock()
        ovn_client._get_gw_info.side_effect = self._fake_get_gw_info
        # end of router-sync block
        l3_plugin.get_floatingips = mock.Mock()
        l3_plugin.get_floatingips.return_value = self.floating_ips
        pf_plugin.get_floatingip_port_forwardings = mock.Mock(return_value=[])
        ovn_api.get_all_logical_switches_with_ports = mock.Mock()
        ovn_api.get_all_logical_switches_with_ports.return_value = (
            self.lswitches_with_ports)

        ovn_api.get_all_logical_routers_with_rports = mock.Mock()
        ovn_api.get_all_logical_routers_with_rports.return_value = (
            self.lrouters_with_rports)

        ovn_api.transaction = mock.MagicMock()

        ovn_nb_synchronizer._ovn_client.create_network = mock.Mock()
        ovn_driver.validate_and_get_data_from_binding_profile = mock.Mock()
        ovn_nb_synchronizer._ovn_client.create_port = mock.Mock()
        ovn_nb_synchronizer._ovn_client.create_port.return_value = mock.ANY
        ovn_nb_synchronizer._ovn_client.create_metadata_port = mock.Mock()
        ovn_nb_synchronizer._ovn_client.create_provnet_port = mock.Mock()
        ovn_api.ls_del = mock.Mock()
        ovn_api.delete_lswitch_port = mock.Mock()

        ovn_api.delete_lrouter = mock.Mock()
        ovn_api.delete_lrouter_port = mock.Mock()
        ovn_api.add_static_route = mock.Mock()
        ovn_api.delete_static_routes = mock.Mock()
        ovn_api.get_all_dhcp_options.return_value = {
            'subnets': {'n1-s1': {'cidr': '10.0.0.0/24',
                                  'options':
                                  {'server_id': '10.0.0.1',
                                   'server_mac': '01:02:03:04:05:06',
                                   'lease_time': str(12 * 60 * 60),
                                   'mtu': '1450',
                                   'router': '10.0.0.1'},
                                  'external_ids': {'subnet_id': 'n1-s1'},
                                  'uuid': 'UUID1'},
                        'n1-s3': {'cidr': '30.0.0.0/24',
                                  'options':
                                  {'server_id': '30.0.0.1',
                                   'server_mac': '01:02:03:04:05:06',
                                   'lease_time': str(12 * 60 * 60),
                                   'mtu': '1450',
                                   'router': '30.0.0.1'},
                                  'external_ids': {'subnet_id': 'n1-s3'},
                                  'uuid': 'UUID2'}},
            'ports_v4': {'p1n2': {'cidr': '10.0.0.0/24',
                                  'options': {'server_id': '10.0.0.1',
                                              'server_mac':
                                                  '01:02:03:04:05:06',
                                              'lease_time': '1000',
                                              'mtu': '1400',
                                              'router': '10.0.0.1'},
                                  'external_ids': {'subnet_id': 'n1-s1',
                                                   'port_id': 'p1n2'},
                                  'uuid': 'UUID3'},
                         'p5n2': {'cidr': '10.0.0.0/24',
                                  'options': {'server_id': '10.0.0.1',
                                              'server_mac':
                                                  '01:02:03:04:05:06',
                                              'lease_time': '1000',
                                              'mtu': '1400',
                                              'router': '10.0.0.1'},
                                  'external_ids': {'subnet_id': 'n1-s1',
                                                   'port_id': 'p5n2'},
                                  'uuid': 'UUID4'}},
            'ports_v6': {'p1n1': {'cidr': 'fd79:e1c:a55::/64',
                                  'options': {'server_id': '01:02:03:04:05:06',
                                              'mtu': '1450'},
                                  'external_ids': {'subnet_id': 'fake',
                                                   'port_id': 'p1n1'},
                                  'uuid': 'UUID5'},
                         'p1n2': {'cidr': 'fd79:e1c:a55::/64',
                                  'options': {'server_id': '01:02:03:04:05:06',
                                              'mtu': '1450'},
                                  'external_ids': {'subnet_id': 'fake',
                                                   'port_id': 'p1n2'},
                                  'uuid': 'UUID6'}}}

        ovn_nb_synchronizer._ovn_client._add_subnet_dhcp_options = mock.Mock()
        ovn_nb_synchronizer._ovn_client._get_ovn_dhcp_options = mock.Mock()
        ovn_nb_synchronizer._ovn_client._get_ovn_dhcp_options.side_effect = (
            self._fake_get_ovn_dhcp_options)
        ovn_api.delete_dhcp_options = mock.Mock()
        ovn_nb_synchronizer._ovn_client.get_port_dns_records = mock.Mock()
        ovn_nb_synchronizer._ovn_client.get_port_dns_records.return_value = {}
        ovn_nb_synchronizer._ovn_client._get_router_gw_ports.side_effect = (
            [self.get_sync_router_ports[0]],
            [self.get_sync_router_ports[1]],
            [self.get_sync_router_ports[2]],
        )

    def _test_ovn_nb_sync_helper(self, ovn_nb_synchronizer,
                                 networks, ports,
                                 routers, router_ports,
                                 create_router_list, create_router_port_list,
                                 update_router_port_list,
                                 del_router_list, del_router_port_list,
                                 create_network_list, create_port_list,
                                 create_provnet_port_list,
                                 del_network_list, del_port_list,
                                 add_static_route_list, del_static_route_list,
                                 add_snat_list, del_snat_list,
                                 add_floating_ip_list, del_floating_ip_list,
                                 add_subnet_dhcp_options_list,
                                 delete_dhcp_options_list,
                                 add_port_groups_list,
                                 del_port_groups_list,
                                 add_acls_list,
                                 del_acls_list,
                                 create_metadata_list,
                                 test_logging=False):
        self._test_mocks_helper(ovn_nb_synchronizer, test_logging)

        ovn_api = ovn_nb_synchronizer.ovn_nb_api

        ovn_nb_synchronizer.do_sync()

        create_port_groups_calls = [mock.call(**a)
                                    for a in add_port_groups_list]
        self.assertEqual(
            len(add_port_groups_list),
            ovn_api.pg_add.call_count)
        ovn_api.pg_add.assert_has_calls(
            create_port_groups_calls, any_order=True)

        del_port_groups_calls = [mock.call(d)
                                 for d in del_port_groups_list]
        self.assertEqual(
            len(del_port_groups_list),
            ovn_api.pg_del.call_count)
        ovn_api.pg_del.assert_has_calls(
            del_port_groups_calls, any_order=True)

        add_acls_calls = [mock.call(may_exist=True, **a)
                          for a in add_acls_list]
        self.assertEqual(
            len(add_acls_list),
            ovn_api.pg_acl_add.call_count)
        ovn_api.pg_acl_add.assert_has_calls(
            add_acls_calls, any_order=True)
        del_acls_calls = [mock.call(*d)
                          for d in del_acls_list]
        ovn_api.pg_acl_del.assert_has_calls(
            del_acls_calls, any_order=True)
        self.assertEqual(
            len(del_acls_list),
            ovn_api.pg_acl_del.call_count)

        self.assertEqual(
            len(create_network_list),
            ovn_nb_synchronizer._ovn_client.create_network.call_count)
        create_network_calls = [mock.call(mock.ANY, net['net'])
                                for net in create_network_list]
        ovn_nb_synchronizer._ovn_client.create_network.assert_has_calls(
            create_network_calls, any_order=True)

        create_metadata_calls = [mock.call(mock.ANY, net)
                                 for net in create_metadata_list]
        self.assertEqual(
            len(create_metadata_list),
            ovn_nb_synchronizer._ovn_client.create_metadata_port.call_count)
        ovn_nb_synchronizer._ovn_client.create_metadata_port.assert_has_calls(
            create_metadata_calls, any_order=True)

        self.assertEqual(
            len(create_port_list),
            ovn_nb_synchronizer._ovn_client.create_port.call_count)
        create_port_calls = [mock.call(mock.ANY, port)
                             for port in create_port_list]
        ovn_nb_synchronizer._ovn_client.create_port.assert_has_calls(
            create_port_calls, any_order=True)

        create_provnet_port_calls = [
            mock.call(
                mock.ANY,
                network['id'],
                self.segments_map[network['id']],
                txn=mock.ANY,
                network=network)
            for network in create_provnet_port_list
            if network.get('provider:physical_network')]
        self.assertEqual(
            len(create_provnet_port_list),
            ovn_nb_synchronizer._ovn_client.create_provnet_port.call_count)
        ovn_nb_synchronizer._ovn_client.create_provnet_port.assert_has_calls(
            create_provnet_port_calls, any_order=True)

        self.assertEqual(len(del_network_list),
                         ovn_api.ls_del.call_count)
        ls_del_calls = [mock.call(net_name)
                        for net_name in del_network_list]
        ovn_api.ls_del.assert_has_calls(
            ls_del_calls, any_order=True)

        self.assertEqual(len(del_port_list),
                         ovn_api.delete_lswitch_port.call_count)
        delete_lswitch_port_calls = [mock.call(lport_name=port['id'],
                                               lswitch_name=port['lswitch'])
                                     for port in del_port_list]
        ovn_api.delete_lswitch_port.assert_has_calls(
            delete_lswitch_port_calls, any_order=True)

        add_route_calls = [mock.call(mock.ANY, ip_prefix=route['destination'],
                                     nexthop=route['nexthop'],
                                     external_ids=route['external_ids'])
                           for route in add_static_route_list]
        ovn_api.add_static_route.assert_has_calls(add_route_calls,
                                                  any_order=True)
        self.assertEqual(len(add_static_route_list),
                         ovn_api.add_static_route.call_count)
        routes_to_delete = [(route['destination'], route['nexthop'])
                            for route in del_static_route_list]
        del_route_call = [mock.call(mock.ANY, routes_to_delete)] \
            if routes_to_delete else []

        ovn_api.delete_static_routes.assert_has_calls(del_route_call)
        self.assertEqual(1 if len(del_static_route_list) else 0,
                         ovn_api.delete_static_routes.call_count)

        add_nat_calls = [mock.call(mock.ANY, **nat) for nat in add_snat_list]
        ovn_api.add_nat_rule_in_lrouter.assert_has_calls(add_nat_calls,
                                                         any_order=True)
        self.assertEqual(len(add_snat_list),
                         ovn_api.add_nat_rule_in_lrouter.call_count)

        add_fip_calls = [mock.call(mock.ANY, nat, txn=mock.ANY)
                         for nat in add_floating_ip_list]
        (ovn_nb_synchronizer._ovn_client._create_or_update_floatingip.
            assert_has_calls(add_fip_calls))
        self.assertEqual(
            len(add_floating_ip_list),
            ovn_nb_synchronizer._ovn_client._create_or_update_floatingip.
            call_count)

        del_nat_calls = [mock.call(mock.ANY, **nat) for nat in del_snat_list]
        ovn_api.delete_nat_rule_in_lrouter.assert_has_calls(del_nat_calls,
                                                            any_order=True)
        self.assertEqual(len(del_snat_list),
                         ovn_api.delete_nat_rule_in_lrouter.call_count)

        del_fip_calls = [mock.call(mock.ANY, nat, mock.ANY, txn=mock.ANY)
                         for nat in del_floating_ip_list]
        ovn_nb_synchronizer._ovn_client._delete_floatingip.assert_has_calls(
            del_fip_calls, any_order=True)
        self.assertEqual(
            len(del_floating_ip_list),
            ovn_nb_synchronizer._ovn_client._delete_floatingip.call_count)

        create_router_calls = [mock.call(mock.ANY, r,
                                         add_external_gateway=False)
                               for r in create_router_list]
        self.assertEqual(
            len(create_router_list),
            ovn_nb_synchronizer._ovn_client.create_router.call_count)
        ovn_nb_synchronizer._ovn_client.create_router.assert_has_calls(
            create_router_calls, any_order=True)

        create_router_port_calls = [
            mock.call(mock.ANY, self.routers[i], mock.ANY)
            for i, p in enumerate(create_router_port_list)]
        self.assertEqual(
            len(create_router_port_list),
            ovn_nb_synchronizer._ovn_client._create_lrouter_port.call_count)
        ovn_nb_synchronizer._ovn_client._create_lrouter_port.assert_has_calls(
            create_router_port_calls,
            any_order=True)

        self.assertEqual(len(del_router_list), ovn_api.lr_del.call_count)
        update_router_port_calls = [mock.call(mock.ANY, p)
                                    for p in update_router_port_list]
        self.assertEqual(
            len(update_router_port_list),
            ovn_nb_synchronizer._ovn_client.update_router_port.call_count)
        ovn_nb_synchronizer._ovn_client.update_router_port.assert_has_calls(
            update_router_port_calls,
            any_order=True)

        delete_lrouter_calls = [mock.call(r['router'], if_exists=True)
                                for r in del_router_list]
        ovn_api.lr_del.assert_has_calls(delete_lrouter_calls, any_order=True)

        self.assertEqual(
            len(del_router_port_list),
            ovn_api.delete_lrouter_port.call_count)
        delete_lrouter_port_calls = [mock.call(port['id'],
                                               port['router'], if_exists=False)
                                     for port in del_router_port_list]
        ovn_api.delete_lrouter_port.assert_has_calls(
            delete_lrouter_port_calls, any_order=True)

        self.assertEqual(
            len(add_subnet_dhcp_options_list),
            ovn_nb_synchronizer._ovn_client._add_subnet_dhcp_options.
            call_count)
        add_subnet_dhcp_options_calls = [
            mock.call(mock.ANY, subnet, net, mock.ANY)
            for (subnet, net) in add_subnet_dhcp_options_list]
        ovn_nb_synchronizer._ovn_client._add_subnet_dhcp_options. \
            assert_has_calls(add_subnet_dhcp_options_calls, any_order=True)

        self.assertEqual(ovn_api.delete_dhcp_options.call_count,
                         len(delete_dhcp_options_list))
        delete_dhcp_options_calls = [
            mock.call(dhcp_opt_uuid)
            for dhcp_opt_uuid in delete_dhcp_options_list]
        ovn_api.delete_dhcp_options.assert_has_calls(
            delete_dhcp_options_calls, any_order=True)

        if test_logging:
            # 2 times when doing add_logging_options_to_acls
            self.assertEqual(2, ovn_nb_synchronizer.ovn_log_driver.
                             _pgs_from_log_obj.call_count)

    def _test_ovn_nb_sync_mode_repair(self, test_logging=False):

        create_network_list = [{'net': {'id': 'n2', 'mtu': 1450},
                                'ext_ids': {}}]
        del_network_list = ['neutron-n3']
        del_port_list = [{'id': 'p3n1', 'lswitch': 'neutron-n1'},
                         {'id': 'p1n1', 'lswitch': 'neutron-n1'},
                         {'id': 'provnet-orphaned-segment',
                          'lswitch': 'neutron-n4'}]
        create_port_list = self.ports
        for port in create_port_list.copy():
            if port['id'] in ['p1n1', 'fp1']:
                # this will be skipped by the logic,
                # because p1n1 is already in lswitch-port list
                # and fp1 is a floating IP port
                create_port_list.remove(port)
        create_provnet_port_list = [{'id': 'n1', 'mtu': 1450,
                                     'provider:physical_network': 'physnet1',
                                     'provider:segmentation_id': 1000}]
        create_router_list = [{
            'id': 'r2', 'routes': [
                {'nexthop': '40.0.0.100', 'destination': '30.0.0.0/24',
                 'external_ids': {ovn_const.OVN_LRSR_EXT_ID_KEY: 'true'}}],
            'gw_port_id': 'gpr2',
            'enable_snat': True,
            'external_gateway_info': {
                'network_id': "ext-net", 'enable_snat': True,
                'external_fixed_ips': [{
                    'subnet_id': 'ext-subnet',
                    'ip_address': '100.0.0.2'}]}}]

        # Test adding and deleting routes snats fips behaviors for router r1
        # existing in both neutron DB and OVN DB.
        # Test adding behaviors for router r2 only existing in neutron DB.
        # Static routes with destination 0.0.0.0/0 are default gateway routes
        add_static_route_list = [{'nexthop': '20.0.0.101',
                                  'destination': '12.0.0.0/24',
                                  'external_ids': {
                                      ovn_const.OVN_LRSR_EXT_ID_KEY: 'true'}},
                                 {'nexthop': '90.0.0.1',
                                  'destination': const.IPv4_ANY,
                                  'external_ids': {
                                      ovn_const.OVN_ROUTER_IS_EXT_GW: 'true',
                                      ovn_const.OVN_SUBNET_EXT_ID_KEY:
                                      'ext-subnet'}},
                                 {'nexthop': '40.0.0.100',
                                  'destination': '30.0.0.0/24',
                                  'external_ids': {
                                      ovn_const.OVN_LRSR_EXT_ID_KEY: 'true'}},
                                 {'nexthop': '100.0.0.1',
                                  'destination': const.IPv4_ANY,
                                  'external_ids': {
                                      ovn_const.OVN_ROUTER_IS_EXT_GW: 'true',
                                      ovn_const.OVN_SUBNET_EXT_ID_KEY:
                                      'ext-subnet'}}]
        del_static_route_list = [{'nexthop': '20.0.0.100',
                                  'destination': '10.0.0.0/24',
                                  'external_ids': {
                                      ovn_const.OVN_LRSR_EXT_ID_KEY:
                                      'true'}}]
        add_snat_list = [{'logical_ip': '172.16.2.0/24',
                          'external_ip': '90.0.0.2',
                          'type': 'snat'},
                         {'logical_ip': '192.168.2.0/24',
                          'external_ip': '100.0.0.2',
                          'type': 'snat'}]
        del_snat_list = [{'logical_ip': '172.16.1.0/24',
                          'external_ip': '90.0.0.2',
                          'type': 'snat'}]
        # fip 100.0.0.11 exists in OVN with distributed type and in Neutron
        # with centralized type. This fip is used to test
        # enable_distributed_floating_ip switch and migration
        add_floating_ip_list = [{'id': 'fip2', 'router_id': 'r1',
                                 'floating_ip_address': '90.0.0.12',
                                 'fixed_ip_address': '172.16.2.12'},
                                {'id': 'fip3', 'router_id': 'r2',
                                 'floating_ip_address': '100.0.0.10',
                                 'fixed_ip_address': '192.168.2.10'},
                                {'id': 'fip4', 'router_id': 'r2',
                                 'floating_ip_address': '100.0.0.11',
                                 'fixed_ip_address': '192.168.2.11'}]
        del_floating_ip_list = [{'logical_ip': '172.16.1.11',
                                 'external_ip': '90.0.0.11',
                                 'type': 'dnat_and_snat'},
                                {'logical_ip': '192.168.2.11',
                                 'external_ip': '100.0.0.11',
                                 'type': 'dnat_and_snat',
                                 'external_mac': '01:02:03:04:05:06',
                                 'logical_port': 'vm1'}]

        del_router_list = [{'router': 'neutron-r3'}]
        del_router_port_list = [{'id': 'lrp-p3r1', 'router': 'neutron-r1'}]
        create_router_port_list = self.get_sync_router_ports[:2]
        update_router_port_list = [self.get_sync_router_ports[2]]
        update_router_port_list[0].update(
            {'networks': self.lrport_networks})

        add_port_groups_list = [
            {'external_ids': {ovn_const.OVN_SG_EXT_ID_KEY: 'sg2'},
             'name': 'pg_sg2',
             'acls': []}]
        del_port_groups_list = ['pg_unknown_del', 'pg_sg_stale']
        add_acls_list = [
            {'port_group': 'pg_sg2',
             'priority': 1002,
             'action': 'allow-related',
             'log': False,
             'name': [],
             'severity': [],
             'direction': 'from-lport',
             'match': ('inport == @pg_sg2 && ip4 && tcp && '
                       'tcp.dst >= 1 && tcp.dst <= 65535'),
             'meter': [],
             ovn_const.OVN_SG_RULE_EXT_ID_KEY: 'ruleid2'
             },
        ]
        del_acls_list = [
            ('pg_sg_stale', 'to-lport', 1000, 'outport == @pg_sg_stale')]
        add_subnet_dhcp_options_list = [(self.subnets[2], self.networks[1]),
                                        (self.subnets[1], self.networks[0])]
        delete_dhcp_options_list = ['UUID2', 'UUID4', 'UUID5']
        create_metadata_list = self.networks

        ovn_nb_synchronizer = ovn_db_sync.OvnNbSynchronizer(
            self.plugin, self.mech_driver,
            n_lib_ovn_const.OVN_DB_SYNC_MODE_REPAIR)
        self._test_ovn_nb_sync_helper(ovn_nb_synchronizer,
                                      self.networks,
                                      self.ports,
                                      self.routers,
                                      self.get_sync_router_ports,
                                      create_router_list,
                                      create_router_port_list,
                                      update_router_port_list,
                                      del_router_list, del_router_port_list,
                                      create_network_list, create_port_list,
                                      create_provnet_port_list,
                                      del_network_list, del_port_list,
                                      add_static_route_list,
                                      del_static_route_list,
                                      add_snat_list,
                                      del_snat_list,
                                      add_floating_ip_list,
                                      del_floating_ip_list,
                                      add_subnet_dhcp_options_list,
                                      delete_dhcp_options_list,
                                      add_port_groups_list,
                                      del_port_groups_list,
                                      add_acls_list,
                                      del_acls_list,
                                      create_metadata_list,
                                      test_logging)

    def test_ovn_nb_sync_mode_repair(self):
        self._test_ovn_nb_sync_mode_repair(test_logging=False)

    def test_ovn_nb_sync_mode_repair_logs_created(self):
        self._test_ovn_nb_sync_mode_repair(test_logging=True)

    def test_ovn_nb_sync_mode_log(self):
        create_network_list = []
        create_port_list = []
        create_provnet_port_list = []
        del_network_list = []
        del_port_list = []
        create_router_list = []
        create_router_port_list = []
        update_router_port_list = []
        del_router_list = []
        del_router_port_list = []
        add_static_route_list = []
        del_static_route_list = []
        add_snat_list = []
        del_snat_list = []
        add_floating_ip_list = []
        del_floating_ip_list = []
        add_subnet_dhcp_options_list = []
        delete_dhcp_options_list = []
        add_port_groups_list = []
        del_port_groups_list = []
        add_acls_list = []
        del_acls_list = []
        create_metadata_list = []

        ovn_nb_synchronizer = ovn_db_sync.OvnNbSynchronizer(
            self.plugin, self.mech_driver,
            n_lib_ovn_const.OVN_DB_SYNC_MODE_LOG)
        self._test_ovn_nb_sync_helper(ovn_nb_synchronizer,
                                      self.networks,
                                      self.ports,
                                      self.routers,
                                      self.get_sync_router_ports,
                                      create_router_list,
                                      create_router_port_list,
                                      update_router_port_list,
                                      del_router_list, del_router_port_list,
                                      create_network_list, create_port_list,
                                      create_provnet_port_list,
                                      del_network_list, del_port_list,
                                      add_static_route_list,
                                      del_static_route_list,
                                      add_snat_list,
                                      del_snat_list,
                                      add_floating_ip_list,
                                      del_floating_ip_list,
                                      add_subnet_dhcp_options_list,
                                      delete_dhcp_options_list,
                                      add_port_groups_list,
                                      del_port_groups_list,
                                      add_acls_list,
                                      del_acls_list,
                                      create_metadata_list)

    def _test_ovn_nb_sync_calculate_routes_helper(self,
                                                  ovn_routes,
                                                  db_routes,
                                                  expected_added,
                                                  expected_deleted):
        ovn_nb_synchronizer = ovn_db_sync.OvnNbSynchronizer(
            self.plugin, self.mech_driver,
            n_lib_ovn_const.OVN_DB_SYNC_MODE_REPAIR)
        add_routes, del_routes = ovn_nb_synchronizer. \
            _calculate_routes_differences(ovn_routes, db_routes)
        self.assertEqual(add_routes, expected_added)
        self.assertEqual(del_routes, expected_deleted)

    def test_ovn_nb_sync_calculate_routes_add_two_routes(self):

        # add 2 routes to ovn
        ovn_routes = []
        db_routes = [{'nexthop': '20.0.0.100',
                      'destination': '11.0.0.0/24',
                      'external_ids': {
                          ovn_const.OVN_LRSR_EXT_ID_KEY: 'true'}},
                     {'nexthop': '90.0.0.1',
                      'destination': const.IPv4_ANY,
                      'external_ids': {
                          ovn_const.OVN_ROUTER_IS_EXT_GW: 'true',
                          ovn_const.OVN_SUBNET_EXT_ID_KEY: 'ext-subnet'}}]
        expected_added = db_routes
        expected_deleted = []
        self._test_ovn_nb_sync_calculate_routes_helper(ovn_routes,
                                                       db_routes,
                                                       expected_added,
                                                       expected_deleted)

    def test_ovn_nb_sync_calculate_routes_remove_two_routes(self):

        # remove 2 routes from ovn
        ovn_routes = [{'nexthop': '20.0.0.100',
                       'destination': '11.0.0.0/24',
                       'external_ids': {
                           ovn_const.OVN_LRSR_EXT_ID_KEY: 'true'}},
                      {'nexthop': '90.0.0.1',
                       'destination': const.IPv4_ANY,
                       'external_ids': {
                            ovn_const.OVN_ROUTER_IS_EXT_GW: 'true',
                            ovn_const.OVN_SUBNET_EXT_ID_KEY: 'ext-subnet'}}]
        db_routes = []
        expected_added = []
        expected_deleted = ovn_routes
        self._test_ovn_nb_sync_calculate_routes_helper(ovn_routes,
                                                       db_routes,
                                                       expected_added,
                                                       expected_deleted)

    def test_ovn_nb_sync_calculate_routes_remove_and_add_two_routes(self):

        # remove 2 routes from ovn, add 2 routes to ovn
        ovn_routes = [{'nexthop': '90.0.0.1',
                       'destination': const.IPv4_ANY,
                       'external_ids': {
                            ovn_const.OVN_ROUTER_IS_EXT_GW: 'true',
                            ovn_const.OVN_SUBNET_EXT_ID_KEY: 'ext-subnet'}},
                      {'nexthop': '20.0.0.100',
                       'destination': '13.0.0.0/24',
                       'external_ids': {
                           ovn_const.OVN_LRSR_EXT_ID_KEY: 'true'}}]
        db_routes = [{'nexthop': '20.0.0.100',
                      'destination': '11.0.0.0/24',
                      'external_ids': {
                          ovn_const.OVN_LRSR_EXT_ID_KEY: 'true'}},
                     {'nexthop': '20.0.0.100',
                     'destination': '12.0.0.0/24',
                      'external_ids': {
                          ovn_const.OVN_LRSR_EXT_ID_KEY: 'true'}}]
        expected_added = db_routes
        expected_deleted = ovn_routes
        self._test_ovn_nb_sync_calculate_routes_helper(ovn_routes,
                                                       db_routes,
                                                       expected_added,
                                                       expected_deleted)

    def test_ovn_nb_sync_calculate_routes_remove_and_keep_two_routes(self):

        # remove 2 routes from ovn, keep 2 routes
        ovn_routes = [{'nexthop': '20.0.0.100',
                       'destination': '11.0.0.0/24',
                       'external_ids': {
                           ovn_const.OVN_LRSR_EXT_ID_KEY: 'true'}},
                      {'nexthop': '20.0.0.100',
                       'destination': '12.0.0.0/24',
                       'external_ids': {
                           ovn_const.OVN_LRSR_EXT_ID_KEY: 'true'}},
                      {'nexthop': '90.0.0.1',
                       'destination': const.IPv4_ANY,
                       'external_ids': {
                            ovn_const.OVN_ROUTER_IS_EXT_GW: 'true',
                            ovn_const.OVN_SUBNET_EXT_ID_KEY: 'ext-subnet'}},
                      {'nexthop': '20.0.0.100',
                       'destination': '13.0.0.0/24',
                       'external_ids': {
                           ovn_const.OVN_LRSR_EXT_ID_KEY: 'true'}}]
        db_routes = [{'nexthop': '20.0.0.100',
                      'destination': '11.0.0.0/24',
                      'external_ids': {
                          ovn_const.OVN_LRSR_EXT_ID_KEY: 'true'}},
                     {'nexthop': '20.0.0.100',
                     'destination': '12.0.0.0/24',
                      'external_ids': {
                          ovn_const.OVN_LRSR_EXT_ID_KEY: 'true'}}]
        expected_added = []
        expected_deleted = [{'nexthop': '90.0.0.1',
                             'destination': const.IPv4_ANY,
                             'external_ids': {
                                 ovn_const.OVN_ROUTER_IS_EXT_GW: 'true',
                                 ovn_const.OVN_SUBNET_EXT_ID_KEY:
                                     'ext-subnet'}},
                            {'nexthop': '20.0.0.100',
                             'destination': '13.0.0.0/24',
                             'external_ids': {
                                 ovn_const.OVN_LRSR_EXT_ID_KEY: 'true'}}]
        self._test_ovn_nb_sync_calculate_routes_helper(ovn_routes,
                                                       db_routes,
                                                       expected_added,
                                                       expected_deleted)

    def test_ovn_nb_sync_calculate_routes_add_and_keep_two_routes(self):

        # add 2 routes to ovn, keep 2 routes
        ovn_routes = [{'nexthop': '20.0.0.100',
                       'destination': '11.0.0.0/24',
                       'external_ids': {
                           ovn_const.OVN_LRSR_EXT_ID_KEY: 'true'}},
                      {'nexthop': '20.0.0.100',
                       'destination': '12.0.0.0/24',
                       'external_ids': {
                           ovn_const.OVN_LRSR_EXT_ID_KEY: 'true'}}]
        db_routes = [{'nexthop': '20.0.0.100',
                      'destination': '11.0.0.0/24',
                      'external_ids': {
                          ovn_const.OVN_LRSR_EXT_ID_KEY: 'true'}},
                     {'nexthop': '20.0.0.100',
                      'destination': '12.0.0.0/24',
                      'external_ids': {
                          ovn_const.OVN_LRSR_EXT_ID_KEY: 'true'}},
                     {'nexthop': '90.0.0.1',
                      'destination': const.IPv4_ANY,
                      'external_ids': {
                          ovn_const.OVN_ROUTER_IS_EXT_GW: 'true',
                          ovn_const.OVN_SUBNET_EXT_ID_KEY: 'ext-subnet'}},
                     {'nexthop': '20.0.0.100',
                      'destination': '13.0.0.0/24',
                      'external_ids': {
                          ovn_const.OVN_LRSR_EXT_ID_KEY: 'true'}}]
        expected_added = [{'nexthop': '90.0.0.1',
                           'destination': const.IPv4_ANY,
                           'external_ids': {
                               ovn_const.OVN_ROUTER_IS_EXT_GW: 'true',
                               ovn_const.OVN_SUBNET_EXT_ID_KEY: 'ext-subnet'}},
                          {'nexthop': '20.0.0.100',
                           'destination': '13.0.0.0/24',
                           'external_ids': {
                               ovn_const.OVN_LRSR_EXT_ID_KEY: 'true'}}]
        expected_deleted = []
        self._test_ovn_nb_sync_calculate_routes_helper(ovn_routes,
                                                       db_routes,
                                                       expected_added,
                                                       expected_deleted)

    def test_ovn_nb_sync_calculate_routes_add_remove_keep_two_routes(self):

        # add 2 routes to ovn, remove 2 routes from ovn, keep 2 routes
        ovn_routes = [{'nexthop': '20.0.0.100',
                       'destination': '13.0.0.0/24',
                       'external_ids': {
                           ovn_const.OVN_LRSR_EXT_ID_KEY: 'true'}},
                      {'nexthop': '90.0.0.1',
                       'destination': const.IPv4_ANY,
                       'external_ids': {
                            ovn_const.OVN_ROUTER_IS_EXT_GW: 'true',
                            ovn_const.OVN_SUBNET_EXT_ID_KEY: 'ext-subnet'}},
                      {'nexthop': '20.0.0.100',
                       'destination': '14.0.0.0/24',
                       'external_ids': {
                           ovn_const.OVN_LRSR_EXT_ID_KEY: 'true'}},
                      {'nexthop': '20.0.0.100',
                       'destination': '15.0.0.0/24',
                       'external_ids': {
                           ovn_const.OVN_LRSR_EXT_ID_KEY: 'true'}}]
        db_routes = [{'nexthop': '20.0.0.100',
                      'destination': '11.0.0.0/24',
                      'external_ids': {
                          ovn_const.OVN_LRSR_EXT_ID_KEY: 'true'}},
                     {'nexthop': '20.0.0.100',
                      'destination': '12.0.0.0/24',
                      'external_ids': {
                          ovn_const.OVN_LRSR_EXT_ID_KEY: 'true'}},
                     {'nexthop': '20.0.0.100',
                      'destination': '13.0.0.0/24',
                      'external_ids': {
                          ovn_const.OVN_LRSR_EXT_ID_KEY: 'true'}},
                     {'nexthop': '90.0.0.1',
                      'destination': const.IPv4_ANY,
                      'external_ids': {
                          ovn_const.OVN_ROUTER_IS_EXT_GW: 'true',
                          ovn_const.OVN_SUBNET_EXT_ID_KEY: 'ext-subnet'}}]

        expected_added = [{'nexthop': '20.0.0.100',
                           'destination': '11.0.0.0/24',
                           'external_ids': {
                               ovn_const.OVN_LRSR_EXT_ID_KEY: 'true'}},
                          {'nexthop': '20.0.0.100',
                           'destination': '12.0.0.0/24',
                           'external_ids': {
                               ovn_const.OVN_LRSR_EXT_ID_KEY: 'true'}}]
        expected_deleted = [{'nexthop': '20.0.0.100',
                             'destination': '14.0.0.0/24',
                             'external_ids': {
                                 ovn_const.OVN_LRSR_EXT_ID_KEY: 'true'}},
                            {'nexthop': '20.0.0.100',
                             'destination': '15.0.0.0/24',
                             'external_ids': {
                                 ovn_const.OVN_LRSR_EXT_ID_KEY: 'true'}}]
        self._test_ovn_nb_sync_calculate_routes_helper(ovn_routes,
                                                       db_routes,
                                                       expected_added,
                                                       expected_deleted)

    def test_ovn_nb_sync_calculate_routes_ignore_non_neutron_routes(self):

        # ignore two routes from ovn without neutron external_ids
        ovn_routes = [{'nexthop': '20.0.0.100',
                       'destination': '11.0.0.0/24',
                       'external_ids': {}},
                      {'nexthop': '90.0.0.1',
                       'destination': const.IPv4_ANY,
                       'external_ids': {}}]
        db_routes = []
        expected_added = []
        expected_deleted = []
        self._test_ovn_nb_sync_calculate_routes_helper(ovn_routes,
                                                       db_routes,
                                                       expected_added,
                                                       expected_deleted)


class TestIsRouterPortChanged(test_mech_driver.OVNMechanismDriverTestCase):

    def setUp(self):
        super().setUp()
        self.ovn_nb_synchronizer = ovn_db_sync.OvnNbSynchronizer(
            self.plugin, self.mech_driver,
            n_lib_ovn_const.OVN_DB_SYNC_MODE_LOG)

        self.db_router_port = {
            'id': 'aa076509-915d-4b1c-8d9d-3db53d9c5faf',
            'networks': ['fdf9:ad62:3a04::1/64'],
            'ipv6_ra_configs': {'address_mode': 'slaac',
                                'send_periodic': 'true',
                                'mtu': '1442'}
        }
        self.lrport_nets = ['fdf9:ad62:3a04::1/64']
        self.ovn_lrport = fakes.FakeOvsdbRow.create_one_ovsdb_row(
            attrs={'ipv6_ra_configs': {'address_mode': 'slaac',
                                       'send_periodic': 'true',
                                       'mtu': '1442'}})

        self.ovn_nb_synchronizer.ovn_nb_api.is_col_present.return_value = True
        self.ovn_nb_synchronizer.ovn_nb_api.lrp_get().execute.return_value = (
            self.ovn_lrport)

    def test__is_router_port_changed_not_changed(self):
        self.assertFalse(self.ovn_nb_synchronizer._is_router_port_changed(
            self.db_router_port, self.lrport_nets))

    def test__is_router_port_changed_network_changed(self):
        self.db_router_port['networks'] = ['172.24.4.26/24',
                                           '2001:db8::206/64']
        self.assertTrue(self.ovn_nb_synchronizer._is_router_port_changed(
            self.db_router_port, self.lrport_nets))

    def test__is_router_port_changed_networks_in_another_order(self):
        # The IDL returns the column sorted; the Neutron side comes from a set.
        self.db_router_port['networks'] = ['2001:db8::206/64',
                                           '172.24.4.26/24']
        lrport_nets = ['172.24.4.26/24', '2001:db8::206/64']
        self.assertFalse(self.ovn_nb_synchronizer._is_router_port_changed(
            self.db_router_port, lrport_nets))

    def test__is_router_port_changed_ipv6_ra_configs_changed(self):
        self.db_router_port['ipv6_ra_configs']['mtu'] = '1500'
        self.assertTrue(self.ovn_nb_synchronizer._is_router_port_changed(
            self.db_router_port, self.lrport_nets))


class TestOvnSbSyncML2(test_mech_driver.OVNMechanismDriverTestCase):

    def test_ovn_sb_sync(self):
        ovn_sb_synchronizer = ovn_db_sync.OvnSbSynchronizer(
            self.plugin, self.mech_driver,
            n_lib_ovn_const.OVN_DB_SYNC_MODE_LOG)
        ovn_api = ovn_sb_synchronizer.ovn_sb_api
        hostname_with_physnets = {'hostname1': ['physnet1', 'physnet2'],
                                  'hostname2': ['physnet1']}
        ovn_api.get_chassis_hostname_and_physnets.return_value = (
            hostname_with_physnets)
        ovn_driver = ovn_sb_synchronizer.ovn_driver
        ovn_driver.update_segment_host_mapping = mock.Mock()
        hosts_in_neutron = {'hostname2', 'hostname3'}

        with mock.patch.object(ovn_db_sync.segments_db,
                               'get_hosts_mapped_with_segments',
                               return_value=hosts_in_neutron) as mock_ghmws:
            ovn_sb_synchronizer.sync_hostname_and_physical_networks(mock.ANY)
            mock_ghmws.assert_called_once_with(
                mock.ANY,
                include_agent_types=set(ovn_const.OVN_CONTROLLER_TYPES))
            all_hosts = set(hostname_with_physnets.keys()) | hosts_in_neutron
            self.assertEqual(
                len(all_hosts),
                ovn_driver.update_segment_host_mapping.call_count)
            update_segment_host_mapping_calls = [mock.call(
                host, physnets)
                for host, physnets in hostname_with_physnets.items()]
            update_segment_host_mapping_calls += [
                mock.call(host, []) for host in
                hosts_in_neutron - set(hostname_with_physnets.keys())]
            ovn_driver.update_segment_host_mapping.assert_has_calls(
                update_segment_host_mapping_calls, any_order=True)


class TestSyncFipDnatRules(test_mech_driver.OVNMechanismDriverTestCase):
    def setUp(self):
        super().setUp()
        self.synchronizer = ovn_db_sync.OvnNbSynchronizer(
            self.plugin, self.mech_driver,
            n_lib_ovn_const.OVN_DB_SYNC_MODE_REPAIR)
        self.nb_api = self.synchronizer.ovn_nb_api

    def _make_nat_rule(self, fip_id=None, stateless=None):
        external_ids = {}
        if fip_id is not None:
            external_ids[ovn_const.OVN_FIP_EXT_ID_KEY] = fip_id
        options = {}
        if stateless is not None:
            options['stateless'] = stateless
        return {'_uuid': uuidutils.generate_uuid(),
                'external_ids': external_ids,
                'options': options}

    @mock.patch('neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb'
                '.ovn_db_sync.ovn_conf.is_stateless_nat_enabled',
                return_value=True)
    def test_non_neutron_nat_rules_skipped(self, mock_stateless):
        neutron_nat = self._make_nat_rule(fip_id='fip-uuid', stateless='false')
        non_neutron_nat = self._make_nat_rule(stateless='false')
        self.nb_api.get_floatingips.return_value = [
            neutron_nat, non_neutron_nat]

        self.synchronizer.sync_fip_dnat_rules()

        self.nb_api.db_set.assert_called_once_with(
            'NAT', neutron_nat['_uuid'],
            ('options', {'stateless': 'true'}))

    @mock.patch('neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb'
                '.ovn_db_sync.ovn_conf.is_stateless_nat_enabled',
                return_value=True)
    def test_already_correct_neutron_nat_not_updated(self, mock_stateless):
        neutron_nat = self._make_nat_rule(fip_id='fip-uuid', stateless='true')
        self.nb_api.get_floatingips.return_value = [neutron_nat]

        self.synchronizer.sync_fip_dnat_rules()

        self.nb_api.db_set.assert_not_called()


class TestSyncFipDistributedNat(test_mech_driver.OVNMechanismDriverTestCase):
    def setUp(self):
        super().setUp()
        self.synchronizer = ovn_db_sync.OvnNbSynchronizer(
            self.plugin, self.mech_driver, 'repair')
        self.nb_api = self.synchronizer.ovn_nb_api
        self.ctx = mock.Mock()

    def _make_nat_rule(self, fip_id=None, ext_mac_in_ext_ids=None,
                       external_mac=None, logical_port=None, port_id=None):
        external_ids = {}
        if fip_id is not None:
            external_ids[ovn_const.OVN_FIP_EXT_ID_KEY] = fip_id
        if ext_mac_in_ext_ids is not None:
            external_ids[ovn_const.OVN_FIP_EXT_MAC_KEY] = ext_mac_in_ext_ids
        if port_id is not None:
            external_ids[ovn_const.OVN_FIP_PORT_EXT_ID_KEY] = port_id
        nat = {'_uuid': uuidutils.generate_uuid(),
               'external_ids': external_ids}
        if external_mac is not None:
            nat['external_mac'] = external_mac
        if logical_port is not None:
            nat['logical_port'] = logical_port
        return nat

    @mock.patch('neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb'
                '.ovn_db_sync.ovn_conf.is_ovn_distributed_floating_ip',
                return_value=False)
    def test_skipped_when_distributed_fip_disabled(self, mock_dvr):
        self.synchronizer.sync_fip_distributed_nat(self.ctx)
        self.nb_api.get_floatingips.assert_not_called()

    @mock.patch('neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb'
                '.ovn_db_sync.ovn_conf.is_ovn_distributed_floating_ip',
                return_value=True)
    def test_external_mac_set_when_missing(self, mock_dvr):
        mac = 'fa:16:3e:aa:bb:cc'
        nat = self._make_nat_rule(fip_id='fip-1', ext_mac_in_ext_ids=mac,
                                  logical_port='port-1', port_id='port-1')
        self.nb_api.get_floatingips.return_value = [nat]

        with mock.patch.object(self.synchronizer.core_plugin, 'get_port',
                               return_value={portbindings.HOST_ID: 'host-1'}):
            self.synchronizer.sync_fip_distributed_nat(self.ctx)

        self.nb_api.db_set.assert_called_once_with(
            'NAT', nat['_uuid'], ('external_mac', mac))

    @mock.patch('neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb'
                '.ovn_db_sync.ovn_conf.is_ovn_distributed_floating_ip',
                return_value=True)
    def test_external_mac_not_updated_when_correct(self, mock_dvr):
        mac = 'fa:16:3e:aa:bb:cc'
        nat = self._make_nat_rule(fip_id='fip-1', ext_mac_in_ext_ids=mac,
                                  external_mac=mac, logical_port='port-1')
        self.nb_api.get_floatingips.return_value = [nat]

        self.synchronizer.sync_fip_distributed_nat(self.ctx)

        self.nb_api.db_set.assert_not_called()

    @mock.patch('neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb'
                '.ovn_db_sync.ovn_conf.is_ovn_distributed_floating_ip',
                return_value=True)
    def test_non_neutron_nat_rules_skipped(self, mock_dvr):
        mac = 'fa:16:3e:aa:bb:cc'
        non_neutron_nat = self._make_nat_rule(ext_mac_in_ext_ids=mac,
                                              logical_port='port-1')
        self.nb_api.get_floatingips.return_value = [non_neutron_nat]

        self.synchronizer.sync_fip_distributed_nat(self.ctx)

        self.nb_api.db_set.assert_not_called()

    @mock.patch('neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb'
                '.ovn_db_sync.ovn_conf.is_ovn_distributed_floating_ip',
                return_value=True)
    def test_nat_without_ext_mac_in_ext_ids_skipped(self, mock_dvr):
        nat = self._make_nat_rule(fip_id='fip-1', logical_port='port-1')
        self.nb_api.get_floatingips.return_value = [nat]

        self.synchronizer.sync_fip_distributed_nat(self.ctx)

        self.nb_api.db_set.assert_not_called()

    @mock.patch('neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb'
                '.ovn_db_sync.ovn_conf.is_ovn_distributed_floating_ip',
                return_value=True)
    def test_lb_member_fip_without_logical_port_skipped(self, mock_dvr):
        mac = 'fa:16:3e:aa:bb:cc'
        nat = self._make_nat_rule(fip_id='fip-1', ext_mac_in_ext_ids=mac)
        self.nb_api.get_floatingips.return_value = [nat]

        self.synchronizer.sync_fip_distributed_nat(self.ctx)

        self.nb_api.db_set.assert_not_called()

    @mock.patch('neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb'
                '.ovn_db_sync.ovn_conf.is_ovn_distributed_floating_ip',
                return_value=True)
    def test_unbound_port_skipped(self, mock_dvr):
        mac = 'fa:16:3e:aa:bb:cc'
        nat = self._make_nat_rule(fip_id='fip-1', ext_mac_in_ext_ids=mac,
                                  logical_port='port-1', port_id='port-1')
        self.nb_api.get_floatingips.return_value = [nat]
        with mock.patch.object(self.synchronizer.core_plugin, 'get_port',
                               return_value={portbindings.HOST_ID: ''}):
            self.synchronizer.sync_fip_distributed_nat(self.ctx)

        self.nb_api.db_set.assert_not_called()

    @mock.patch('neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb'
                '.ovn_db_sync.ovn_conf.is_ovn_distributed_floating_ip',
                return_value=True)
    def test_deleted_port_skipped(self, mock_dvr):
        mac = 'fa:16:3e:aa:bb:cc'
        nat = self._make_nat_rule(fip_id='fip-1', ext_mac_in_ext_ids=mac,
                                  logical_port='port-1', port_id='port-1')
        self.nb_api.get_floatingips.return_value = [nat]
        with mock.patch.object(self.synchronizer.core_plugin, 'get_port',
                               side_effect=n_exc.PortNotFound(
                                   port_id='port-1')):
            self.synchronizer.sync_fip_distributed_nat(self.ctx)

        self.nb_api.db_set.assert_not_called()


class FakePort:
    """Minimal fake Port OVO for PVLAN sync tests."""

    def __init__(self, port_id, network_id,
                 pvlan_type=None, pvlan_community=None):
        self.id = port_id
        self.network_id = network_id
        self.pvlan_type = pvlan_type
        self.pvlan_community = pvlan_community


class FakePortGroup:
    """Minimal fake OVN Port Group for PVLAN sync tests."""

    def __init__(self, name, acls=None, ports=None,
                 external_ids=None):
        self.name = name
        self.acls = acls or []
        self.ports = ports or []
        self.external_ids = external_ids or {}


class FakeNetworkPVLAN:

    def __init__(self, network_id):
        self.network_id = network_id


class TestSyncPVLAN(test_mech_driver.OVNMechanismDriverTestCase):

    def setUp(self):
        super().setUp()
        self.synchronizer = ovn_db_sync.OvnNbSynchronizer(
            self.plugin, self.mech_driver,
            n_lib_ovn_const.OVN_DB_SYNC_MODE_REPAIR)
        self.nb_api = self.synchronizer.ovn_nb_api
        self.ctx = mock.Mock()
        self.network_id = 'net-1'
        self.net_id_clean = self.network_id.replace('-', '_')

        self.pvlan_driver = mock.Mock(
            spec=pvlan_ovn.PVLANDriver)
        self.pvlan_driver._get_pg_name = (
            pvlan_ovn.PVLANDriver._get_pg_name)
        self.synchronizer.pvlan_driver = self.pvlan_driver

    def _make_drop_pg(self, acls=None):
        if acls is None:
            drop = pvlan_ovn.DROP_PORT_GROUP_NAME
            acls = [
                FakeACL(
                    priority=pvlan_ovn.DROP_ALL_PRIORITY,
                    action='drop', direction='to-lport',
                    match='outport == @%s && ip' % drop),
                FakeACL(
                    priority=pvlan_ovn.DROP_ALL_PRIORITY,
                    action='drop', direction='from-lport',
                    match='inport == @%s && ip' % drop),
            ]
        return FakePortGroup(
            pvlan_ovn.DROP_PORT_GROUP_NAME, acls=acls)

    def _make_isolated_pg(self, network_id=None,
                          ports=None):
        nid = network_id or self.network_id
        nid_clean = nid.replace('-', '_')
        pg_name = 'pvlan_isolated_%s' % nid_clean
        prm_name = 'pvlan_promiscuous_%s' % nid_clean
        acls = [
            FakeACL(
                priority=pvlan_ovn.PROMISCUOUS_PRIORITY,
                action='allow-stateless',
                direction='to-lport',
                match=("outport == @%s && "
                       "(inport == @%s || "
                       "ip4.src == $%s_ip4 || "
                       "ip6.src == $%s_ip6)"
                       % (pg_name, prm_name,
                          prm_name, prm_name))),
        ]
        return FakePortGroup(
            pg_name, acls=acls, ports=ports or [],
            external_ids={'neutron:network_id': nid})

    def _make_promiscuous_pg(self, network_id=None,
                             ports=None,
                             community_names=None):
        nid = network_id or self.network_id
        nid_clean = nid.replace('-', '_')
        pg_name = 'pvlan_promiscuous_%s' % nid_clean
        iso_name = 'pvlan_isolated_%s' % nid_clean
        acls = [
            FakeACL(
                priority=pvlan_ovn.PROMISCUOUS_PRIORITY,
                action='allow-stateless',
                direction='to-lport',
                match='outport == @%s' % pg_name),
            FakeACL(
                priority=pvlan_ovn.PROMISCUOUS_PRIORITY,
                action='allow-stateless',
                direction='from-lport',
                match='inport == @%s' % pg_name),
            FakeACL(
                priority=pvlan_ovn.PROMISCUOUS_PRIORITY,
                action='allow-stateless',
                direction='from-lport',
                match='inport == @%s' % iso_name),
        ]
        for comm in (community_names or []):
            comm_pg = 'pvlan_community_%s_%s' % (
                comm, nid_clean)
            acls.append(FakeACL(
                priority=pvlan_ovn.PROMISCUOUS_PRIORITY,
                action='allow-stateless',
                direction='from-lport',
                match='inport == @%s' % comm_pg))
        return FakePortGroup(
            pg_name, acls=acls, ports=ports or [],
            external_ids={'neutron:network_id': nid})

    # -- _check_acls_consistent --

    def test_check_acls_consistent_valid(self):
        pg = self._make_drop_pg()
        expected = (
            self.synchronizer._define_drop_pvlan_acls())
        self.assertTrue(
            self.synchronizer._check_acls_consistent(
                pg, expected))

    def test_check_acls_consistent_missing(self):
        pg = self._make_drop_pg(acls=[])
        expected = (
            self.synchronizer._define_drop_pvlan_acls())
        self.assertFalse(
            self.synchronizer._check_acls_consistent(
                pg, expected))

    def test_check_acls_consistent_extra(self):
        extra = FakeACL(priority=999, action='allow',
                        direction='to-lport',
                        match='ip')
        pg = self._make_drop_pg()
        pg.acls.append(extra)
        expected = (
            self.synchronizer._define_drop_pvlan_acls())
        self.assertFalse(
            self.synchronizer._check_acls_consistent(
                pg, expected))

    # -- _check_pg_ports --

    def test_check_pg_ports_valid(self):
        pg = FakePortGroup(
            'test',
            ports=[OvnPortInfo('p1'), OvnPortInfo('p2')])
        self.assertTrue(
            self.synchronizer._check_pg_ports(
                pg, {'p1', 'p2'}))

    def test_check_pg_ports_missing(self):
        pg = FakePortGroup(
            'test', ports=[OvnPortInfo('p1')])
        self.assertFalse(
            self.synchronizer._check_pg_ports(
                pg, {'p1', 'p2'}))

    def test_check_pg_ports_stale(self):
        pg = FakePortGroup(
            'test',
            ports=[OvnPortInfo('p1'),
                   OvnPortInfo('stale')])
        self.assertFalse(
            self.synchronizer._check_pg_ports(
                pg, {'p1'}))

    # -- _is_pvlan_pg_valid --

    def test_is_pvlan_pg_valid_wrong_ext_ids(self):
        pg = self._make_isolated_pg()
        pg.external_ids = {'neutron:network_id': 'wrong'}
        self.assertFalse(
            self.synchronizer._is_pvlan_pg_valid(
                pg, self.network_id))

    def test_is_pvlan_pg_valid_promiscuous_with_comm(self):
        pg = self._make_promiscuous_pg(
            community_names=['web'])
        self.assertTrue(
            self.synchronizer._is_pvlan_pg_valid(
                pg, self.network_id,
                communities={'web'}))

    def test_is_pvlan_pg_valid_prm_missing_comm_acl(self):
        pg = self._make_promiscuous_pg()
        self.assertFalse(
            self.synchronizer._is_pvlan_pg_valid(
                pg, self.network_id,
                communities={'web'}))

    # -- sync_pvlan --

    @mock.patch.object(ovn_db_sync.OvnNbSynchronizer,
                       '_sanitize_pvlan_network')
    @mock.patch('neutron.objects.pvlan.NetworkPVLAN'
                '.get_objects')
    def test_sync_pvlan_no_driver(self, mock_get_nets,
                                  mock_sanitize):
        self.synchronizer.pvlan_driver = None
        self.synchronizer.sync_pvlan(self.ctx)
        mock_get_nets.assert_not_called()
        mock_sanitize.assert_not_called()

    @mock.patch('neutron.objects.pvlan.NetworkPVLAN'
                '.get_objects')
    def test_sync_pvlan_calls_sanitize_per_network(
            self, mock_get_nets):
        net1 = FakeNetworkPVLAN('net-1')
        net2 = FakeNetworkPVLAN('net-2')
        mock_get_nets.return_value = [net1, net2]
        drop_pg = self._make_drop_pg()
        db_list = mock.Mock()
        db_list.execute.return_value = [drop_pg]
        self.nb_api.db_list_rows.return_value = db_list
        self.nb_api.transaction = mock.MagicMock()
        with mock.patch.object(
                self.synchronizer,
                '_sanitize_pvlan_network') as m:
            self.synchronizer.sync_pvlan(self.ctx)
            self.assertEqual(2, m.call_count)


class TestSyncMetadataPortMtu(test_mech_driver.OVNMechanismDriverTestCase):
    def setUp(self):
        super().setUp()
        self.synchronizer = ovn_db_sync.OvnNbSynchronizer(
            self.plugin, self.mech_driver,
            n_lib_ovn_const.OVN_DB_SYNC_MODE_REPAIR)
        self.nb_api = self.synchronizer.ovn_nb_api
        self.net = {'id': 'net-1', 'mtu': 1442}
        self.port = {'id': 'port-1'}

    def _set_lsp(self, mtu=None):
        external_ids = {}
        if mtu is not None:
            external_ids[ovn_const.OVN_NETWORK_MTU_EXT_ID_KEY] = mtu
        self.nb_api.lookup.return_value = mock.Mock(
            external_ids=external_ids)

    def test_mtu_set_when_missing(self):
        self._set_lsp()

        self.synchronizer._sync_metadata_port_mtu(self.net, self.port)

        self.nb_api.db_set.assert_called_once_with(
            'Logical_Switch_Port', 'port-1',
            ('external_ids', {ovn_const.OVN_NETWORK_MTU_EXT_ID_KEY: '1442'}))

    def test_mtu_set_when_stale(self):
        self._set_lsp(mtu='1500')

        self.synchronizer._sync_metadata_port_mtu(self.net, self.port)

        self.nb_api.db_set.assert_called_once_with(
            'Logical_Switch_Port', 'port-1',
            ('external_ids', {ovn_const.OVN_NETWORK_MTU_EXT_ID_KEY: '1442'}))

    def test_mtu_not_updated_when_correct(self):
        self._set_lsp(mtu='1442')

        self.synchronizer._sync_metadata_port_mtu(self.net, self.port)

        self.nb_api.db_set.assert_not_called()

    def test_missing_lsp_skipped(self):
        self.nb_api.lookup.return_value = None

        self.synchronizer._sync_metadata_port_mtu(self.net, self.port)

        self.nb_api.db_set.assert_not_called()

    def test_mtu_not_updated_in_log_mode(self):
        self.synchronizer.mode = n_lib_ovn_const.OVN_DB_SYNC_MODE_LOG
        self._set_lsp()

        self.synchronizer._sync_metadata_port_mtu(self.net, self.port)

        self.nb_api.db_set.assert_not_called()
