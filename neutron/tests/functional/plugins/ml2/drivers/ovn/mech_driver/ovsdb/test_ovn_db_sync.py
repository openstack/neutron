# Copyright 2020 Red Hat, Inc.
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

from collections import defaultdict
from collections import namedtuple
from unittest import mock

import netaddr
from neutron_lib.api.definitions import dns as dns_apidef
from neutron_lib.api.definitions import fip_pf_description as ext_pf_def
from neutron_lib.api.definitions import fip_pf_port_range as ranges_pf_def
from neutron_lib.api.definitions import floating_ip_port_forwarding as pf_def
from neutron_lib.api.definitions import port_security as ps
from neutron_lib import constants
from neutron_lib import context
from neutron_lib.db import api as db_api
from neutron_lib.ovn import constants as n_lib_ovn_const
from neutron_lib.services.logapi import constants as log_const
from neutron_lib.services.qos import constants as qos_const
from oslo_config import cfg
from oslo_utils import strutils
from oslo_utils import uuidutils
from ovsdbapp.backend.ovs_idl import idlutils
from ovsdbapp import constants as ovsdbapp_const

from neutron.common.ovn import acl as acl_utils
from neutron.common.ovn import constants as ovn_const
from neutron.common.ovn import utils
from neutron.conf.plugins.ml2.drivers.ovn import ovn_conf as ovn_config
from neutron.db import evpn_db
from neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb.extensions \
    import qos as qos_extension
from neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb import maintenance
from neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb import ovn_db_sync
from neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb import ovsdb_monitor
from neutron.services.bgp import constants as bgp_const
from neutron.services.evpn import commands as evpn_commands
from neutron.services.evpn import constants as evpn_const
from neutron.services.evpn import db_sync as evpn_db_sync
from neutron.services.evpn import helpers as evpn_helpers
from neutron.services.portforwarding.drivers.ovn.driver import \
    OVNPortForwarding as ovn_pf
from neutron.services.pvlan.drivers.ovn import driver as pvlan_ovn
from neutron.services.revisions import revision_plugin
from neutron.services.segments import db as segments_db
from neutron.tests.functional import base
from neutron.tests.unit.api import test_extensions
from neutron.tests.unit.extensions import test_extraroute
from neutron.tests.unit.extensions import test_securitygroup


class TestOvnNbSync(base.TestOVNFunctionalBase):

    _extension_drivers = ['port_security', 'dns', 'qos', 'revision_plugin']

    def setUp(self, *args):
        self._mock_has_lock = mock.patch.object(
            maintenance.DBInconsistenciesPeriodics, 'has_lock',
            mock.PropertyMock(return_value=True))
        self.mock_has_lock = self._mock_has_lock.start()
        self._mock_set_lock = mock.patch.object(
            ovsdb_monitor.BaseOvnIdl, 'set_lock')
        self.mock_set_lock = self._mock_set_lock.start()
        super().setUp(maintenance_worker=True)
        ovn_config.cfg.CONF.set_override('dns_domain', 'ovn.test')
        cfg.CONF.set_override('quota_security_group_rule', -1, group='QUOTAS')
        ext_mgr = test_extraroute.ExtraRouteTestExtensionManager()
        self.ext_api = test_extensions.setup_extensions_middleware(ext_mgr)
        sg_mgr = test_securitygroup.SecurityGroupTestExtensionManager()
        self._sg_api = test_extensions.setup_extensions_middleware(sg_mgr)
        self.create_lswitches = []
        self.create_lswitch_ports = []
        self.create_lrouters = []
        self.create_lrouter_ports = []
        self.create_lrouter_routes = []
        self.create_lrouter_nats = []
        self.update_lrouter_ports = []
        self.create_acls = []
        self.delete_lswitches = []
        self.delete_lswitch_ports = []
        self.delete_lrouters = []
        self.delete_lrouter_ports = []
        self.delete_lrouter_routes = []
        self.delete_lrouter_nats = []
        self.create_fip_fws = []
        self.delete_fip_fws = []
        self.delete_acls = []
        self.create_port_groups = []
        self.delete_port_groups = []
        self.expected_dhcp_options_rows = []
        self.reset_lport_dhcpv4_options = []
        self.reset_lport_dhcpv6_options = []
        self.stale_lport_dhcpv4_options = []
        self.stale_lport_dhcpv6_options = []
        self.orphaned_lport_dhcp_options = []
        self.lport_dhcpv4_disabled = {}
        self.lport_dhcpv6_disabled = {}
        self.missed_dhcp_options = []
        self.dirty_dhcp_options = []
        self.lport_dhcp_ignored = []
        self.match_old_mac_dhcp_subnets = []
        self.expected_dns_records = []
        self.expected_ports_with_unknown_addr = []
        self.expected_qos_records = []
        # Set of externally managed resources that should not
        # be cleaned up by the sync_db
        self.create_ext_port_groups = []
        self.create_ext_lrouter_ports = []
        self.create_ext_lrouter_routes = []

        self.ctx = context.get_admin_context()
        ovn_config.cfg.CONF.set_override('ovn_metadata_enabled', True,
                                         group='ovn')
        ovn_config.cfg.CONF.set_override(
            'enable_distributed_floating_ip', True, group='ovn')
        self.rp = revision_plugin.RevisionPlugin()
        self.qos_driver = qos_extension.OVNClientQosExtension(
            nb_idl=self.nb_api)

    def get_additional_service_plugins(self):
        return {'qos': 'qos', 'segments': 'segments', 'log': 'log'}

    def _api_for_resource(self, resource):
        if resource in ['security-groups']:
            return self._sg_api
        return super()._api_for_resource(resource)

    def _create_resources(self, restart_ovsdb_processes=False):
        net_kwargs = {dns_apidef.DNSDOMAIN: 'ovn.test.'}
        net_kwargs['arg_list'] = (dns_apidef.DNSDOMAIN,)
        res = self._create_network(self.fmt, 'n1', True, **net_kwargs)
        n1 = self.deserialize(self.fmt, res)

        self.expected_dns_records = [
            {'external_ids': {'ls_name': utils.ovn_name(n1['network']['id'])},
             'records': {}}
        ]

        res = self._create_subnet(self.fmt, n1['network']['id'],
                                  '10.0.0.0/24')
        n1_s1 = self.deserialize(self.fmt, res)
        res = self._create_subnet(self.fmt, n1['network']['id'],
                                  '2001:dba::/64', ip_version=6,
                                  enable_dhcp=True)
        n1_s2 = self.deserialize(self.fmt, res)
        res = self._create_subnet(self.fmt, n1['network']['id'],
                                  '2001:dbb::/64', ip_version=6,
                                  ipv6_address_mode='slaac',
                                  ipv6_ra_mode='slaac')
        n1_s3 = self.deserialize(self.fmt, res)
        self.expected_dhcp_options_rows.append({
            'cidr': '10.0.0.0/24',
            'external_ids': {
                'subnet_id': n1_s1['subnet']['id'],
                ovn_const.OVN_NETWORK_ID_EXT_ID_KEY: n1['network']['id'],
                ovn_const.OVN_REV_NUM_EXT_ID_KEY: '0'},
            'options': {'classless_static_route':
                        '{169.254.169.254/32,10.0.0.2, 0.0.0.0/0,10.0.0.1}',
                        'server_id': '10.0.0.1',
                        'server_mac': '01:02:03:04:05:06',
                        'dns_server': '{10.10.10.10}',
                        'lease_time': str(12 * 60 * 60),
                        'mtu': str(n1['network']['mtu']),
                        'domain_name': '"ovn.test"',
                        'router': n1_s1['subnet']['gateway_ip']}})
        self.expected_dhcp_options_rows.append({
            'cidr': '2001:dba::/64',
            'external_ids': {
                'subnet_id': n1_s2['subnet']['id'],
                ovn_const.OVN_NETWORK_ID_EXT_ID_KEY: n1['network']['id'],
                ovn_const.OVN_REV_NUM_EXT_ID_KEY: '0'},
            'options': {'server_id': '01:02:03:04:05:06'}})

        n1_s1_dhcp_options_uuid = (
            self.mech_driver.nb_ovn.get_subnet_dhcp_options(
                n1_s1['subnet']['id'])['subnet']['uuid'])
        n1_s2_dhcpv6_options_uuid = (
            self.mech_driver.nb_ovn.get_subnet_dhcp_options(
                n1_s2['subnet']['id'])['subnet']['uuid'])
        update_port_ids_v4 = []
        update_port_ids_v6 = []
        n1_port_dict = {}
        n1_port_details_dict = {}
        for p in ['p1', 'p2', 'p3', 'p4', 'p5', 'p6', 'p7']:
            if p in ['p1', 'p5']:
                port_kwargs = {
                    'arg_list': (dns_apidef.DNSNAME, ps.PORTSECURITY),
                    dns_apidef.DNSNAME: 'n1-' + p,
                    ps.PORTSECURITY: 'False',
                    'device_id': 'n1-' + p}
            else:
                port_kwargs = {}

            res = self._create_port(self.fmt, n1['network']['id'],
                                    name='n1-' + p,
                                    device_owner='compute:None',
                                    is_admin=True,
                                    **port_kwargs)
            port = self.deserialize(self.fmt, res)
            n1_port_dict[p] = port['port']['id']
            n1_port_details_dict[p] = port['port']
            lport_name = port['port']['id']

            lswitch_name = 'neutron-' + n1['network']['id']
            if p in ['p1', 'p5']:
                port_ips = " ".join([f['ip_address']
                                     for f in port['port']['fixed_ips']])
                hname = 'n1-' + p
                self.expected_dns_records[0]['records'][hname] = port_ips
                hname = 'n1-' + p + '.ovn.test'
                self.expected_dns_records[0]['records'][hname] = port_ips
                for ip in port_ips.split(" "):
                    p_record = netaddr.IPAddress(ip).reverse_dns.rstrip(".")
                    self.expected_dns_records[0]['records'][p_record] = hname
                self.expected_ports_with_unknown_addr.append(lport_name)

            if p == 'p2':
                self.delete_lswitch_ports.append((lport_name, lswitch_name))
                update_port_ids_v4.append(port['port']['id'])
                update_port_ids_v6.append(port['port']['id'])
                self.expected_dhcp_options_rows.append({
                    'cidr': '10.0.0.0/24',
                    'external_ids': {
                        'subnet_id': n1_s1['subnet']['id'],
                        ovn_const.OVN_NETWORK_ID_EXT_ID_KEY: n1[
                            'network']['id'],
                        ovn_const.OVN_REV_NUM_EXT_ID_KEY: '0',
                        'port_id': port['port']['id']},
                    'options': {
                        'classless_static_route':
                        '{169.254.169.254/32,10.0.0.2, 0.0.0.0/0,10.0.0.1}',
                        'server_id': '10.0.0.1',
                        'server_mac': '01:02:03:04:05:06',
                        'lease_time': str(12 * 60 * 60),
                        'mtu': str(n1['network']['mtu']),
                        'router': n1_s1['subnet']['gateway_ip'],
                        'tftp_server': '"20.0.0.20"',
                        'domain_name': '"ovn.test"',
                        'dns_server': '8.8.8.8'}})
                self.expected_dhcp_options_rows.append({
                    'cidr': '2001:dba::/64',
                    'external_ids': {
                        'subnet_id': n1_s2['subnet']['id'],
                        ovn_const.OVN_NETWORK_ID_EXT_ID_KEY: n1[
                            'network']['id'],
                        ovn_const.OVN_REV_NUM_EXT_ID_KEY: '0',
                        'port_id': port['port']['id']},
                    'options': {'server_id': '01:02:03:04:05:06',
                                'domain_search': 'foo-domain'}})
                self.dirty_dhcp_options.append({
                    'subnet_id': n1_s1['subnet']['id'],
                    'port_id': lport_name})
                self.dirty_dhcp_options.append({
                    'subnet_id': n1_s2['subnet']['id'],
                    'port_id': lport_name})
            elif p == 'p3':
                self.delete_acls.append((lport_name, lswitch_name))
                self.reset_lport_dhcpv4_options.append(lport_name)
                self.lport_dhcpv6_disabled.update({
                    lport_name: n1_s2_dhcpv6_options_uuid})
                data = {'port': {
                    'extra_dhcp_opts': [{'ip_version': 6,
                                         'opt_name': 'dhcp_disabled',
                                         'opt_value': 'True'}]}}
                port_req = self.new_update_request('ports', data, lport_name)
                port_req.get_response(self.api)
            elif p == 'p4':
                self.lport_dhcpv4_disabled.update({
                    lport_name: n1_s1_dhcp_options_uuid})
                data = {'port': {
                    'extra_dhcp_opts': [{'ip_version': 4,
                                         'opt_name': 'dhcp_disabled',
                                         'opt_value': 'True'}]}}
                port_req = self.new_update_request('ports', data, lport_name)
                port_req.get_response(self.api)
                self.reset_lport_dhcpv6_options.append(lport_name)
            elif p == 'p5':
                self.stale_lport_dhcpv4_options.append({
                    'subnet_id': n1_s1['subnet']['id'],
                    'port_id': port['port']['id'],
                    'cidr': '10.0.0.0/24',
                    'options': {'server_id': '10.0.0.254',
                                'server_mac': '01:02:03:04:05:06',
                                'lease_time': str(3 * 60 * 60),
                                'mtu': str(n1['network']['mtu'] / 2),
                                'router': '10.0.0.254',
                                'tftp_server': '"20.0.0.234"',
                                'domain_name': '"ovn.test"',
                                'dns_server': '8.8.8.8'},
                    'external_ids': {
                        'subnet_id': n1_s1['subnet']['id'],
                        ovn_const.OVN_NETWORK_ID_EXT_ID_KEY: n1[
                            'network']['id'],
                        'port_id': port['port']['id']}})
            elif p == 'p6':
                self.delete_lswitch_ports.append((lport_name, lswitch_name))
            elif p == 'p7':
                update_port_ids_v4.append(port['port']['id'])
                update_port_ids_v6.append(port['port']['id'])
                self.expected_dhcp_options_rows.append({
                    'cidr': '10.0.0.0/24',
                    'external_ids': {
                        'subnet_id': n1_s1['subnet']['id'],
                        ovn_const.OVN_NETWORK_ID_EXT_ID_KEY: n1[
                            'network']['id'],
                        ovn_const.OVN_REV_NUM_EXT_ID_KEY: '0',
                        'port_id': port['port']['id']},
                    'options': {
                        'classless_static_route':
                        '{169.254.169.254/32,10.0.0.2, 0.0.0.0/0,10.0.0.1}',
                        'server_id': '10.0.0.1',
                        'server_mac': '01:02:03:04:05:06',
                        'lease_time': str(12 * 60 * 60),
                        'mtu': str(n1['network']['mtu']),
                        'router': n1_s1['subnet']['gateway_ip'],
                        'tftp_server': '"20.0.0.20"',
                        'domain_name': '"ovn.test"',
                        'dns_server': '8.8.8.8'}})
                self.expected_dhcp_options_rows.append({
                    'cidr': '2001:dba::/64',
                    'external_ids': {
                        'subnet_id': n1_s2['subnet']['id'],
                        ovn_const.OVN_NETWORK_ID_EXT_ID_KEY: n1[
                            'network']['id'],
                        ovn_const.OVN_REV_NUM_EXT_ID_KEY: '0',
                        'port_id': port['port']['id']},
                    'options': {'server_id': '01:02:03:04:05:06',
                                'domain_search': 'foo-domain'}})
                self.reset_lport_dhcpv4_options.append(lport_name)
                self.reset_lport_dhcpv6_options.append(lport_name)
        self.dirty_dhcp_options.append({'subnet_id': n1_s1['subnet']['id']})
        self.dirty_dhcp_options.append({'subnet_id': n1_s2['subnet']['id']})

        res = self._create_network(self.fmt, 'n2', True, **net_kwargs)
        n2 = self.deserialize(self.fmt, res)
        res = self._create_subnet(self.fmt, n2['network']['id'],
                                  '20.0.0.0/24')
        n2_s1 = self.deserialize(self.fmt, res)
        res = self._create_subnet(self.fmt, n2['network']['id'],
                                  '2001:dbd::/64', ip_version=6)
        n2_s2 = self.deserialize(self.fmt, res)
        self.expected_dhcp_options_rows.append({
            'cidr': '20.0.0.0/24',
            'external_ids': {
                'subnet_id': n2_s1['subnet']['id'],
                ovn_const.OVN_NETWORK_ID_EXT_ID_KEY: n2['network']['id'],
                ovn_const.OVN_REV_NUM_EXT_ID_KEY: '0'},
            'options': {'classless_static_route':
                        '{169.254.169.254/32,20.0.0.2, 0.0.0.0/0,20.0.0.1}',
                        'server_id': '20.0.0.1',
                        'server_mac': '01:02:03:04:05:06',
                        'dns_server': '{10.10.10.10}',
                        'lease_time': str(12 * 60 * 60),
                        'mtu': str(n2['network']['mtu']),
                        'domain_name': '"ovn.test"',
                        'router': n2_s1['subnet']['gateway_ip']}})
        self.expected_dhcp_options_rows.append({
            'cidr': '2001:dbd::/64',
            'external_ids': {
                'subnet_id': n2_s2['subnet']['id'],
                ovn_const.OVN_NETWORK_ID_EXT_ID_KEY: n2['network']['id'],
                ovn_const.OVN_REV_NUM_EXT_ID_KEY: '0'},
            'options': {'server_id': '01:02:03:04:05:06'}})

        for p in ['p1', 'p2']:
            port = self._make_port(self.fmt, n2['network']['id'],
                                   name='n2-' + p,
                                   device_owner='compute:None')
            if p == 'p1':
                update_port_ids_v4.append(port['port']['id'])
                self.expected_dhcp_options_rows.append({
                    'cidr': '20.0.0.0/24',
                    'external_ids': {'subnet_id': n2_s1['subnet']['id'],
                                     ovn_const.OVN_NETWORK_ID_EXT_ID_KEY: n2[
                                        'network']['id'],
                                     ovn_const.OVN_REV_NUM_EXT_ID_KEY: '0',
                                     'port_id': port['port']['id']},
                    'options': {
                        'classless_static_route':
                        '{169.254.169.254/32,20.0.0.2, 0.0.0.0/0,20.0.0.1}',
                        'server_id': '20.0.0.1',
                        'server_mac': '01:02:03:04:05:06',
                        'lease_time': str(12 * 60 * 60),
                        'mtu': str(n1['network']['mtu']),
                        'router': n2_s1['subnet']['gateway_ip'],
                        'tftp_server': '"20.0.0.20"',
                        'domain_name': '"ovn.test"',
                        'dns_server': '8.8.8.8'}})
        self.missed_dhcp_options.extend([
            opts['uuid']
            for opts in self.mech_driver.nb_ovn.get_subnets_dhcp_options(
                [n2_s1['subnet']['id'], n2_s2['subnet']['id']])])

        for port_id in update_port_ids_v4:
            data = {'port': {'extra_dhcp_opts': [{'ip_version': 4,
                                                  'opt_name': 'tftp-server',
                                                  'opt_value': '20.0.0.20'},
                                                 {'ip_version': 4,
                                                  'opt_name': 'dns-server',
                                                  'opt_value': '8.8.8.8'}]}}
            port_req = self.new_update_request('ports', data, port_id)
            port_req.get_response(self.api)
        for port_id in update_port_ids_v6:
            data = {'port': {'extra_dhcp_opts': [{'ip_version': 6,
                                                  'opt_name': 'domain-search',
                                                  'opt_value': 'foo-domain'}]}}
            port_req = self.new_update_request('ports', data, port_id)
            port_req.get_response(self.api)

        # External network and subnet
        e1 = self._make_network(self.fmt, 'e1', True, as_admin=True,
                                arg_list=('router:external',
                                          'provider:network_type',
                                          'provider:physical_network'),
                                **{'router:external': True,
                                   'provider:network_type': 'flat',
                                   'provider:physical_network': 'public'})
        self.assertTrue(e1['network']['router:external'])
        self.assertEqual('flat', e1['network']['provider:network_type'])
        self.assertEqual('public', e1['network']['provider:physical_network'])
        res = self._create_subnet(self.fmt, e1['network']['id'],
                                  '100.0.0.0/24', gateway_ip='100.0.0.254',
                                  allocation_pools=[{'start': '100.0.0.2',
                                                     'end': '100.0.0.253'}],
                                  enable_dhcp=False)
        e1_s1 = self.deserialize(self.fmt, res)
        res = self._create_subnet(self.fmt, e1['network']['id'],
                                  '2001:db8::/64',
                                  gateway_ip='fd05:59e4:ef16::1',
                                  ip_version=constants.IP_VERSION_6,
                                  enable_dhcp=False)
        e1_s2 = self.deserialize(self.fmt, res)

        self.create_lswitches.append('neutron-' + uuidutils.generate_uuid())
        self.create_lswitch_ports.append(('neutron-' +
                                          uuidutils.generate_uuid(),
                                          'neutron-' + n1['network']['id']))
        self.create_lswitch_ports.append(('neutron-' +
                                          uuidutils.generate_uuid(),
                                          'neutron-' + n1['network']['id']))
        self.delete_lswitches.append('neutron-' + n2['network']['id'])
        for seg in self.segments_plugin.get_segments(
            self.context,
                filters={'network_id': [e1['network']['id']]}):
            if seg.get('physical_network'):
                self.delete_lswitch_ports.append(
                    (utils.ovn_provnet_port_name(seg['id']),
                     utils.ovn_name(e1['network']['id'])))

        r1 = self.l3_plugin.create_router(
            self.context,
            {'router': {
                'name': 'r1', 'admin_state_up': True,
                'project_id': self._project_id,
                'external_gateway_info': {
                    'enable_snat': True,
                    'network_id': e1['network']['id'],
                    'external_fixed_ips': [
                        {'ip_address': '100.0.0.2',
                         'subnet_id': e1_s1['subnet']['id']},
                        {'ip_address': '2001:db8::23a',
                         'subnet_id': e1_s2['subnet']['id']}]}}})
        self.l3_plugin.add_router_interface(
            self.context, r1['id'], {'subnet_id': n1_s1['subnet']['id']})
        r1_p2 = self.l3_plugin.add_router_interface(
            self.context, r1['id'], {'subnet_id': n1_s2['subnet']['id']})
        self.l3_plugin.add_router_interface(
            self.context, r1['id'], {'subnet_id': n1_s3['subnet']['id']})
        r1_p3 = self.l3_plugin.add_router_interface(
            self.context, r1['id'], {'subnet_id': n2_s1['subnet']['id']})
        self.update_lrouter_ports.append(('lrp-' + r1_p2['port_id'],
                                          'neutron-' + r1['id'],
                                          n1_s2['subnet']['gateway_ip']))
        self.delete_lrouter_ports.append(('lrp-' + r1_p3['port_id'],
                                          'neutron-' + r1['id']))
        self.delete_lrouter_ports.append(('lrp-' + r1['gw_port_id'],
                                          'neutron-' + r1['id']))
        self.l3_plugin.update_router(
            self.context, r1['id'],
            {'router': {'routes': [{'destination': '10.10.0.0/24',
                                    'nexthop': '20.0.0.10'},
                                   {'destination': '10.11.0.0/24',
                                    'nexthop': '20.0.0.11'}]}})
        r1_f1 = self.l3_plugin.create_floatingip(
            self.context, {'floatingip': {
                'project_id': self._project_id,
                'floating_network_id': e1['network']['id'],
                'floating_ip_address': '100.0.0.20',
                'subnet_id': None,
                'port_id': n1_port_dict['p1']}})
        r1_f2 = self.l3_plugin.create_floatingip(
            self.context, {'floatingip': {
                'project_id': self._project_id,
                'floating_network_id': e1['network']['id'],
                'subnet_id': None,
                'floating_ip_address': '100.0.0.21'}})
        self.l3_plugin.update_floatingip(
            self.context, r1_f2['id'], {'floatingip': {
                'port_id': n1_port_dict['p2']}})

        # Floating ip used for exercising port forwarding (via ovn lb)
        r1_f3 = self.l3_plugin.create_floatingip(
            self.context, {'floatingip': {
                'project_id': self._project_id,
                'floating_network_id': e1['network']['id'],
                'floating_ip_address': '100.0.0.22',
                'subnet_id': None,
                'port_id': None}})

        p5_ip = n1_port_details_dict['p5']['fixed_ips'][0]['ip_address']
        fip_pf_args = {
            ranges_pf_def.EXTERNAL_PORT_RANGE: '2222:2223',
            ranges_pf_def.INTERNAL_PORT_RANGE: '22:23',
            pf_def.INTERNAL_PORT_ID: n1_port_dict['p5'],
            pf_def.PROTOCOL: "tcp",
            ext_pf_def.DESCRIPTION_FIELD: 'PortFwd r1_f3_p5:22 tcp',
            pf_def.INTERNAL_IP_ADDRESS: p5_ip}
        fip_args = {pf_def.RESOURCE_NAME: {pf_def.RESOURCE_NAME: fip_pf_args}}
        self.pf_plugin.create_floatingip_port_forwarding(
            self.context, r1_f3['id'], **fip_args)

        # Add port forwarding with same external and internal value
        fip_pf_args[ranges_pf_def.EXTERNAL_PORT_RANGE] = '80:81'
        fip_pf_args[ranges_pf_def.INTERNAL_PORT_RANGE] = '80:81'
        fip_pf_args[ext_pf_def.DESCRIPTION_FIELD] = 'PortFwd r1_f3_p5:80 tcp'
        self.pf_plugin.create_floatingip_port_forwarding(
            self.context, r1_f3['id'], **fip_args)

        fip_pf_args = {
            pf_def.EXTERNAL_PORT: 5353,
            pf_def.INTERNAL_PORT: 53,
            pf_def.INTERNAL_PORT_ID: n1_port_dict['p5'],
            pf_def.PROTOCOL: "udp",
            ext_pf_def.DESCRIPTION_FIELD: 'PortFwd r1_f3_p5:53 udp',
            pf_def.INTERNAL_IP_ADDRESS: p5_ip}
        fip_args = {pf_def.RESOURCE_NAME: {pf_def.RESOURCE_NAME: fip_pf_args}}
        self.pf_plugin.create_floatingip_port_forwarding(
            self.context, r1_f3['id'], **fip_args)

        # update External subnet gateway ip to test function _subnet_update
        #  of L3 OVN plugin.
        data = {'subnet': {'gateway_ip': '100.0.0.1'}}
        subnet_req = self.new_update_request(
            'subnets', data, e1_s1['subnet']['id'])
        subnet_req.get_response(self.api)

        # Static routes
        self.create_lrouter_routes.append(('neutron-' + r1['id'],
                                           '10.12.0.0/24',
                                           '20.0.0.12'))
        self.create_lrouter_routes.append(('neutron-' + r1['id'],
                                           '10.13.0.0/24',
                                           '20.0.0.13'))
        self.create_ext_lrouter_routes.append(('neutron-' + r1['id'],
                                               '10.14.0.0/24',
                                               '20.0.0.14'))
        self.delete_lrouter_routes.append(('neutron-' + r1['id'],
                                           '10.10.0.0/24',
                                           '20.0.0.10'))
        # Gateway default route
        self.delete_lrouter_routes.append(('neutron-' + r1['id'],
                                           '0.0.0.0/0',
                                           '100.0.0.1'))
        # Gateway sNATs
        self.create_lrouter_nats.append(('neutron-' + r1['id'],
                                         {'external_ip': '100.0.0.100',
                                          'logical_ip': '200.0.0.0/24',
                                          'type': 'snat'}))
        self.delete_lrouter_nats.append(('neutron-' + r1['id'],
                                         {'external_ip': '100.0.0.2',
                                          'logical_ip': '10.0.0.0/24',
                                          'type': 'snat'}))
        # Floating IPs
        self.create_lrouter_nats.append(('neutron-' + r1['id'],
                                         {'external_ip': '100.0.0.200',
                                          'logical_ip': '200.0.0.200',
                                          'type': 'dnat_and_snat'}))
        self.create_lrouter_nats.append(('neutron-' + r1['id'],
                                         {'external_ip': '100.0.0.201',
                                          'logical_ip': '200.0.0.201',
                                          'type': 'dnat_and_snat',
                                          'external_mac': '01:02:03:04:05:06',
                                          'logical_port': 'vm1'
                                          }))
        self.delete_lrouter_nats.append(('neutron-' + r1['id'],
                                         {'external_ip':
                                             r1_f1['floating_ip_address'],
                                          'logical_ip':
                                             r1_f1['fixed_ip_address'],
                                          'type': 'dnat_and_snat'}))
        # Floating IP Port Forwardings
        self.create_fip_fws.append(('pf-floatingip-{}-tcp'.format(r1_f3['id']),
                                    {'vip': '{}:8080'.format(
                                        r1_f3['floating_ip_address']),
                                     'ips': [f'{p5_ip}:80'],
                                     'protocol': 'tcp',
                                     'may_exist': False},
                                    'neutron-' + r1['id'],))
        self.delete_fip_fws.append(('pf-floatingip-{}-udp'.format(r1_f3['id']),
                                    {'vip': '{}:5353'.format(
                                        r1_f3['floating_ip_address']),
                                     'if_exists': False}))
        self.delete_fip_fws.append(('pf-floatingip-{}-tcp'.format(r1_f3['id']),
                                    {'vip': '100.9.0.99:9999',
                                     'if_exists': True}))

        res = self._create_network(self.fmt, 'n4', True, **net_kwargs)
        n4 = self.deserialize(self.fmt, res)
        res = self._create_subnet(self.fmt, n4['network']['id'],
                                  '40.0.0.0/24', enable_dhcp=False)
        self.expected_dns_records.append(
            {'external_ids': {'ls_name': utils.ovn_name(n4['network']['id'])},
             'records': {}}
        )
        n4_s1 = self.deserialize(self.fmt, res)
        n4_port_dict = {}
        for p in ['p1', 'p2', 'p3']:
            if p in ['p1', 'p2']:
                port_kwargs = {'arg_list': (dns_apidef.DNSNAME,),
                               dns_apidef.DNSNAME: 'n4-' + p,
                               'device_id': 'n4-' + p}
            else:
                port_kwargs = {}

            res = self._create_port(self.fmt, n4['network']['id'],
                                    name='n4-' + p,
                                    device_owner='compute:None',
                                    is_admin=True,
                                    **port_kwargs)
            port = self.deserialize(self.fmt, res)

            if p in ['p1', 'p2']:
                port_ips = " ".join([f['ip_address']
                                     for f in port['port']['fixed_ips']])
                hname = 'n4-' + p
                self.expected_dns_records[1]['records'][hname] = port_ips
                hname = 'n4-' + p + '.ovn.test'
                self.expected_dns_records[1]['records'][hname] = port_ips
                for ip in port_ips.split(" "):
                    p_record = netaddr.IPAddress(ip).reverse_dns.rstrip(".")
                    self.expected_dns_records[1]['records'][p_record] = hname

            n4_port_dict[p] = port['port']['id']
            self.lport_dhcp_ignored.append(port['port']['id'])

        r2 = self.l3_plugin.create_router(
            self.context,
            {'router': {'name': 'r2', 'admin_state_up': True,
                        'project_id': self._project_id}})
        n1_prtr = self._make_port(self.fmt, n1['network']['id'],
                                  name='n1-p-rtr')
        self.l3_plugin.add_router_interface(
            self.context, r2['id'], {'port_id': n1_prtr['port']['id']})
        self.l3_plugin.add_router_interface(
            self.context, r2['id'], {'subnet_id': n4_s1['subnet']['id']})
        self.l3_plugin.update_router(
            self.context, r2['id'],
            # FIXME(lucasagomes): Add "routes" back, it has been
            # removed to avoid a race condition that was happening from
            # time to time. The error was: "Invalid format for routes:
            # [{'destination': '10.20.0.0/24', 'nexthop': '10.0.0.20'}],
            # the nexthop is used by route". It seems to be a race within
            # the tests itself, running the functional tests without
            # any concurrency doesn't fail when the "routes" are set.
            #
            # {'router': {'routes': [{'destination': '10.20.0.0/24',
            #                         'nexthop': '10.0.0.20'}],
            #             ...
            {'router': {'external_gateway_info': {
                        'enable_snat': False,
                        'network_id': e1['network']['id'],
                        'external_fixed_ips': [
                            {'ip_address': '100.0.0.3',
                             'subnet_id': e1_s1['subnet']['id']}]}}})
        self.l3_plugin.create_floatingip(
            self.context, {'floatingip': {
                'project_id': self._project_id,
                'floating_network_id': e1['network']['id'],
                'floating_ip_address': '100.0.0.30',
                'subnet_id': None,
                'port_id': n4_port_dict['p1']}})
        self.l3_plugin.create_floatingip(
            self.context, {'floatingip': {
                'project_id': self._project_id,
                'floating_network_id': e1['network']['id'],
                'floating_ip_address': '100.0.0.31',
                'subnet_id': None,
                'port_id': n4_port_dict['p2']}})
        # To test l3_plugin.disassociate_floatingips, associating floating IP
        # to port p3 and then deleting p3.
        self.l3_plugin.create_floatingip(
            self.context, {'floatingip': {
                'project_id': self._project_id,
                'floating_network_id': e1['network']['id'],
                'floating_ip_address': '100.0.0.32',
                'subnet_id': None,
                'port_id': n4_port_dict['p3']}})
        self._delete('ports', n4_port_dict['p3'], as_admin=True)

        self.create_lrouters.append('neutron-' + uuidutils.generate_uuid())
        self.create_lrouter_ports.append(('lrp-' + uuidutils.generate_uuid(),
                                          'neutron-' + r1['id']))
        self.create_lrouter_ports.append(('lrp-' + uuidutils.generate_uuid(),
                                          'neutron-' + r1['id']))
        self.create_ext_lrouter_ports.append(
            ('ext-lrp-' + uuidutils.generate_uuid(), 'neutron-' + r1['id'])
        )
        self.create_ext_lrouter_ports.append(
            ('ext-lrp-' + uuidutils.generate_uuid(), 'neutron-' + r1['id'])
        )
        self.delete_lrouters.append('neutron-' + r2['id'])

        self.create_port_groups.extend([{'name': 'pg1', 'acls': []},
                                        {'name': 'pg2', 'acls': []}])
        self.create_ext_port_groups.extend([{'name': 'ext-pg1', 'acls': []},
                                            {'name': 'ext-pg2', 'acls': []}])
        self.delete_port_groups.append(
            utils.ovn_port_group_name(n1_prtr['port']['security_groups'][0]))
        # Create a network and subnet with orphaned OVN resources.
        n3 = self._make_network(self.fmt, 'n3', True)
        res = self._create_subnet(self.fmt, n3['network']['id'],
                                  '30.0.0.0/24')
        n3_s1 = self.deserialize(self.fmt, res)
        res = self._create_subnet(self.fmt, n3['network']['id'],
                                  '2001:dbc::/64', ip_version=6)
        n3_s2 = self.deserialize(self.fmt, res)
        if not restart_ovsdb_processes:
            # Test using original mac when syncing.
            dhcp_mac_v4 = (self.mech_driver.nb_ovn.get_subnet_dhcp_options(
                n3_s1['subnet']['id'])['subnet'].get('options', {})
                .get('server_mac'))
            dhcp_mac_v6 = (self.mech_driver.nb_ovn.get_subnet_dhcp_options(
                n3_s2['subnet']['id'])['subnet'].get('options', {})
                .get('server_id'))
            self.assertTrue(dhcp_mac_v4 is not None)
            self.assertTrue(dhcp_mac_v6 is not None)
            self.match_old_mac_dhcp_subnets.append(n3_s1['subnet']['id'])
            self.match_old_mac_dhcp_subnets.append(n3_s2['subnet']['id'])
        else:
            dhcp_mac_v4 = '01:02:03:04:05:06'
            dhcp_mac_v6 = '01:02:03:04:05:06'
        self.expected_dhcp_options_rows.append({
            'cidr': '30.0.0.0/24',
            'external_ids': {
                'subnet_id': n3_s1['subnet']['id'],
                ovn_const.OVN_NETWORK_ID_EXT_ID_KEY: n3['network']['id'],
                ovn_const.OVN_REV_NUM_EXT_ID_KEY: '0'},
            'options': {'classless_static_route':
                        '{169.254.169.254/32,30.0.0.2, 0.0.0.0/0,30.0.0.1}',
                        'server_id': '30.0.0.1',
                        'domain_name': '"ovn.test"',
                        'dns_server': '{10.10.10.10}',
                        'server_mac': dhcp_mac_v4,
                        'lease_time': str(12 * 60 * 60),
                        'mtu': str(n3['network']['mtu']),
                        'router': n3_s1['subnet']['gateway_ip']}})
        self.expected_dhcp_options_rows.append({
            'cidr': '2001:dbc::/64',
            'external_ids': {
                'subnet_id': n3_s2['subnet']['id'],
                ovn_const.OVN_NETWORK_ID_EXT_ID_KEY: n3['network']['id'],
                ovn_const.OVN_REV_NUM_EXT_ID_KEY: '0'},
            'options': {'server_id': dhcp_mac_v6}})
        fake_port_id1 = uuidutils.generate_uuid()
        fake_port_id2 = uuidutils.generate_uuid()
        self.create_lswitch_ports.append(('neutron-' + fake_port_id1,
                                          'neutron-' + n3['network']['id']))
        self.create_lswitch_ports.append(('neutron-' + fake_port_id2,
                                          'neutron-' + n3['network']['id']))
        stale_dhcpv4_options1 = {
            'subnet_id': n3_s1['subnet']['id'],
            'port_id': fake_port_id1,
            'cidr': '30.0.0.0/24',
            'options': {'server_id': '30.0.0.254',
                        'server_mac': dhcp_mac_v4,
                        'lease_time': str(3 * 60 * 60),
                        'mtu': str(n3['network']['mtu'] / 2),
                        'router': '30.0.0.254',
                        'tftp_server': '"30.0.0.234"',
                        'dns_server': '8.8.8.8'},
            'external_ids': {'subnet_id': n3_s1['subnet']['id'],
                             'port_id': fake_port_id1}}
        self.stale_lport_dhcpv4_options.append(stale_dhcpv4_options1)
        stale_dhcpv4_options2 = stale_dhcpv4_options1.copy()
        stale_dhcpv4_options2.update({
            'port_id': fake_port_id2,
            'external_ids': {'subnet_id': n3_s1['subnet']['id'],
                             'port_id': fake_port_id2}})
        self.stale_lport_dhcpv4_options.append(stale_dhcpv4_options2)
        self.orphaned_lport_dhcp_options.append(fake_port_id2)
        stale_dhcpv6_options1 = {
            'subnet_id': n3_s2['subnet']['id'],
            'port_id': fake_port_id1,
            'cidr': '2001:dbc::/64',
            'options': {'server_id': dhcp_mac_v6,
                        'domain-search': 'foo-domain'},
            'external_ids': {'subnet_id': n3_s2['subnet']['id'],
                             'port_id': fake_port_id1}}
        self.stale_lport_dhcpv6_options.append(stale_dhcpv6_options1)
        stale_dhcpv6_options2 = stale_dhcpv6_options1.copy()
        stale_dhcpv6_options2.update({
            'port_id': fake_port_id2,
            'external_ids': {'subnet_id': n3_s2['subnet']['id'],
                             'port_id': fake_port_id2}})
        self.stale_lport_dhcpv6_options.append(stale_dhcpv6_options2)
        columns = list(self.nb_api.tables['ACL'].columns)
        if not (('name' in columns) and ('severity' in columns)):
            for acl in self.create_acls:
                acl.pop('name')
                acl.pop('severity')

    def _modify_resources_in_nb_db(self):
        self._delete_metadata_ports()

        with self.nb_api.transaction(check_error=True) as txn:
            for lswitch_name in self.create_lswitches:
                external_ids = {ovn_const.OVN_NETWORK_NAME_EXT_ID_KEY:
                                lswitch_name}
                txn.add(self.nb_api.ls_add(lswitch_name, True,
                                           external_ids=external_ids))

            for lswitch_name in self.delete_lswitches:
                txn.add(self.nb_api.ls_del(lswitch_name, True))

            for lport_name, lswitch_name in self.create_lswitch_ports:
                external_ids = {ovn_const.OVN_PORT_NAME_EXT_ID_KEY:
                                lport_name}
                txn.add(self.nb_api.create_lswitch_port(
                    lport_name, lswitch_name, True, external_ids=external_ids))

            for lport_name, lswitch_name in self.delete_lswitch_ports:
                txn.add(self.nb_api.delete_lswitch_port(lport_name,
                                                        lswitch_name, True))

            for lrouter_name in self.create_lrouters:
                external_ids = {ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY:
                                lrouter_name}
                txn.add(self.nb_api.lr_add(router=lrouter_name, may_exist=True,
                                           external_ids=external_ids))

            for lrouter_name in self.delete_lrouters:
                txn.add(self.nb_api.lr_del(lrouter_name, if_exists=True))

            for lrport, lrouter_name in self.create_lrouter_ports:
                external_ids = {ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY:
                                lrouter_name}
                txn.add(self.nb_api.add_lrouter_port(
                    lrport, lrouter_name, True, external_ids=external_ids))

            for lrport, lrouter_name in self.create_ext_lrouter_ports:
                txn.add(self.nb_api.add_lrouter_port(
                    lrport, lrouter_name, True))

            for lrport, lrouter_name, networks in self.update_lrouter_ports:
                txn.add(self.nb_api.update_lrouter_port(
                    lrport, True, **{'networks': [networks],
                                     'ipv6_ra_configs': {'foo': 'bar'}}))

            for lrport, lrouter_name in self.delete_lrouter_ports:
                txn.add(self.nb_api.delete_lrouter_port(lrport,
                                                        lrouter_name, True))

            columns = {'external_ids': {ovn_const.OVN_LRSR_EXT_ID_KEY: 'true'}}
            for lrouter_name, ip_prefix, nexthop in self.create_lrouter_routes:
                txn.add(self.nb_api.add_static_route(lrouter_name,
                                                     ip_prefix=ip_prefix,
                                                     nexthop=nexthop,
                                                     **columns))
            for lr_name, ip_prefix, nexthop in self.create_ext_lrouter_routes:
                txn.add(self.nb_api.add_static_route(lr_name,
                                                     ip_prefix=ip_prefix,
                                                     nexthop=nexthop))
            routers = defaultdict(list)
            for lrouter_name, ip_prefix, nexthop in self.delete_lrouter_routes:
                routers[lrouter_name].append((ip_prefix, nexthop))

            for lrouter_name, routes_to_delete in routers.items():
                txn.add(self.nb_api.delete_static_routes(lrouter_name,
                                                         routes_to_delete,
                                                         True))

            for lrouter_name, nat_dict in self.create_lrouter_nats:
                txn.add(self.nb_api.add_nat_rule_in_lrouter(
                    lrouter_name, **nat_dict))

            for lrouter_name, nat_dict in self.delete_lrouter_nats:
                txn.add(self.nb_api.delete_nat_rule_in_lrouter(
                    lrouter_name, if_exists=True, **nat_dict))

            for lb_name, lb_dict, lrouter_name in self.create_fip_fws:
                txn.add(self.nb_api.lb_add(lb_name, **lb_dict))
                txn.add(self.nb_api.lr_lb_add(lrouter_name, lb_name,
                                              may_exist=True))

            for lb_name, lb_dict in self.delete_fip_fws:
                txn.add(self.nb_api.lb_del(lb_name, **lb_dict))

            for acl in self.create_acls:
                txn.add(self.nb_api.add_acl(**acl))

            for lport_name, lswitch_name in self.delete_acls:
                txn.add(self.nb_api.delete_acl(lswitch_name,
                                               lport_name, True))

            columns = {
                'external_ids': {ovn_const.OVN_SG_EXT_ID_KEY: 'sg_uuid'},
            }
            for pg in self.create_port_groups:
                txn.add(self.nb_api.pg_add(**pg, **columns))
            for pg in self.create_ext_port_groups:
                txn.add(self.nb_api.pg_add(**pg))
            for pg in self.delete_port_groups:
                txn.add(self.nb_api.pg_del(pg))

            for lport_name in self.reset_lport_dhcpv4_options:
                txn.add(self.nb_api.set_lswitch_port(
                    lport_name, if_exists=True, dhcpv4_options=[]))

            for lport_name in self.reset_lport_dhcpv6_options:
                txn.add(self.nb_api.set_lswitch_port(
                    lport_name, if_exists=True, dhcpv6_options=[]))

            for dhcp_opts in self.stale_lport_dhcpv4_options:
                dhcpv4_opts = txn.add(self.nb_api.add_dhcp_options(
                    dhcp_opts['subnet_id'],
                    port_id=dhcp_opts['port_id'],
                    cidr=dhcp_opts['cidr'],
                    options=dhcp_opts['options'],
                    external_ids=dhcp_opts['external_ids'],
                    may_exist=False))
                if dhcp_opts['port_id'] in self.orphaned_lport_dhcp_options:
                    continue
                txn.add(self.nb_api.set_lswitch_port(
                    lport_name, if_exists=True, dhcpv4_options=dhcpv4_opts))

            for dhcp_opts in self.stale_lport_dhcpv6_options:
                dhcpv6_opts = txn.add(self.nb_api.add_dhcp_options(
                    dhcp_opts['subnet_id'],
                    port_id=dhcp_opts['port_id'],
                    cidr=dhcp_opts['cidr'],
                    options=dhcp_opts['options'],
                    external_ids=dhcp_opts['external_ids'],
                    may_exist=False))
                if dhcp_opts['port_id'] in self.orphaned_lport_dhcp_options:
                    continue
                txn.add(self.nb_api.set_lswitch_port(
                    lport_name, if_exists=True, dhcpv6_options=dhcpv6_opts))

            for row_uuid in self.missed_dhcp_options:
                txn.add(self.nb_api.delete_dhcp_options(row_uuid))

            for dhcp_opts in self.dirty_dhcp_options:
                external_ids = {'subnet_id': dhcp_opts['subnet_id']}
                if dhcp_opts.get('port_id'):
                    external_ids['port_id'] = dhcp_opts['port_id']
                txn.add(self.nb_api.add_dhcp_options(
                    dhcp_opts['subnet_id'],
                    port_id=dhcp_opts.get('port_id'),
                    external_ids=external_ids,
                    options={'foo': 'bar'}))

            for port_id, opts in self.lport_dhcpv4_disabled.items():
                txn.add(self.nb_api.set_lswitch_port(
                    port_id, if_exists=True,
                    dhcpv4_options=[opts]))

            for port_id, opts in self.lport_dhcpv6_disabled.items():
                txn.add(self.nb_api.set_lswitch_port(
                    port_id, if_exists=True,
                    dhcpv6_options=[opts]))

            # Delete the first DNS record and clear the second row records
            i = 0
            for dns_row in self.nb_api.tables['DNS'].rows.values():
                if i == 0:
                    txn.add(self.nb_api.dns_del(dns_row.uuid))
                else:
                    txn.add(self.nb_api.dns_set_records(dns_row.uuid, **{}))
                i += 1

    def _validate_networks(self, should_match=True):
        db_networks = self._list('networks')
        db_net_ids = [net['id'] for net in db_networks['networks']]
        db_provnet_ports = []
        for net in db_networks['networks']:
            for seg in self.segments_plugin.get_segments(
                self.context,
                    filters={'network_id': [net['id']]}):
                if seg.get('physical_network'):
                    db_provnet_ports.append(
                        utils.ovn_provnet_port_name(seg['id']))

        # Get the list of lswitch ids stored in the OVN plugin IDL
        _plugin_nb_ovn = self.mech_driver.nb_ovn
        plugin_lswitch_ids = [
            utils.get_neutron_name(row.name) for row in (
                _plugin_nb_ovn._tables['Logical_Switch'].rows.values())]

        # Get the list of lswitch ids stored in the monitor IDL connection
        monitor_lswitch_ids = [
            utils.get_neutron_name(row.name) for row in (
                self.nb_api.tables['Logical_Switch'].rows.values())]

        # Get the list of provnet ports stored in the OVN plugin IDL
        plugin_provnet_ports = [row.name for row in (
            _plugin_nb_ovn._tables['Logical_Switch_Port'].rows.values())
            if row.name.startswith(ovn_const.OVN_PROVNET_PORT_NAME_PREFIX)]

        # Get the list of provnet ports stored in the monitor IDL connection
        monitor_provnet_ports = [row.name for row in (
            self.nb_api.tables['Logical_Switch_Port'].rows.values())
            if row.name.startswith(ovn_const.OVN_PROVNET_PORT_NAME_PREFIX)]

        if should_match:
            self.assertCountEqual(db_net_ids, plugin_lswitch_ids)
            self.assertCountEqual(db_net_ids, monitor_lswitch_ids)
            self.assertCountEqual(db_provnet_ports, plugin_provnet_ports)
            self.assertCountEqual(db_provnet_ports, monitor_provnet_ports)
        else:
            self.assertRaises(
                AssertionError, self.assertCountEqual, db_net_ids,
                plugin_lswitch_ids)

            self.assertRaises(
                AssertionError, self.assertCountEqual, db_net_ids,
                monitor_lswitch_ids)

            self.assertRaises(
                AssertionError, self.assertCountEqual, db_provnet_ports,
                plugin_provnet_ports)

            self.assertRaises(
                AssertionError, self.assertCountEqual, db_provnet_ports,
                monitor_provnet_ports)

    def _validate_metadata_ports(self, should_match=True):
        """Validate metadata ports.

        This method will check that all networks have one and only one metadata
        port and that every metadata port in Neutron also exists in OVN.
        """
        db_ports = self._list('ports')
        db_metadata_ports_ids = set()
        db_metadata_ports_nets = set()
        for port in db_ports['ports']:
            if utils.is_ovn_metadata_port(port):
                db_metadata_ports_ids.add(port['id'])
                db_metadata_ports_nets.add(port['network_id'])
        db_networks = self._list('networks')
        db_net_ids = {net['id'] for net in db_networks['networks']}

        # Retrieve all localports in OVN
        _plugin_nb_ovn = self.mech_driver.nb_ovn
        plugin_metadata_ports = [row.name for row in (
            _plugin_nb_ovn._tables['Logical_Switch_Port'].rows.values())
            if row.type == ovn_const.LSP_TYPE_LOCALPORT]

        if should_match:
            # Check that metadata ports exist in both Neutron and OVN dbs.
            self.assertCountEqual(db_metadata_ports_ids, plugin_metadata_ports)
            # Check that all networks have one and only one metadata port.
            self.assertCountEqual(db_metadata_ports_nets, db_net_ids)
        else:
            metadata_sync = (sorted(db_metadata_ports_ids) ==
                             sorted(plugin_metadata_ports))
            metadata_unique = (sorted(db_net_ids) ==
                               sorted(db_metadata_ports_nets))
            self.assertFalse(metadata_sync and metadata_unique)

    def _validate_ports(self, should_match=True):
        db_ports = self._list('ports')
        db_port_ids = [port['id'] for port in db_ports['ports'] if
                       not utils.is_lsp_ignored(port)]
        db_port_ids_dhcp_valid = {
            port['id'] for port in db_ports['ports']
            if not utils.is_network_device_port(port) and
            port['id'] not in self.lport_dhcp_ignored}

        _plugin_nb_ovn = self.mech_driver.nb_ovn
        plugin_lport_ids = [
            row.name for row in (
                _plugin_nb_ovn._tables['Logical_Switch_Port'].rows.values())
            if ovn_const.OVN_PORT_NAME_EXT_ID_KEY in row.external_ids]
        plugin_lport_ids_dhcpv4_enabled = [
            row.name for row in (
                _plugin_nb_ovn._tables['Logical_Switch_Port'].rows.values())
            if row.dhcpv4_options]
        plugin_lport_ids_dhcpv6_enabled = [
            row.name for row in (
                _plugin_nb_ovn._tables['Logical_Switch_Port'].rows.values())
            if row.dhcpv6_options]

        monitor_lport_ids = [
            row.name for row in (
                self.nb_api.tables['Logical_Switch_Port'].
                rows.values())
            if ovn_const.OVN_PORT_NAME_EXT_ID_KEY in row.external_ids]
        monitor_lport_ids_dhcpv4_enabled = [
            row.name for row in (
                _plugin_nb_ovn._tables['Logical_Switch_Port'].rows.values())
            if row.dhcpv4_options]
        monitor_lport_ids_dhcpv6_enabled = [
            row.name for row in (
                _plugin_nb_ovn._tables['Logical_Switch_Port'].rows.values())
            if row.dhcpv6_options]

        if should_match:
            self.assertCountEqual(db_port_ids, plugin_lport_ids)
            self.assertCountEqual(db_port_ids, monitor_lport_ids)

            expected_dhcpv4_options_ports_ids = (
                db_port_ids_dhcp_valid.difference(
                    set(self.lport_dhcpv4_disabled.keys())))
            self.assertCountEqual(expected_dhcpv4_options_ports_ids,
                                  plugin_lport_ids_dhcpv4_enabled)
            self.assertCountEqual(expected_dhcpv4_options_ports_ids,
                                  monitor_lport_ids_dhcpv4_enabled)

            expected_dhcpv6_options_ports_ids = (
                db_port_ids_dhcp_valid.difference(
                    set(self.lport_dhcpv6_disabled.keys())))
            self.assertCountEqual(expected_dhcpv6_options_ports_ids,
                                  plugin_lport_ids_dhcpv6_enabled)
            self.assertCountEqual(expected_dhcpv6_options_ports_ids,
                                  monitor_lport_ids_dhcpv6_enabled)

            # Check if unknown address is set for the expected lports.
            for row in (
                    self.nb_api.tables['Logical_Switch_Port'].rows.values()):
                if row.name in self.expected_ports_with_unknown_addr:
                    self.assertIn('unknown', row.addresses)

        else:
            self.assertRaises(
                AssertionError, self.assertCountEqual, db_port_ids,
                plugin_lport_ids)

            self.assertRaises(
                AssertionError, self.assertCountEqual, db_port_ids,
                monitor_lport_ids)

            self.assertRaises(
                AssertionError, self.assertCountEqual, db_port_ids,
                plugin_lport_ids_dhcpv4_enabled)

            self.assertRaises(
                AssertionError, self.assertCountEqual, db_port_ids,
                monitor_lport_ids_dhcpv4_enabled)

    @staticmethod
    def _build_acl_for_pgs(priority, direction, log, name, action,
                           severity, match, meter, port_group, **kwargs):
        return {
            'priority': priority,
            'direction': direction,
            'log': log,
            'name': name,
            'action': action,
            'severity': severity,
            'match': match,
            'meter': meter,
            'port_group': port_group,
            'external_ids': kwargs}

    def _validate_dhcp_opts(self, should_match=True):
        observed_plugin_dhcp_options_rows = []
        _plugin_nb_ovn = self.mech_driver.nb_ovn
        for row in _plugin_nb_ovn._tables['DHCP_Options'].rows.values():
            opts = dict(row.options)
            ids = dict(row.external_ids)
            if ids.get('subnet_id') not in self.match_old_mac_dhcp_subnets:
                if 'server_mac' in opts:
                    opts['server_mac'] = '01:02:03:04:05:06'
                else:
                    opts['server_id'] = '01:02:03:04:05:06'
            observed_plugin_dhcp_options_rows.append({
                'cidr': row.cidr, 'external_ids': row.external_ids,
                'options': opts})

        observed_monitor_dhcp_options_rows = []
        for row in self.nb_api.tables['DHCP_Options'].rows.values():
            opts = dict(row.options)
            ids = dict(row.external_ids)
            if ids.get('subnet_id') not in self.match_old_mac_dhcp_subnets:
                if 'server_mac' in opts:
                    opts['server_mac'] = '01:02:03:04:05:06'
                else:
                    opts['server_id'] = '01:02:03:04:05:06'
            observed_monitor_dhcp_options_rows.append({
                'cidr': row.cidr, 'external_ids': row.external_ids,
                'options': opts})

        if should_match:
            self.assertCountEqual(self.expected_dhcp_options_rows,
                                  observed_plugin_dhcp_options_rows)
            self.assertCountEqual(self.expected_dhcp_options_rows,
                                  observed_monitor_dhcp_options_rows)
        else:
            self.assertRaises(
                AssertionError, self.assertCountEqual,
                self.expected_dhcp_options_rows,
                observed_plugin_dhcp_options_rows)

            self.assertRaises(
                AssertionError, self.assertCountEqual,
                self.expected_dhcp_options_rows,
                observed_monitor_dhcp_options_rows)

    def _build_acl_to_compare(self, acl, extra_fields=None, port_group=None):
        acl_to_compare = {}
        for acl_key in getattr(acl, "_data", {}):
            try:
                acl_to_compare[acl_key] = getattr(acl, acl_key)
            except AttributeError:
                pass
        acl_to_compare = acl_utils.filter_acl_dict(acl_to_compare,
                                                   extra_fields)
        if port_group is not None:
            acl_to_compare['port_group'] = port_group
        return acl_to_compare

    def _validate_acls(self, should_match=True, db_duplicate_port=None):
        # Get the neutron DB ACLs.
        db_acls = []

        _plugin_nb_ovn = self.mech_driver.nb_ovn

        # ACLs due to SGs and default drop port group
        for sg in self._list('security-groups')['security_groups']:
            for sgr in sg['security_group_rules']:
                acl = acl_utils._add_sg_rule_acl_for_port_group(
                    utils.ovn_port_group_name(sg['id']), True, sgr)
                db_acls.append(TestOvnNbSync._build_acl_for_pgs(**acl))

        for acl in acl_utils.add_acls_for_drop_port_group(
                ovn_const.OVN_DROP_PORT_GROUP_NAME):
            db_acls.append(TestOvnNbSync._build_acl_for_pgs(**acl))

        self.ovn_log_driver.add_logging_options_to_acls(db_acls,
                                                        self.ctx)

        # Get the list of ACLs stored in the OVN plugin IDL.
        plugin_acls = []
        for row in _plugin_nb_ovn._tables['Logical_Switch'].rows.values():
            for acl in getattr(row, 'acls', []):
                plugin_acls.append(self._build_acl_to_compare(acl))
        for row in _plugin_nb_ovn._tables['Port_Group'].rows.values():
            for acl in getattr(row, 'acls', []):
                plugin_acls.append(
                    self._build_acl_to_compare(
                        acl, extra_fields=['external_ids'],
                        port_group=row.name))

        # Get the list of ACLs stored in the OVN monitor IDL.
        monitor_acls = []
        for row in self.nb_api.tables['Logical_Switch'].rows.values():
            for acl in getattr(row, 'acls', []):
                monitor_acls.append(self._build_acl_to_compare(acl))
        for row in self.nb_api.tables['Port_Group'].rows.values():
            for acl in getattr(row, 'acls', []):
                monitor_acls.append(
                    self._build_acl_to_compare(acl, port_group=row.name))

        self.ovn_log_driver.add_logging_options_to_acls(monitor_acls,
                                                        self.ctx)
        self.ovn_log_driver.add_logging_options_to_acls(plugin_acls,
                                                        self.ctx)

        # Values taken out from list for comparison, since ACLs from OVN DB
        # have certain values on a list of just one object
        if should_match:
            if db_duplicate_port:
                # If we have a duplicate port, that indicates there are two
                # DB entries that map to the same ACL. Remove the extra from
                # our comparison.
                dup_acl = None
                for acl in db_acls:
                    if (str(db_duplicate_port) in acl['match'] and
                            acl not in plugin_acls):
                        dup_acl = acl
                        break
                # There should have been a duplicate
                self.assertIsNotNone(dup_acl)
                db_acls.remove(dup_acl)
            for acl in plugin_acls:
                if isinstance(acl['severity'], list) and acl['severity']:
                    acl['severity'] = acl['severity'][0]
                    acl['name'] = acl['name'][0]
                    acl['meter'] = acl['meter'][0]
            for acl in monitor_acls:
                if isinstance(acl['severity'], list) and acl['severity']:
                    acl['severity'] = acl['severity'][0]
                    acl['name'] = acl['name'][0]
                    acl['meter'] = acl['meter'][0]
            self.assertCountEqual(db_acls, plugin_acls)
            self.assertCountEqual(db_acls, monitor_acls)
        else:
            self.assertRaises(
                AssertionError, self.assertCountEqual,
                db_acls, plugin_acls)
            self.assertRaises(
                AssertionError, self.assertCountEqual,
                db_acls, monitor_acls)

    def _validate_routers_and_router_ports(self, should_match=True):
        db_routers = self._list('routers')
        db_router_ids = []
        db_routes = {}
        db_nats = {}
        for db_router in db_routers['routers']:
            db_router_ids.append(db_router['id'])
            db_routes[db_router['id']] = [db_route['destination'] +
                                          db_route['nexthop']
                                          for db_route in db_router['routes']]
            db_nats[db_router['id']] = []
            for gw_port in self.l3_plugin._ovn_client._get_router_gw_ports(
                    self.context, db_router['id']):
                for gw_info in self.l3_plugin._ovn_client._get_gw_info(
                        self.context, gw_port):
                    # Add gateway default route and snats
                    if gw_info.gateway_ip:
                        db_routes[db_router['id']].append(gw_info.ip_prefix +
                                                          gw_info.gateway_ip)
                    if (gw_info.ip_version == constants.IP_VERSION_4 and
                            gw_info.router_ip and
                            utils.is_snat_enabled(db_router)):
                        db_nats[db_router['id']].extend(
                            [gw_info.router_ip + '0.0.0.0/0' + 'snat'])
        fips = self._list('floatingips')
        fip_macs = {}
        if ovn_config.is_ovn_distributed_floating_ip():
            params = 'device_owner=%s' % constants.DEVICE_OWNER_FLOATINGIP
            fports = self._list('ports', query_params=params)['ports']
            fip_macs = {p['device_id']: p['mac_address'] for p in fports
                        if p['device_id']}
        for fip in fips['floatingips']:
            if fip['router_id']:
                mac_address = ''
                fip_port = ''
                if fip['id'] in fip_macs:
                    fip_port = fip['port_id']
                # Fips that do not have fip_port are used as port forwarding,
                # and we shall skip those in this iteration
                if fip_port:
                    db_nats[fip['router_id']].append(
                        fip['floating_ip_address'] + fip['fixed_ip_address'] +
                        'dnat_and_snat' + mac_address + fip_port)

        _plugin_nb_ovn = self.mech_driver.nb_ovn
        plugin_lrouter_ids = [
            utils.get_neutron_name(row.name) for row in (
                _plugin_nb_ovn._tables['Logical_Router'].rows.values())]

        monitor_lrouter_ids = [
            utils.get_neutron_name(row.name) for row in (
                self.nb_api.tables['Logical_Router'].rows.values())]

        if should_match:
            self.assertCountEqual(db_router_ids, plugin_lrouter_ids)
            self.assertCountEqual(db_router_ids, monitor_lrouter_ids)
        else:
            self.assertRaises(
                AssertionError, self.assertCountEqual, db_router_ids,
                plugin_lrouter_ids)

            self.assertRaises(
                AssertionError, self.assertCountEqual, db_router_ids,
                monitor_lrouter_ids)

        def _get_networks_for_router_port(port):
            _ovn_client = self.l3_plugin._ovn_client
            networks, _ = (
                _ovn_client._get_nets_and_ipv6_ra_confs_for_router_port(
                    self.ctx, port))
            return networks

        def _get_ipv6_ra_configs_for_router_port(port):
            _ovn_client = self.l3_plugin._ovn_client
            networks, ipv6_ra_configs = (
                _ovn_client._get_nets_and_ipv6_ra_confs_for_router_port(
                    self.ctx, port))
            return ipv6_ra_configs

        neutron_prefix = constants.DEVICE_OWNER_NEUTRON_PREFIX
        for router_id in db_router_ids:
            r_ports = self._list('ports',
                                 query_params='device_id=%s' % (router_id))
            r_port_ids = [p['id'] for p in r_ports['ports']]
            r_port_networks = {
                p['id']:
                    _get_networks_for_router_port(p)
                    for p in r_ports['ports']}
            r_port_ipv6_ra_configs = {
                p['id']: _get_ipv6_ra_configs_for_router_port(p)
                for p in r_ports['ports']}
            r_routes = db_routes[router_id]
            r_nats = db_nats[router_id]

            try:
                lrouter = idlutils.row_by_value(
                    self.mech_driver.nb_ovn.idl, 'Logical_Router', 'name',
                    'neutron-' + str(router_id), None)
                all_lports = getattr(lrouter, 'ports', [])
                managed_lports = [
                    lport for lport in all_lports
                    if (ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY in
                        lport.external_ids)
                ]

                plugin_lrouter_port_ids = [lport.name.replace('lrp-', '')
                                           for lport in managed_lports]
                plugin_lport_networks = {
                    lport.name.replace('lrp-', ''): lport.networks
                    for lport in managed_lports}
                plugin_lport_ra_configs = {
                    lport.name.replace('lrp-', ''): lport.ipv6_ra_configs
                    for lport in managed_lports}
                sroutes = getattr(lrouter, 'static_routes', [])
                plugin_routes = []
                for sroute in sroutes:
                    if any(e_id.startswith(neutron_prefix)
                           for e_id in sroute.external_ids):
                        plugin_routes.append(sroute.ip_prefix + sroute.nexthop)
                nats = getattr(lrouter, 'nat', [])
                plugin_nats = [
                    nat.external_ip + nat.logical_ip + nat.type +
                    (nat.external_mac[0] if nat.external_mac else '') +
                    (nat.logical_port[0] if nat.logical_port else '')
                    for nat in nats]
            except idlutils.RowNotFound:
                plugin_lrouter_port_ids = []
                plugin_routes = []
                plugin_nats = []

            try:
                lrouter = idlutils.row_by_value(
                    self.nb_api.idl, 'Logical_Router', 'name',
                    'neutron-' + router_id, None)
                all_lports = getattr(lrouter, 'ports', [])
                managed_lports = [
                    lport for lport in all_lports
                    if (ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY in
                        lport.external_ids)
                ]
                monitor_lrouter_port_ids = [lport.name.replace('lrp-', '')
                                            for lport in managed_lports]
                monitor_lport_networks = {
                    lport.name.replace('lrp-', ''): lport.networks
                    for lport in managed_lports}
                monitor_lport_ra_configs = {
                    lport.name.replace('lrp-', ''): lport.ipv6_ra_configs
                    for lport in managed_lports}
                sroutes = getattr(lrouter, 'static_routes', [])
                monitor_routes = []
                for sroute in sroutes:
                    if any(e_id.startswith(neutron_prefix)
                           for e_id in sroute.external_ids):
                        monitor_routes.append(
                            sroute.ip_prefix + sroute.nexthop
                        )

                nats = getattr(lrouter, 'nat', [])
                monitor_nats = [
                    nat.external_ip + nat.logical_ip + nat.type +
                    (nat.external_mac[0] if nat.external_mac else '') +
                    (nat.logical_port[0] if nat.logical_port else '')
                    for nat in nats]
            except idlutils.RowNotFound:
                monitor_lrouter_port_ids = []
                monitor_routes = []
                monitor_nats = []

            if should_match:
                self.assertCountEqual(r_port_ids, plugin_lrouter_port_ids)
                self.assertCountEqual(r_port_ids, monitor_lrouter_port_ids)
                for p in plugin_lport_networks:
                    self.assertCountEqual(r_port_networks[p],
                                          plugin_lport_networks[p])
                    self.assertCountEqual(r_port_ipv6_ra_configs[p],
                                          plugin_lport_ra_configs[p])
                for p in monitor_lport_networks:
                    self.assertCountEqual(r_port_networks[p],
                                          monitor_lport_networks[p])
                    self.assertCountEqual(r_port_ipv6_ra_configs[p],
                                          monitor_lport_ra_configs[p])
                self.assertCountEqual(r_routes, plugin_routes)
                self.assertCountEqual(r_routes, monitor_routes)
                self.assertCountEqual(r_nats, plugin_nats)
                self.assertCountEqual(r_nats, monitor_nats)
            else:
                self.assertRaises(
                    AssertionError, self.assertCountEqual, r_port_ids,
                    plugin_lrouter_port_ids)

                self.assertRaises(
                    AssertionError, self.assertCountEqual, r_port_ids,
                    monitor_lrouter_port_ids)

                for _p in self.update_lrouter_ports:
                    p = _p[0].replace('lrp-', '')
                    if p in plugin_lport_networks:
                        self.assertRaises(
                            AssertionError, self.assertCountEqual,
                            r_port_networks[p], plugin_lport_networks[p])
                        self.assertRaises(
                            AssertionError, self.assertCountEqual,
                            r_port_ipv6_ra_configs[p],
                            plugin_lport_ra_configs[p])
                    if p in monitor_lport_networks:
                        self.assertRaises(
                            AssertionError, self.assertCountEqual,
                            r_port_networks[p], monitor_lport_networks[p])
                        self.assertRaises(
                            AssertionError, self.assertCountEqual,
                            r_port_ipv6_ra_configs[p],
                            monitor_lport_ra_configs[p])

                self.assertRaises(
                    AssertionError, self.assertCountEqual, r_routes,
                    plugin_routes)

                self.assertRaises(
                    AssertionError, self.assertCountEqual, r_routes,
                    monitor_routes)

                self.assertRaises(
                    AssertionError, self.assertCountEqual, r_nats,
                    plugin_nats)

                self.assertRaises(
                    AssertionError, self.assertCountEqual, r_nats,
                    monitor_nats)

    def _validate_fip_port_forwarding(self, should_match=True):
        fip_pf_cmp = namedtuple(
            'fip_pf_cmp',
            'fip_id proto rtr_name ext_ip ext_port int_ip int_port')

        # Helper function to break a single ovn lb entry into multiple
        # floating ip port forwarding entries.
        def _parse_ovn_lb_pf(ovn_lb):
            protocol = (ovn_lb.protocol[0]
                        if ovn_lb.protocol else ovsdbapp_const.PROTO_TCP)
            ext_ids = ovn_lb.external_ids
            fip_id = ext_ids[ovn_const.OVN_FIP_EXT_ID_KEY]
            router_name = ext_ids[ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY]
            for vip, ips in ovn_lb.vips.items():
                ext_ip, ext_port = vip.split(':')
                for ip in ips.split(','):
                    int_ip, int_port = ip.split(':')
                    yield fip_pf_cmp(fip_id, protocol, router_name,
                                     ext_ip, int(ext_port),
                                     int_ip, int(int_port))

        _plugin_nb_ovn = self.mech_driver.nb_ovn
        db_pfs = []
        fips = self._list('floatingips')
        for fip in fips['floatingips']:
            for pf in self.pf_plugin.get_floatingip_port_forwardings(
                    self.ctx, floatingip_id=fip['id']):
                if pf.get('external_port'):
                    db_pfs.append(fip_pf_cmp(
                        fip['id'],
                        ovn_pf.ovn_lb_protocol(pf['protocol']),
                        utils.ovn_name(pf['router_id']),
                        pf['floating_ip_address'],
                        pf['external_port'],
                        pf['internal_ip_address'],
                        pf['internal_port'],
                    ))
                    continue

                extrn_1, extrn_2 = pf['external_port_range'].split(':')
                intrn_1, intrn_2 = pf['internal_port_range'].split(':')
                db_pfs.append(fip_pf_cmp(
                    fip['id'],
                    ovn_pf.ovn_lb_protocol(pf['protocol']),
                    utils.ovn_name(pf['router_id']),
                    pf['floating_ip_address'],
                    int(extrn_1),
                    pf['internal_ip_address'],
                    int(intrn_1),
                ))
                db_pfs.append(fip_pf_cmp(
                    fip['id'],
                    ovn_pf.ovn_lb_protocol(pf['protocol']),
                    utils.ovn_name(pf['router_id']),
                    pf['floating_ip_address'],
                    int(extrn_2),
                    pf['internal_ip_address'],
                    int(intrn_2)
                ))

        nb_pfs = []
        rtr_names = [row.name for row in _plugin_nb_ovn._tables[
            'Logical_Router'].rows.values()]
        for rtr_name in rtr_names:
            for ovn_lb in _plugin_nb_ovn.get_router_floatingip_lbs(rtr_name):
                for pf in _parse_ovn_lb_pf(ovn_lb):
                    nb_pfs.append(pf)

        if should_match:
            self.assertCountEqual(nb_pfs, db_pfs)
        else:
            self.assertRaises(AssertionError, self.assertCountEqual,
                              nb_pfs, db_pfs)

    def _validate_port_groups(self, should_match=True):
        _plugin_nb_ovn = self.mech_driver.nb_ovn

        db_pgs = []
        for sg in self._list('security-groups')['security_groups']:
            db_pgs.append(utils.ovn_port_group_name(sg['id']))

        nb_pgs = _plugin_nb_ovn.get_sg_port_groups()

        mn_pgs = []
        for row in self.nb_api.tables['Port_Group'].rows.values():
            if (ovn_const.OVN_SG_EXT_ID_KEY in row.external_ids or
                    row.name == ovn_const.OVN_DROP_PORT_GROUP_NAME):
                mn_pgs.append(getattr(row, 'name', ''))

        if should_match:
            self.assertCountEqual(nb_pgs, db_pgs)
            # pg_drop port group doesn't have corresponding neutron sg
            self.assertEqual(len(mn_pgs), len(db_pgs) + 1)
        else:
            self.assertRaises(AssertionError, self.assertCountEqual,
                              nb_pgs, db_pgs)
            self.assertRaises(AssertionError, self.assertCountEqual,
                              mn_pgs, db_pgs)

    def _delete_metadata_ports(self):
        """Delete some metadata ports.

        This method will delete one half of the metadata ports from Neutron and
        the remaining ones only from OVN. This way we can exercise the metadata
        sync completely: ie., that metadata ports are recreated in Neutron when
        missing and that the corresponding OVN localports are also created.
        """
        db_ports = self._list('ports')
        db_metadata_ports = [port for port in db_ports['ports'] if
                             utils.is_ovn_metadata_port(port)]
        lswitches = {}
        ports_to_delete = len(db_metadata_ports) / 2
        for port in db_metadata_ports:
            lswitches[port['id']] = 'neutron-' + port['network_id']
            if ports_to_delete:
                self._delete('ports', port['id'], as_admin=True)
                ports_to_delete -= 1

        _plugin_nb_ovn = self.mech_driver.nb_ovn
        plugin_metadata_ports = [row.name for row in (
            _plugin_nb_ovn._tables['Logical_Switch_Port'].rows.values())
            if row.type == ovn_const.LSP_TYPE_LOCALPORT]

        with self.nb_api.transaction(check_error=True) as txn:
            for port in plugin_metadata_ports:
                txn.add(self.nb_api.delete_lswitch_port(port, lswitches[port],
                                                        True))

    def _validate_dns_records(self, should_match=True):
        observed_dns_records = []
        for dns_row in self.nb_api.tables['DNS'].rows.values():
            observed_dns_records.append(
                {'external_ids': dns_row.external_ids,
                 'records': dns_row.records})
        if should_match:
            self.assertCountEqual(self.expected_dns_records,
                                  observed_dns_records)
        else:
            self.assertRaises(AssertionError, self.assertCountEqual,
                              self.expected_dns_records, observed_dns_records)

    def _validate_qos_records(self, should_match=True):
        observed_qos_records = []
        for qos_row in self.nb_api.tables['QoS'].rows.values():
            observed_qos_records.append({
                'action': qos_row.action, 'bandwidth': qos_row.bandwidth,
                'direction': qos_row.direction, 'match': qos_row.match,
                'external_ids': qos_row.external_ids})

        if should_match:
            self.assertCountEqual(self.expected_qos_records,
                                  observed_qos_records)
        else:
            self.assertEqual([], observed_qos_records)

    def _validate_resources(self, should_match=True):
        self._validate_networks(should_match=should_match)
        self._validate_metadata_ports(should_match=should_match)
        self._validate_ports(should_match=should_match)
        self._validate_dhcp_opts(should_match=should_match)
        self._validate_acls(should_match=should_match)
        self._validate_routers_and_router_ports(should_match=should_match)
        self._validate_fip_port_forwarding(should_match=should_match)
        self._validate_port_groups(should_match=should_match)
        self._validate_dns_records(should_match=should_match)

    def _sync_resources(self, mode):
        nb_synchronizer = ovn_db_sync.OvnNbSynchronizer(
            self.plugin, self.mech_driver, mode)
        self.addCleanup(nb_synchronizer.stop)
        nb_synchronizer.do_sync()

    def _test_ovn_nb_sync_helper(self, mode, modify_resources=True,
                                 restart_ovsdb_processes=False,
                                 should_match_after_sync=True):
        self._create_resources(restart_ovsdb_processes)
        self._validate_resources(should_match=True)

        if modify_resources:
            self._modify_resources_in_nb_db()

        if restart_ovsdb_processes:
            # Restart the ovsdb-server and plugin idl.
            # This causes a new ovsdb-server to be started with empty
            # OVN NB DB
            self.restart()

        if modify_resources or restart_ovsdb_processes:
            self._validate_resources(should_match=False)

        self._sync_resources(mode)
        self._validate_resources(should_match=should_match_after_sync)
        if not restart_ovsdb_processes:
            # Restarting ovsdb-server removes all its previous content.
            # We can not expect to find external resources in the DB
            # if it was wiped out.
            self._validate_external_resources()

    def _validate_external_resources(self):
        """Ensure that resources not owned by Neutron are in the OVN DB.

        This function is useful to validate that external resources survived
        ovn_db_sync.
        """
        db_routers = self._list('routers')
        db_router_ids = [router['id'] for router in db_routers['routers']]

        pgs = []
        for pg in self.nb_api.tables['Port_Group'].rows.values():
            pgs.append(pg.name)

        lrports = []
        sroutes = []
        for router_id in db_router_ids:
            lrouter = idlutils.row_by_value(
                self.mech_driver.nb_ovn.idl, 'Logical_Router', 'name',
                'neutron-' + str(router_id), None)

            for lrport in getattr(lrouter, 'ports', []):
                lrports.append(lrport.name)

            for route in getattr(lrouter, 'static_routes', []):
                sroutes.append(route.ip_prefix + route.nexthop)

        for port_name, _ in self.create_ext_lrouter_ports:
            self.assertIn(port_name, lrports)

        for _, prefix, next_hop in self.create_ext_lrouter_routes:
            self.assertIn(prefix + next_hop, sroutes)

        for ext_pg in self.create_ext_port_groups:
            self.assertIn(ext_pg['name'], pgs)

    def test_ovn_nb_sync_repair(self):
        self._test_ovn_nb_sync_helper(n_lib_ovn_const.OVN_DB_SYNC_MODE_REPAIR)

    def test_ovn_nb_sync_repair_delete_ovn_nb_db(self):
        # In this test case, the ovsdb-server for OVN NB DB is restarted
        # with empty OVN NB DB.
        self._test_ovn_nb_sync_helper(n_lib_ovn_const.OVN_DB_SYNC_MODE_REPAIR,
                                      modify_resources=False,
                                      restart_ovsdb_processes=True)

    def test_ovn_nb_sync_log(self):
        self._test_ovn_nb_sync_helper(n_lib_ovn_const.OVN_DB_SYNC_MODE_LOG,
                                      should_match_after_sync=False)

    def test_ovn_nb_sync_off(self):
        self._test_ovn_nb_sync_helper(n_lib_ovn_const.OVN_DB_SYNC_MODE_OFF,
                                      should_match_after_sync=False)

    def test_sync_port_qos_policies(self):
        res = self._create_network(self.fmt, 'n1', True)
        net = self.deserialize(self.fmt, res)['network']
        self._create_subnet(self.fmt, net['id'], '10.0.0.0/24')

        res = self._create_qos_policy(self.fmt, 'qos_maxbw', is_admin=True)
        qos_maxbw = self.deserialize(self.fmt, res)['policy']
        self._create_qos_rule(self.fmt, qos_maxbw['id'],
                              qos_const.RULE_TYPE_BANDWIDTH_LIMIT,
                              max_kbps=1000, max_burst_kbps=800,
                              is_admin=True)
        self._create_qos_rule(self.fmt, qos_maxbw['id'],
                              qos_const.RULE_TYPE_BANDWIDTH_LIMIT,
                              direction=constants.INGRESS_DIRECTION,
                              max_kbps=700, max_burst_kbps=600,
                              is_admin=True)

        res = self._create_qos_policy(self.fmt, 'qos_maxbw', is_admin=True)
        qos_dscp = self.deserialize(self.fmt, res)['policy']
        self._create_qos_rule(self.fmt, qos_dscp['id'],
                              qos_const.RULE_TYPE_DSCP_MARKING, dscp_mark=14,
                              is_admin=True)

        res = self._create_port(
            self.fmt, net['id'], arg_list=('qos_policy_id', ),
            name='n1-port1', device_owner='compute:nova', is_admin=True,
            qos_policy_id=qos_maxbw['id'])
        port_1 = self.deserialize(self.fmt, res)['port']
        res = self._create_port(
            self.fmt, net['id'], arg_list=('qos_policy_id', ),
            name='n1-port2', device_owner='compute:nova', is_admin=True,
            qos_policy_id=qos_dscp['id'])
        port_2 = self.deserialize(self.fmt, res)['port']

        # Check QoS policies have been correctly created in OVN DB.
        self.expected_qos_records = [
            {'action': {}, 'bandwidth': {'burst': 800, 'rate': 1000},
             'direction': 'from-lport',
             'match': 'inport == "%s"' % port_1['id'],
             'external_ids': {ovn_const.OVN_PORT_EXT_ID_KEY: port_1['id']}},
            {'action': {}, 'bandwidth': {'burst': 600, 'rate': 700},
             'direction': 'to-lport',
             'match': 'outport == "%s"' % port_1['id'],
             'external_ids': {ovn_const.OVN_PORT_EXT_ID_KEY: port_1['id']}},
            {'action': {'dscp': 14}, 'bandwidth': {},
             'direction': 'from-lport',
             'match': 'inport == "%s"' % port_2['id'],
             'external_ids': {ovn_const.OVN_PORT_EXT_ID_KEY: port_2['id']}}]
        self._validate_qos_records()

        # Delete QoS policies from the OVN DB.
        with self.nb_api.transaction(check_error=True) as txn:
            for port in (port_1, port_2):
                for ovn_rule in [self.qos_driver._ovn_qos_rule(
                        direction, {}, port['id'], port['network_id'])
                        for direction in constants.VALID_DIRECTIONS]:
                    txn.add(self.nb_api.qos_del(**ovn_rule))
        self._validate_qos_records(should_match=False)

        # Manually sync port QoS registers.
        nb_synchronizer = ovn_db_sync.OvnNbSynchronizer(
            self.plugin, self.mech_driver,
            n_lib_ovn_const.OVN_DB_SYNC_MODE_LOG, is_maintenance=True)
        ctx = context.get_admin_context()
        nb_synchronizer.sync_port_qos_policies(ctx)
        self._validate_qos_records()

    def _create_floatingip(self, fip_network_id, port_id, qos_policy_id=None):
        body = {'project_id': self._project_id,
                'floating_network_id': fip_network_id,
                'port_id': port_id,
                }
        if qos_policy_id:
            body['qos_policy_id'] = qos_policy_id

        return self.l3_plugin.create_floatingip(self.context,
                                                {'floatingip': body})

    def test_sync_fip_qos_policies(self):
        res = self._create_network(self.fmt, 'n1_ext', True, as_admin=True,
                                   arg_list=('router:external', ),
                                   **{'router:external': True})
        net_ext = self.deserialize(self.fmt, res)['network']
        res = self._create_subnet(self.fmt, net_ext['id'], '10.0.0.0/24')
        subnet_ext = self.deserialize(self.fmt, res)['subnet']
        res = self._create_network(self.fmt, 'n1_int', True)
        net_int = self.deserialize(self.fmt, res)['network']
        self._create_subnet(self.fmt, net_int['id'], '10.10.0.0/24')

        res = self._create_qos_policy(self.fmt, 'qos_maxbw', is_admin=True)
        qos_maxbw = self.deserialize(self.fmt, res)['policy']
        self._create_qos_rule(self.fmt, qos_maxbw['id'],
                              qos_const.RULE_TYPE_BANDWIDTH_LIMIT,
                              max_kbps=1000, max_burst_kbps=800,
                              is_admin=True)
        self._create_qos_rule(self.fmt, qos_maxbw['id'],
                              qos_const.RULE_TYPE_BANDWIDTH_LIMIT,
                              direction=constants.INGRESS_DIRECTION,
                              max_kbps=700, max_burst_kbps=600,
                              is_admin=True)

        # Create a router with net_ext as GW network and net_int as internal
        # one, and a floating IP on the external network.
        data = {'name': 'r1', 'admin_state_up': True,
                'project_id': self._project_id,
                'external_gateway_info': {
                    'enable_snat': True,
                    'network_id': net_ext['id'],
                    'external_fixed_ips': [{'ip_address': '10.0.0.5',
                                            'subnet_id': subnet_ext['id']}]}
                }
        router = self.l3_plugin.create_router(self.context, {'router': data})
        net_int_prtr = self._make_port(self.fmt, net_int['id'],
                                       name='n1_int-p-rtr')['port']
        self.l3_plugin.add_router_interface(
            self.context, router['id'], {'port_id': net_int_prtr['id']})

        fip = self._create_floatingip(net_ext['id'], net_int_prtr['id'],
                                      qos_maxbw['id'])

        # Check QoS policies have been correctly created in OVN DB.
        fip_match = ('%s == "%s" && ip4.%s == %s && '
                     'is_chassis_resident("%s")')
        self.expected_qos_records = [
            {'action': {}, 'bandwidth': {'burst': 600, 'rate': 700},
             'direction': 'to-lport',
             'external_ids': {'neutron:fip_id': fip['id']},
             'match': fip_match % ('outport', router['gw_port_id'], 'dst',
                                   fip['floating_ip_address'],
                                   net_int_prtr['id'])},
            {'action': {}, 'bandwidth': {'burst': 800, 'rate': 1000},
             'direction': 'from-lport',
             'external_ids': {'neutron:fip_id': fip['id']},
             'match': fip_match % ('inport', router['gw_port_id'], 'src',
                                   fip['floating_ip_address'],
                                   net_int_prtr['id'])}]
        self._validate_qos_records()

        # Delete QoS policies from the OVN DB.
        with self.nb_api.transaction(check_error=True) as txn:
            lswitch_name = utils.ovn_name(net_ext['id'])
            txn.add(self.nb_api.qos_del_ext_ids(
                lswitch_name, {ovn_const.OVN_FIP_EXT_ID_KEY: fip['id']}))
        self._validate_qos_records(should_match=False)

        # Manually sync port QoS registers.
        nb_synchronizer = ovn_db_sync.OvnNbSynchronizer(
            self.plugin, self.mech_driver,
            n_lib_ovn_const.OVN_DB_SYNC_MODE_LOG, is_maintenance=True)
        ctx = context.get_admin_context()
        nb_synchronizer.sync_fip_qos_policies(ctx)
        self._validate_qos_records()

    def _create_security_group_rule(self, sg_id, direction, tcp_port,
                                    remote_ip_prefix=None):
        data = {'security_group_rule': {'security_group_id': sg_id,
                                        'direction': direction,
                                        'protocol': constants.PROTO_NAME_TCP,
                                        'ethertype': constants.IPv4,
                                        'port_range_min': tcp_port,
                                        'port_range_max': tcp_port}}
        if remote_ip_prefix:
            data['security_group_rule']['remote_ip_prefix'] = remote_ip_prefix
        req = self.new_create_request('security-group-rules', data, self.fmt)
        res = req.get_response(self.api)
        sgr = self.deserialize(self.fmt, res)
        self.assertIn('security_group_rule', sgr)
        return sgr['security_group_rule']['id']

    def _test_sync_acls_helper(self, test_log=False,
                               log_event=log_const.ALL_EVENT):
        data = {'security_group': {'name': 'sg1'}}
        sg_req = self.new_create_request('security-groups', data)
        res = sg_req.get_response(self.api)
        sg = self.deserialize(self.fmt, res)['security_group']

        sgr_ids = []

        # If we are going to test ACLs with log enabled, set up a log object
        if test_log:
            log_data = {'log': {'project_id': self.ctx.project_id,
            'resource_type': 'security_group',
            'description': 'test net log',
            'name': 'logme',
            'enabled': True,
            'event': log_event}}
            log_obj = self.log_plugin.create_log(self.ctx, log_data)

        for tcp_port in range(8050, 8055):
            sgr_ids.append(self._create_security_group_rule(
                sg['id'], 'ingress', tcp_port))
        for tcp_port in range(10000, 10005):
            sgr_ids.append(self._create_security_group_rule(
                sg['id'], 'egress', tcp_port))
        self._validate_acls()

        # Delete ACLs from the OVN DB.
        with self.nb_api.transaction(check_error=True) as txn:
            pg_name = utils.ovn_port_group_name(sg['id'])
            txn.add(self.nb_api.pg_acl_del(pg_name, direction='to-lport'))
        self._validate_acls(should_match=False)

        nb_synchronizer = ovn_db_sync.OvnNbSynchronizer(
            self.plugin, self.mech_driver,
            n_lib_ovn_const.OVN_DB_SYNC_MODE_REPAIR)
        ctx = context.get_admin_context()
        nb_synchronizer.sync_acls(ctx)
        self._validate_acls()
        # Delete Security Group Rules from Neutron DB.
        for i in range(5):
            with db_api.CONTEXT_WRITER.using(context):
                sgr = self.plugin._get_security_group_rule(
                    self.ctx, sgr_ids[i])
                sgr.delete()
        self._validate_acls(should_match=False)
        nb_synchronizer.sync_acls(ctx)
        self._validate_acls()

        # Remove log object to avoid overlapping
        if test_log:
            log_obj = self.log_plugin.delete_log(self.ctx, log_obj['id'])

    def test_sync_acls(self):
        self._test_sync_acls_helper()

    def test_sync_acls_with_logging(self):
        self._test_sync_acls_helper(test_log=True,
                                    log_event=log_const.ACCEPT_EVENT)
        self._test_sync_acls_helper(test_log=True,
                                    log_event=log_const.ALL_EVENT)
        self._test_sync_acls_helper(test_log=True,
                                    log_event=log_const.DROP_EVENT)

    def test_sync_acls_overlapping_cidr(self):
        data = {'security_group': {'name': 'sgdup'}}
        sg_req = self.new_create_request('security-groups', data)
        res = sg_req.get_response(self.api)
        sg = self.deserialize(self.fmt, res)['security_group']

        # Add SG rules that map to the same ACL due to normalizing the cidr
        for ip_suffix in range(10, 12):
            remote_ip_prefix = '192.168.0.' + str(ip_suffix) + '/24'
            self._create_security_group_rule(
                sg['id'], 'ingress', 9000, remote_ip_prefix=remote_ip_prefix)

        self._validate_acls(db_duplicate_port=9000)

    def test_sync_fip_dnat_rules(self):
        res = self._create_network(self.fmt, 'n1_ext', True, as_admin=True,
                                   arg_list=('router:external',),
                                   **{'router:external': True})
        net_ext = self.deserialize(self.fmt, res)['network']
        res = self._create_subnet(self.fmt, net_ext['id'], '10.0.0.0/24')
        subnet_ext = self.deserialize(self.fmt, res)['subnet']
        res = self._create_network(self.fmt, 'n1_int', True)
        net_int = self.deserialize(self.fmt, res)['network']
        self._create_subnet(self.fmt, net_int['id'], '10.10.0.0/24')

        # Create a router with net_ext as GW network and net_int as internal
        # one, and a floating IP on the external network.
        data = {'name': 'r1', 'admin_state_up': True,
                'project_id': self._project_id,
                'external_gateway_info': {
                    'enable_snat': True,
                    'network_id': net_ext['id'],
                    'external_fixed_ips': [{'ip_address': '10.0.0.5',
                                            'subnet_id': subnet_ext['id']}]}
                }
        router = self.l3_plugin.create_router(self.context, {'router': data})
        net_int_prtr = self._make_port(self.fmt, net_int['id'],
                                       name='n1_int-p-rtr')['port']
        self.l3_plugin.add_router_interface(
            self.context, router['id'], {'port_id': net_int_prtr['id']})

        ovn_config.cfg.CONF.set_override('stateless_nat_enabled', True,
                                         group='ovn')
        fip = self._create_floatingip(net_ext['id'], net_int_prtr['id'])
        nat = self.nb_api.get_floatingip(fip['id'])
        stateless = strutils.bool_from_string(nat['options']['stateless'])
        self.assertTrue(stateless)

        for value in (False, True):
            ovn_config.cfg.CONF.set_override('stateless_nat_enabled', value,
                                             group='ovn')
            nb_synchronizer = ovn_db_sync.OvnNbSynchronizer(
                self.plugin, self.mech_driver,
                n_lib_ovn_const.OVN_DB_SYNC_MODE_REPAIR)
            nb_synchronizer.sync_fip_dnat_rules()
            nat = self.nb_api.get_floatingip(fip['id'])
            stateless = strutils.bool_from_string(nat['options']['stateless'])
            self.assertEqual(value, stateless)


class TestOvnSbSync(base.TestOVNFunctionalBase):

    def setUp(self):
        self._mock_has_lock = mock.patch.object(
            maintenance.DBInconsistenciesPeriodics, 'has_lock',
            mock.PropertyMock(return_value=True))
        self.mock_has_lock = self._mock_has_lock.start()
        self._mock_set_lock = mock.patch.object(
            ovsdb_monitor.BaseOvnIdl, 'set_lock')
        self.mock_set_lock = self._mock_set_lock.start()
        super().setUp(maintenance_worker=True)
        self.sb_synchronizer = ovn_db_sync.OvnSbSynchronizer(
            self.plugin, self.mech_driver,
            n_lib_ovn_const.OVN_DB_SYNC_MODE_REPAIR)
        self.addCleanup(self.sb_synchronizer.stop)
        self.ctx = context.get_admin_context()
        self.host1 = uuidutils.generate_uuid()
        self.sb_api.idl.notify_handler.watch_events([
            ovsdb_monitor.ChassisAgentDownEvent(self.mech_driver),
            ovsdb_monitor.ChassisAgentWriteEvent(self.mech_driver),
        ])

    def _sync_resources(self):
        self.sb_synchronizer.sync_hostname_and_physical_networks(self.ctx)

    def create_segment(self, network_id, physical_network, segmentation_id):
        segment_data = {'network_id': network_id,
                        'physical_network': physical_network,
                        'segmentation_id': segmentation_id,
                        'network_type': 'vlan',
                        'name': constants.ATTR_NOT_SPECIFIED,
                        'description': constants.ATTR_NOT_SPECIFIED}
        return self.segments_plugin.create_segment(
            self.ctx, segment={'segment': segment_data})

    def test_ovn_sb_sync_add_new_host(self):
        with self.network() as network:
            network_id = network['network']['id']
        self.create_segment(network_id, self.physnet, 50)
        self.add_fake_chassis(self.host1, [self.physnet],
                              wait_for_agent=True)
        segment_hosts = segments_db.get_hosts_mapped_with_segments(self.ctx)
        self.assertFalse(segment_hosts)
        self._sync_resources()
        segment_hosts = segments_db.get_hosts_mapped_with_segments(self.ctx)
        self.assertEqual({self.host1}, segment_hosts)

    def test_ovn_sb_sync_update_existing_host(self):
        with self.network() as network:
            network_id = network['network']['id']
        segment = self.create_segment(network_id, self.physnet, 50)
        segments_db.update_segment_host_mapping(
            self.ctx, self.host1, {segment['id']})
        segment_hosts = segments_db.get_hosts_mapped_with_segments(self.ctx)
        self.assertEqual({self.host1}, segment_hosts)
        self.add_fake_chassis(self.host1, [self.physnet2],
                              wait_for_agent=True)
        self._sync_resources()
        segment_hosts = segments_db.get_hosts_mapped_with_segments(self.ctx)
        self.assertFalse(segment_hosts)

    def test_ovn_sb_sync_delete_stale_host(self):
        # A stale host implies the presence of an OVN agent related to a
        # chassis register that has been destroyed (deleted).
        with self.network() as network:
            network_id = network['network']['id']

        # A chassis mapped to phsynet is created. A segment on this physnet
        # is created too. The sync call will craete the corresponding segment
        # mapping.
        self.create_segment(network_id, self.physnet, 50)
        ch1 = self.add_fake_chassis(self.host1, [self.physnet],
                                    wait_for_agent=True)
        self._sync_resources()
        segment_hosts = segments_db.get_hosts_mapped_with_segments(self.ctx)
        self.assertEqual({self.host1}, segment_hosts)

        # The chassis is deleted but the OVN agent is still present in the
        # database. ChassisAgentDownEvent marks it down.
        self.del_fake_chassis(ch1)
        self._sync_resources()
        segment_hosts = segments_db.get_hosts_mapped_with_segments(self.ctx)
        self.assertFalse(segment_hosts)

    def test_ovn_sb_sync_host_with_ovn_agent_deleted(self):
        # If the OVN agent (ovn-controller) of a host (chassis) is deleted,
        # Neutron considers the host mapping as external; for example, a
        # baremetal node.
        with self.network() as network:
            network_id = network['network']['id']
        self.create_segment(network_id, self.physnet, 50)
        ch1 = self.add_fake_chassis(self.host1, [self.physnet],
                                    wait_for_agent=True)
        self._sync_resources()
        segment_hosts = segments_db.get_hosts_mapped_with_segments(self.ctx)
        self.assertEqual({self.host1}, segment_hosts)

        # Delete the chassis and the OVN agent DB record. The existing host
        # mapping is considered by Neutron as an external mapping, not
        # related to an OVN controller agent.
        self.del_fake_chassis(ch1)
        self.plugin.delete_agent(self.ctx, ch1)
        self._sync_resources()
        segment_hosts = segments_db.get_hosts_mapped_with_segments(self.ctx)
        self.assertEqual({self.host1}, segment_hosts)

    def test_ovn_sb_sync_host_with_other_agent_type_not_deleted(self):
        with self.network() as network:
            network_id = network['network']['id']
        segment = self.create_segment(network_id, self.physnet, 50)
        segments_db.update_segment_host_mapping(
            self.ctx, self.host1, {segment['id']})
        segment_hosts = segments_db.get_hosts_mapped_with_segments(self.ctx)
        self.assertEqual({self.host1}, segment_hosts)
        # There is no chassis in the sb DB, self.host1 does not have an agent
        # so it is not deleted.
        self._sync_resources()
        segment_hosts = segments_db.get_hosts_mapped_with_segments(self.ctx)
        self.assertEqual({self.host1}, segment_hosts)

    def test_ovn_sb_sync(self):
        host2 = uuidutils.generate_uuid()
        host3 = uuidutils.generate_uuid()
        host4 = uuidutils.generate_uuid()
        with self.network() as network:
            network_id = network['network']['id']
        seg1 = self.create_segment(network_id, self.physnet, 50)
        self.create_segment(network_id, self.physnet2, 51)
        segments_db.update_segment_host_mapping(
            self.ctx, self.host1, {seg1['id']})
        segments_db.update_segment_host_mapping(
            self.ctx, host2, {seg1['id']})
        segments_db.update_segment_host_mapping(
            self.ctx, host3, {seg1['id']})
        segment_hosts = segments_db.get_hosts_mapped_with_segments(self.ctx)
        self.assertEqual({self.host1, host2, host3}, segment_hosts)

        # The `Chassis_Private` register events are monitored by the SB IDL.
        # Each register is stored as an OVN controller agent in the Neutron
        # database.
        self.add_fake_chassis(host2, [self.physnet2],
                              wait_for_agent=True)
        self.add_fake_chassis(host3, [self.physnet3],
                              wait_for_agent=True)
        ch4 = self.add_fake_chassis(host4, [self.physnet],
                                    wait_for_agent=True)

        # host1 must be kept because this mapping doesn't belong to an OVN
        # controller host (could be a baremetal host mapping). Check
        # LP#2040172.
        # host3 should be cleared since there is no segment for mapping
        # (physnet3 doesn't have a related segment created).
        self._sync_resources()
        segment_hosts = segments_db.get_hosts_mapped_with_segments(self.ctx)
        self.assertEqual({self.host1, host2, host4}, segment_hosts)

        # Chassis4 has been removed; during the sync call the host mapping
        # should be removed too.
        self.del_fake_chassis(ch4)
        self._sync_resources()
        segment_hosts = segments_db.get_hosts_mapped_with_segments(self.ctx)
        self.assertEqual({self.host1, host2}, segment_hosts)

        # If chassis4 is added again; the mapping should be re-added too.
        self.add_fake_chassis(host4, [self.physnet],
                              wait_for_agent=True)
        self._sync_resources()
        segment_hosts = segments_db.get_hosts_mapped_with_segments(self.ctx)
        self.assertEqual({self.host1, host2, host4}, segment_hosts)

        # If a new segment is created for physnet3, now chassis3 should be
        # mapped because this chassis has physnet3 in the bridge mappings.
        self.create_segment(network_id, self.physnet3, 52)
        self._sync_resources()
        segment_hosts = segments_db.get_hosts_mapped_with_segments(self.ctx)
        self.assertEqual({self.host1, host2, host3, host4}, segment_hosts)


class TestOvnNbSyncEVPN(base.TestOVNFunctionalBase):

    _extension_drivers = ['port_security', 'revision_plugin']

    def setUp(self):
        mock.patch.object(
            maintenance.DBInconsistenciesPeriodics, 'has_lock',
            mock.PropertyMock(return_value=True)).start()
        mock.patch.object(
            ovsdb_monitor.BaseOvnIdl, 'set_lock').start()
        super().setUp(maintenance_worker=True)
        self.ctx = context.get_admin_context()
        self.rp = revision_plugin.RevisionPlugin()

    def get_additional_service_plugins(self):
        return {'segments': 'segments'}

    def _create_evpn_resources(self):
        """Create router with EVPN topology in both Neutron DB and OVN."""
        res = self._create_network(self.fmt, 'evpn-net', True)
        net = self.deserialize(self.fmt, res)
        self.evpn_net_id = net['network']['id']

        res = self._create_subnet(self.fmt, self.evpn_net_id, '10.0.0.0/24')
        subnet = self.deserialize(self.fmt, res)
        self.evpn_subnet_id = subnet['subnet']['id']

        self.evpn_router = self.l3_plugin.create_router(
            self.ctx,
            {'router': {'name': 'evpn-r1', 'admin_state_up': True,
                        'project_id': self._project_id}})
        self.evpn_router_id = self.evpn_router['id']

        rif = self.l3_plugin.add_router_interface(
            self.ctx, self.evpn_router_id,
            {'subnet_id': self.evpn_subnet_id})
        self.evpn_rif_port_id = rif['port_id']

        db_helper = evpn_db.EVPNDbHelper()
        self.evpn_vni = db_helper.allocate_vni_for_router(
            self.ctx, self.evpn_router_id, 0)
        self.evpn_vlan = db_helper.get_vlan_for_router(
            self.ctx, self.evpn_router_id)

        gw_chassis = self.sb_api.get_gateway_chassis_from_cms_options()
        with self.nb_api.transaction(check_error=True) as txn:
            txn.add(evpn_commands.CreateEVPNRouterCommand(
                self.nb_api, self.evpn_router_id,
                self.evpn_vni, self.evpn_vlan, gw_chassis))

        db_helper.advertise_port(
            self.ctx, self.evpn_rif_port_id, self.evpn_net_id,
            self.evpn_router_id)

        with self.nb_api.transaction(check_error=True) as txn:
            txn.add(evpn_commands.AdvertiseHostCommand(
                self.nb_api, self.evpn_rif_port_id))

        self.evpn_ls_name = evpn_helpers.evpn_ls_name(self.evpn_vni)
        self.evpn_hcg_name = evpn_helpers.evpn_hcg_name(
            self.evpn_router_id)
        self.evpn_lrp_name = evpn_helpers.evpn_lrp_name(
            self.evpn_router_id, self.evpn_vni)
        self.evpn_lsp_name = evpn_helpers.evpn_lsp_name(
            self.evpn_router_id, self.evpn_vni)
        self.evpn_advertised_lrp = utils.ovn_lrouter_port_name(
            self.evpn_rif_port_id)

    def _get_ovn_evpn_ls_names(self):
        return {row.name for row in self.nb_api.db_find_rows(
            'Logical_Switch',
            ('other_config', '!=', {
                ovn_const.LS_OTHER_CFG_DR_VNI: ''}),
        ).execute(check_error=True)}

    def _get_ovn_evpn_hcg_names(self):
        return {row.name for row in self.nb_api.db_find_rows(
            'HA_Chassis_Group',
            ('external_ids', '!=', {
                ovn_const.OVN_ROUTER_ID_EXT_ID_KEY: ''}),
        ).execute(check_error=True)
            if row.name.startswith(evpn_const.EVPN_HCG_NAME_PREFIX)}

    def _get_ovn_evpn_lrp_names(self):
        return {row.name for row in self.nb_api.db_find_rows(
            'Logical_Router_Port',
            ('external_ids', '!=', {
                evpn_const.EVPN_LRP_VNI_EXT_ID_KEY: ''}),
        ).execute(check_error=True)}

    def _get_ovn_evpn_lsp_names(self):
        return {row.name for row in self.nb_api.db_find_rows(
            'Logical_Switch_Port',
            ('type', '=', 'router'),
            ('options', '!=', {'router-port': ''}),
        ).execute(check_error=True)
            if row.options.get('router-port', '').startswith('evpn-lrp-')}

    def _get_ovn_advertised_lrp_names(self):
        return {row.name for row in self.nb_api.db_find_rows(
            'Logical_Router_Port',
            ('options', '!=', {
                bgp_const.LR_OPTIONS_DYNAMIC_ROUTING_REDISTRIBUTE: ''}),
        ).execute(check_error=True)}

    def _validate_evpn_objects_exist(self):
        self.assertIn(self.evpn_ls_name, self._get_ovn_evpn_ls_names())
        self.assertIn(self.evpn_hcg_name, self._get_ovn_evpn_hcg_names())
        self.assertIn(self.evpn_lrp_name, self._get_ovn_evpn_lrp_names())
        self.assertIn(self.evpn_lsp_name, self._get_ovn_evpn_lsp_names())
        self.assertIn(self.evpn_advertised_lrp,
                      self._get_ovn_advertised_lrp_names())

        lr_name = utils.ovn_name(self.evpn_router_id)
        lr = self.nb_api.lr_get(lr_name).execute(check_error=True)
        self.assertEqual('true', lr.options.get(
            bgp_const.LR_OPTIONS_DYNAMIC_ROUTING))

        lrp = self.nb_api.lrp_get(
            self.evpn_lrp_name).execute(check_error=True)
        self.assertEqual('true', lrp.options.get(
            bgp_const.LRP_OPTIONS_DYNAMIC_ROUTING_MAINTAIN_VRF))

    def _sync_evpn(self, mode):
        synchronizer = evpn_db_sync.EvpnOvnSynchronizer(
            self.plugin, self.mech_driver, mode)
        self.addCleanup(synchronizer.stop)
        synchronizer.do_sync()

    def _create_evpn_router_with_vni(self, name, subnet_cidr,
                                     az_hints=None):
        """Create a router with a subnet, interface, and VNI allocation."""
        router_args = {'name': name, 'admin_state_up': True,
                       'project_id': self._project_id}
        if az_hints:
            router_args['availability_zone_hints'] = az_hints
        r = self.l3_plugin.create_router(
            self.ctx, {'router': router_args})
        res = self._create_network(self.fmt, f'{name}-net', True)
        net = self.deserialize(self.fmt, res)
        res = self._create_subnet(self.fmt, net['network']['id'], subnet_cidr)
        subnet = self.deserialize(self.fmt, res)
        self.l3_plugin.add_router_interface(
            self.ctx, r['id'], {'subnet_id': subnet['subnet']['id']})
        db_helper = evpn_db.EVPNDbHelper()
        vni = db_helper.allocate_vni_for_router(self.ctx, r['id'], 0)
        return {'id': r['id'], 'vni': vni}

    def test_evpn_sync_no_discrepancy(self):
        self._create_evpn_resources()
        self._validate_evpn_objects_exist()
        self._sync_evpn(n_lib_ovn_const.OVN_DB_SYNC_MODE_REPAIR)
        self._validate_evpn_objects_exist()

    def test_evpn_sync_repair_missing_ls(self):
        self._create_evpn_resources()
        self._validate_evpn_objects_exist()

        with self.nb_api.transaction(check_error=True) as txn:
            txn.add(self.nb_api.ls_del(self.evpn_ls_name, if_exists=True))

        self.assertNotIn(self.evpn_ls_name, self._get_ovn_evpn_ls_names())
        self.assertNotIn(self.evpn_lsp_name, self._get_ovn_evpn_lsp_names())

        self._sync_evpn(n_lib_ovn_const.OVN_DB_SYNC_MODE_REPAIR)

        self.assertIn(self.evpn_ls_name, self._get_ovn_evpn_ls_names())
        self.assertIn(self.evpn_hcg_name, self._get_ovn_evpn_hcg_names())
        self.assertIn(self.evpn_lrp_name, self._get_ovn_evpn_lrp_names())
        self.assertIn(self.evpn_lsp_name, self._get_ovn_evpn_lsp_names())

    def test_evpn_sync_repair_missing_lsp(self):
        self._create_evpn_resources()
        self._validate_evpn_objects_exist()

        with self.nb_api.transaction(check_error=True) as txn:
            txn.add(self.nb_api.lsp_del(
                self.evpn_lsp_name, if_exists=True))

        self.assertIn(self.evpn_ls_name, self._get_ovn_evpn_ls_names())
        self.assertNotIn(self.evpn_lsp_name, self._get_ovn_evpn_lsp_names())

        self._sync_evpn(n_lib_ovn_const.OVN_DB_SYNC_MODE_REPAIR)

        self._validate_evpn_objects_exist()

    def test_evpn_sync_repair_missing_advertise_host(self):
        self._create_evpn_resources()
        self._validate_evpn_objects_exist()

        with self.nb_api.transaction(check_error=True) as txn:
            txn.add(self.nb_api.db_remove(
                'Logical_Router_Port', self.evpn_advertised_lrp,
                'options',
                bgp_const.LR_OPTIONS_DYNAMIC_ROUTING_REDISTRIBUTE,
                if_exists=True))

        self.assertNotIn(self.evpn_advertised_lrp,
                         self._get_ovn_advertised_lrp_names())

        self._sync_evpn(n_lib_ovn_const.OVN_DB_SYNC_MODE_REPAIR)

        self.assertIn(self.evpn_advertised_lrp,
                      self._get_ovn_advertised_lrp_names())

    def test_evpn_sync_repair_missing_hcg(self):
        self._create_evpn_resources()
        self._validate_evpn_objects_exist()

        self.nb_api.db_clear(
            'Logical_Router_Port', self.evpn_lrp_name,
            'ha_chassis_group',
        ).execute(check_error=True)
        self.nb_api.ha_chassis_group_del(
            self.evpn_hcg_name, if_exists=True,
        ).execute(check_error=True)

        self.assertNotIn(self.evpn_hcg_name,
                         self._get_ovn_evpn_hcg_names())

        self._sync_evpn(n_lib_ovn_const.OVN_DB_SYNC_MODE_REPAIR)

        self._validate_evpn_objects_exist()

    def test_evpn_sync_repair_wrong_lr_options(self):
        self._create_evpn_resources()
        self._validate_evpn_objects_exist()

        lr_name = utils.ovn_name(self.evpn_router_id)
        self.nb_api.db_remove(
            'Logical_Router', lr_name, 'options',
            bgp_const.LR_OPTIONS_DYNAMIC_ROUTING,
            if_exists=True,
        ).execute(check_error=True)

        lr = self.nb_api.lr_get(lr_name).execute(check_error=True)
        self.assertNotIn(bgp_const.LR_OPTIONS_DYNAMIC_ROUTING, lr.options)

        self.nb_api.lsp_del(
            self.evpn_lsp_name, if_exists=True,
        ).execute(check_error=True)

        self._sync_evpn(n_lib_ovn_const.OVN_DB_SYNC_MODE_REPAIR)

        self._validate_evpn_objects_exist()

    def test_evpn_sync_repair_wrong_lrp_options(self):
        self._create_evpn_resources()
        self._validate_evpn_objects_exist()

        self.nb_api.db_set(
            'Logical_Router_Port', self.evpn_lrp_name,
            ('options', {
                bgp_const.LRP_OPTIONS_DYNAMIC_ROUTING_MAINTAIN_VRF: 'false',
            }),
        ).execute(check_error=True)

        lrp = self.nb_api.lrp_get(
            self.evpn_lrp_name).execute(check_error=True)
        self.assertEqual('false', lrp.options.get(
            bgp_const.LRP_OPTIONS_DYNAMIC_ROUTING_MAINTAIN_VRF))

        self.nb_api.lsp_del(
            self.evpn_lsp_name, if_exists=True,
        ).execute(check_error=True)

        self._sync_evpn(n_lib_ovn_const.OVN_DB_SYNC_MODE_REPAIR)

        self._validate_evpn_objects_exist()

    def test_evpn_sync_repair_orphan_cleanup(self):
        self._create_evpn_resources()
        self._validate_evpn_objects_exist()

        orphan_ls = 'evpn-ls-999999'
        orphan_hcg = 'evpn-hcg-' + uuidutils.generate_uuid()
        orphan_lsp = 'evpn-lsp-orphan'
        orphan_lsp_ls = 'evpn-lsp-orphan-parent-ls'
        orphan_lrp = 'lrp-orphan-advertised'
        lr_name = utils.ovn_name(self.evpn_router_id)
        with self.nb_api.transaction(check_error=True) as txn:
            txn.add(self.nb_api.ls_add(
                orphan_ls, may_exist=True,
                other_config={ovn_const.LS_OTHER_CFG_DR_VNI: '999999'}))
            txn.add(self.nb_api.ha_chassis_group_add(
                orphan_hcg, may_exist=True,
                external_ids={
                    ovn_const.OVN_ROUTER_ID_EXT_ID_KEY: 'fake-id'}))
            txn.add(self.nb_api.ls_add(orphan_lsp_ls, may_exist=True))
            txn.add(self.nb_api.lsp_add(
                orphan_lsp_ls, orphan_lsp, type='router',
                options={'router-port': 'evpn-lrp-orphan'}))
            txn.add(self.nb_api.lrp_add(
                lr_name, orphan_lrp,
                mac='00:00:00:00:00:99',
                networks=['192.168.99.1/24'],
                options={
                    bgp_const.LR_OPTIONS_DYNAMIC_ROUTING_REDISTRIBUTE:
                        bgp_const.DYNAMIC_ROUTE_TYPE_CONNECTED_AS_HOST}))

        self.assertIn(orphan_ls, self._get_ovn_evpn_ls_names())
        self.assertIn(orphan_hcg, self._get_ovn_evpn_hcg_names())
        self.assertIn(orphan_lsp, self._get_ovn_evpn_lsp_names())
        self.assertIn(orphan_lrp, self._get_ovn_advertised_lrp_names())

        self._sync_evpn(n_lib_ovn_const.OVN_DB_SYNC_MODE_REPAIR)

        self.assertNotIn(orphan_ls, self._get_ovn_evpn_ls_names())
        self.assertNotIn(orphan_hcg, self._get_ovn_evpn_hcg_names())
        self.assertNotIn(orphan_lsp, self._get_ovn_evpn_lsp_names())
        self.assertNotIn(orphan_lrp, self._get_ovn_advertised_lrp_names())
        self._validate_evpn_objects_exist()

    def test_evpn_sync_repair_preserves_non_evpn_router_hcg(self):
        self._create_evpn_resources()
        self._validate_evpn_objects_exist()

        non_evpn_router_id = uuidutils.generate_uuid()
        non_evpn_hcg = utils.ovn_name(non_evpn_router_id)
        with self.nb_api.transaction(check_error=True) as txn:
            txn.add(self.nb_api.ha_chassis_group_add(
                non_evpn_hcg, may_exist=True,
                external_ids={
                    ovn_const.OVN_ROUTER_ID_EXT_ID_KEY: non_evpn_router_id}))

        self.assertIsNotNone(self.nb_api.lookup(
            'HA_Chassis_Group', non_evpn_hcg, default=None))
        self.assertNotIn(non_evpn_hcg, self._get_ovn_evpn_hcg_names())

        self._sync_evpn(n_lib_ovn_const.OVN_DB_SYNC_MODE_REPAIR)

        self.assertIsNotNone(self.nb_api.lookup(
            'HA_Chassis_Group', non_evpn_hcg, default=None))
        self._validate_evpn_objects_exist()

    def test_evpn_sync_log_does_not_repair(self):
        self._create_evpn_resources()
        self._validate_evpn_objects_exist()

        with self.nb_api.transaction(check_error=True) as txn:
            txn.add(self.nb_api.ls_del(self.evpn_ls_name, if_exists=True))

        self.assertNotIn(self.evpn_ls_name, self._get_ovn_evpn_ls_names())

        self._sync_evpn(n_lib_ovn_const.OVN_DB_SYNC_MODE_LOG)

        self.assertNotIn(self.evpn_ls_name, self._get_ovn_evpn_ls_names())

    def test_evpn_sync_repair_distributes_chassis(self):
        n_chassis = 3
        for i in range(1, n_chassis + 1):
            self.add_fake_chassis(f'host{i}', enable_chassis_as_gw=True)

        routers = [self._create_evpn_router_with_vni(
            f'evpn-dist-r{i}', f'10.{i}.0.0/24') for i in range(10)]

        self._sync_evpn(n_lib_ovn_const.OVN_DB_SYNC_MODE_REPAIR)

        primaries = set()
        for r in routers:
            hcg_name = evpn_helpers.evpn_hcg_name(r['id'])
            hcg = self.nb_api.lookup('HA_Chassis_Group', hcg_name)
            self.assertGreater(len(hcg.ha_chassis), 0)
            primary = max(hcg.ha_chassis, key=lambda hc: hc.priority)
            primaries.add(primary.chassis_name)

        self.assertEqual(n_chassis, len(primaries))

    def test_evpn_sync_repair_respects_az_hints(self):
        """Verify that sync repair filters chassis by router AZ hints."""
        ch1 = self.add_fake_chassis(
            'host1', azs=['az-1'], enable_chassis_as_gw=True)
        ch2 = self.add_fake_chassis(
            'host2', azs=['az-2'], enable_chassis_as_gw=True)
        ch3 = self.add_fake_chassis(
            'host3', azs=['az-1', 'az-2'], enable_chassis_as_gw=True)

        r1 = self._create_evpn_router_with_vni(
            'evpn-az-r1', '10.98.0.0/24', az_hints=['az-1'])
        r2 = self._create_evpn_router_with_vni(
            'evpn-az-r2', '10.99.0.0/24', az_hints=['az-2'])

        self._sync_evpn(n_lib_ovn_const.OVN_DB_SYNC_MODE_REPAIR)

        hcg1 = self.nb_api.lookup(
            'HA_Chassis_Group', evpn_helpers.evpn_hcg_name(r1['id']))
        chassis1 = {hc.chassis_name for hc in hcg1.ha_chassis}
        self.assertEqual({ch1, ch3}, chassis1)

        hcg2 = self.nb_api.lookup(
            'HA_Chassis_Group', evpn_helpers.evpn_hcg_name(r2['id']))
        chassis2 = {hc.chassis_name for hc in hcg2.ha_chassis}
        self.assertEqual({ch2, ch3}, chassis2)

    def test_evpn_sync_repair_limits_chassis_to_max_gw(self):
        n_chassis = ovn_const.MAX_GW_CHASSIS + 3
        for i in range(1, n_chassis + 1):
            self.add_fake_chassis(f'host{i}', enable_chassis_as_gw=True)

        r = self._create_evpn_router_with_vni(
            'evpn-max-gw', '10.50.0.0/24')

        self._sync_evpn(n_lib_ovn_const.OVN_DB_SYNC_MODE_REPAIR)

        hcg_name = evpn_helpers.evpn_hcg_name(r['id'])
        hcg = self.nb_api.lookup('HA_Chassis_Group', hcg_name)
        self.assertEqual(ovn_const.MAX_GW_CHASSIS, len(hcg.ha_chassis))

    def test_evpn_sync_repair_with_no_canditates(self):
        for i in range(1, 3):
            self.add_fake_chassis(f'host{i}')

        r1 = self._create_evpn_router_with_vni('evpn-az-r1', '10.98.0.0/24')

        self._sync_evpn(n_lib_ovn_const.OVN_DB_SYNC_MODE_REPAIR)

        hcg1 = self.nb_api.lookup(
            'HA_Chassis_Group', evpn_helpers.evpn_hcg_name(r1['id']))
        self.assertFalse(hcg1.ha_chassis)


class TestOvnNbSyncPVLAN(base.TestOVNFunctionalBase):
    """Functional tests for PVLAN sync in ovn-db-sync."""

    _extension_drivers = ['port_security', 'qos']

    def setUp(self):
        self._mock_has_lock = mock.patch.object(
            maintenance.DBInconsistenciesPeriodics, 'has_lock',
            mock.PropertyMock(return_value=True))
        self.mock_has_lock = self._mock_has_lock.start()
        self._mock_set_lock = mock.patch.object(
            ovsdb_monitor.BaseOvnIdl, 'set_lock')
        self.mock_set_lock = self._mock_set_lock.start()
        super().setUp(maintenance_worker=True)
        self.ctx = context.get_admin_context()

    def get_additional_service_plugins(self):
        p = super().get_additional_service_plugins()
        p.update({'pvlan': 'pvlan'})
        return p

    def _get_pg(self, pg_name):
        """Look up a Port_Group by name from OVN NB."""
        for row in self.nb_api.tables['Port_Group'].rows.values():
            if row.name == pg_name:
                return row
        return None

    def _get_pg_acl_dicts(self, pg):
        """Convert PG ACLs to comparable dicts."""
        return [{'priority': a.priority, 'action': a.action,
                 'direction': a.direction, 'match': a.match}
                for a in pg.acls]

    def _create_drop_pg(self):
        """Create the PVLAN drop PG via the IDL.

        Uses the IDL (like every other OVN operation in this test
        module) instead of ``ovsdb-client transact`` so that the IDL
        cache is updated synchronously.
        """
        drop_name = pvlan_ovn.DROP_PORT_GROUP_NAME
        with self.nb_api.transaction(check_error=True) as txn:
            txn.add(self.nb_api.pg_add(
                name=drop_name, acls=[], may_exist=True))
        with self.nb_api.transaction(check_error=True) as txn:
            for direction, match in [
                ('to-lport',
                 'outport == @%s && ip' % drop_name),
                ('from-lport',
                 'inport == @%s && ip' % drop_name),
            ]:
                txn.add(self.nb_api.pg_acl_add(
                    drop_name, direction,
                    pvlan_ovn.DROP_ALL_PRIORITY,
                    match, 'drop', may_exist=True))

    def _create_pvlan_network(self):
        """Create a PVLAN network via the API."""
        res = self._create_network(self.fmt, 'pvlan-net', True,
                                   arg_list=('pvlan',), pvlan=True)
        network = self.deserialize(self.fmt, res)['network']
        network_id = network['id']

        res = self._create_subnet(
            self.fmt, network_id, '10.0.0.0/24')
        self.deserialize(self.fmt, res)

        # The OVN client creates the per-network PGs (isolated,
        # promiscuous) during network creation when pvlan=True.
        # Only the global drop PG needs to be created separately.
        self._create_drop_pg()

        return network_id

    def _run_sync(self):
        nb_synchronizer = ovn_db_sync.OvnNbSynchronizer(
            self.plugin, self.mech_driver,
            n_lib_ovn_const.OVN_DB_SYNC_MODE_REPAIR)
        self.addCleanup(nb_synchronizer.stop)
        nb_synchronizer.sync_pvlan(self.ctx)

    def test_sync_pvlan_drop_pg_recreated(self):
        """Drop PG is recreated if missing."""
        self._create_drop_pg()
        drop_pg = self._get_pg(pvlan_ovn.DROP_PORT_GROUP_NAME)
        self.assertIsNotNone(drop_pg)

        # Delete the drop PG
        with self.nb_api.transaction(check_error=True) as txn:
            txn.add(self.nb_api.pg_del(
                pvlan_ovn.DROP_PORT_GROUP_NAME,
                if_exists=True))
        self.assertIsNone(
            self._get_pg(pvlan_ovn.DROP_PORT_GROUP_NAME))

        self._run_sync()

        drop_pg = self._get_pg(pvlan_ovn.DROP_PORT_GROUP_NAME)
        self.assertIsNotNone(drop_pg)
        acls = self._get_pg_acl_dicts(drop_pg)
        self.assertEqual(2, len(acls))

    def test_sync_pvlan_drop_pg_acls_repaired(self):
        """Missing ACLs on drop PG are re-added."""
        self._create_drop_pg()
        drop_name = pvlan_ovn.DROP_PORT_GROUP_NAME

        # Delete the to-lport ACL
        with self.nb_api.transaction(check_error=True) as txn:
            txn.add(self.nb_api.pg_acl_del(
                drop_name, direction='to-lport'))
        drop_pg = self._get_pg(drop_name)
        self.assertEqual(1, len(drop_pg.acls))

        self._run_sync()

        drop_pg = self._get_pg(drop_name)
        acls = self._get_pg_acl_dicts(drop_pg)
        self.assertEqual(2, len(acls))
        directions = {a['direction'] for a in acls}
        self.assertEqual({'to-lport', 'from-lport'}, directions)

    def test_sync_pvlan_drop_pg_extra_acl_removed(self):
        """Extra ACLs on drop PG are removed."""
        self._create_drop_pg()
        drop_name = pvlan_ovn.DROP_PORT_GROUP_NAME

        # Add a bogus ACL
        with self.nb_api.transaction(check_error=True) as txn:
            txn.add(self.nb_api.pg_acl_add(
                drop_name, 'to-lport', 999,
                'ip', 'allow'))
        drop_pg = self._get_pg(drop_name)
        self.assertEqual(3, len(drop_pg.acls))

        self._run_sync()

        drop_pg = self._get_pg(drop_name)
        self.assertEqual(2, len(drop_pg.acls))

    def test_sync_pvlan_network_pgs_recreated(self):
        """Isolated and promiscuous PGs are recreated."""
        network_id = self._create_pvlan_network()
        nid = network_id.replace('-', '_')
        iso_name = 'pvlan_isolated_%s' % nid
        prm_name = 'pvlan_promiscuous_%s' % nid

        self.assertIsNotNone(self._get_pg(iso_name))
        self.assertIsNotNone(self._get_pg(prm_name))

        # Delete isolated PG
        with self.nb_api.transaction(check_error=True) as txn:
            txn.add(self.nb_api.pg_del(
                iso_name, if_exists=True))
        self.assertIsNone(self._get_pg(iso_name))

        self._run_sync()

        iso_pg = self._get_pg(iso_name)
        self.assertIsNotNone(iso_pg)
        self.assertEqual(1, len(iso_pg.acls))

    def test_sync_pvlan_all_correct_no_changes(self):
        """When everything is correct, no PGs are modified."""
        network_id = self._create_pvlan_network()
        nid = network_id.replace('-', '_')
        iso_name = 'pvlan_isolated_%s' % nid
        prm_name = 'pvlan_promiscuous_%s' % nid

        iso_before = self._get_pg(iso_name)
        prm_before = self._get_pg(prm_name)

        self._run_sync()

        iso_after = self._get_pg(iso_name)
        prm_after = self._get_pg(prm_name)
        # UUIDs should be the same (not recreated)
        self.assertEqual(iso_before.uuid, iso_after.uuid)
        self.assertEqual(prm_before.uuid, prm_after.uuid)

    def _save_sg_port_groups(self):
        """Capture UUID and ACLs for every SG port group."""
        sg_rows = {}
        for row in self.nb_api.tables['Port_Group'].rows.values():
            if ovn_const.OVN_SG_EXT_ID_KEY not in row.external_ids:
                continue
            sg_rows[row.name] = {
                'uuid': row.uuid,
                'acls': sorted(
                    [{'priority': a.priority, 'action': a.action,
                      'direction': a.direction, 'match': a.match}
                     for a in row.acls],
                    key=lambda a: (a['direction'], a['priority'],
                                   a['match'])),
            }
        return sg_rows

    def test_sync_pvlan_prm_repair_restores_community_acls(self):
        """Promiscuous PG repair restores community ACLs."""
        network_id = self._create_pvlan_network()
        nid = network_id.replace('-', '_')
        prm_name = 'pvlan_promiscuous_%s' % nid

        self._create_port(
            self.fmt, network_id,
            arg_list=('pvlan_type', 'pvlan_community'),
            pvlan_type='community', pvlan_community='web')

        prm_pg = self._get_pg(prm_name)
        acls_before = self._get_pg_acl_dicts(prm_pg)
        self.assertEqual(4, len(acls_before))

        comm_pg_name = 'pvlan_community_web_%s' % nid
        with self.nb_api.transaction(check_error=True) as txn:
            txn.add(self.nb_api.pg_acl_del(
                prm_name, direction='from-lport',
                priority=pvlan_ovn.PROMISCUOUS_PRIORITY,
                match='inport == @%s' % comm_pg_name))
        self.assertEqual(3, len(self._get_pg(prm_name).acls))

        self._run_sync()

        acls_after = self._get_pg_acl_dicts(self._get_pg(prm_name))
        self.assertCountEqual(acls_before, acls_after)

    def test_sync_pvlan_does_not_change_secgroups(self):
        """Security group PGs and ACLs are untouched by sync_pvlan."""
        network_id = self._create_pvlan_network()

        # Create a port so the default SG port group has a member.
        self._create_port(self.fmt, network_id)

        before = self._save_sg_port_groups()
        # Verify it's not empty:
        self.assertTrue(before)
        self._run_sync()
        after = self._save_sg_port_groups()
        self.assertEqual(before.keys(), after.keys())
        for pg_name, pg in before.items():
            self.assertEqual(pg['uuid'], after[pg_name]['uuid'])
            self.assertEqual(pg['acls'], after[pg_name]['acls'])
