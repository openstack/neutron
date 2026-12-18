# Copyright 2020 Red Hat, Inc.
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

from unittest import mock

from oslo_config import cfg
from oslo_utils import strutils
from oslo_utils import uuidutils

from futurist import periodics
from neutron_lib.api.definitions import external_net as extnet_apidef
from neutron_lib.api.definitions import floating_ip_port_forwarding as pf_def
from neutron_lib.api.definitions import provider_net as provnet_apidef
from neutron_lib.callbacks import events
from neutron_lib.callbacks import registry
from neutron_lib import constants as n_const
from neutron_lib import context as n_context
from neutron_lib import exceptions as n_exc
from neutron_lib.exceptions import l3 as lib_l3_exc
from neutron_lib.plugins import utils as plugin_utils
from neutron_lib.services.trunk import constants as trunk_consts
from neutron_lib.utils import net as net_utils

from neutron.common.ovn import constants as ovn_const
from neutron.common.ovn import utils
from neutron.common import utils as common_utils
from neutron.conf.plugins.ml2.drivers.ovn import ovn_conf as ovn_config
from neutron.db import evpn_db
from neutron.db import ovn_revision_numbers_db as db_rev
from neutron.objects import ports as ports_obj
from neutron.plugins.ml2.drivers.ovn.mech_driver.ovsdb import maintenance
from neutron.services.bgp import constants as bgp_const
from neutron.services.evpn import constants as evpn_const
from neutron.services.portforwarding import constants as pf_consts
from neutron.services.trunk import plugin as trunk_plugin_mod
from neutron.tests.functional import base
from neutron.tests.functional.services.logapi.drivers.ovn \
    import test_driver as test_log_driver

from neutron.tests.unit.api import test_extensions
from neutron.tests.unit.extensions import test_extraroute


CFG_NEW_BURST = 50
CFG_NEW_RATE = 150


class _TestMaintenanceHelper(base.TestOVNFunctionalBase):
    """A helper class to keep the code more organized."""

    def setUp(self):
        super().setUp()
        self._ovn_client = self.mech_driver._ovn_client
        self._l3_ovn_client = self.l3_plugin._ovn_client
        ext_mgr = test_extraroute.ExtraRouteTestExtensionManager()
        self.ext_api = test_extensions.setup_extensions_middleware(ext_mgr)
        self.maint = maintenance.DBInconsistenciesPeriodics(self._ovn_client)
        # Release the unneeded lock and simulate holding it for tests
        self.maint._idl.set_lock(None)
        mock.patch.object(type(self.maint), 'has_lock',
                          new_callable=mock.PropertyMock,
                          return_value=True).start()
        self.context = n_context.get_admin_context()
        # Always verify inconsistencies for all objects.
        db_rev.INCONSISTENCIES_OLDER_THAN = -1

    def _find_network_row_by_name(self, name):
        for row in self.nb_api._tables['Logical_Switch'].rows.values():
            if (row.external_ids.get(
                    ovn_const.OVN_NETWORK_NAME_EXT_ID_KEY) == name):
                return row

    def _create_network(self, name, external=False, provider=None,
                        net_type=None):
        data = {'network': {'name': name,
                            extnet_apidef.EXTERNAL: external}}
        if net_type:
            data['network'][provnet_apidef.NETWORK_TYPE] = net_type
        if provider:
            net_type = net_type or 'flat'
            data['network'][provnet_apidef.NETWORK_TYPE] = net_type
            data['network'][provnet_apidef.PHYSICAL_NETWORK] = provider

        req = self.new_create_request('networks', data, self.fmt,
                                      as_admin=True)
        res = req.get_response(self.api)
        return self.deserialize(self.fmt, res)['network']

    def _update_network_name(self, net_id, new_name):
        data = {'network': {'name': new_name}}
        req = self.new_update_request('networks', data, net_id, self.fmt)
        res = req.get_response(self.api)
        return self.deserialize(self.fmt, res)['network']

    def _create_port(self, name, net_id, security_groups=None,
                     device_owner=None, vnic_type=None):
        data = {'port': {'name': name,
                         'network_id': net_id}}

        if security_groups is not None:
            data['port']['security_groups'] = security_groups

        if device_owner is not None:
            data['port']['device_owner'] = device_owner

        if vnic_type is not None:
            data['port']['binding:vnic_type'] = vnic_type

        req = self.new_create_request('ports', data, self.fmt,
                                      as_admin=device_owner is not None)
        res = req.get_response(self.api)
        return self.deserialize(self.fmt, res)['port']

    def _update_port_name(self, port_id, new_name):
        data = {'port': {'name': new_name}}
        req = self.new_update_request('ports', data, port_id, self.fmt)
        res = req.get_response(self.api)
        return self.deserialize(self.fmt, res)['port']

    def _find_port_row_by_name(self, name):
        for row in self.nb_api._tables['Logical_Switch_Port'].rows.values():
            if (row.external_ids.get(
                    ovn_const.OVN_PORT_NAME_EXT_ID_KEY) == name):
                return row

    def _find_lswitch_port_row_by_name(self, name):
        """Return Logical_Switch_Port row by its OVN name (e.g. provnet-*)."""
        cmd = self.nb_api.db_find_rows(
            'Logical_Switch_Port', ('name', '=', name))
        rows = cmd.execute(check_error=True)
        return rows[0] if rows else None

    def _set_global_dhcp_opts(self, ip_version, opts):
        opt_string = ','.join([f'{key}:{value}'
                               for key, value
                               in opts.items()])
        if ip_version == n_const.IP_VERSION_6:
            ovn_config.cfg.CONF.set_override('ovn_dhcp6_global_options',
                                             opt_string,
                                             group='ovn')
        if ip_version == n_const.IP_VERSION_4:
            ovn_config.cfg.CONF.set_override('ovn_dhcp4_global_options',
                                             opt_string,
                                             group='ovn')

    def _unset_global_dhcp_opts(self, ip_version):
        if ip_version == n_const.IP_VERSION_6:
            ovn_config.cfg.CONF.clear_override('ovn_dhcp6_global_options',
                                               group='ovn')
        if ip_version == n_const.IP_VERSION_4:
            ovn_config.cfg.CONF.clear_override('ovn_dhcp4_global_options',
                                               group='ovn')

    def _create_subnet(self, name, net_id, ip_version=n_const.IP_VERSION_4,
                       **kwargs):
        if ip_version == n_const.IP_VERSION_4:
            cidr = '10.0.0.0/24'
        else:
            cidr = '2001:db8::/64'
        data = {'subnet': {'name': name,
                           'network_id': net_id,
                           'ip_version': ip_version,
                           'cidr': cidr,
                           'enable_dhcp': True}}
        data['subnet'].update(kwargs)
        req = self.new_create_request('subnets', data, self.fmt)
        res = req.get_response(self.api)
        return self.deserialize(self.fmt, res)['subnet']

    def _update_subnet_enable_dhcp(self, subnet_id, value):
        data = {'subnet': {'enable_dhcp': value}}
        req = self.new_update_request('subnets', data, subnet_id, self.fmt)
        res = req.get_response(self.api)
        return self.deserialize(self.fmt, res)['subnet']

    def _find_subnet_row_by_id(self, subnet_id):
        for row in self.nb_api._tables['DHCP_Options'].rows.values():
            if (row.external_ids.get('subnet_id') == subnet_id and
               not row.external_ids.get('port_id')):
                return row

    def _create_router(self, name, external_gateway_info=None):
        data = {'router': {'name': name}}
        as_admin = False
        if external_gateway_info is not None:
            data['router']['external_gateway_info'] = external_gateway_info
            as_admin = bool(external_gateway_info.get('enable_snat'))
        req = self.new_create_request('routers', data, self.fmt,
                                      as_admin=as_admin)
        res = req.get_response(self.api)
        return self.deserialize(self.fmt, res)['router']

    def _update_router(self, router_id, router_dict):
        data = {'router': router_dict}
        req = self.new_update_request('routers', data, router_id, self.fmt)
        res = req.get_response(self.api)
        return self.deserialize(self.fmt, res)['router']

    def _find_router_row_by_name(self, name):
        for row in self.nb_api._tables['Logical_Router'].rows.values():
            if (row.external_ids.get(
                    ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY) == name):
                return row

    def _get_lrp_ext_ids_router_name(self, port_id):
        row = self._find_router_port_row_by_port_id(port_id)
        return row.external_ids.get(ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY)

    def _create_security_group(self):
        data = {'security_group': {'name': 'sgtest',
                                   'description': 'SpongeBob Rocks!'}}
        req = self.new_create_request('security-groups', data, self.fmt)
        res = req.get_response(self.api)
        return self.deserialize(self.fmt, res)['security_group']

    def _find_security_group_row_by_id(self, sg_id):
        return self.nb_api.lookup(
            'Port_Group', utils.ovn_port_group_name(sg_id), default=None)

    def _create_security_group_rule(self, sg_id,
                                    remote_address_group_id=None,
                                    ethertype=n_const.IPv4):
        data = {'security_group_rule': {'security_group_id': sg_id,
                                        'direction': 'ingress',
                                        'protocol': n_const.PROTO_NAME_TCP,
                                        'ethertype': ethertype,
                                        'port_range_min': 22,
                                        'port_range_max': 22}}
        if remote_address_group_id:
            data['security_group_rule']['remote_address_group_id'] = (
                remote_address_group_id)
        req = self.new_create_request('security-group-rules', data, self.fmt)
        res = req.get_response(self.api)
        return self.deserialize(self.fmt, res)['security_group_rule']

    def _create_address_group(self, name='ag_test',
                              addresses=None):
        if addresses is None:
            addresses = ['192.168.2.2/32', '2001:db8::/32']
        ag_args = {'project_id': self._project_id,
                   'name': name,
                   'description': 'test address group',
                   'addresses': addresses}
        return self._ovn_client._plugin.create_address_group(
            self.context, {'address_group': ag_args})

    def _find_address_set_for_ag(self, ag_id):
        _as = {}
        for ip_version in (n_const.IP_VERSION_4,
                           n_const.IP_VERSION_6):
            as_name = utils.ovn_ag_addrset_name(ag_id, 'ip' + str(ip_version))
            _as[ip_version] = self.nb_api.lookup(
                'Address_Set', as_name, default=None)
        return _as

    def _delete_address_set_for_ag(self, ag_id):
        """Delete OVN Address_Set rows for an address group."""
        for ip_version in n_const.IP_ALLOWED_VERSIONS:
            as_name = utils.ovn_ag_addrset_name(
                ag_id, 'ip' + str(ip_version))
            self.nb_api.address_set_del(
                as_name, if_exists=True).execute(check_error=True)

    def _find_security_group_rule_row_by_id(self, sgr_id):
        for row in self.nb_api._tables['ACL'].rows.values():
            if (row.external_ids.get(
                    ovn_const.OVN_SG_RULE_EXT_ID_KEY) == sgr_id):
                return row

    def _process_router_interface(self, action, router_id, subnet_id):
        req = self.new_action_request(
            'routers', {'subnet_id': subnet_id}, router_id,
            '%s_router_interface' % action)
        res = req.get_response(self.api)
        return self.deserialize(self.fmt, res)

    def _add_router_interface(self, router_id, subnet_id):
        return self._process_router_interface('add', router_id, subnet_id)

    def _remove_router_interface(self, router_id, subnet_id):
        return self._process_router_interface('remove', router_id, subnet_id)

    def _find_router_port_row_by_port_id(self, port_id):
        for row in self.nb_api._tables['Logical_Router_Port'].rows.values():
            if row.name == utils.ovn_lrouter_port_name(port_id):
                return row

    def _find_nat_rule(self, router_id, external_ip, logical_ip=None,
                       nat_type='dnat_and_snat'):
        rules = self.nb_api.get_lrouter_nat_rules(utils.ovn_name(router_id))
        return next((r for r in rules
                     if r['type'] == nat_type and
                     r['external_ip'] == external_ip and
                     (not logical_ip or r['logical_ip'] == logical_ip)),
                    None)

    def _find_pf_lb(self, router_id, fip_id=None):
        lbs = self.nb_api.get_router_floatingip_lbs(utils.ovn_name(router_id))
        return [lb for lb in lbs
                if (not fip_id or
                    fip_id == lb.external_ids[ovn_const.OVN_FIP_EXT_ID_KEY])]


class TestMaintenance(_TestMaintenanceHelper):

    def test_network(self):
        net_name = 'networktest'
        with mock.patch.object(self._ovn_client, 'create_network'):
            neutron_obj = self._create_network(net_name)

        # Assert the network doesn't exist in OVN
        self.assertIsNone(self._find_network_row_by_name(net_name))

        # Call the maintenance thread to fix the problem
        self.maint.check_for_inconsistencies()

        # Assert the network was now created
        ovn_obj = self._find_network_row_by_name(net_name)
        self.assertIsNotNone(ovn_obj)
        self.assertEqual(
            neutron_obj['revision_number'],
            int(ovn_obj.external_ids[ovn_const.OVN_REV_NUM_EXT_ID_KEY]))

        # > Update

        new_obj_name = 'networktest_updated'
        with mock.patch.object(self._ovn_client, 'update_network'):
            new_neutron_obj = self._update_network_name(neutron_obj['id'],
                                                        new_obj_name)

        # Assert the revision numbers are out-of-sync
        ovn_obj = self._find_network_row_by_name(net_name)
        self.assertNotEqual(
            new_neutron_obj['revision_number'],
            int(ovn_obj.external_ids[ovn_const.OVN_REV_NUM_EXT_ID_KEY]))

        # Call the maintenance thread to fix the problem
        self.maint.check_for_inconsistencies()

        # Assert the old name doesn't exist anymore in the OVNDB
        self.assertIsNone(self._find_network_row_by_name(net_name))

        # Assert the network is now in sync
        ovn_obj = self._find_network_row_by_name(new_obj_name)
        self.assertEqual(
            new_neutron_obj['revision_number'],
            int(ovn_obj.external_ids[ovn_const.OVN_REV_NUM_EXT_ID_KEY]))

        # > Delete

        with mock.patch.object(self._ovn_client, 'delete_network'):
            self._delete('networks', new_neutron_obj['id'])

        # Assert the network still exists in OVNDB
        self.assertIsNotNone(self._find_network_row_by_name(new_obj_name))

        # Call the maintenance thread to fix the problem
        self.maint.check_for_inconsistencies()

        # Assert the network is now deleted from OVNDB
        self.assertIsNone(self._find_network_row_by_name(new_obj_name))

        # Assert the revision number no longer exists
        self.assertIsNone(db_rev.get_revision_row(
            self.context,
            new_neutron_obj['id']))

    def test_port(self):
        obj_name = 'porttest'
        neutron_net = self._create_network('network1')

        with mock.patch.object(self._ovn_client, 'create_port'):
            neutron_obj = self._create_port(obj_name, neutron_net['id'])

        # Assert the port doesn't exist in OVN
        self.assertIsNone(self._find_port_row_by_name(obj_name))

        # Call the maintenance thread to fix the problem
        self.maint.check_for_inconsistencies()

        # Assert the port was now created
        ovn_obj = self._find_port_row_by_name(obj_name)
        self.assertIsNotNone(ovn_obj)
        self.assertEqual(
            neutron_obj['revision_number'],
            int(ovn_obj.external_ids[ovn_const.OVN_REV_NUM_EXT_ID_KEY]))

        # > Update

        new_obj_name = 'porttest_updated'
        with mock.patch.object(self._ovn_client, 'update_port'):
            new_neutron_obj = self._update_port_name(neutron_obj['id'],
                                                     new_obj_name)

        # Assert the revision numbers are out-of-sync
        ovn_obj = self._find_port_row_by_name(obj_name)
        self.assertNotEqual(
            new_neutron_obj['revision_number'],
            int(ovn_obj.external_ids[ovn_const.OVN_REV_NUM_EXT_ID_KEY]))

        # Call the maintenance thread to fix the problem
        self.maint.check_for_inconsistencies()

        # Assert the old name doesn't exist anymore in the OVNDB
        self.assertIsNone(self._find_port_row_by_name(obj_name))

        # Assert the port is now in sync. Note that for ports we are
        # fetching it again from the Neutron database prior to comparison
        # because of the monitor code that can update the ports again upon
        # changes to it.
        ovn_obj = self._find_port_row_by_name(new_obj_name)
        new_neutron_obj = self._ovn_client._plugin.get_port(
            self.context, neutron_obj['id'])
        self.assertEqual(
            new_neutron_obj['revision_number'],
            int(ovn_obj.external_ids[ovn_const.OVN_REV_NUM_EXT_ID_KEY]))

        # > Delete

        with mock.patch.object(self._ovn_client, 'delete_port'):
            self._delete('ports', new_neutron_obj['id'])

        # Assert the port still exists in OVNDB
        self.assertIsNotNone(self._find_port_row_by_name(new_obj_name))

        # Call the maintenance thread to fix the problem
        self.maint.check_for_inconsistencies()

        # Assert the port is now deleted from OVNDB
        self.assertIsNone(self._find_port_row_by_name(new_obj_name))

        # Assert the revision number no longer exists
        self.assertIsNone(db_rev.get_revision_row(
            self.context,
            neutron_obj['id'],
            resource_type=ovn_const.TYPE_PORTS))

    def test_subnet_global_dhcp4_opts(self):
        obj_name = 'globaltestsubnet'
        options = {'ntp_server': '1.2.3.4'}
        neutron_net = self._create_network('network1')

        # Create a subnet without global options
        neutron_sub = self._create_subnet(obj_name, neutron_net['id'])

        # Assert that the option is not set
        ovn_obj = self._find_subnet_row_by_id(neutron_sub['id'])
        self.assertIsNone(ovn_obj.options.get('ntp_server', None))

        # Set some global DHCP Options
        self._set_global_dhcp_opts(ip_version=n_const.IP_VERSION_4,
                                   opts=options)

        # Run the maintenance task to add the new options
        self.assertRaises(periodics.NeverAgain,
                          self.maint.check_global_dhcp_opts)

        # Assert that the option was added
        ovn_obj = self._find_subnet_row_by_id(neutron_sub['id'])
        self.assertEqual(
            '1.2.3.4',
            ovn_obj.options.get('ntp_server', None))

        # Change the global option
        new_options = {'ntp_server': '4.3.2.1'}
        self._set_global_dhcp_opts(ip_version=n_const.IP_VERSION_4,
                                   opts=new_options)

        # Run the maintenance task to update the options
        self.assertRaises(periodics.NeverAgain,
                          self.maint.check_global_dhcp_opts)

        # Assert that the option was changed
        ovn_obj = self._find_subnet_row_by_id(neutron_sub['id'])
        self.assertEqual(
            '4.3.2.1',
            ovn_obj.options.get('ntp_server', None))

        # Change the global option to null
        new_options = {'ntp_server': ''}
        self._set_global_dhcp_opts(ip_version=n_const.IP_VERSION_4,
                                   opts=new_options)

        # Run the maintenance task to update the options
        self.assertRaises(periodics.NeverAgain,
                          self.maint.check_global_dhcp_opts)

        # Assert that the option was removed
        ovn_obj = self._find_subnet_row_by_id(neutron_sub['id'])
        self.assertIsNone(ovn_obj.options.get('ntp_server', None))

    def test_subnet_global_dhcp6_opts(self):
        obj_name = 'globaltestsubnet'
        options = {'ntp_server': '1.2.3.4'}
        neutron_net = self._create_network('network1')

        # Create a subnet without global options
        neutron_sub = self._create_subnet(obj_name, neutron_net['id'],
                                          n_const.IP_VERSION_6)

        # Assert that the option is not set
        ovn_obj = self._find_subnet_row_by_id(neutron_sub['id'])
        self.assertIsNone(ovn_obj.options.get('ntp_server', None))

        # Set some global DHCP Options
        self._set_global_dhcp_opts(ip_version=n_const.IP_VERSION_6,
                                   opts=options)

        # Run the maintenance task to add the new options
        self.assertRaises(periodics.NeverAgain,
                          self.maint.check_global_dhcp_opts)

        # Assert that the option was added
        ovn_obj = self._find_subnet_row_by_id(neutron_sub['id'])
        self.assertEqual(
            '1.2.3.4',
            ovn_obj.options.get('ntp_server', None))

        # Change the global option
        new_options = {'ntp_server': '4.3.2.1'}
        self._set_global_dhcp_opts(ip_version=n_const.IP_VERSION_6,
                                   opts=new_options)

        # Run the maintenance task to update the options
        self.assertRaises(periodics.NeverAgain,
                          self.maint.check_global_dhcp_opts)

        # Assert that the option was changed
        ovn_obj = self._find_subnet_row_by_id(neutron_sub['id'])
        self.assertEqual(
            '4.3.2.1',
            ovn_obj.options.get('ntp_server', None))

        # Change the global option to null
        new_options = {'ntp_server': ''}
        self._set_global_dhcp_opts(ip_version=n_const.IP_VERSION_6,
                                   opts=new_options)

        # Run the maintenance task to update the options
        self.assertRaises(periodics.NeverAgain,
                          self.maint.check_global_dhcp_opts)

        # Assert that the option was removed
        ovn_obj = self._find_subnet_row_by_id(neutron_sub['id'])
        self.assertIsNone(ovn_obj.options.get('ntp_server', None))

    def test_check_dhcp_options_consistency(self):
        neutron_net = self._create_network('dhcp_consistency_net')
        neutron_sub = self._create_subnet('dhcp_consistency_subnet',
                                          neutron_net['id'])

        dhcp_row = self._find_subnet_row_by_id(neutron_sub['id'])
        self.assertIsNotNone(dhcp_row)
        self.assertEqual(
            neutron_net['id'],
            dhcp_row.external_ids.get(ovn_const.OVN_NETWORK_ID_EXT_ID_KEY))

        # Simulate legacy row: remove network_id from external_ids
        self.nb_api.db_remove(
            'DHCP_Options', dhcp_row.uuid, 'external_ids',
            ovn_const.OVN_NETWORK_ID_EXT_ID_KEY).execute(check_error=True)

        dhcp_row = self._find_subnet_row_by_id(neutron_sub['id'])
        self.assertNotIn(ovn_const.OVN_NETWORK_ID_EXT_ID_KEY,
                         dhcp_row.external_ids)

        self.assertRaises(periodics.NeverAgain,
                          self.maint.check_dhcp_options_consistency)

        dhcp_row = self._find_subnet_row_by_id(neutron_sub['id'])
        self.assertEqual(
            neutron_net['id'],
            dhcp_row.external_ids.get(ovn_const.OVN_NETWORK_ID_EXT_ID_KEY))

        # Test original external_ids are not modified
        self.assertEqual(neutron_sub['id'], dhcp_row.external_ids['subnet_id'])

    def test_subnet(self):
        obj_name = 'subnettest'
        neutron_net = self._create_network('network1')

        with mock.patch.object(self._ovn_client, 'create_subnet'):
            neutron_obj = self._create_subnet(obj_name, neutron_net['id'])

        # Assert the subnet doesn't exist in OVN
        self.assertIsNone(self._find_subnet_row_by_id(neutron_obj['id']))

        # Call the maintenance thread to fix the problem
        self.maint.check_for_inconsistencies()

        # Assert the subnet was now created
        ovn_obj = self._find_subnet_row_by_id(neutron_obj['id'])
        self.assertIsNotNone(ovn_obj)
        self.assertEqual(
            neutron_obj['revision_number'],
            int(ovn_obj.external_ids[ovn_const.OVN_REV_NUM_EXT_ID_KEY]))

        # > Update

        with mock.patch.object(self._ovn_client, 'update_subnet'):
            neutron_obj = self._update_subnet_enable_dhcp(
                neutron_obj['id'], False)

        # Assert the revision numbers are out-of-sync
        ovn_obj = self._find_subnet_row_by_id(neutron_obj['id'])
        self.assertNotEqual(
            neutron_obj['revision_number'],
            int(ovn_obj.external_ids[ovn_const.OVN_REV_NUM_EXT_ID_KEY]))

        # Call the maintenance thread to fix the problem
        self.maint.check_for_inconsistencies()

        # Assert the old name doesn't exist anymore in the OVNDB. When
        # the subnet's enable_dhcp's is set to False, OVN will remove the
        # DHCP_Options entry related to that subnet.
        self.assertIsNone(self._find_subnet_row_by_id(neutron_obj['id']))

        # Re-enable the DHCP for the subnet and check if the maintenance
        # thread will re-create it in OVN
        with mock.patch.object(self._ovn_client, 'update_subnet'):
            neutron_obj = self._update_subnet_enable_dhcp(
                neutron_obj['id'], True)

        # Assert the DHCP_Options still doesn't exist in OVNDB
        self.assertIsNone(self._find_subnet_row_by_id(neutron_obj['id']))

        # Call the maintenance thread to fix the problem
        self.maint.check_for_inconsistencies()

        # Assert the subnet is now in sync
        ovn_obj = self._find_subnet_row_by_id(neutron_obj['id'])
        self.assertEqual(
            neutron_obj['revision_number'],
            int(ovn_obj.external_ids[ovn_const.OVN_REV_NUM_EXT_ID_KEY]))

        # > Delete

        with mock.patch.object(self._ovn_client, 'delete_subnet'):
            self._delete('subnets', neutron_obj['id'])

        # Assert the subnet still exists in OVNDB
        self.assertIsNotNone(self._find_subnet_row_by_id(neutron_obj['id']))

        # Call the maintenance thread to fix the problem
        self.maint.check_for_inconsistencies()

        # Assert the subnet is now deleted from OVNDB
        self.assertIsNone(self._find_subnet_row_by_id(neutron_obj['id']))

        # Assert the revision number no longer exists
        self.assertIsNone(db_rev.get_revision_row(
            self.context,
            neutron_obj['id']))

    def test_router(self):
        obj_name = 'routertest'

        with mock.patch.object(self._l3_ovn_client, 'create_router'):
            neutron_obj = self._create_router(obj_name)

        # Assert the router doesn't exist in OVN
        self.assertIsNone(self._find_router_row_by_name(obj_name))

        # Call the maintenance thread to fix the problem
        self.maint.check_for_inconsistencies()

        # Assert the router was now created
        ovn_obj = self._find_router_row_by_name(obj_name)
        self.assertIsNotNone(ovn_obj)
        self.assertEqual(
            neutron_obj['revision_number'],
            int(ovn_obj.external_ids[ovn_const.OVN_REV_NUM_EXT_ID_KEY]))

        # > Update

        new_obj_name = 'routertest_updated'
        with mock.patch.object(self._l3_ovn_client, 'update_router'):
            new_neutron_obj = self._update_router(neutron_obj['id'],
                                                  {'name': new_obj_name})

        # Assert the revision numbers are out-of-sync
        ovn_obj = self._find_router_row_by_name(obj_name)
        self.assertNotEqual(
            new_neutron_obj['revision_number'],
            int(ovn_obj.external_ids[ovn_const.OVN_REV_NUM_EXT_ID_KEY]))

        # Call the maintenance thread to fix the problem
        self.maint.check_for_inconsistencies()

        # Assert the old name doesn't exist anymore in the OVNDB
        self.assertIsNone(self._find_router_row_by_name(obj_name))

        # Assert the router is now in sync
        ovn_obj = self._find_router_row_by_name(new_obj_name)
        self.assertEqual(
            new_neutron_obj['revision_number'],
            int(ovn_obj.external_ids[ovn_const.OVN_REV_NUM_EXT_ID_KEY]))

        # > Delete

        with mock.patch.object(self._l3_ovn_client, 'delete_router'):
            self._delete('routers', new_neutron_obj['id'])

        # Assert the router still exists in OVNDB
        self.assertIsNotNone(self._find_router_row_by_name(new_obj_name))

        # Call the maintenance thread to fix the problem
        self.maint.check_for_inconsistencies()

        # Assert the router is now deleted from OVNDB
        self.assertIsNone(self._find_router_row_by_name(new_obj_name))

        # Assert the revision number no longer exists
        self.assertIsNone(db_rev.get_revision_row(
            self.context,
            new_neutron_obj['id']))

    def test_security_group(self):
        with mock.patch.object(self._ovn_client, 'create_security_group'):
            neutron_obj = self._create_security_group()

        # Assert the sg doesn't exist in OVN
        self.assertIsNone(
            self._find_security_group_row_by_id(neutron_obj['id']))

        # Call the maintenance thread to fix the problem
        self.maint.check_for_inconsistencies()

        # Assert the sg was now created. We don't save the revision number
        # in the Security Group because OVN doesn't support updating it,
        # all we care about is whether it exists or not.
        self.assertIsNotNone(
            self._find_security_group_row_by_id(neutron_obj['id']))

        # > Delete

        with mock.patch.object(self._ovn_client, 'delete_security_group'):
            self._delete('security-groups', neutron_obj['id'])

        # Assert the sg still exists in OVNDB
        self.assertIsNotNone(
            self._find_security_group_row_by_id(neutron_obj['id']))

        # Call the maintenance thread to fix the problem
        self.maint.check_for_inconsistencies()

        # Assert the sg is now deleted from OVNDB
        self.assertIsNone(
            self._find_security_group_row_by_id(neutron_obj['id']))

        # Assert the revision number no longer exists
        self.assertIsNone(db_rev.get_revision_row(
            self.context,
            neutron_obj['id']))

    def test_security_group_rule(self):
        neutron_sg = self._create_security_group()
        neutron_net = self._create_network('network1')
        self._create_port('portsgtest', neutron_net['id'],
                          security_groups=[neutron_sg['id']])

        with mock.patch.object(self._ovn_client, 'create_security_group_rule'):
            neutron_obj = self._create_security_group_rule(neutron_sg['id'])

        # Assert the sg rule doesn't exist in OVN
        self.assertIsNone(
            self._find_security_group_rule_row_by_id(neutron_obj['id']))

        # Call the maintenance thread to fix the problem
        self.maint.check_for_inconsistencies()

        # Assert the sg rule was now created. We don't save the revision number
        # in the Security Group because OVN doesn't support updating it,
        # all we care about is whether it exists or not.
        self.assertIsNotNone(
            self._find_security_group_rule_row_by_id(neutron_obj['id']))

        # > Delete

        # FIXME(lucasagomes): Maintenance thread fixing deleted
        # security group rules is currently broken due to:
        # https://bugs.launchpad.net/networking-ovn/+bug/1756123

    def test_router_port(self):
        neutron_net = self._create_network('networktest', external=True)
        neutron_subnet = self._create_subnet('subnettest', neutron_net['id'])
        neutron_router = self._create_router('routertest')

        with mock.patch.object(self._l3_ovn_client, 'create_router_port'):
            with mock.patch('neutron.db.ovn_revision_numbers_db.'
                            'bump_revision'):
                neutron_obj = self._add_router_interface(neutron_router['id'],
                                                         neutron_subnet['id'])

        # Assert the router port doesn't exist in OVN
        self.assertIsNone(
            self._find_router_port_row_by_port_id(neutron_obj['port_id']))

        # Call the maintenance thread to fix the problem
        self.maint.check_for_inconsistencies()

        # Assert the router port was now created
        self.assertIsNotNone(
            self._find_router_port_row_by_port_id(neutron_obj['port_id']))

        # Assert router port has "neutron-" prefix and correct router uuid
        # for external_ids neutron:router_name value, when created and after
        # maintenance/updated (LP#2055045)

        self.assertEqual(
            '%s%s' % (ovn_const.OVN_NAME_PREFIX, neutron_router['id']),
            self._get_lrp_ext_ids_router_name(neutron_obj['port_id']))

        self.assertRaises(periodics.NeverAgain,
                          self.maint.update_lrouter_ports_ext_ids_name_prefix)

        self.assertEqual(
            '%s%s' % (ovn_const.OVN_NAME_PREFIX, neutron_router['id']),
            self._get_lrp_ext_ids_router_name(neutron_obj['port_id']))

        # > Delete

        with mock.patch.object(self._l3_ovn_client, 'delete_router_port'):
            self._remove_router_interface(neutron_router['id'],
                                          neutron_subnet['id'])

        # Assert the router port still exists in OVNDB
        self.assertIsNotNone(
            self._find_router_port_row_by_port_id(neutron_obj['port_id']))

        # Call the maintenance thread to fix the problem
        self.maint.check_for_inconsistencies()

        # Assert the router port is now deleted from OVNDB
        self.assertIsNone(
            self._find_router_port_row_by_port_id(neutron_obj['port_id']))

        # Assert the revision number no longer exists
        self.assertIsNone(db_rev.get_revision_row(
            self.context,
            neutron_obj['port_id']))

    def _check_router_port_left_by_failed_interface_removal(
            self, external_gateway_info=None, check_router=None):
        net = self._create_network('network_rri')
        subnet = self._create_subnet('subnet_rri', net['id'])
        router = self._create_router(
            'router_rri', external_gateway_info=external_gateway_info)
        port_id = self._add_router_interface(router['id'],
                                             subnet['id'])['port_id']
        lrp = self._find_router_port_row_by_port_id(port_id)
        self.assertIsNotNone(lrp)
        if check_router:
            check_router(router, subnet)

        with mock.patch.object(self._l3_ovn_client,
                               'delete_mac_binding_entries_by_mac',
                               side_effect=RuntimeError('SB unreachable')
                               ) as mock_del_mac:
            self._remove_router_interface(router['id'], subnet['id'])
        mock_del_mac.assert_called_once_with(lrp.mac)
        self.assertRaises(n_exc.PortNotFound,
                          self._ovn_client._plugin.get_port,
                          self.context, port_id)
        self.assertIsNotNone(self._find_router_port_row_by_port_id(port_id))
        self.assertIsNotNone(db_rev.get_revision_row(
            self.context, port_id, ovn_const.TYPE_ROUTER_PORTS))
        new_ports = self._ovn_client._plugin.get_ports(
            self.context,
            filters={'device_id': [router['id']],
                     'device_owner': [n_const.DEVICE_OWNER_ROUTER_INTF]})
        self.assertEqual(1, len(new_ports))
        new_port_id = new_ports[0]['id']
        self.assertNotEqual(port_id, new_port_id)
        if check_router:
            check_router(router, subnet)

        self.maint.check_for_inconsistencies()

        self.assertIsNone(self._find_router_port_row_by_port_id(port_id))
        self.assertIsNone(db_rev.get_revision_row(
            self.context, port_id, ovn_const.TYPE_ROUTER_PORTS))
        self.assertIsNotNone(
            self._find_router_port_row_by_port_id(new_port_id))
        if check_router:
            check_router(router, subnet)
        return router, subnet

    def test_router_port_left_by_failed_interface_removal(self):
        self._check_router_port_left_by_failed_interface_removal()

    def test_router_port_left_by_failed_interface_removal_snat(self):
        # One SNAT rule per attached subnet.
        cfg.CONF.set_override('ovn_router_indirect_snat', False, 'ovn')
        ext_net = self._create_network('ext_network_rri', external=True)
        ext_subnet = self._create_subnet(
            'ext_subnet_rri', ext_net['id'],
            **{'cidr': '100.0.0.0/24',
               'gateway_ip': '100.0.0.254',
               'allocation_pools': [
                   {'start': '100.0.0.2', 'end': '100.0.0.253'}],
               'enable_dhcp': False})
        external_gateway_info = {
            'enable_snat': True,
            'network_id': ext_net['id'],
            'external_fixed_ips': [
                {'ip_address': '100.0.0.2', 'subnet_id': ext_subnet['id']}]}

        def check_snat(router, subnet):
            self.assertIsNotNone(self._find_nat_rule(
                router['id'], '100.0.0.2', logical_ip=subnet['cidr'],
                nat_type='snat'))

        router, subnet = (
            self._check_router_port_left_by_failed_interface_removal(
                external_gateway_info=external_gateway_info,
                check_router=check_snat))
        # The abandoned removal left the subnet's SNAT rule and the new
        # interface added another one; the maintenance task removed one.
        snat_rules = [
            r for r in self.nb_api.get_lrouter_nat_rules(
                utils.ovn_name(router['id']))
            if r['type'] == 'snat' and r['logical_ip'] == subnet['cidr']]
        self.assertEqual(1, len(snat_rules))

    def test_check_for_igmp_snooping_enabled(self):
        cfg.CONF.set_override('igmp_snooping_enable', False, group='OVS')
        net = self._create_network('net')
        ls = self.nb_api.db_find(
            'Logical_Switch',
            ('name', '=', utils.ovn_name(net['id']))).execute(
                check_error=True)[0]

        self.assertEqual('false', ls['other_config'][ovn_const.MCAST_SNOOP])
        self.assertEqual(
            'false', ls['other_config'][ovn_const.MCAST_FLOOD_UNREGISTERED])

        # Change the value of the configuration
        cfg.CONF.set_override('igmp_snooping_enable', True, group='OVS')

        # Call the maintenance task and check that the value has been
        # updated in the Logical Switch
        self.assertRaises(periodics.NeverAgain,
                          self.maint.check_for_igmp_snoop_support)

        ls = self.nb_api.db_find(
            'Logical_Switch',
            ('name', '=', utils.ovn_name(net['id']))).execute(
                check_error=True)[0]

        self.assertEqual('true', ls['other_config'][ovn_const.MCAST_SNOOP])
        self.assertEqual(
            'false', ls['other_config'][ovn_const.MCAST_FLOOD_UNREGISTERED])

    def test_check_for_aging_settings(self):
        net_flat = self._create_network('net_flat', provider='datacentre')
        net_vlan = self._create_network('net_vlan',
                                        provider='physnet1', net_type='vlan')
        net_geneve = self._create_network('net_geneve')

        for net in (net_flat, net_vlan):
            ls = self.nb_api.get_lswitch(utils.ovn_name(net['id']))
            self.assertEqual(
                str(ovn_const.FDB_AGE_THRESHOLD_DEFAULT),
                ls.other_config.get(ovn_const.LS_OPTIONS_FDB_AGE_THRESHOLD))

        ls_geneve = self.nb_api.get_lswitch(
            utils.ovn_name(net_geneve['id']))
        self.assertIsNone(
            ls_geneve.other_config.get(
                ovn_const.LS_OPTIONS_FDB_AGE_THRESHOLD))

        self.assertEqual(
            '0', self.nb_api.nb_global.options.get("fdb_removal_limit", '0'))

        # Change the value of the configuration
        cfg.CONF.set_override('fdb_age_threshold', 5, group='ovn')
        cfg.CONF.set_override('fdb_removal_limit', 100, group='ovn_nb_global')

        # Call the maintenance task and check that the value has been
        # updated only in the provider Logical Switches
        self.assertRaises(periodics.NeverAgain,
                          self.maint.check_fdb_aging_settings)

        for net in (net_flat, net_vlan):
            ls = self.nb_api.get_lswitch(utils.ovn_name(net['id']))
            self.assertEqual(
                '5',
                ls.other_config.get(ovn_const.LS_OPTIONS_FDB_AGE_THRESHOLD))

        ls_geneve = self.nb_api.get_lswitch(
            utils.ovn_name(net_geneve['id']))
        self.assertIsNone(
            ls_geneve.other_config.get(
                ovn_const.LS_OPTIONS_FDB_AGE_THRESHOLD))

        self.assertEqual(
            '100', self.nb_api.nb_global.options.get("fdb_removal_limit"))

    def test_update_mac_aging_settings(self):
        ext_net = self._create_network('ext_networktest', external=True)
        ext_subnet = self._create_subnet(
            'ext_subnettest',
            ext_net['id'],
            **{'cidr': '100.0.0.0/24',
               'gateway_ip': '100.0.0.254',
               'allocation_pools': [
                   {'start': '100.0.0.2', 'end': '100.0.0.253'}],
               'enable_dhcp': False})
        self._create_network('network1test', external=False)
        external_gateway_info = {
            'enable_snat': True,
            'network_id': ext_net['id'],
            'external_fixed_ips': [
                {'ip_address': '100.0.0.2', 'subnet_id': ext_subnet['id']}]}
        router = self._create_router(
            'routertest', external_gateway_info=external_gateway_info)

        options = self.nb_api.nb_global.options
        lr = self.nb_api.get_lrouter(router["id"])

        self.assertEqual(
            str(ovn_const.MAC_BINDING_AGE_THRESHOLD),
            lr.options.get(ovn_const.LR_OPTIONS_MAC_AGE_LIMIT))

        self.assertEqual('0', options.get('mac_binding_removal_limit', '0'))

        cfg.CONF.set_override("mac_binding_age_threshold", 5, group="ovn")
        cfg.CONF.set_override("mac_binding_removal_limit", 100,
                              group="ovn_nb_global")

        # Call the maintenance task and check that the value has been
        # updated in the Logical Switch
        self.assertRaises(periodics.NeverAgain,
                          self.maint.update_mac_aging_settings)

        lr = self.nb_api.get_lrouter(router['id'])
        options = self.nb_api.nb_global.options

        self.assertEqual(
            '5', lr.options.get(ovn_const.LR_OPTIONS_MAC_AGE_LIMIT))
        self.assertEqual('100', options['mac_binding_removal_limit'])

    def test_floating_ip(self):
        ext_net = self._create_network('ext_networktest', external=True)
        ext_subnet = self._create_subnet(
            'ext_subnettest',
            ext_net['id'],
            **{'cidr': '100.0.0.0/24',
               'gateway_ip': '100.0.0.254',
               'allocation_pools': [
                   {'start': '100.0.0.2', 'end': '100.0.0.253'}],
               'enable_dhcp': False})
        net1 = self._create_network('network1test', external=False)
        subnet1 = self._create_subnet('subnet1test', net1['id'])
        external_gateway_info = {
            'enable_snat': True,
            'network_id': ext_net['id'],
            'external_fixed_ips': [
                {'ip_address': '100.0.0.2', 'subnet_id': ext_subnet['id']}]}
        router = self._create_router(
            'routertest', external_gateway_info=external_gateway_info)
        self._add_router_interface(router['id'], subnet1['id'])

        p1 = self._create_port('testp1', net1['id'])
        logical_ip = p1['fixed_ips'][0]['ip_address']
        fip_info = {'floatingip': {
            'project_id': self._project_id,
            'description': 'test_fip',
            'floating_network_id': ext_net['id'],
            'port_id': p1['id'],
            'fixed_ip_address': logical_ip}}

        # > Create
        with mock.patch.object(self._l3_ovn_client, 'create_floatingip'):
            fip = self.l3_plugin.create_floatingip(self.context, fip_info)

        floating_ip_address = fip['floating_ip_address']
        self.assertEqual(router['id'], fip['router_id'])
        self.assertEqual('testp1', fip['port_details']['name'])
        self.assertIsNotNone(self.nb_api.get_lswitch_port(fip['port_id']))

        # Assert the dnat_and_snat rule doesn't exist in OVN
        self.assertIsNone(
            self._find_nat_rule(router['id'], floating_ip_address, logical_ip))

        # Call the maintenance thread to fix the problem
        self.maint.check_for_inconsistencies()

        # Assert the rule for the fip is now present
        self.assertIsNotNone(
            self._find_nat_rule(router['id'], floating_ip_address, logical_ip))

        # > Update
        p2 = self._create_port('testp2', net1['id'])
        logical_ip = p2['fixed_ips'][0]['ip_address']
        fip_info = {'floatingip': {
            'port_id': p2['id'],
            'fixed_ip_address': logical_ip}}

        with mock.patch.object(self._l3_ovn_client, 'update_floatingip'):
            self.l3_plugin.update_floatingip(self.context, fip['id'], fip_info)

        # Assert the dnat_and_snat rule in OVN is still using p1's address
        stale_nat_rule = self._find_nat_rule(router['id'], floating_ip_address)
        self.assertEqual(p1['fixed_ips'][0]['ip_address'],
                         stale_nat_rule['logical_ip'])

        # Call the maintenance thread to fix the problem
        self.maint.check_for_inconsistencies()

        # Assert the rule for the fip is now updated
        self.assertIsNotNone(
            self._find_nat_rule(router['id'], floating_ip_address, logical_ip))

        # > Delete
        with mock.patch.object(self._l3_ovn_client, 'delete_floatingip'):
            self.l3_plugin.delete_floatingip(self.context, fip['id'])

        self.assertRaises(
            lib_l3_exc.FloatingIPNotFound,
            self.l3_plugin.get_floatingip, self.context, fip['id'])

        # Assert the dnat_and_snat rule in OVN is still present
        self.assertIsNotNone(
            self._find_nat_rule(router['id'], floating_ip_address, logical_ip))

        # Call the maintenance thread to fix the problem
        self.maint.check_for_inconsistencies()

        # Assert the rule for the fip is now gone
        self.assertIsNone(
            self._find_nat_rule(router['id'], floating_ip_address))

        # Assert the router snat rule is still there
        snat_rule = self._find_nat_rule(
            router['id'], '100.0.0.2', nat_type='snat')
        self.assertEqual('0.0.0.0/0', snat_rule['logical_ip'])

    def test_port_forwarding(self):
        def fip_attrs(args):
            return {pf_def.RESOURCE_NAME: {pf_def.RESOURCE_NAME: args}}

        def _verify_lb(test, protocol, vip_ext_port, vip_int_port):
            ovn_lbs = self._find_pf_lb(router_id, fip_id)
            test.assertEqual(1, len(ovn_lbs))
            test.assertEqual(f'pf-floatingip-{fip_id}-{protocol}',
                             ovn_lbs[0].name)
            test.assertEqual(
                {f'{fip_ip}:{vip_ext_port}':
                 f'{p1_ip}:{vip_int_port}'},
                ovn_lbs[0].vips)

        ext_net = self._create_network('ext_networktest', external=True)
        ext_subnet = self._create_subnet(
            'ext_subnettest',
            ext_net['id'],
            **{'cidr': '100.0.0.0/24',
               'gateway_ip': '100.0.0.254',
               'allocation_pools': [
                   {'start': '100.0.0.2', 'end': '100.0.0.253'}],
               'enable_dhcp': False})
        net1 = self._create_network('network1test', external=False)
        subnet1 = self._create_subnet('subnet1test', net1['id'])
        external_gateway_info = {
            'enable_snat': True,
            'network_id': ext_net['id'],
            'external_fixed_ips': [
                {'ip_address': '100.0.0.2', 'subnet_id': ext_subnet['id']}]}
        router = self._create_router(
            'routertest', external_gateway_info=external_gateway_info)
        router_id = router['id']
        self._add_router_interface(router['id'], subnet1['id'])

        fip_info = {'floatingip': {
            'project_id': self._project_id,
            'floating_network_id': ext_net['id'],
            'port_id': None,
            'fixed_ip_address': None}}
        fip = self.l3_plugin.create_floatingip(self.context, fip_info)
        fip_id = fip['id']
        fip_ip = fip['floating_ip_address']
        p1 = self._create_port('testp1', net1['id'])
        p1_ip = p1['fixed_ips'][0]['ip_address']

        callbacks = registry._get_callback_manager()._callbacks
        pf_cb = callbacks[pf_consts.PORT_FORWARDING]
        key = list(pf_cb[events.AFTER_UPDATE][0][1].keys())[0]
        pf_cb[events.AFTER_CREATE][0][1][key] = mock.MagicMock()

        # > Create
        fip_pf_args = {
            pf_def.EXTERNAL_PORT: 2222,
            pf_def.INTERNAL_PORT: 22,
            pf_def.INTERNAL_PORT_ID: p1['id'],
            pf_def.PROTOCOL: 'tcp',
            pf_def.INTERNAL_IP_ADDRESS: p1_ip}
        pf_obj = self.pf_plugin.create_floatingip_port_forwarding(
            self.context, fip_id, **fip_attrs(fip_pf_args))
        call = mock.call('port_forwarding', 'after_create', self.pf_plugin,
                         payload=mock.ANY)
        pf_cb[events.AFTER_CREATE][0][1][key].assert_has_calls([call])

        # Assert load balancer for port forwarding was not created
        self.assertFalse(self._find_pf_lb(router_id, fip_id))

        # Call the maintenance thread to fix the problem
        self.maint.check_for_inconsistencies()

        # Assert load balancer for port forwarding was created
        _verify_lb(self, 'tcp', 2222, 22)

        # > Update
        fip_pf_args = {pf_def.EXTERNAL_PORT: 5353,
                       pf_def.INTERNAL_PORT: 53,
                       pf_def.PROTOCOL: 'udp'}
        pf_cb[events.AFTER_UPDATE][0][1][key] = mock.MagicMock()
        self.pf_plugin.update_floatingip_port_forwarding(
            self.context, pf_obj['id'], fip_id, **fip_attrs(fip_pf_args))
        call = mock.call('port_forwarding', 'after_update', self.pf_plugin,
                         payload=mock.ANY)
        pf_cb[events.AFTER_UPDATE][0][1][key].assert_has_calls([call])

        # Assert load balancer for port forwarding is stale
        _verify_lb(self, 'tcp', 2222, 22)

        # Call the maintenance thread to fix the problem
        self.maint.check_for_inconsistencies()

        # Assert load balancer for port forwarding was updated
        _verify_lb(self, 'udp', 5353, 53)

        # > Delete
        pf_cb[events.AFTER_DELETE][0][1][key] = mock.MagicMock()
        self.pf_plugin.delete_floatingip_port_forwarding(
            self.context, pf_obj['id'], fip_id)
        call = mock.call('port_forwarding', 'after_delete', self.pf_plugin,
                         payload=mock.ANY)
        pf_cb[events.AFTER_DELETE][0][1][key].assert_has_calls([call])

        # Assert load balancer for port forwarding is stale
        _verify_lb(self, 'udp', 5353, 53)

        # Call the maintenance thread to fix the problem
        self.maint.check_for_inconsistencies()

        # Assert load balancer for port forwarding is gone
        self.assertFalse(self._find_pf_lb(router_id, fip_id))

    def _test_check_provider_distributed_ports(
            self, is_distributed_fip, net_type, expected_value=None):
        cfg.CONF.set_override(
            'enable_distributed_floating_ip', is_distributed_fip, group='ovn')
        net_args = {'net_type': net_type}
        if net_type == n_const.TYPE_FLAT:
            net_args['provider'] = 'datacentre'
        net = self._create_network(
            'net_distributed_ports_test', **net_args)
        subnet = self._create_subnet('subnet_distributed_ports_test',
                                     net['id'])
        router = self._create_router('router_distributed_ports_test')
        self._add_router_interface(router['id'], subnet['id'])

        # Lets make sure that reside-on-chassis-redirect is not set for the LRP
        lr = self.nb_api.lookup('Logical_Router',
                                utils.ovn_name(router['id']))
        lrp = lr.ports[0]
        self.nb_api.db_remove(
            'Logical_Router_Port',
            lrp.name,
            'options',
            ovn_const.LRP_OPTIONS_RESIDE_REDIR_CH
        ).execute()

        self.assertRaises(periodics.NeverAgain,
                          self.maint.check_provider_distributed_ports)

        lrp = self.nb_api.lookup('Logical_Router_Port', lrp.name)
        if net_type in [n_const.TYPE_VLAN, n_const.TYPE_FLAT]:
            self.assertEqual(
                expected_value,
                strutils.bool_from_string(
                    lrp.options[ovn_const.LRP_OPTIONS_RESIDE_REDIR_CH]))
        else:
            self.assertNotIn(
                ovn_const.LRP_OPTIONS_RESIDE_REDIR_CH,
                lrp.options)

    def test_check_provider_distributed_ports_dvr_vlan_net(self):
        self._test_check_provider_distributed_ports(True, 'vlan', False)

    def test_check_provider_distributed_ports_non_dvr_vlan_net(self):
        self._test_check_provider_distributed_ports(False, 'vlan', True)

    def test_check_provider_distributed_ports_dvr_flat_net(self):
        self._test_check_provider_distributed_ports(True, 'flat', False)

    def test_check_provider_distributed_ports_non_dvr_flat_net(self):
        self._test_check_provider_distributed_ports(False, 'flat', True)

    def test_check_provider_distributed_ports_dvr_geneve_net(self):
        self._test_check_provider_distributed_ports(True, 'geneve')

    def test_check_provider_distributed_ports_non_dvr_geneve_net(self):
        self._test_check_provider_distributed_ports(False, 'geneve')

    def test_configure_nb_global(self):
        def options_intersect(options1, options2):
            return bool(set(
                new_nb_global_options.keys()).intersection(nb_options.keys()))

        new_nb_global_options = {
            'foo': 'bar',
            'baz': 'qux',
        }

        cfg_nb_global_options = [
            ovn_config.cfg.StrOpt(key) for key in new_nb_global_options
        ]

        def get_opt(key):
            return new_nb_global_options[key]

        nb_options = self.nb_api.db_get('NB_Global', '.', 'options').execute(
            check_error=True, log_errors=True)
        self.assertFalse(options_intersect(new_nb_global_options, nb_options))

        with mock.patch.object(
                ovn_config, 'nb_global_opts', cfg_nb_global_options), \
                mock.patch.object(
                    ovn_config.cfg.CONF.ovn_nb_global, 'get',
                    side_effect=get_opt):
            self.assertRaises(periodics.NeverAgain,
                              self.maint.configure_nb_global)

        nb_options = self.nb_api.db_get('NB_Global', '.', 'options').execute(
            check_error=True, log_errors=True)
        self.assertTrue(options_intersect(new_nb_global_options, nb_options))

    def test_set_network_type_and_physnet(self):
        net1 = self._create_network(uuidutils.generate_uuid())
        net2 = self._create_network(uuidutils.generate_uuid(),
                                    provider='physnet1', net_type='vlan')
        ls1_name = utils.ovn_name(net1['id'])
        ls2_name = utils.ovn_name(net2['id'])
        for _ls_name in (ls1_name, ls2_name):
            self.nb_api.db_remove(
                'Logical_Switch', _ls_name, 'external_ids',
                ovn_const.OVN_NETTYPE_EXT_ID_KEY).execute(check_error=True)
            self.nb_api.db_remove(
                'Logical_Switch', _ls_name, 'external_ids',
                ovn_const.OVN_PHYSNET_EXT_ID_KEY).execute(check_error=True)
            ls = self.nb_api.lookup('Logical_Switch', _ls_name)
            self.assertIsNone(ls.external_ids.get(
                ovn_const.OVN_NETTYPE_EXT_ID_KEY))
            self.assertIsNone(ls.external_ids.get(
                ovn_const.OVN_PHYSNET_EXT_ID_KEY))

        self.assertRaises(periodics.NeverAgain,
                          self.maint.set_network_type_and_physnet)
        ls1 = self.nb_api.lookup('Logical_Switch', ls1_name)
        self.assertEqual(
            net1[provnet_apidef.NETWORK_TYPE],
            ls1.external_ids.get(ovn_const.OVN_NETTYPE_EXT_ID_KEY))
        self.assertNotIn(
            ovn_const.OVN_PHYSNET_EXT_ID_KEY,
            ls1.external_ids.get)

        ls2 = self.nb_api.lookup('Logical_Switch', ls2_name)
        self.assertEqual(
            net2[provnet_apidef.NETWORK_TYPE],
            ls2.external_ids.get(ovn_const.OVN_NETTYPE_EXT_ID_KEY))
        self.assertEqual(
            net2[provnet_apidef.PHYSICAL_NETWORK],
            ls2.external_ids.get(ovn_const.OVN_PHYSNET_EXT_ID_KEY))

    def test_check_network_broadcast_arps_to_all_routers(self):
        net = self._create_network('net', external=True)
        ls = self.nb_api.get_lswitch(utils.ovn_name(net['id']))

        self.assertEqual(
            'true',
            ls.other_config.get(ovn_const.LS_OPTIONS_BROADCAST_ARPS_ROUTERS))

        # Change the value of the configuration
        cfg.CONF.set_override(
            'broadcast_arps_to_all_routers', False, group='ovn')

        # Call the maintenance task and check that the value has been
        # updated in the Logical Switch
        self.assertRaises(
            periodics.NeverAgain,
            self.maint.check_network_broadcast_arps_to_all_routers)

        ls = self.nb_api.get_lswitch(utils.ovn_name(net['id']))
        broadcast_arps = ls.other_config.get(
            ovn_const.LS_OPTIONS_BROADCAST_ARPS_ROUTERS)
        self.assertFalse(strutils.bool_from_string(broadcast_arps))

    def _get_nb_global_external_ids(self):
        return self.nb_api.db_get(
            'NB_Global', '.', 'external_ids').execute(check_error=True)

    def test_set_fip_distributed_flag(self):
        ovn_config.cfg.CONF.set_override(
            'enable_distributed_floating_ip', True, 'ovn')
        nb_global_ext_id = self._get_nb_global_external_ids()
        self.assertNotIn(ovn_const.OVN_FIP_DISTRIBUTED_KEY, nb_global_ext_id)

        self.assertRaises(
            periodics.NeverAgain, self.maint.set_fip_distributed_flag)

        nb_global_ext_id = self._get_nb_global_external_ids()
        self.assertEqual(
            "True", nb_global_ext_id[ovn_const.OVN_FIP_DISTRIBUTED_KEY])

    def _test_set_fip_distributed_flag_change(
            self, original_value, config_value):
        ovn_config.cfg.CONF.set_override(
            'enable_distributed_floating_ip', config_value, 'ovn')
        self.nb_api.db_set(
            'NB_Global', '.', external_ids={
                ovn_const.OVN_FIP_DISTRIBUTED_KEY: str(original_value)}
        ).execute(check_error=True)
        nb_global_ext_id = self._get_nb_global_external_ids()
        self.assertEqual(
            str(original_value),
            nb_global_ext_id[ovn_const.OVN_FIP_DISTRIBUTED_KEY])

        self.assertRaises(
            periodics.NeverAgain, self.maint.set_fip_distributed_flag)

        nb_global_ext_id = self._get_nb_global_external_ids()
        self.assertEqual(
            str(config_value),
            nb_global_ext_id[ovn_const.OVN_FIP_DISTRIBUTED_KEY])

    def test_set_fip_distributed_flag_changed(self):
        self._test_set_fip_distributed_flag_change(
            original_value=False,
            config_value=True)

    def test_set_fip_distributed_flag_unchanged(self):
        self._test_set_fip_distributed_flag_change(
            original_value=True,
            config_value=True)

    def test_set_ovn_owned_dns_option(self):
        neutron_net = self._create_network('network1')
        ls_name = utils.ovn_name(neutron_net['id'])
        with mock.patch.object(
                self._ovn_client, 'is_dns_required_for_port',
                return_value=True):
            self._create_port('portdns', neutron_net['id'])

        ls, ls_dns_record = self.nb_api.get_ls_and_dns_record(ls_name)

        # Assert that option is not set
        self.assertNotEqual(
            ls_dns_record.options.get('ovn-owned'), 'true')

        # Override config
        cfg.CONF.set_override(
            'dns_records_ovn_owned', True, group='ovn')

        # Call the maintenance task and check that the option has been
        # updated in the DNS record
        self.assertRaises(
            periodics.NeverAgain,
            self.maint.set_ovn_owned_dns_option)

        # Assert that option is not set
        self.assertEqual(
            ls_dns_record.options.get('ovn-owned'), 'true')

    def test_update_lrouter_ports_ext_ids_name_prefix(self):
        router = self._create_router(uuidutils.generate_uuid())
        port_ids = []
        for idx in range(2):
            # Create 2 networks, 2 subnets and 2 router interfaces.
            net = self._create_network(uuidutils.generate_uuid())
            subnet = self._create_subnet(uuidutils.generate_uuid(), net['id'],
                                         cidr=f'10.{idx}.0.0/24')
            port_ids.append(self._add_router_interface(
                router['id'], subnet['id'])['port_id'])

        # Remove the 'OVN_ROUTER_NAME_EXT_ID_KEY' from the second LRP.
        self.nb_api.db_remove(
            'Logical_Router_Port', 'lrp-' + port_ids[1],
            'external_ids', ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY).execute(
                check_error=True)
        lrp = self.nb_api.db_find(
            'Logical_Router_Port',
            ('name', '=', 'lrp-' + port_ids[1])).execute(check_error=True)[0]
        self.assertNotIn(ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY,
                         lrp['external_ids'])

        # Set the router ID (not the OVN router name) in the first LRP.
        # This one will be updated by the maintenance method.
        router_name = {
            ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY: router['id']}
        self.nb_api.db_set(
            'Logical_Router_Port', 'lrp-' + port_ids[0],
            ('external_ids', router_name)).execute(check_error=True)

        self.assertRaises(
            periodics.NeverAgain,
            self.maint.update_lrouter_ports_ext_ids_name_prefix)

        lrps = self.nb_api.db_find(
            'Logical_Router_Port').execute(check_error=True)
        for lrp in (lrp for lrp in lrps if
                    lrp['name'] == 'lrp-' + port_ids[0]):
            # The router name key has been correctly updated; now it
            # contains the router name (starting with "neutron-").
            self.assertEqual(
                lrp['external_ids'][ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY],
                ovn_const.OVN_NAME_PREFIX + router['id'])
            return
        self.fail('Logical_Router_Port lrp-%s not found' % port_ids[0])

    def _get_nb_global_options(self):
        return self.nb_api.db_get(
            'NB_Global', '.', 'options').execute(check_error=True)

    def _test_update_ha_failover(self, strategy, expected_rx, expected_tx,
                                 expected_mult, manual_overrides=None):
        cfg.CONF.set_override('ha_failover_strategy', strategy, group='ovn')
        if manual_overrides:
            for key, value in manual_overrides.items():
                cfg.CONF.set_override(key, value, group='ovn')

        self.assertRaises(periodics.NeverAgain,
                          self.maint.update_ha_failover)

        options = self._get_nb_global_options()
        self.assertEqual(str(expected_rx), options['bfd-min-rx'])
        self.assertEqual(str(expected_tx), options['bfd-min-tx'])
        self.assertEqual(str(expected_mult), options['bfd-mult'])

    def test_update_ha_failover_normal(self):
        self._test_update_ha_failover(
            ovn_const.OVN_HA_FAILOVER_NORMAL,
            ovn_const.OVN_BFD_MIN_RX,
            ovn_const.OVN_BFD_MIN_TX,
            ovn_const.OVN_BFD_MULT)

    def test_update_ha_failover_aggressive(self):
        self._test_update_ha_failover(
            ovn_const.OVN_HA_FAILOVER_AGGRESSIVE,
            ovn_const.OVN_BFD_MIN_RX / 2,
            ovn_const.OVN_BFD_MIN_TX,
            ovn_const.OVN_BFD_MULT)

    def test_update_ha_failover_conservative(self):
        self._test_update_ha_failover(
            ovn_const.OVN_HA_FAILOVER_CONSERVATIVE,
            ovn_const.OVN_BFD_MIN_RX,
            ovn_const.OVN_BFD_MIN_TX,
            ovn_const.OVN_BFD_MULT * 2)

    def test_update_ha_failover_manual(self):
        self._test_update_ha_failover(
            ovn_const.OVN_HA_FAILOVER_MANUAL,
            5000, 400, 8,
            manual_overrides={'bfd_min_rx': 5000,
                              'bfd_min_tx': 400,
                              'bfd_mult': 8})

    def test_update_security_group_with_address_group(self):
        """Test missing Address_Sets are recreated and ACLs are updated.

        Simulates a pre-upgrade state where an Address Group existed in
        Neutron but the corresponding OVN Address_Sets were never created,
        so the ACL match string does not reference the Address_Set.
        """
        # 1. Create an AG, a SG, and two SG rules (IPv4 + IPv6) pointing
        #    to the AG.
        ag = self._create_address_group(
            name='ag_maint_test',
            addresses=['172.16.0.1/32', '2001:db8::1/128'])
        neutron_sg = self._create_security_group()
        sg_rule_v4 = self._create_security_group_rule(
            neutron_sg['id'], remote_address_group_id=ag['id'],
            ethertype=n_const.IPv4)
        sg_rule_v6 = self._create_security_group_rule(
            neutron_sg['id'], remote_address_group_id=ag['id'],
            ethertype=n_const.IPv6)

        # 2. Verify the ACLs reference the Address_Sets and that both
        #    Address_Sets (IPv4, IPv6) exist.
        ag_as_name_v4 = utils.ovn_ag_addrset_name(ag['id'], 'ip4')
        ag_as_name_v6 = utils.ovn_ag_addrset_name(ag['id'], 'ip6')

        acl_v4 = self._find_security_group_rule_row_by_id(sg_rule_v4['id'])
        self.assertIsNotNone(acl_v4)
        acl_v4_uuid_before = acl_v4.uuid
        self.assertIn(ag_as_name_v4, acl_v4.match)

        acl_v6 = self._find_security_group_rule_row_by_id(sg_rule_v6['id'])
        self.assertIsNotNone(acl_v6)
        acl_v6_uuid_before = acl_v6.uuid
        self.assertIn(ag_as_name_v6, acl_v6.match)

        address_sets = self._find_address_set_for_ag(ag['id'])
        self.assertIsNotNone(address_sets[n_const.IP_VERSION_4])
        self.assertIsNotNone(address_sets[n_const.IP_VERSION_6])

        # 3. Simulate the pre-upgrade state: delete the Address_Sets and
        #    strip the Address_Set reference from both ACL matches.
        self._delete_address_set_for_ag(ag['id'])
        address_sets = self._find_address_set_for_ag(ag['id'])
        self.assertIsNone(address_sets[n_const.IP_VERSION_4])
        self.assertIsNone(address_sets[n_const.IP_VERSION_6])

        match_v4_without_ag = acl_v4.match.replace(
            ' && ip4.src == $%s' % ag_as_name_v4, '')
        self.nb_api.db_set(
            'ACL', acl_v4.uuid,
            ('match', match_v4_without_ag)).execute(check_error=True)
        acl_v4 = self._find_security_group_rule_row_by_id(sg_rule_v4['id'])
        self.assertNotIn(ag_as_name_v4, acl_v4.match)

        match_v6_without_ag = acl_v6.match.replace(
            ' && ip6.src == $%s' % ag_as_name_v6, '')
        self.nb_api.db_set(
            'ACL', acl_v6.uuid,
            ('match', match_v6_without_ag)).execute(check_error=True)
        acl_v6 = self._find_security_group_rule_row_by_id(sg_rule_v6['id'])
        self.assertNotIn(ag_as_name_v6, acl_v6.match)

        # 4. Run the maintenance task.
        self.assertRaises(
            periodics.NeverAgain,
            self.maint.update_security_group_with_address_group)

        # 5. Verify the Address_Sets are recreated.
        address_sets = self._find_address_set_for_ag(ag['id'])
        self.assertEqual(['172.16.0.1/32'],
                         address_sets[n_const.IP_VERSION_4].addresses)
        self.assertEqual(['2001:db8::1/128'],
                         address_sets[n_const.IP_VERSION_6].addresses)

        # 6. Verify the previous ACLs are deleted and new ones were created
        #    (different UUIDs) with matches that include the Address_Set
        #    references.
        acl_uuids = set(self.nb_api._tables['ACL'].rows.keys())
        self.assertNotIn(acl_v4_uuid_before, acl_uuids)
        self.assertNotIn(acl_v6_uuid_before, acl_uuids)

        acl_v4_after = self._find_security_group_rule_row_by_id(
            sg_rule_v4['id'])
        self.assertIsNotNone(acl_v4_after)
        self.assertIn(ag_as_name_v4, acl_v4_after.match)

        acl_v6_after = self._find_security_group_rule_row_by_id(
            sg_rule_v6['id'])
        self.assertIsNotNone(acl_v6_after)
        self.assertIn(ag_as_name_v6, acl_v6_after.match)

    def test_update_virtual_port_parent_hostname(self):
        # ``set_port_status_down`` is removing the OVN_HOST_ID_EXT_ID_KEY key
        # from the LSP.external_ids. Let's avoid this.
        mock.patch.object(self.mech_driver, 'set_port_status_down').start()
        net = self._create_network(uuidutils.generate_uuid())
        self._create_subnet(uuidutils.generate_uuid(), net['id'])
        port = self._create_port(uuidutils.generate_uuid(), net['id'])

        # Manually add the LSP.external_ids:neutron:host_id and the "virtual"
        # type to the port.
        ext_ids = {ovn_const.OVN_HOST_ID_EXT_ID_KEY: 'random_host'}
        self.nb_api.db_set(
            'Logical_Switch_Port', port['id'],
            ('external_ids', ext_ids)).execute(check_error=True)
        self.nb_api.db_set(
            'Logical_Switch_Port', port['id'],
            ('type', ovn_const.LSP_TYPE_VIRTUAL)).execute(check_error=True)

        self.assertRaises(
            periodics.NeverAgain,
            self.maint.update_virtual_port_parent_hostname)

        # Check the LSP.external_ids.
        lsp = self.nb_api.lookup('Logical_Switch_Port', port['id'])
        self.assertEqual(
            'random_host',
            lsp.external_ids[ovn_const.OVN_PARENT_HOSTNAME_EXT_ID_KEY])
        self.assertIsNone(
            lsp.external_ids.get(ovn_const.OVN_HOST_ID_EXT_ID_KEY))

        # Check the VIF details and the port bindings host.
        pbindings = ports_obj.PortBinding.get_objects(
            self.context, port_id=port['id'])
        self.assertEqual(1, len(pbindings))
        self.assertEqual('random_host',
                         pbindings[0].vif_details['parent_hostname'])
        self.assertEqual('', pbindings[0].host)

    def test_migrate_lrp_gateway_chassis_to_ha_chassis_group(self):
        mac = next(net_utils.random_mac_generator(['ca', 'fe', 'ca', 'fe']))
        networks = ['192.0.2.0/24']
        lr_name = utils.ovn_name(uuidutils.generate_uuid())
        lrp_name = utils.ovn_lrouter_port_name(uuidutils.generate_uuid())
        gateway_chassis = ['gw_ch1', 'gw_ch2', 'gw_ch3']

        self.nb_api.lr_add(
            lr_name,
            external_ids={ovn_const.OVN_AZ_HINTS_EXT_ID_KEY:
                          'nova,dc1'}).execute(check_error=True)
        ext_ids = {ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY: lr_name}
        self.nb_api.add_lrouter_port(
            lrp_name, lr_name, mac=mac,
            networks=networks,
            external_ids=ext_ids).execute(check_error=True)

        # Manually create Gateway_Chassis rows and assign them to the LRP
        # in a single transaction, simulating the legacy state before the
        # migration to HA_Chassis_Group.
        with self.nb_api.transaction(check_error=True) as txn:
            prio = len(gateway_chassis)
            for chassis in gateway_chassis:
                gwc_name = f'{lrp_name}_{chassis}'
                gwc_cmd = txn.add(self.nb_api.db_create(
                    'Gateway_Chassis', name=gwc_name,
                    chassis_name=chassis, priority=prio))
                txn.add(self.nb_api.db_add(
                    'Logical_Router_Port', lrp_name,
                    'gateway_chassis', gwc_cmd))
                prio -= 1

        hcg = self.nb_api.lookup('HA_Chassis_Group', lr_name, default=None)
        self.assertIsNone(hcg)
        lr = self.nb_api.lookup('Logical_Router_Port', lrp_name)
        chassis_prio = {}
        for gc in lr.gateway_chassis:
            chassis_prio[gc.chassis_name] = gc.priority

        self.assertRaises(
            periodics.NeverAgain,
            self.maint.migrate_lrp_gateway_chassis_to_ha_chassis_group)

        hcg = self.nb_api.lookup('HA_Chassis_Group', lr_name, default=None)
        self.assertEqual(len(chassis_prio), len(hcg.ha_chassis))
        self.assertEqual(
            'nova,dc1',
            hcg.external_ids[ovn_const.OVN_AZ_HINTS_EXT_ID_KEY])
        self.assertEqual(
            utils.get_neutron_name(lr_name),
            hcg.external_ids[ovn_const.OVN_ROUTER_ID_EXT_ID_KEY])
        for ha_chassis in hcg.ha_chassis:
            try:
                # The priority and the chassis_name of the former
                # Gateway_Chassis registers must match the new HA_Chassis ones.
                self.assertEqual(ha_chassis.priority,
                                 chassis_prio.pop(ha_chassis.chassis_name))
            except KeyError:
                self.fail(f'HA_Chassis with chassis name '
                          f'{ha_chassis.chassis_name} not present in the '
                          f'chassis list')

    def test_migrate_lr_chassis_to_lrp_ha_chassis_group(self):
        mac = next(net_utils.random_mac_generator(['ca', 'fe', 'ca', 'fe']))
        networks = ['192.0.2.0/24']
        router_id = uuidutils.generate_uuid()
        lr_name = utils.ovn_name(router_id)
        lrp_name = utils.ovn_lrouter_port_name(uuidutils.generate_uuid())
        chassis_list = ['gw_ch1', 'gw_ch2', 'gw_ch3']

        self.nb_api.lr_add(lr_name).execute(check_error=True)
        ext_ids = {
            ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY: lr_name,
            ovn_const.OVN_ROUTER_IS_EXT_GW: 'true',
        }
        self.nb_api.add_lrouter_port(
            lrp_name, lr_name, mac=mac,
            networks=networks,
            external_ids=ext_ids).execute(check_error=True)

        # Create the per-router HA_Chassis_Group with HA_Chassis entries,
        # and set LR.options:chassis to simulate the old [1]+[2] state.
        chassis_prio = {ch: len(chassis_list) - idx
                        for idx, ch in enumerate(chassis_list)}
        with self.nb_api.transaction(check_error=True) as txn:
            txn.add(self.nb_api.ha_chassis_group_with_hc_add(
                lr_name, chassis_prio, may_exist=True,
                external_ids={
                    ovn_const.OVN_AZ_HINTS_EXT_ID_KEY: '',
                    ovn_const.OVN_ROUTER_ID_EXT_ID_KEY: router_id}))
            txn.add(self.nb_api.db_set(
                'Logical_Router', lr_name,
                ('options', {'chassis': chassis_list[0]})))

        # Verify old state: LR.options.chassis is set, LRP has no HCG.
        lr = self.nb_api.lookup('Logical_Router', lr_name)
        self.assertEqual(chassis_list[0], lr.options.get('chassis'))
        lrp = self.nb_api.lookup('Logical_Router_Port', lrp_name)
        self.assertEqual([], lrp.ha_chassis_group)

        self.assertRaises(
            periodics.NeverAgain,
            self.maint.migrate_lr_chassis_to_lrp_ha_chassis_group)

        # Verify new state: LR.options.chassis is gone, LRP has HCG and
        # centralize_routing.
        lr = self.nb_api.lookup('Logical_Router', lr_name)
        self.assertNotIn('chassis', lr.options)
        lrp = self.nb_api.lookup('Logical_Router_Port', lrp_name)
        self.assertTrue(lrp.ha_chassis_group)
        hcg = lrp.ha_chassis_group[0]
        self.assertEqual(lr_name, hcg.name)
        self.assertEqual(len(chassis_list), len(hcg.ha_chassis))
        self.assertTrue(strutils.bool_from_string(
            lrp.options.get(ovn_const.LRP_OPTIONS_CENTRALIZE_ROUTING)))

    def test_migrate_lr_chassis_to_lrp_hcg_no_gw_lrp(self):
        """Router with options:chassis but no GW LRP is skipped."""
        router_id = uuidutils.generate_uuid()
        lr_name = utils.ovn_name(router_id)
        mac = next(net_utils.random_mac_generator(['ca', 'fe', 'ca', 'fe']))
        lrp_name = utils.ovn_lrouter_port_name(uuidutils.generate_uuid())

        self.nb_api.lr_add(lr_name).execute(check_error=True)
        # LRP without is_ext_gw.
        self.nb_api.add_lrouter_port(
            lrp_name, lr_name, mac=mac,
            networks=['10.0.0.0/24']).execute(check_error=True)

        chassis_prio = {'gw_ch1': 3}
        with self.nb_api.transaction(check_error=True) as txn:
            txn.add(self.nb_api.ha_chassis_group_with_hc_add(
                lr_name, chassis_prio, may_exist=True,
                external_ids={
                    ovn_const.OVN_AZ_HINTS_EXT_ID_KEY: '',
                    ovn_const.OVN_ROUTER_ID_EXT_ID_KEY: router_id}))
            txn.add(self.nb_api.db_set(
                'Logical_Router', lr_name,
                ('options', {'chassis': 'gw_ch1'})))

        self.assertRaises(
            periodics.NeverAgain,
            self.maint.migrate_lr_chassis_to_lrp_ha_chassis_group)

        # options:chassis is NOT removed because no GW LRP was found.
        lr = self.nb_api.lookup('Logical_Router', lr_name)
        self.assertEqual('gw_ch1', lr.options.get('chassis'))

    def test_migrate_lr_chassis_to_lrp_hcg_no_hcg(self):
        """Router with options:chassis but no HCG is skipped."""
        lr_name = utils.ovn_name(uuidutils.generate_uuid())
        mac = next(net_utils.random_mac_generator(['ca', 'fe', 'ca', 'fe']))
        lrp_name = utils.ovn_lrouter_port_name(uuidutils.generate_uuid())

        self.nb_api.lr_add(lr_name).execute(check_error=True)
        ext_ids = {
            ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY: lr_name,
            ovn_const.OVN_ROUTER_IS_EXT_GW: 'true',
        }
        self.nb_api.add_lrouter_port(
            lrp_name, lr_name, mac=mac,
            networks=['192.0.2.0/24'],
            external_ids=ext_ids).execute(check_error=True)
        self.nb_api.db_set(
            'Logical_Router', lr_name,
            ('options', {'chassis': 'gw_ch1'})
        ).execute(check_error=True)

        self.assertRaises(
            periodics.NeverAgain,
            self.maint.migrate_lr_chassis_to_lrp_ha_chassis_group)

        # options:chassis is NOT removed because no HCG was found.
        lr = self.nb_api.lookup('Logical_Router', lr_name)
        self.assertEqual('gw_ch1', lr.options.get('chassis'))
        lrp = self.nb_api.lookup('Logical_Router_Port', lrp_name)
        self.assertEqual([], lrp.ha_chassis_group)

    def test_migrate_lr_chassis_skips_router_without_chassis(self):
        """Router without options:chassis is not touched."""
        lr_name = utils.ovn_name(uuidutils.generate_uuid())
        mac = next(net_utils.random_mac_generator(['ca', 'fe', 'ca', 'fe']))
        lrp_name = utils.ovn_lrouter_port_name(uuidutils.generate_uuid())

        self.nb_api.lr_add(lr_name).execute(check_error=True)
        ext_ids = {
            ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY: lr_name,
            ovn_const.OVN_ROUTER_IS_EXT_GW: 'true',
        }
        self.nb_api.add_lrouter_port(
            lrp_name, lr_name, mac=mac,
            networks=['192.0.2.0/24'],
            external_ids=ext_ids).execute(check_error=True)

        self.assertRaises(
            periodics.NeverAgain,
            self.maint.migrate_lr_chassis_to_lrp_ha_chassis_group)

        # LRP must not have HCG assigned.
        lrp = self.nb_api.lookup('Logical_Router_Port', lrp_name)
        self.assertEqual([], lrp.ha_chassis_group)

    def test_add_provnet_ext_id_to_localnet_ports(self):
        n1 = self._create_network(
            'n_provnet_maint_1', provider='physnet1', net_type='flat')
        n2 = self._create_network(
            'n_provnet_maint_2', provider='physnet2', net_type='vlan')

        seg1 = self.segments_plugin.get_segments(
            self.context, filters={'network_id': [n1['id']]})[0]
        seg2 = self.segments_plugin.get_segments(
            self.context, filters={'network_id': [n2['id']]})[0]

        localnet1_name = utils.ovn_provnet_port_name(seg1['id'])
        localnet2_name = utils.ovn_provnet_port_name(seg2['id'])

        localnet1 = self._find_lswitch_port_row_by_name(localnet1_name)
        localnet2 = self._find_lswitch_port_row_by_name(localnet2_name)
        self.assertIsNotNone(localnet1)
        self.assertIsNotNone(localnet2)
        self.assertEqual(
            'physnet2',
            localnet2.external_ids.get(ovn_const.OVN_PHYSNET_EXT_ID_KEY))

        # Simulate pre-upgrade OVN: Neutron-owned port missing the marker.
        self.nb_api.db_remove(
            'Logical_Switch_Port', localnet1.uuid, 'external_ids',
            ovn_const.OVN_PHYSNET_EXT_ID_KEY).execute(check_error=True)

        localnet1 = self._find_lswitch_port_row_by_name(localnet1_name)
        self.assertNotIn(ovn_const.OVN_PHYSNET_EXT_ID_KEY,
                         localnet1.external_ids)

        # Third-party localnet: name does not match any Neutron segment.
        coexist_name = (
            'provnet-my-coexisting-service-' + uuidutils.generate_uuid())
        ls_name = utils.ovn_name(n1['id'])
        with self.nb_api.transaction(check_error=True) as txn:
            txn.add(self.nb_api.create_lswitch_port(
                coexist_name, ls_name, True,
                addresses=[ovn_const.UNKNOWN_ADDR],
                type=ovn_const.LSP_TYPE_LOCALNET,
                options={'network_name': 'physnet1'}))

        localnet_coexist = self._find_lswitch_port_row_by_name(coexist_name)
        self.assertIsNotNone(localnet_coexist)
        self.assertNotIn(ovn_const.OVN_PHYSNET_EXT_ID_KEY,
                         localnet_coexist.external_ids)

        self.assertRaises(
            periodics.NeverAgain,
            self.maint.add_provnet_ext_id_to_localnet_ports)

        localnet1 = self._find_lswitch_port_row_by_name(localnet1_name)
        self.assertEqual(
            'physnet1',
            localnet1.external_ids.get(ovn_const.OVN_PHYSNET_EXT_ID_KEY))
        localnet2 = self._find_lswitch_port_row_by_name(localnet2_name)
        self.assertEqual(
            'physnet2',
            localnet2.external_ids.get(ovn_const.OVN_PHYSNET_EXT_ID_KEY))
        localnet_coexist = self._find_lswitch_port_row_by_name(coexist_name)
        self.assertNotIn(ovn_const.OVN_PHYSNET_EXT_ID_KEY,
                         localnet_coexist.external_ids)

    def test_set_tag_request_on_localnet_ports(self):
        n1 = self._create_network(
            'n_tag_req_maint_1', provider='physnet1', net_type='vlan')
        n2 = self._create_network(
            'n_tag_req_maint_2', provider='physnet2', net_type='vlan')

        seg1 = self.segments_plugin.get_segments(
            self.context, filters={'network_id': [n1['id']]})[0]
        seg2 = self.segments_plugin.get_segments(
            self.context, filters={'network_id': [n2['id']]})[0]
        tag1 = seg1['segmentation_id']
        tag2 = seg2['segmentation_id']

        localnet1_name = utils.ovn_provnet_port_name(seg1['id'])
        localnet2_name = utils.ovn_provnet_port_name(seg2['id'])
        localnet1 = self._find_lswitch_port_row_by_name(localnet1_name)
        localnet2 = self._find_lswitch_port_row_by_name(localnet2_name)

        # Simulate pre-``tag_request`` Neutron: ``tag`` set and
        # ``tag_request`` empty, as left by the old ``create_provnet_port``.
        for localnet, tag in ((localnet1, tag1), (localnet2, tag2)):
            self.nb_api.db_set(
                'Logical_Switch_Port', localnet.uuid,
                ('tag', [tag])
            ).execute(check_error=True)
            self.nb_api.db_clear(
                'Logical_Switch_Port', localnet.uuid, 'tag_request'
            ).execute(check_error=True)

        localnet1 = self._find_lswitch_port_row_by_name(localnet1_name)
        self.assertEqual([], localnet1.tag_request)
        localnet2 = self._find_lswitch_port_row_by_name(localnet2_name)
        self.assertEqual([], localnet2.tag_request)

        # A localnet port that does not belong to any Neutron segment must
        # not be touched.
        coexist_name = (
            'provnet-my-coexisting-service-' + uuidutils.generate_uuid())
        ls_name = utils.ovn_name(n1['id'])
        with self.nb_api.transaction(check_error=True) as txn:
            txn.add(self.nb_api.create_lswitch_port(
                coexist_name, ls_name, True,
                addresses=[ovn_const.UNKNOWN_ADDR],
                type=ovn_const.LSP_TYPE_LOCALNET,
                options={'network_name': 'physnet1'}))

        self.assertRaises(
            periodics.NeverAgain,
            self.maint.set_tag_request_on_localnet_ports)

        localnet1 = self._find_lswitch_port_row_by_name(localnet1_name)
        self.assertEqual([tag1], localnet1.tag_request)
        localnet2 = self._find_lswitch_port_row_by_name(localnet2_name)
        self.assertEqual([tag2], localnet2.tag_request)
        localnet_coexist = self._find_lswitch_port_row_by_name(coexist_name)
        self.assertEqual([], localnet_coexist.tag_request)

        # ovn-northd copies ``tag_request`` into ``tag``; wait for the
        # derived tag to be back before ending the test.
        common_utils.wait_until_true(
            lambda: self._find_lswitch_port_row_by_name(
                localnet1_name).tag == [tag1], timeout=5)
        common_utils.wait_until_true(
            lambda: self._find_lswitch_port_row_by_name(
                localnet2_name).tag == [tag2], timeout=5)

    def _make_legacy_child_port(self, lsp_name, tag):
        self.nb_api.db_set(
            'Logical_Switch_Port', lsp_name, ('tag', [tag])
        ).execute(check_error=True)
        self.nb_api.db_clear(
            'Logical_Switch_Port', lsp_name, 'tag_request'
        ).execute(check_error=True)

    def test_set_tag_request_on_child_ports(self):
        trunk_plugin = trunk_plugin_mod.TrunkPlugin()
        trunk_plugin.add_segmentation_type(
            trunk_consts.SEGMENTATION_TYPE_VLAN,
            plugin_utils.is_valid_vlan_tag)
        net = self._create_network('n_tag_req_child')
        self._create_subnet('s_tag_req_child', net['id'])
        parent = self._create_port('p_tag_req_child_parent', net['id'])

        subport = self._create_port('p_tag_req_child_sub', net['id'])
        trunk_plugin.create_trunk(self.context, {'trunk': {
            'port_id': parent['id'], 'project_id': parent['project_id'],
            'admin_state_up': True, 'name': 'trunk',
            'sub_ports': [{'segmentation_type': 'vlan',
                           'segmentation_id': 1000,
                           'port_id': subport['id']}]}})
        data = {'port': {'name': 'p_tag_req_child_nested',
                         'network_id': net['id'],
                         'project_id': parent['project_id'],
                         'binding:profile': {'parent_name': parent['id'],
                                             'tag': 1001}}}
        req = self.new_create_request('ports', data, self.fmt,
                                      as_service=True)
        nested = self.deserialize(self.fmt, req.get_response(self.api))[
            'port']
        for port_id, tag in ((subport['id'], 1000), (nested['id'], 1001)):
            common_utils.wait_until_true(
                lambda port_id=port_id, tag=tag:
                    self._find_lswitch_port_row_by_name(
                        port_id).tag_request == [tag], timeout=10)
            self._make_legacy_child_port(port_id, tag)

        not_neutron = 'child-not-neutron-' + uuidutils.generate_uuid()
        with self.nb_api.transaction(check_error=True) as txn:
            txn.add(self.nb_api.create_lswitch_port(
                not_neutron, utils.ovn_name(net['id']), True,
                parent_name=parent['id'], tag_request=1002))
        self._make_legacy_child_port(not_neutron, 1002)

        self.assertRaises(
            periodics.NeverAgain,
            self.maint.set_tag_request_on_child_ports)

        self.assertEqual([1000], self._find_lswitch_port_row_by_name(
            subport['id']).tag_request)
        self.assertEqual([1001], self._find_lswitch_port_row_by_name(
            nested['id']).tag_request)
        self.assertEqual([], self._find_lswitch_port_row_by_name(
            not_neutron).tag_request)


class TestEVPNMaintenance(_TestMaintenanceHelper):
    """Functional tests for EVPN maintenance tasks."""

    def _create_evpn_router(self, vni, redistribute=''):
        """Create an EVPN router with database entries.

        Creates:
        - Actual Neutron router (via API)
        - EVPNL3Instance database entry (via EVPNDbHelper)
        - VNI/VLAN allocations and mapping (via EVPNDbHelper)
        - Sets redistribute option on OVN logical router
        """
        # Create actual Neutron router (satisfies FK constraint)
        router_name = common_utils.get_rand_device_name(prefix='evpn-test-')
        router = self._create_router(router_name)
        router_id = router['id']
        lr_name = utils.ovn_name(router_id)

        # Use EVPNDbHelper to create EVPN instance (production code path)
        evpn_helper = evpn_db.EVPNDbHelper()
        evpn_helper.allocate_vni_for_router(self.context, router_id, vni)

        # Set the redistribute option
        self.nb_api.db_set(
            'Logical_Router', lr_name,
            ('options', {
                bgp_const.LR_OPTIONS_DYNAMIC_ROUTING_REDISTRIBUTE: redistribute
            })
        ).execute(check_error=True)

        return router_id, lr_name

    def test_provision_evpn_static_route_redistribution_empty(self):
        """Test adding 'static' when redistribute option is empty."""
        router_id, lr_name = self._create_evpn_router(
            vni=6000, redistribute='')

        # Verify initial state
        lr = self.nb_api.lr_get(lr_name).execute(check_error=True)
        self.assertEqual('', lr.options.get(
            bgp_const.LR_OPTIONS_DYNAMIC_ROUTING_REDISTRIBUTE))

        # Run the maintenance task
        self.assertRaises(
            periodics.NeverAgain,
            self.maint.provision_evpn_static_route_redistribution)

        # Verify 'static' was added
        lr = self.nb_api.lr_get(lr_name).execute(check_error=True)
        self.assertEqual(bgp_const.DYNAMIC_ROUTE_TYPE_STATIC, lr.options.get(
            bgp_const.LR_OPTIONS_DYNAMIC_ROUTING_REDISTRIBUTE))

    def test_provision_evpn_static_route_redistribution_no_routers(self):
        """Test when there are no EVPN routers in the system."""
        # Don't create any EVPN routers

        # Run the maintenance task
        self.assertRaises(
            periodics.NeverAgain,
            self.maint.provision_evpn_static_route_redistribution)

        # Test passes if NeverAgain is raised without errors

    def test_provision_evpn_static_route_redistribution_multiple_routers(self):
        """Test updating multiple EVPN routers in one run."""
        # Create routers with different initial states
        router1_id, lr1_name = self._create_evpn_router(
            vni=6004, redistribute='')
        router2_id, lr2_name = self._create_evpn_router(
            vni=6005, redistribute='')
        router3_id, lr3_name = self._create_evpn_router(
            vni=6006, redistribute='')

        # Run the maintenance task
        self.assertRaises(
            periodics.NeverAgain,
            self.maint.provision_evpn_static_route_redistribution)

        # Verify all routers were updated correctly
        lr1 = self.nb_api.lr_get(lr1_name).execute(check_error=True)
        self.assertEqual(bgp_const.DYNAMIC_ROUTE_TYPE_STATIC, lr1.options.get(
            bgp_const.LR_OPTIONS_DYNAMIC_ROUTING_REDISTRIBUTE))

        lr2 = self.nb_api.lr_get(lr2_name).execute(check_error=True)
        self.assertEqual(bgp_const.DYNAMIC_ROUTE_TYPE_STATIC, lr2.options.get(
            bgp_const.LR_OPTIONS_DYNAMIC_ROUTING_REDISTRIBUTE))

        lr3 = self.nb_api.lr_get(lr3_name).execute(check_error=True)
        self.assertEqual(bgp_const.DYNAMIC_ROUTE_TYPE_STATIC, lr3.options.get(
            bgp_const.LR_OPTIONS_DYNAMIC_ROUTING_REDISTRIBUTE))

    def test_provision_evpn_static_route_redistribution_idempotent(self):
        """Test that setting 'static' when already set doesn't duplicate."""
        # Create router with 'static' already configured
        router_id, lr_name = self._create_evpn_router(
            vni=6007,
            redistribute=bgp_const.DYNAMIC_ROUTE_TYPE_STATIC)

        # Verify initial state
        lr = self.nb_api.lr_get(lr_name).execute(check_error=True)
        self.assertEqual(bgp_const.DYNAMIC_ROUTE_TYPE_STATIC,
                        lr.options.get(
                            bgp_const.LR_OPTIONS_DYNAMIC_ROUTING_REDISTRIBUTE))

        # Run the maintenance task
        self.assertRaises(
            periodics.NeverAgain,
            self.maint.provision_evpn_static_route_redistribution)

        # Verify 'static' is still set and not duplicated,
        # e.g., 'static,static'
        lr = self.nb_api.lr_get(lr_name).execute(check_error=True)
        redistribute = lr.options.get(
            bgp_const.LR_OPTIONS_DYNAMIC_ROUTING_REDISTRIBUTE)
        self.assertEqual(bgp_const.DYNAMIC_ROUTE_TYPE_STATIC, redistribute)

    def _create_evpn_advertised_port(self, vni, lrp_redistribute=''):
        """Create an EVPN router with an advertised port.

        Creates router, network, subnet, router interface, EVPN instance,
        advertised port DB entry, and sets redistribute option on the LRP.
        Returns (port_id, lrp_name).
        """
        router_id, lr_name = self._create_evpn_router(vni=vni)

        net_name = common_utils.get_rand_device_name(prefix='evpn-net-')
        net = self._create_network(net_name)
        subnet = self._create_subnet(net_name, net['id'])
        iface = self._add_router_interface(router_id, subnet['id'])
        port_id = iface['port_id']
        lrp_name = utils.ovn_lrouter_port_name(port_id)

        evpn_helper = evpn_db.EVPNDbHelper()
        evpn_helper.advertise_port(
            self.context, port_id, net['id'], router_id)

        if lrp_redistribute:
            self.nb_api.db_set(
                'Logical_Router_Port', lrp_name,
                ('options', {
                    bgp_const.LR_OPTIONS_DYNAMIC_ROUTING_REDISTRIBUTE:
                        lrp_redistribute
                })
            ).execute(check_error=True)

        return port_id, lrp_name

    def test_lrp_advertise_host_adds_static(self):
        """Test adding 'static' to LRP with 'connected-as-host'."""
        port_id, lrp_name = self._create_evpn_advertised_port(
            vni=6010,
            lrp_redistribute=bgp_const.DYNAMIC_ROUTE_TYPE_CONNECTED_AS_HOST)

        self.assertRaises(
            periodics.NeverAgain,
            self.maint.provision_evpn_lrp_static_route_redistribution)

        lrp = self.nb_api.lrp_get(lrp_name).execute(check_error=True)
        self.assertEqual(
            evpn_const.EVPN_LRP_REDISTRIBUTE_OPTION,
            lrp.options.get(
                bgp_const.LR_OPTIONS_DYNAMIC_ROUTING_REDISTRIBUTE))

    def test_lrp_advertise_host_no_ports(self):
        """Test when there are no EVPN advertised ports."""
        self.assertRaises(
            periodics.NeverAgain,
            self.maint.provision_evpn_lrp_static_route_redistribution)

    def test_lrp_advertise_host_idempotent(self):
        """Test that running twice doesn't duplicate 'static'."""
        port_id, lrp_name = self._create_evpn_advertised_port(
            vni=6011,
            lrp_redistribute=bgp_const.DYNAMIC_ROUTE_TYPE_CONNECTED_AS_HOST)

        # First run: adds static
        self.assertRaises(
            periodics.NeverAgain,
            self.maint.provision_evpn_lrp_static_route_redistribution)

        # Second run: should not duplicate
        self.assertRaises(
            periodics.NeverAgain,
            self.maint.provision_evpn_lrp_static_route_redistribution)

        lrp = self.nb_api.lrp_get(lrp_name).execute(check_error=True)
        self.assertEqual(
            evpn_const.EVPN_LRP_REDISTRIBUTE_OPTION,
            lrp.options.get(
                bgp_const.LR_OPTIONS_DYNAMIC_ROUTING_REDISTRIBUTE))

    def _enable_metadata(self):
        ovn_config.cfg.CONF.set_override(
            'ovn_metadata_enabled', True, group='ovn')

    def _metadata_port_ids(self, network_id):
        return ports_obj.Port.get_metadata_port_ids_by_network(
            self.context, network_id)

    def _row_options(self, get_cmd, record):
        row = get_cmd(record).execute(check_error=True)
        return dict(row.options)

    def _set_row_options(self, table, record, options):
        self.nb_api.db_set(
            table, record, ('options', options),
        ).execute(check_error=True)

    def _run_advertise_backfill(self):
        self.assertRaises(
            periodics.NeverAgain,
            self.maint.suppress_evpn_gateway_and_metadata_advertisement)

    def _create_router_interface(self, lrp_options, metadata_options=None,
                                 vni=None):
        """Create a router interface, optionally recorded for advertise-host.

        Pass vni to allocate an EVPN instance and call advertise_port
        after the OVN rows exist. With vni unset, the network stays out
        of evpn_networks. Enable metadata before calling when a metadata
        port is required.
        """
        net = self._create_network(uuidutils.generate_uuid())
        subnet = self._create_subnet(uuidutils.generate_uuid(), net['id'])
        if vni is None:
            router = self._create_router(uuidutils.generate_uuid())
            router_id = router['id']
        else:
            router_id, _lr_name = self._create_evpn_router(vni=vni)
        port_id = self._add_router_interface(
            router_id, subnet['id'])['port_id']
        lrp_name = utils.ovn_lrouter_port_name(port_id)
        if lrp_options:
            self._set_row_options(
                'Logical_Router_Port', lrp_name, lrp_options)
        if vni is not None:
            evpn_db.EVPNDbHelper().advertise_port(
                self.context, port_id, net['id'], router_id)
        metadata_ids = self._metadata_port_ids(net['id'])
        if metadata_options:
            for metadata_id in metadata_ids:
                self._set_row_options(
                    'Logical_Switch_Port', metadata_id, metadata_options)
        return {
            'network_id': net['id'],
            'port_id': port_id,
            'lrp_name': lrp_name,
            'metadata_port_ids': metadata_ids,
        }

    def test_suppress_evpn_gateway_and_metadata_advertisement_no_networks(
            self):
        """No evpn_networks rows: leave other router ports unchanged."""
        self._enable_metadata()
        redistribute = bgp_const.LR_OPTIONS_DYNAMIC_ROUTING_REDISTRIBUTE
        connected = bgp_const.DYNAMIC_ROUTE_TYPE_CONNECTED_AS_HOST
        advertise = bgp_const.LRP_OPTIONS_DYNAMIC_ROUTING_ADVERTISE
        plain = self._create_router_interface(
            {redistribute: connected, 'existing-key': 'keep-me'},
            metadata_options={'existing-key': 'keep-me'})
        self.assertEqual(1, len(plain['metadata_port_ids']))
        lrp_before = self._row_options(self.nb_api.lrp_get, plain['lrp_name'])
        meta_id = plain['metadata_port_ids'][0]
        meta_before = self._row_options(self.nb_api.lsp_get, meta_id)
        self.assertNotIn(advertise, lrp_before)
        self.assertNotIn(advertise, meta_before)

        self._run_advertise_backfill()

        self.assertEqual(
            lrp_before,
            self._row_options(self.nb_api.lrp_get, plain['lrp_name']))
        self.assertEqual(
            meta_before, self._row_options(self.nb_api.lsp_get, meta_id))

    def test_suppress_evpn_gateway_and_metadata_advertisement(self):
        """Backfill false on the gateway LRP and the metadata LSP.

        connected-as-host and other options stay. A VM port, the
        router-interface logical switch port, and a non-EVPN network
        stay unchanged. A second run keeps the merged options.
        """
        self._enable_metadata()
        redistribute = bgp_const.LR_OPTIONS_DYNAMIC_ROUTING_REDISTRIBUTE
        connected = bgp_const.DYNAMIC_ROUTE_TYPE_CONNECTED_AS_HOST
        advertise = bgp_const.LRP_OPTIONS_DYNAMIC_ROUTING_ADVERTISE
        lrp_options = {
            redistribute: connected,
            'existing-key': 'keep-me',
        }
        net = self._create_router_interface(
            lrp_options, metadata_options={'existing-key': 'keep-me'},
            vni=6100)
        plain = self._create_router_interface(
            lrp_options, metadata_options={'existing-key': 'keep-me'})
        self.assertEqual(1, len(net['metadata_port_ids']))
        self.assertEqual(1, len(plain['metadata_port_ids']))
        vm = self._create_port(
            'vm', net['network_id'],
            device_owner=n_const.DEVICE_OWNER_COMPUTE_PREFIX + 'nova')

        vm_options = self._row_options(self.nb_api.lsp_get, vm['id'])
        rif_options = self._row_options(self.nb_api.lsp_get, net['port_id'])
        plain_lrp = self._row_options(self.nb_api.lrp_get, plain['lrp_name'])
        plain_meta = self._row_options(
            self.nb_api.lsp_get, plain['metadata_port_ids'][0])
        self.assertNotIn(advertise, vm_options)
        self.assertNotIn(advertise, rif_options)
        self.assertNotIn(advertise, plain_lrp)

        for _ in range(2):
            self._run_advertise_backfill()

            lrp = self.nb_api.lrp_get(net['lrp_name']).execute(
                check_error=True)
            self.assertEqual('false', lrp.options.get(advertise))
            self.assertEqual(connected, lrp.options.get(redistribute))
            self.assertEqual('keep-me', lrp.options.get('existing-key'))

            meta = self.nb_api.lsp_get(
                net['metadata_port_ids'][0]).execute(check_error=True)
            self.assertEqual('false', meta.options.get(advertise))
            self.assertEqual('keep-me', meta.options.get('existing-key'))

            self.assertEqual(
                vm_options, self._row_options(self.nb_api.lsp_get, vm['id']))
            self.assertEqual(
                rif_options,
                self._row_options(self.nb_api.lsp_get, net['port_id']))
            self.assertEqual(
                plain_lrp,
                self._row_options(self.nb_api.lrp_get, plain['lrp_name']))
            self.assertEqual(
                plain_meta,
                self._row_options(
                    self.nb_api.lsp_get, plain['metadata_port_ids'][0]))

    def test_suppress_evpn_gateway_and_metadata_advertisement_idempotent(
            self):
        """A row that is already false is not rewritten."""
        self._enable_metadata()
        redistribute = bgp_const.LR_OPTIONS_DYNAMIC_ROUTING_REDISTRIBUTE
        connected = bgp_const.DYNAMIC_ROUTE_TYPE_CONNECTED_AS_HOST
        advertise = bgp_const.LRP_OPTIONS_DYNAMIC_ROUTING_ADVERTISE
        net = self._create_router_interface(
            {
                redistribute: connected,
                advertise: 'false',
                'existing-key': 'keep-me',
            },
            metadata_options={
                advertise: 'false',
                'existing-key': 'keep-me',
            },
            vni=6101)
        self.assertEqual(1, len(net['metadata_port_ids']))
        lrp_before = self._row_options(self.nb_api.lrp_get, net['lrp_name'])
        meta_id = net['metadata_port_ids'][0]
        meta_before = self._row_options(self.nb_api.lsp_get, meta_id)

        self._run_advertise_backfill()
        self._run_advertise_backfill()

        self.assertEqual(
            lrp_before,
            self._row_options(self.nb_api.lrp_get, net['lrp_name']))
        self.assertEqual(
            meta_before, self._row_options(self.nb_api.lsp_get, meta_id))
        self.assertEqual('false', lrp_before.get(advertise))
        self.assertEqual(connected, lrp_before.get(redistribute))


class TestLogMaintenance(_TestMaintenanceHelper,
                         test_log_driver.LogApiTestCaseBase):
    def test_check_for_logging_conf_change(self):
        # Check no meter exists
        self.assertFalse(self.nb_api._tables['Meter'].rows.values())
        # Add a log object
        self.log_plugin.create_log(self.context, self._log_data())
        # Check a meter and fair meter exist
        self.assertTrue(self.nb_api._tables['Meter'].rows)
        self.assertTrue(self.nb_api._tables['Meter_Band'].rows)
        self.assertEqual(
            len([*self.nb_api._tables['Meter'].rows.values()]),
            len([*self.nb_api._tables['Meter_Band'].rows.values()]))
        self._check_meters_consistency()
        # Update burst and rate limit values on the configuration
        ovn_config.cfg.CONF.set_override('burst_limit', CFG_NEW_BURST,
                                         group='network_log')
        ovn_config.cfg.CONF.set_override('rate_limit', CFG_NEW_RATE,
                                         group='network_log')
        # Call the maintenance task
        self.assertRaises(periodics.NeverAgain,
                          self.maint.check_fair_meter_consistency)
        # Check meter band was effectively changed after the maintenance call
        self._check_meters_consistency(CFG_NEW_BURST, CFG_NEW_RATE)

    def _check_meters_consistency(self, new_burst=None, new_rate=None):
        burst, rate = (new_burst, new_rate) if new_burst else (
            cfg.CONF.network_log.burst_limit, cfg.CONF.network_log.rate_limit)
        for meter in [*self.nb_api._tables['Meter'].rows.values()]:
            meter_band = self.nb_api.lookup('Meter_Band', meter.bands[0].uuid)
            if "_stateless" in meter.name:
                self.assertEqual(int(burst / 2), meter_band.burst_size)
                self.assertEqual(int(rate / 2), meter_band.rate)
            else:
                self.assertEqual(burst, meter_band.burst_size)
                self.assertEqual(rate, meter_band.rate)
