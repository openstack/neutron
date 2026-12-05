# Copyright (c) 2021 Red Hat Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#    http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
# implied.
# See the License for the specific language governing permissions and
# limitations under the License.

from unittest import mock

from oslo_policy import policy as base_policy
from oslo_utils import uuidutils

from neutron import policy
from neutron.tests.unit.conf.policies import test_base as base


class PortAPITestCase(base.PolicyBaseTestCase):

    def setUp(self):
        super().setUp()

        self.network = {
            'id': uuidutils.generate_uuid(),
            'project_id': self.project_id}
        self.alt_network = {
            'id': uuidutils.generate_uuid(),
            'project_id': self.alt_project_id}
        self.target = {
            'project_id': self.project_id,
            'network_id': self.network['id'],
            'ext_parent_network_id': self.network['id']}
        self.alt_target = {
            'project_id': self.alt_project_id,
            'network_id': self.alt_network['id'],
            'ext_parent_network_id': self.alt_network['id']}
        # This port belongs to "project_id", but the network belongs to
        # "alt_project_id".
        self.target_net_alt_target = {
            'project_id': self.project_id,
            'network_id': self.alt_network['id'],
            'ext_parent_network_id': self.alt_network['id']}

        networks = {
            self.network['id']: self.network,
            self.alt_network['id']: self.alt_network,
        }

        def get_network(context, id, fields=None):
            return networks[id]

        self.plugin_mock = mock.Mock()
        self.plugin_mock.get_network.side_effect = get_network
        mock.patch(
            'neutron_lib.plugins.directory.get_plugin',
            return_value=self.plugin_mock).start()

    def _assert_network_owner_policy(self, action, target=None,
                                     alt_target=None,
                                     target_net_alt_target=None):
        target = target if target is not None else self.target
        alt_target = alt_target if alt_target is not None else self.alt_target
        if target_net_alt_target is None:
            target_net_alt_target = self.target_net_alt_target
        self.assertTrue(policy.enforce(self.context, action, target))
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, action, alt_target)
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, action, target_net_alt_target)

    def _assert_denied_network_owner_policy(self, action, target=None,
                                            alt_target=None,
                                            target_net_alt_target=None):
        target = target if target is not None else self.target
        alt_target = alt_target if alt_target is not None else self.alt_target
        if target_net_alt_target is None:
            target_net_alt_target = self.target_net_alt_target
        for test_target in (target, alt_target, target_net_alt_target):
            self.assertRaises(
                base_policy.PolicyNotAuthorized,
                policy.enforce, self.context, action, test_target)

    def _get_targets_with_device_owner(self, device_owner):
        target = self.target.copy()
        target['device_owner'] = device_owner
        alt_target = self.alt_target.copy()
        alt_target['device_owner'] = device_owner
        return target, alt_target


class SystemAdminTests(PortAPITestCase):

    def setUp(self):
        super().setUp()
        self.context = self.system_admin_ctx

    def test_create_port(self):
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'create_port', self.target)
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'create_port', self.alt_target)

    def test_create_port_with_device_id(self):
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'create_port:device_id',
            self.target)
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'create_port:device_id',
            self.alt_target)

    def test_create_port_with_device_owner(self):
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'create_port:device_owner',
            self.target)
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'create_port:device_owner',
            self.alt_target)

    def test_create_port_with_mac_address(self):
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'create_port:mac_address',
            self.target)
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'create_port:mac_address',
            self.alt_target)

    def test_create_port_with_fixed_ips(self):
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'create_port:fixed_ips',
            self.target)
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'create_port:fixed_ips',
            self.alt_target)

    def test_create_port_with_fixed_ips_and_ip_address(self):
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'create_port:fixed_ips:ip_address',
            self.target)
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'create_port:fixed_ips:ip_address',
            self.alt_target)

    def test_create_port_with_fixed_ips_and_subnet_id(self):
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'create_port:fixed_ips:subnet_id',
            self.target)
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'create_port:fixed_ips:subnet_id',
            self.alt_target)

    def test_create_port_with_port_security_enabled(self):
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'create_port:port_security_enabled',
            self.target)
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'create_port:port_security_enabled',
            self.alt_target)

    def test_create_port_with_binding_host_id(self):
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'create_port:binding:host_id',
            self.target)
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'create_port:binding:host_id',
            self.alt_target)

    def test_create_port_with_binding_profile(self):
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'create_port:binding:profile',
            self.target)
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'create_port:binding:profile',
            self.alt_target)

    def test_create_port_with_binding_vnic_type(self):
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'create_port:binding:vnic_type',
            self.target)
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'create_port:binding:vnic_type',
            self.alt_target)

    def test_create_port_with_allowed_address_pairs(self):
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce,
            self.context, 'create_port:allowed_address_pairs',
            self.target)
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce,
            self.context, 'create_port:allowed_address_pairs',
            self.alt_target)

    def test_create_port_with_allowed_address_pairs_and_mac_address(self):
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce,
            self.context, 'create_port:allowed_address_pairs:mac_address',
            self.alt_target)
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce,
            self.context, 'create_port:allowed_address_pairs:mac_address',
            self.target)

    def test_create_port_with_allowed_address_pairs_and_ip_address(self):
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce,
            self.context, 'create_port:allowed_address_pairs:ip_address',
            self.target)
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce,
            self.context, 'create_port:allowed_address_pairs:ip_address',
            self.alt_target)

    def test_create_port_tags(self):
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'create_port:tags', self.target)
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'create_port:tags', self.alt_target)

    def test_get_port(self):
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'get_port', self.target)
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'get_port', self.alt_target)

    def test_get_port_binding_vif_type(self):
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'get_port:binding:vif_type',
            self.target)
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'get_port:binding:vif_type',
            self.alt_target)

    def test_get_port_binding_vif_details(self):
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'get_port:binding:vif_details',
            self.target)
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'get_port:binding:vif_details',
            self.alt_target)

    def test_get_port_binding_host_id(self):
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'get_port:binding:host_id',
            self.target)
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'get_port:binding:host_id',
            self.alt_target)

    def test_get_port_binding_profile(self):
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'get_port:binding:profile',
            self.target)
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'get_port:binding:profile',
            self.alt_target)

    def test_get_port_resource_request(self):
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'get_port:resource_request',
            self.target)
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'get_port:resource_request',
            self.alt_target)

    def test_get_port_tags(self):
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'get_port:tags', self.target)
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'get_port:tags', self.alt_target)

    def test_update_port(self):
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'update_port', self.target)
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'update_port', self.alt_target)

    def test_update_port_with_device_id(self):
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'update_port:device_id',
            self.target)
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'update_port:device_id',
            self.alt_target)

    def test_update_port_with_device_owner(self):
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'update_port:device_owner',
            self.target)
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'update_port:device_owner',
            self.alt_target)

    def test_update_port_with_mac_address(self):
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'update_port:mac_address',
            self.target)
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'update_port:mac_address',
            self.alt_target)

    def test_update_port_with_fixed_ips(self):
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'update_port:fixed_ips',
            self.target)
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'update_port:fixed_ips',
            self.alt_target)

    def test_update_port_with_fixed_ips_and_ip_address(self):
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'update_port:fixed_ips:ip_address',
            self.target)
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'update_port:fixed_ips:ip_address',
            self.alt_target)

    def test_update_port_with_fixed_ips_and_subnet_id(self):
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'update_port:fixed_ips:subnet_id',
            self.target)
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'update_port:fixed_ips:subnet_id',
            self.alt_target)

    def test_update_port_with_port_security_enabled(self):
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'update_port:port_security_enabled',
            self.target)
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'update_port:port_security_enabled',
            self.alt_target)

    def test_update_port_with_binding_host_id(self):
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'update_port:binding:host_id',
            self.target)
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'update_port:binding:host_id',
            self.alt_target)

    def test_update_port_with_binding_profile(self):
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'update_port:binding:profile',
            self.target)
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'update_port:binding:profile',
            self.alt_target)

    def test_update_port_with_binding_vnic_type(self):
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'update_port:binding:vnic_type',
            self.target)
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'update_port:binding:vnic_type',
            self.alt_target)

    def test_update_port_with_allowed_address_pairs(self):
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce,
            self.context, 'update_port:allowed_address_pairs',
            self.target)
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce,
            self.context, 'update_port:allowed_address_pairs',
            self.alt_target)

    def test_update_port_with_allowed_address_pairs_and_mac_address(self):
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce,
            self.context, 'update_port:allowed_address_pairs:mac_address',
            self.target)
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce,
            self.context, 'update_port:allowed_address_pairs:mac_address',
            self.alt_target)

    def test_update_port_with_allowed_address_pairs_and_ip_address(self):
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce,
            self.context, 'update_port:allowed_address_pairs:ip_address',
            self.target)
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce,
            self.context, 'update_port:allowed_address_pairs:ip_address',
            self.alt_target)

    def test_update_port_data_plane_status(self):
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce,
            self.context, 'update_port:data_plane_status', self.target)
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce,
            self.context, 'update_port:data_plane_status', self.alt_target)

    def test_delete_port(self):
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'delete_port', self.target)
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'delete_port', self.alt_target)

    def test_delete_compute_device_port(self):
        target, alt_target = self._get_targets_with_device_owner(
            'compute:test')
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'delete_port', target)
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'delete_port', alt_target)

    def test_delete_baremetal_device_port(self):
        target, alt_target = self._get_targets_with_device_owner(
            'baremetal:test')
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'delete_port', target)
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'delete_port', alt_target)

    def test_delete_manila_device_port(self):
        target, alt_target = self._get_targets_with_device_owner('manila:test')
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'delete_port', target)
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'delete_port', alt_target)

    def test_delete_distributed_device_port(self):
        target, alt_target = self._get_targets_with_device_owner(
            'network:distributed')
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'delete_port', target)
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'delete_port', alt_target)

    def test_delete_network_device_port(self):
        target, alt_target = self._get_targets_with_device_owner(
            'network:test')
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'delete_port', target)
        self.assertRaises(
            base_policy.InvalidScope,
            policy.enforce, self.context, 'delete_port', alt_target)


class SystemMemberTests(SystemAdminTests):

    def setUp(self):
        super().setUp()
        self.context = self.system_member_ctx


class SystemReaderTests(SystemMemberTests):

    def setUp(self):
        super().setUp()
        self.context = self.system_reader_ctx


class AdminTests(PortAPITestCase):

    def setUp(self):
        super().setUp()
        self.context = self.project_admin_ctx

    def test_create_port(self):
        self.assertTrue(
            policy.enforce(self.context, 'create_port', self.target))
        self.assertTrue(
            policy.enforce(self.context, 'create_port', self.alt_target))

    def test_create_port_with_device_id(self):
        self.assertTrue(
            policy.enforce(self.context, 'create_port:device_id',
                           self.target))
        self.assertTrue(
            policy.enforce(self.context, 'create_port:device_id',
                           self.alt_target))

    def test_create_port_with_device_owner(self):
        target = self.target.copy()
        target['device_owner'] = 'network:test'
        alt_target = self.alt_target.copy()
        alt_target['device_owner'] = 'network:test'
        self.assertTrue(
            policy.enforce(self.context,
                           'create_port:device_owner', target))
        self.assertTrue(
            policy.enforce(self.context,
                           'create_port:device_owner', alt_target))

    def test_create_port_with_mac_address(self):
        self.assertTrue(
            policy.enforce(self.context,
                           'create_port:mac_address', self.target))
        self.assertTrue(
            policy.enforce(self.context,
                           'create_port:mac_address', self.alt_target))

    def test_create_port_with_fixed_ips(self):
        self.assertTrue(
            policy.enforce(self.context,
                           'create_port:fixed_ips', self.target))
        self.assertTrue(
            policy.enforce(self.context,
                           'create_port:fixed_ips', self.alt_target))

    def test_create_port_with_fixed_ips_and_ip_address(self):
        self.assertTrue(
            policy.enforce(self.context,
                           'create_port:fixed_ips:ip_address', self.target))
        self.assertTrue(
            policy.enforce(
                self.context,
                'create_port:fixed_ips:ip_address', self.alt_target))

    def test_create_port_with_fixed_ips_and_subnet_id(self):
        self.assertTrue(
            policy.enforce(self.context,
                           'create_port:fixed_ips:subnet_id', self.target))
        self.assertTrue(
            policy.enforce(self.context,
                           'create_port:fixed_ips:subnet_id', self.alt_target))

    def test_create_port_with_port_security_enabled(self):
        self.assertTrue(
            policy.enforce(self.context,
                           'create_port:port_security_enabled', self.target))
        self.assertTrue(
            policy.enforce(
                self.context,
                'create_port:port_security_enabled', self.alt_target))

    def test_create_port_with_binding_host_id(self):
        self.assertTrue(
            policy.enforce(self.context,
                           'create_port:binding:host_id', self.target))
        self.assertTrue(
            policy.enforce(self.context,
                           'create_port:binding:host_id', self.alt_target))

    def test_create_port_with_binding_profile(self):
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'create_port:binding:profile',
            self.target)
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'create_port:binding:profile',
            self.alt_target)

    def test_create_port_with_binding_vnic_type(self):
        self.assertTrue(
            policy.enforce(self.context,
                           'create_port:binding:vnic_type', self.target))
        self.assertTrue(
            policy.enforce(self.context,
                           'create_port:binding:vnic_type', self.alt_target))

    def test_create_port_with_allowed_address_pairs(self):
        self.assertTrue(
            policy.enforce(self.context,
                           'create_port:allowed_address_pairs', self.target))
        self.assertTrue(
            policy.enforce(
                self.context,
                'create_port:allowed_address_pairs', self.alt_target))

    def test_create_port_with_allowed_address_pairs_and_mac_address(self):
        self.assertTrue(
            policy.enforce(self.context,
                           'create_port:allowed_address_pairs:mac_address',
                           self.target))
        self.assertTrue(
            policy.enforce(self.context,
                           'create_port:allowed_address_pairs:mac_address',
                           self.alt_target))

    def test_create_port_with_allowed_address_pairs_and_ip_address(self):
        self.assertTrue(
            policy.enforce(self.context,
                           'create_port:allowed_address_pairs:ip_address',
                           self.target))
        self.assertTrue(
            policy.enforce(self.context,
                           'create_port:allowed_address_pairs:ip_address',
                           self.alt_target))

    def test_create_port_with_hints(self):
        self.assertTrue(
            policy.enforce(self.context,
                           'create_port:hints',
                           self.target))
        self.assertTrue(
            policy.enforce(self.context,
                           'create_port:hints',
                           self.alt_target))

    def test_create_port_with_trusted_field(self):
        self.assertTrue(
            policy.enforce(self.context,
                           'create_port:trusted',
                           self.target))
        self.assertTrue(
            policy.enforce(self.context,
                           'create_port:trusted',
                           self.alt_target))

    def test_create_port_tags(self):
        self.assertTrue(
            policy.enforce(self.context, 'create_port:tags', self.target))
        self.assertTrue(
            policy.enforce(self.context, 'create_port:tags', self.alt_target))

    def test_get_port(self):
        self.assertTrue(
            policy.enforce(self.context, 'get_port', self.target))
        self.assertTrue(
            policy.enforce(self.context, 'get_port', self.alt_target))

    def test_get_port_binding_vif_type(self):
        self.assertTrue(
            policy.enforce(
                self.context, 'get_port:binding:vif_type', self.target))
        self.assertTrue(
            policy.enforce(
                self.context, 'get_port:binding:vif_type', self.alt_target))

    def test_get_port_binding_vif_details(self):
        self.assertTrue(
            policy.enforce(
                self.context, 'get_port:binding:vif_details', self.target))
        self.assertTrue(
            policy.enforce(
                self.context, 'get_port:binding:vif_details', self.alt_target))

    def test_get_port_binding_host_id(self):
        self.assertTrue(
            policy.enforce(
                self.context, 'get_port:binding:host_id', self.target))
        self.assertTrue(
            policy.enforce(
                self.context, 'get_port:binding:host_id', self.alt_target))

    def test_get_port_binding_profile(self):
        self.assertTrue(
            policy.enforce(
                self.context, 'get_port:binding:profile', self.target))
        self.assertTrue(
            policy.enforce(
                self.context, 'get_port:binding:profile', self.alt_target))

    def test_get_port_resource_request(self):
        self.assertTrue(
            policy.enforce(
                self.context, 'get_port:resource_request', self.target))
        self.assertTrue(
            policy.enforce(
                self.context, 'get_port:resource_request', self.alt_target))

    def test_get_port_hints(self):
        self.assertTrue(
            policy.enforce(
                self.context, 'get_port:hints', self.target))
        self.assertTrue(
            policy.enforce(
                self.context, 'get_port:hints', self.alt_target))

    def test_get_port_trusted_field(self):
        self.assertTrue(
            policy.enforce(
                self.context, 'get_port:trusted', self.target))
        self.assertTrue(
            policy.enforce(
                self.context, 'get_port:trusted', self.alt_target))

    def test_get_port_tags(self):
        self.assertTrue(
            policy.enforce(self.context, 'get_port:tags', self.target))
        self.assertTrue(
            policy.enforce(self.context, 'get_port:tags', self.alt_target))

    def test_update_port(self):
        self.assertTrue(
            policy.enforce(self.context, 'update_port', self.target))
        self.assertTrue(
            policy.enforce(self.context, 'update_port', self.alt_target))

    def test_update_port_with_device_id(self):
        self.assertTrue(
            policy.enforce(self.context, 'update_port:device_id',
                           self.target))
        self.assertTrue(
            policy.enforce(self.context, 'update_port:device_id',
                           self.alt_target))

    def test_update_port_with_device_owner(self):
        target = self.target.copy()
        target['device_owner'] = 'network:test'
        alt_target = self.alt_target.copy()
        alt_target['device_owner'] = 'network:test'
        self.assertTrue(
            policy.enforce(self.context,
                           'update_port:device_owner', target))
        self.assertTrue(
            policy.enforce(self.context,
                           'update_port:device_owner', alt_target))

    def test_update_port_with_mac_address(self):
        self.assertTrue(
            policy.enforce(
                self.context, 'update_port:mac_address', self.target))
        self.assertTrue(
            policy.enforce(
                self.context, 'update_port:mac_address', self.alt_target))

    def test_update_port_with_fixed_ips(self):
        self.assertTrue(
            policy.enforce(self.context,
                           'update_port:fixed_ips', self.target))
        self.assertTrue(
            policy.enforce(self.context,
                           'update_port:fixed_ips', self.alt_target))

    def test_update_port_with_fixed_ips_and_ip_address(self):
        self.assertTrue(
            policy.enforce(self.context,
                           'update_port:fixed_ips:ip_address', self.target))
        self.assertTrue(
            policy.enforce(
                self.context,
                'update_port:fixed_ips:ip_address', self.alt_target))

    def test_update_port_with_fixed_ips_and_subnet_id(self):
        self.assertTrue(
            policy.enforce(self.context,
                           'update_port:fixed_ips:subnet_id', self.target))
        self.assertTrue(
            policy.enforce(self.context,
                           'update_port:fixed_ips:subnet_id', self.alt_target))

    def test_update_port_with_port_security_enabled(self):
        self.assertTrue(
            policy.enforce(self.context,
                           'update_port:port_security_enabled', self.target))
        self.assertTrue(
            policy.enforce(
                self.context,
                'update_port:port_security_enabled', self.alt_target))

    def test_update_port_with_binding_host_id(self):
        self.assertTrue(
            policy.enforce(self.context,
                           'update_port:binding:host_id', self.target))
        self.assertTrue(
            policy.enforce(self.context,
                           'update_port:binding:host_id', self.alt_target))

    def test_update_port_with_binding_profile(self):
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'update_port:binding:profile',
            self.target)
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'update_port:binding:profile',
            self.alt_target)

    def test_update_port_with_binding_vnic_type(self):
        self.assertTrue(
            policy.enforce(self.context,
                           'update_port:binding:vnic_type', self.target))
        self.assertTrue(
            policy.enforce(self.context,
                           'update_port:binding:vnic_type', self.alt_target))

    def test_update_port_with_allowed_address_pairs(self):
        self.assertTrue(
            policy.enforce(self.context,
                           'update_port:allowed_address_pairs', self.target))
        self.assertTrue(
            policy.enforce(
                self.context,
                'update_port:allowed_address_pairs', self.alt_target))

    def test_update_port_with_allowed_address_pairs_and_mac_address(self):
        self.assertTrue(
            policy.enforce(self.context,
                           'update_port:allowed_address_pairs:mac_address',
                           self.target))
        self.assertTrue(
            policy.enforce(self.context,
                           'update_port:allowed_address_pairs:mac_address',
                           self.alt_target))

    def test_update_port_with_allowed_address_pairs_and_ip_address(self):
        self.assertTrue(
            policy.enforce(self.context,
                           'update_port:allowed_address_pairs:ip_address',
                           self.target))
        self.assertTrue(
            policy.enforce(self.context,
                           'update_port:allowed_address_pairs:ip_address',
                           self.alt_target))

    def test_update_port_data_plane_status(self):
        self.assertTrue(
            policy.enforce(self.context,
                           'update_port:data_plane_status',
                           self.target))
        self.assertTrue(
            policy.enforce(self.context,
                           'update_port:data_plane_status',
                           self.alt_target))

    def test_update_port_hints(self):
        self.assertTrue(
            policy.enforce(self.context,
                           'update_port:hints',
                           self.target))
        self.assertTrue(
            policy.enforce(self.context,
                           'update_port:hints',
                           self.alt_target))

    def test_update_port_trusted_field(self):
        self.assertTrue(
            policy.enforce(self.context,
                           'update_port:trusted',
                           self.target))
        self.assertTrue(
            policy.enforce(self.context,
                           'update_port:trusted',
                           self.alt_target))

    def test_delete_port(self):
        self.assertTrue(
            policy.enforce(self.context, 'delete_port', self.target))
        self.assertTrue(
            policy.enforce(self.context, 'delete_port', self.alt_target))

    def test_delete_compute_device_port(self):
        target, alt_target = self._get_targets_with_device_owner(
            'compute:test')
        self.assertTrue(
            policy.enforce(self.context, 'delete_port', target))
        self.assertTrue(
            policy.enforce(self.context, 'delete_port', alt_target))

    def test_delete_baremetal_device_port(self):
        target, alt_target = self._get_targets_with_device_owner(
            'baremetal:test')
        self.assertTrue(
            policy.enforce(self.context, 'delete_port', target))
        self.assertTrue(
            policy.enforce(self.context, 'delete_port', alt_target))

    def test_delete_manila_device_port(self):
        target, alt_target = self._get_targets_with_device_owner('manila:test')
        self.assertTrue(
            policy.enforce(self.context, 'delete_port', target))
        self.assertTrue(
            policy.enforce(self.context, 'delete_port', alt_target))

    def test_delete_distributed_device_port(self):
        target, alt_target = self._get_targets_with_device_owner(
            'network:distributed')
        self.assertTrue(
            policy.enforce(self.context, 'delete_port', target))
        self.assertTrue(
            policy.enforce(self.context, 'delete_port', alt_target))

    def test_delete_network_device_port(self):
        target, alt_target = self._get_targets_with_device_owner(
            'network:test')
        self.assertTrue(
            policy.enforce(self.context, 'delete_port', target))
        self.assertTrue(
            policy.enforce(self.context, 'delete_port', alt_target))


class ProjectManagerTests(AdminTests):

    def setUp(self):
        super().setUp()
        self.context = self.project_manager_ctx

    def test_create_port(self):
        self._assert_network_owner_policy('create_port')

    def test_create_port_with_device_id(self):
        # device_id is restricted to admin and service roles only
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'create_port:device_id',
            self.target)
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'create_port:device_id',
            self.alt_target)

    def test_create_port_with_device_owner(self):
        for device_owner in ('network:test', 'compute:nova', 'Octavia'):
            target, alt_target = self._get_targets_with_device_owner(
                device_owner)
            target_net_alt_target = self.target_net_alt_target.copy()
            target_net_alt_target['device_owner'] = device_owner
            self._assert_denied_network_owner_policy(
                'create_port:device_owner', target, alt_target,
                target_net_alt_target)

    def test_create_port_with_mac_address(self):
        self._assert_network_owner_policy('create_port:mac_address')

    def test_create_port_with_fixed_ips(self):
        self._assert_network_owner_policy('create_port:fixed_ips')

    def test_create_port_with_fixed_ips_and_ip_address(self):
        self._assert_network_owner_policy('create_port:fixed_ips:ip_address')

    def test_create_port_with_fixed_ips_and_subnet_id(self):
        self._assert_network_owner_policy('create_port:fixed_ips:subnet_id')

    def test_create_port_with_port_security_enabled(self):
        self._assert_network_owner_policy('create_port:port_security_enabled')

    def test_create_port_with_binding_host_id(self):
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'create_port:binding:host_id',
            self.target)
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'create_port:binding:host_id',
            self.alt_target)

    def test_create_port_with_binding_profile(self):
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'create_port:binding:profile',
            self.target)
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'create_port:binding:profile',
            self.alt_target)

    def test_create_port_with_binding_vnic_type(self):
        self.assertTrue(
            policy.enforce(self.context,
                           'create_port:binding:vnic_type', self.target))
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'create_port:binding:vnic_type',
            self.alt_target)

    def test_create_port_with_allowed_address_pairs(self):
        self._assert_network_owner_policy('create_port:allowed_address_pairs')

    def test_create_port_with_allowed_address_pairs_and_mac_address(self):
        self._assert_network_owner_policy(
            'create_port:allowed_address_pairs:mac_address')

    def test_create_port_with_allowed_address_pairs_and_ip_address(self):
        self._assert_network_owner_policy(
            'create_port:allowed_address_pairs:ip_address')

    def test_create_port_with_hints(self):
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce,
            self.context, 'create_port:hints',
            self.target)
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce,
            self.context, 'create_port:hints',
            self.alt_target)

    def test_create_port_with_trusted_field(self):
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce,
            self.context, 'create_port:trusted',
            self.target)
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce,
            self.context, 'create_port:trusted',
            self.alt_target)

    def test_create_port_tags(self):
        self.assertTrue(
            policy.enforce(self.context, 'create_port:tags', self.target))
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'create_port:tags', self.alt_target)

    def test_get_port(self):
        self.assertTrue(
            policy.enforce(self.context, 'get_port', self.target))
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'get_port', self.alt_target)

    def test_get_port_binding_vif_type(self):
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'get_port:binding:vif_type',
            self.target)
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'get_port:binding:vif_type',
            self.alt_target)

    def test_get_port_binding_vif_details(self):
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'get_port:binding:vif_details',
            self.target)
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'get_port:binding:vif_details',
            self.alt_target)

    def test_get_port_binding_host_id(self):
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'get_port:binding:host_id',
            self.target)
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'get_port:binding:host_id',
            self.alt_target)

    def test_get_port_binding_profile(self):
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'get_port:binding:profile',
            self.target)
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'get_port:binding:profile',
            self.alt_target)

    def test_get_port_resource_request(self):
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'get_port:resource_request',
            self.target)
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'get_port:resource_request',
            self.alt_target)

    def test_get_port_hints(self):
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'get_port:hints',
            self.target)
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'get_port:hints',
            self.alt_target)

    def test_get_port_trusted_field(self):
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'get_port:trusted',
            self.target)
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'get_port:trusted',
            self.alt_target)

    def test_get_port_tags(self):
        self.assertTrue(
            policy.enforce(self.context, 'get_port:tags', self.target))
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'get_port:tags', self.alt_target)

    def test_update_port(self):
        self.assertTrue(
            policy.enforce(self.context, 'update_port', self.target))
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'update_port', self.alt_target)

    def test_update_port_with_device_id(self):
        # device_id is restricted to admin and service roles only
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'update_port:device_id',
            self.target)
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'update_port:device_id',
            self.alt_target)

    def test_update_port_with_device_owner(self):
        for device_owner in ('network:test', 'compute:nova', 'Octavia'):
            target, alt_target = self._get_targets_with_device_owner(
                device_owner)
            target_net_alt_target = self.target_net_alt_target.copy()
            target_net_alt_target['device_owner'] = device_owner
            self._assert_denied_network_owner_policy(
                'update_port:device_owner', target, alt_target,
                target_net_alt_target)

    def test_update_port_with_mac_address(self):
        self._assert_network_owner_policy('update_port:mac_address')

    def test_update_port_with_fixed_ips(self):
        self._assert_network_owner_policy('update_port:fixed_ips')

    def test_update_port_with_fixed_ips_and_ip_address(self):
        self._assert_network_owner_policy('update_port:fixed_ips:ip_address')

    def test_update_port_with_fixed_ips_and_subnet_id(self):
        self._assert_network_owner_policy('update_port:fixed_ips:subnet_id')

    def test_update_port_with_port_security_enabled(self):
        self._assert_network_owner_policy('update_port:port_security_enabled')

    def test_update_port_with_binding_host_id(self):
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'update_port:binding:host_id',
            self.target)
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'update_port:binding:host_id',
            self.alt_target)

    def test_update_port_with_binding_profile(self):
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'update_port:binding:profile',
            self.target)
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'update_port:binding:profile',
            self.alt_target)

    def test_update_port_with_binding_vnic_type(self):
        self.assertTrue(
            policy.enforce(self.context,
                           'update_port:binding:vnic_type', self.target))
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'update_port:binding:vnic_type',
            self.alt_target)

    def test_update_port_with_allowed_address_pairs(self):
        self._assert_network_owner_policy('update_port:allowed_address_pairs')

    def test_update_port_with_allowed_address_pairs_and_mac_address(self):
        self._assert_network_owner_policy(
            'update_port:allowed_address_pairs:mac_address')

    def test_update_port_with_allowed_address_pairs_and_ip_address(self):
        self._assert_network_owner_policy(
            'update_port:allowed_address_pairs:ip_address')

    def test_update_port_data_plane_status(self):
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce,
            self.context, 'update_port:data_plane_status', self.target)
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce,
            self.context, 'update_port:data_plane_status', self.alt_target)

    def test_update_port_hints(self):
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce,
            self.context, 'update_port:hints', self.target)
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce,
            self.context, 'update_port:hints', self.alt_target)

    def test_update_port_trusted_field(self):
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce,
            self.context, 'update_port:trusted', self.target)
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce,
            self.context, 'update_port:trusted', self.alt_target)

    def test_update_port_tags(self):
        self.assertTrue(
            policy.enforce(self.context, 'update_port:tags', self.target))
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'update_port:tags', self.alt_target)

    def test_delete_port(self):
        self.assertTrue(
            policy.enforce(self.context, 'delete_port', self.target))
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'delete_port', self.alt_target)

    def test_delete_compute_device_port(self):
        target, alt_target = self._get_targets_with_device_owner(
            'compute:test')
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'delete_port', target)
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'delete_port', alt_target)

    def test_delete_baremetal_device_port(self):
        target, alt_target = self._get_targets_with_device_owner(
            'baremetal:test')
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'delete_port', target)
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'delete_port', alt_target)

    def test_delete_manila_device_port(self):
        target, alt_target = self._get_targets_with_device_owner('manila:test')
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'delete_port', target)
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'delete_port', alt_target)

    def test_delete_distributed_device_port(self):
        target, alt_target = self._get_targets_with_device_owner(
            'network:distributed')
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'delete_port', target)
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'delete_port', alt_target)

    def test_delete_network_device_port(self):
        target, alt_target = self._get_targets_with_device_owner(
            'network:test')
        self.assertTrue(
            policy.enforce(self.context, 'delete_port', target))
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'delete_port', alt_target)


class ProjectMemberTests(ProjectManagerTests):

    def setUp(self):
        super().setUp()
        self.context = self.project_member_ctx

    def test_update_port_with_mac_address(self):
        self._assert_denied_network_owner_policy('update_port:mac_address')


class ProjectReaderTests(ProjectMemberTests):

    def setUp(self):
        super().setUp()
        self.context = self.project_reader_ctx

    def test_create_port(self):
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'create_port', self.target)
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'create_port', self.alt_target)

    def test_create_port_with_device_owner(self):
        target = self.target.copy()
        target['device_owner'] = 'network:test'
        alt_target = self.alt_target.copy()
        alt_target['device_owner'] = 'network:test'
        target_net_alt_target = self.target_net_alt_target.copy()
        target_net_alt_target['device_owner'] = 'network:test'
        self._assert_denied_network_owner_policy(
            'create_port:device_owner', target, alt_target,
            target_net_alt_target)

    def test_create_port_with_mac_address(self):
        self._assert_denied_network_owner_policy('create_port:mac_address')

    def test_create_port_with_device_id(self):
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'create_port:device_id',
            self.target)
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'create_port:device_id',
            self.alt_target)

    def test_create_port_with_fixed_ips(self):
        self._assert_denied_network_owner_policy('create_port:fixed_ips')

    def test_create_port_with_fixed_ips_and_subnet_id(self):
        self._assert_denied_network_owner_policy(
            'create_port:fixed_ips:subnet_id')

    def test_create_port_with_port_security_enabled(self):
        self._assert_denied_network_owner_policy(
            'create_port:port_security_enabled')

    def test_create_port_with_allowed_address_pairs(self):
        self._assert_denied_network_owner_policy(
            'create_port:allowed_address_pairs')

    def test_create_port_with_allowed_address_pairs_and_mac_address(self):
        self._assert_denied_network_owner_policy(
            'create_port:allowed_address_pairs:mac_address')

    def test_create_port_with_allowed_address_pairs_and_ip_address(self):
        self._assert_denied_network_owner_policy(
            'create_port:allowed_address_pairs:ip_address')

    def test_create_port_with_fixed_ips_and_ip_address(self):
        self._assert_denied_network_owner_policy(
            'create_port:fixed_ips:ip_address')

    def test_create_port_with_binding_vnic_type(self):
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'create_port:binding:vnic_type',
            self.target)
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'create_port:binding:vnic_type',
            self.alt_target)

    def test_create_port_tags(self):
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'create_port:tags', self.target)
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'create_port:tags', self.alt_target)

    def test_update_port(self):
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'update_port', self.target)
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'update_port', self.alt_target)

    def test_update_port_with_device_owner(self):
        target = self.target.copy()
        target['device_owner'] = 'network:test'
        alt_target = self.alt_target.copy()
        alt_target['device_owner'] = 'network:test'
        target_net_alt_target = self.target_net_alt_target.copy()
        target_net_alt_target['device_owner'] = 'network:test'
        self._assert_denied_network_owner_policy(
            'update_port:device_owner', target, alt_target,
            target_net_alt_target)

    def test_update_port_with_mac_address(self):
        self._assert_denied_network_owner_policy('update_port:mac_address')

    def test_update_port_with_device_id(self):
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'update_port:device_id',
            self.target)
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'update_port:device_id',
            self.alt_target)

    def test_update_port_with_port_security_enabled(self):
        self._assert_denied_network_owner_policy(
            'update_port:port_security_enabled')

    def test_update_port_with_allowed_address_pairs(self):
        self._assert_denied_network_owner_policy(
            'update_port:allowed_address_pairs')

    def test_update_port_with_allowed_address_pairs_and_mac_address(self):
        self._assert_denied_network_owner_policy(
            'update_port:allowed_address_pairs:mac_address')

    def test_update_port_with_allowed_address_pairs_and_ip_address(self):
        self._assert_denied_network_owner_policy(
            'update_port:allowed_address_pairs:ip_address')

    def test_update_port_with_fixed_ips(self):
        self._assert_denied_network_owner_policy('update_port:fixed_ips')

    def test_update_port_with_fixed_ips_and_ip_address(self):
        self._assert_denied_network_owner_policy(
            'update_port:fixed_ips:ip_address')

    def test_update_port_with_fixed_ips_and_subnet_id(self):
        self._assert_denied_network_owner_policy(
            'update_port:fixed_ips:subnet_id')

    def test_update_port_with_binding_vnic_type(self):
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'update_port:binding:vnic_type',
            self.target)
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'update_port:binding:vnic_type',
            self.alt_target)

    def test_update_port_tags(self):
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'update_port:tags', self.target)
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'update_port:tags', self.alt_target)

    def test_delete_port(self):
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'delete_port', self.target)
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'delete_port', self.alt_target)

    def test_delete_network_device_port(self):
        target, alt_target = self._get_targets_with_device_owner(
            'network:test')
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'delete_port', target)
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'delete_port', alt_target)


class ServiceRoleTests(PortAPITestCase):

    def setUp(self):
        super().setUp()
        self.context = self.service_ctx

    def test_create_port(self):
        self.assertTrue(
            policy.enforce(self.context, 'create_port', self.target))

    def test_create_port_with_device_id(self):
        self.assertTrue(
            policy.enforce(self.context, 'create_port:device_id',
                           self.target))
        self.assertTrue(
            policy.enforce(self.context, 'create_port:device_id',
                           self.alt_target))

    def test_create_port_with_device_owner(self):
        self.assertTrue(
            policy.enforce(
                self.context, 'create_port:device_owner', self.target))

    def test_create_port_with_mac_address(self):
        self.assertTrue(
            policy.enforce(
                self.context, 'create_port:mac_address', self.target))

    def test_create_port_with_fixed_ips(self):
        self.assertTrue(
            policy.enforce(
                self.context, 'create_port:fixed_ips', self.target))

    def test_create_port_with_fixed_ips_and_ip_address(self):
        self.assertTrue(
            policy.enforce(
                self.context, 'create_port:fixed_ips:ip_address', self.target))

    def test_create_port_with_fixed_ips_and_subnet_id(self):
        self.assertTrue(
            policy.enforce(
                self.context, 'create_port:fixed_ips:subnet_id', self.target))

    def test_create_port_with_port_security_enabled(self):
        self.assertTrue(
            policy.enforce(
                self.context, 'create_port:port_security_enabled',
                self.target))

    def test_create_port_with_binding_host_id(self):
        self.assertTrue(
            policy.enforce(self.context,
                           'create_port:binding:host_id', self.target))

    def test_create_port_with_binding_profile(self):
        self.assertTrue(
            policy.enforce(self.context,
                           'create_port:binding:profile', self.target))

    def test_create_port_with_binding_vnic_type(self):
        self.assertTrue(
            policy.enforce(self.context,
                           'create_port:binding:vnic_type', self.target))

    def test_create_port_with_allowed_address_pairs(self):
        self.assertTrue(
            policy.enforce(
                self.context, 'create_port:allowed_address_pairs',
                self.target))

    def test_create_port_with_allowed_address_pairs_and_mac_address(self):
        self.assertTrue(
            policy.enforce(
                self.context, 'create_port:allowed_address_pairs:mac_address',
                self.alt_target))

    def test_create_port_with_allowed_address_pairs_and_ip_address(self):
        self.assertTrue(
            policy.enforce(
                self.context, 'create_port:allowed_address_pairs:ip_address',
                self.target))

    def test_create_port_tags(self):
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce,
            self.context, 'create_port:tags',
            self.target)

    def test_get_port(self):
        self.assertTrue(
            policy.enforce(self.context, 'get_port', self.target))

    def test_get_port_binding_vif_type(self):
        self.assertTrue(
            policy.enforce(self.context,
                           'get_port:binding:vif_type', self.target))

    def test_get_port_binding_vif_details(self):
        self.assertTrue(
            policy.enforce(self.context,
                           'get_port:binding:vif_details', self.target))

    def test_get_port_binding_host_id(self):
        self.assertTrue(
            policy.enforce(self.context,
                           'get_port:binding:host_id', self.target))

    def test_get_port_binding_profile(self):
        self.assertTrue(
            policy.enforce(self.context,
                           'get_port:binding:profile', self.target))

    def test_get_port_resource_request(self):
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'get_port:resource_request',
            self.target)

    def test_update_port(self):
        self.assertTrue(
            policy.enforce(self.context, 'update_port', self.target))

    def test_update_port_with_device_id(self):
        self.assertTrue(
            policy.enforce(self.context, 'update_port:device_id',
                           self.target))
        self.assertTrue(
            policy.enforce(self.context, 'update_port:device_id',
                           self.alt_target))

    def test_update_port_with_device_owner(self):
        self.assertTrue(
            policy.enforce(
                self.context, 'update_port:device_owner', self.target))

    def test_update_port_with_mac_address(self):
        self.assertTrue(
            policy.enforce(
                self.context, 'update_port:mac_address', self.target))

    def test_update_port_with_fixed_ips(self):
        self.assertTrue(
            policy.enforce(
                self.context, 'update_port:fixed_ips', self.target))

    def test_update_port_with_fixed_ips_and_ip_address(self):
        self.assertTrue(
            policy.enforce(
                self.context, 'update_port:fixed_ips:ip_address', self.target))

    def test_update_port_with_fixed_ips_and_subnet_id(self):
        self.assertTrue(
            policy.enforce(
                self.context, 'update_port:fixed_ips:subnet_id', self.target))

    def test_update_port_with_port_security_enabled(self):
        self.assertTrue(
            policy.enforce(
                self.context, 'update_port:port_security_enabled',
                self.target))

    def test_update_port_with_binding_host_id(self):
        self.assertTrue(
            policy.enforce(self.context,
                           'update_port:binding:host_id', self.target))

    def test_update_port_with_binding_profile(self):
        self.assertTrue(
            policy.enforce(self.context,
                           'update_port:binding:profile', self.target))

    def test_update_port_with_binding_vnic_type(self):
        self.assertTrue(
            policy.enforce(
                self.context, 'update_port:binding:vnic_type', self.target))

    def test_update_port_with_allowed_address_pairs(self):
        self.assertTrue(
            policy.enforce(
                self.context, 'update_port:allowed_address_pairs',
                self.target))

    def test_update_port_with_allowed_address_pairs_and_mac_address(self):
        self.assertTrue(
            policy.enforce(
                self.context, 'update_port:allowed_address_pairs:mac_address',
                self.target))

    def test_update_port_with_allowed_address_pairs_and_ip_address(self):
        self.assertTrue(
            policy.enforce(
                self.context, 'update_port:allowed_address_pairs:ip_address',
                self.target))

    def test_update_port_data_plane_status(self):
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce,
            self.context, 'update_port:data_plane_status', self.target)

    def test_delete_port(self):
        self.assertTrue(
            policy.enforce(self.context, 'delete_port', self.target))

    def test_delete_compute_device_port(self):
        target, alt_target = self._get_targets_with_device_owner(
            'compute:test')
        self.assertTrue(
            policy.enforce(self.context, 'delete_port', target))
        self.assertTrue(
            policy.enforce(self.context, 'delete_port', alt_target))

    def test_delete_baremetal_device_port(self):
        target, alt_target = self._get_targets_with_device_owner(
            'baremetal:test')
        self.assertTrue(
            policy.enforce(self.context, 'delete_port', target))
        self.assertTrue(
            policy.enforce(self.context, 'delete_port', alt_target))

    def test_delete_manila_device_port(self):
        target, alt_target = self._get_targets_with_device_owner('manila:test')
        self.assertTrue(
            policy.enforce(self.context, 'delete_port', target))
        self.assertTrue(
            policy.enforce(self.context, 'delete_port', alt_target))

    def test_delete_distributed_device_port(self):
        target, alt_target = self._get_targets_with_device_owner(
            'network:distributed')
        self.assertTrue(
            policy.enforce(self.context, 'delete_port', target))
        self.assertTrue(
            policy.enforce(self.context, 'delete_port', alt_target))

    def test_delete_network_device_port(self):
        target, alt_target = self._get_targets_with_device_owner(
            'network:test')
        self.assertTrue(
            policy.enforce(self.context, 'delete_port', target))
        self.assertTrue(
            policy.enforce(self.context, 'delete_port', alt_target))


class ProjectMemberServiceTokenTests(PortAPITestCase):

    def setUp(self):
        super().setUp()
        self.context = self.project_member_service_token_ctx

    def test_delete_port(self):
        self.assertTrue(
            policy.enforce(self.context, 'delete_port', self.target))
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'delete_port', self.alt_target)

    def test_delete_compute_device_port(self):
        target, alt_target = self._get_targets_with_device_owner(
            'compute:test')
        self.assertTrue(
            policy.enforce(self.context, 'delete_port', target))
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'delete_port', alt_target)

    def test_delete_baremetal_device_port(self):
        target, alt_target = self._get_targets_with_device_owner(
            'baremetal:test')
        self.assertTrue(
            policy.enforce(self.context, 'delete_port', target))
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'delete_port', alt_target)

    def test_delete_manila_device_port(self):
        target, alt_target = self._get_targets_with_device_owner(
            'manila:test')
        self.assertTrue(
            policy.enforce(self.context, 'delete_port', target))
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'delete_port', alt_target)

    def test_delete_distributed_device_port(self):
        target, alt_target = self._get_targets_with_device_owner(
            'network:distributed')
        self.assertTrue(
            policy.enforce(self.context, 'delete_port', target))
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'delete_port', alt_target)

    def test_delete_network_device_port(self):
        target, alt_target = self._get_targets_with_device_owner(
            'network:test')
        self.assertTrue(
            policy.enforce(self.context, 'delete_port', target))
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'delete_port', alt_target)

    def test_create_port_with_device_id(self):
        self.assertTrue(
            policy.enforce(self.context, 'create_port:device_id',
                           self.target))
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'create_port:device_id',
            self.alt_target)

    def test_update_port_with_device_id(self):
        self.assertTrue(
            policy.enforce(self.context, 'update_port:device_id',
                           self.target))
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'update_port:device_id',
            self.alt_target)

    def test_create_port_with_device_owner(self):
        target, alt_target = self._get_targets_with_device_owner(
            'compute:nova')
        self.assertTrue(
            policy.enforce(self.context, 'create_port:device_owner', target))
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'create_port:device_owner',
            alt_target)

    def test_update_port_with_device_owner(self):
        target, alt_target = self._get_targets_with_device_owner(
            'compute:nova')
        self.assertTrue(
            policy.enforce(self.context, 'update_port:device_owner', target))
        self.assertRaises(
            base_policy.PolicyNotAuthorized,
            policy.enforce, self.context, 'update_port:device_owner',
            alt_target)
