# Copyright 2018 Red Hat Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License"); you may
# not use this file except in compliance with the License. You may obtain
# a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
# WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
# License for the specific language governing permissions and limitations
# under the License.

from unittest import mock

from oslo_config import cfg
from oslo_upgradecheck.upgradecheck import Code

from neutron.cmd.upgrade_checks import checks
from neutron.common.ovn import exceptions as ovn_exc
from neutron.common.ovn import utils as ovn_utils
from neutron.conf import service
from neutron.tests import base


class TestChecks(base.BaseTestCase):

    def setUp(self):
        super().setUp()
        self.checks = checks.CoreChecks()
        service.register_service_opts(service.SERVICE_OPTS)

    def test_get_checks_list(self):
        self.assertIsInstance(self.checks.get_checks(), list)

    def test_worker_check_good(self):
        cfg.CONF.set_override("rpc_workers", 2)
        result = checks.CoreChecks.worker_count_check(mock.Mock())
        self.assertEqual(Code.SUCCESS, result.code)

    def test_worker_check_rpc_missing(self):
        cfg.CONF.set_override("rpc_workers", None)
        result = checks.CoreChecks.worker_count_check(mock.Mock())
        self.assertEqual(Code.WARNING, result.code)

    def test_network_mtu_check_good(self):
        networks = [
            {'id': 'net-uuid-a', 'mtu': 1500},
            {'id': 'net-uuid-b', 'mtu': 1450}
        ]
        with mock.patch.object(checks, "get_networks", return_value=networks):
            result = checks.CoreChecks.network_mtu_check(
                mock.Mock())
            self.assertEqual(Code.SUCCESS, result.code)

    def test_network_mtu_check_bad(self):
        networks = [
            {'id': 'net-uuid-a', 'mtu': None},
            {'id': 'net-uuid-b', 'mtu': 1500},
        ]
        with mock.patch.object(checks, "get_networks", return_value=networks):
            result = checks.CoreChecks.network_mtu_check(
                mock.Mock())
            self.assertEqual(Code.WARNING, result.code)
            self.assertIn('net-uuid-a', result.details)
            self.assertNotIn('net-uuid-b', result.details)

    def test_nic_switch_agent_min_kernel_check_no_nic_switch_agents(self):
        with mock.patch.object(checks, "get_nic_switch_agents",
                               return_value=[]):
            result = checks.CoreChecks.nic_switch_agent_min_kernel_check(
                mock.Mock())
            self.assertEqual(Code.SUCCESS, result.code)

    def test_nic_switch_agent_min_kernel_check(self):
        agents = [
            {'host': 'Host A'},
            {'host': 'Host B'}
        ]
        with mock.patch.object(checks, "get_nic_switch_agents",
                               return_value=agents):
            result = checks.CoreChecks.nic_switch_agent_min_kernel_check(
                mock.Mock())
            self.assertEqual(Code.WARNING, result.code)
            self.assertIn('Host A', result.details)
            self.assertIn('Host B', result.details)

    def test_port_mac_address_sanity(self):
        cases = ((['ca:fe:ca:fe:ca:fe'], Code.SUCCESS),
                 (['ca:fe:ca:fe:ca:f'], Code.WARNING))
        with mock.patch.object(
                checks, 'port_mac_addresses') \
                as mock_port_mac_addresses:
            for mac_addresses, returned_code in cases:
                mock_port_mac_addresses.return_value = mac_addresses
                result = checks.CoreChecks.port_mac_address_sanity(mock.ANY)
                self.assertEqual(returned_code, result.code)

    def test_networksegments_unique_constraint_check(self):
        cases = ([0, Code.SUCCESS], [1, Code.WARNING])
        with mock.patch.object(
                checks, 'get_duplicate_network_segment_count') as mock_count:
            for count, returned_code in cases:
                mock_count.return_value = count
                result = checks.CoreChecks.\
                    networksegments_unique_constraint_check(mock.ANY)
                self.assertEqual(returned_code, result.code)

    def test_port_binding_profile_sanity(self):
        new_format = {"allocation":
                      {"397aec7a-1f69-11ec-9f1a-7b14e597e275":
                       "41d7391e-1f69-11ec-a899-8f9d6d950f8d"}}
        old_format = {"allocation": "41d7391e-1f69-11ec-a899-8f9d6d950f8d"}
        cases = (([new_format], Code.SUCCESS),
                 ([old_format], Code.FAILURE))
        with mock.patch.object(
                checks, 'port_binding_profiles') \
                as mock_port_binding_profiles:
            for profile, returned_code in cases:
                mock_port_binding_profiles.return_value = profile
                result = checks.CoreChecks.port_binding_profile_sanity(
                    mock.ANY)
                self.assertEqual(returned_code, result.code)

    def test_floatingip_inherit_qos_from_network(self):
        cases = ([[], mock.ANY, Code.SUCCESS],
                 [['net1'], 0, Code.SUCCESS],
                 [['net1'], 1, Code.WARNING])
        with mock.patch.object(
                checks, 'get_external_networks_with_qos_policies') \
                as mock_nets, \
                mock.patch.object(checks,
                                  'get_fip_per_network_without_qos_policies') \
                as mock_fips:
            for _nets, _fips, returned_code in cases:
                mock_nets.return_value = _nets
                mock_fips.return_value = _fips
                result = checks.CoreChecks. \
                    floatingip_inherit_qos_from_network(mock.ANY)
                self.assertEqual(returned_code, result.code)

    def test_extra_dhcp_options_check_all_good(self):
        with mock.patch.object(
                checks, 'get_extra_dhcp_opts') as get_extra_dhcp_opts_mock:
            get_extra_dhcp_opts_mock.return_value = [
                mock.Mock(port_id="port-1", opt_name='foo', opt_value='bar')]
            result = checks.CoreChecks.extra_dhcp_options_check(mock.ANY)
            self.assertEqual(Code.SUCCESS, result.code)

    def test_extra_dhcp_options_check_bad_name(self):
        with mock.patch.object(
                checks, 'get_extra_dhcp_opts') as get_extra_dhcp_opts_mock:
            get_extra_dhcp_opts_mock.return_value = [
                mock.Mock(port_id='good',
                          opt_name='foo',
                          opt_value='bar'),
                mock.Mock(port_id='bad-name',
                          opt_name='foo\nfoo',
                          opt_value='bar')]
            result = checks.CoreChecks.extra_dhcp_options_check(mock.ANY)
            self.assertEqual(Code.WARNING, result.code)

    def test_extra_dhcp_options_check_bad_value(self):
        with mock.patch.object(
                checks, 'get_extra_dhcp_opts') as get_extra_dhcp_opts_mock:
            get_extra_dhcp_opts_mock.return_value = [
                mock.Mock(port_id='good',
                          opt_name='foo',
                          opt_value='bar'),
                mock.Mock(port_id='bad-value',
                          opt_name='foo',
                          opt_value='bar\nbar')]
            result = checks.CoreChecks.extra_dhcp_options_check(mock.ANY)
            self.assertEqual(Code.WARNING, result.code)

    @mock.patch.object(checks, 'get_duplicated_ha_networks_per_project')
    def test_duplicated_ha_network_per_project_check_success(self,
                                                             mock_ha_nets):
        mock_ha_nets.return_value = []
        result = checks.CoreChecks.duplicated_ha_network_per_project_check(
            mock.ANY)
        self.assertEqual(Code.SUCCESS, result.code)

    @mock.patch.object(checks, 'get_duplicated_ha_networks_per_project')
    def test_duplicated_ha_network_per_project_check_warning(self,
                                                             mock_ha_nets):
        mock_ha_nets.return_value = [
            {'project_id': 'project1', 'network_id': 'net1'},
            {'project_id': 'project1', 'network_id': 'net2'},
        ]
        result = checks.CoreChecks.duplicated_ha_network_per_project_check(
            mock.ANY)
        self.assertEqual(Code.WARNING, result.code)

    @mock.patch.object(checks, 'get_ovn_client')
    def test_ovn_for_bm_provisioning_over_ipv6_check_native_dhcp_disabled(
            self, mock_get_ovn_client):

        cfg.CONF.set_override(
            'disable_ovn_dhcp_for_baremetal_ports', True, group='ovn')

        result = checks.CoreChecks.ovn_for_bm_provisioning_over_ipv6_check(
            mock.ANY)
        self.assertEqual(Code.SUCCESS, result.code)
        mock_get_ovn_client.assert_not_called()

    @mock.patch.object(checks, 'get_ovn_client')
    def test_ovn_for_bm_provisioning_over_ipv6_check_success(
            self, mock_get_ovn_client):

        ovn_client_mock = mock.Mock(is_ipxe_over_ipv6_supported=True)
        mock_get_ovn_client.return_value = ovn_client_mock
        cfg.CONF.set_override(
            'disable_ovn_dhcp_for_baremetal_ports', False, group='ovn')

        result = checks.CoreChecks.ovn_for_bm_provisioning_over_ipv6_check(
            mock.ANY)
        self.assertEqual(Code.SUCCESS, result.code)
        mock_get_ovn_client.assert_called_once_with()

    @mock.patch.object(checks, 'get_ovn_client')
    def test_ovn_for_bm_provisioning_over_ipv6_check_failed_to_get_ovn_client(
            self, mock_get_ovn_client):

        mock_get_ovn_client.side_effect = RuntimeError
        cfg.CONF.set_override(
            'disable_ovn_dhcp_for_baremetal_ports', False, group='ovn')

        result = checks.CoreChecks.ovn_for_bm_provisioning_over_ipv6_check(
            mock.ANY)
        self.assertEqual(Code.WARNING, result.code)
        mock_get_ovn_client.assert_called_once_with()

    def test_ovn_metadata_agent_check_not_ovn_backend(self):
        cfg.CONF.set_override('mechanism_drivers', 'openvswitch', group='ml2')
        with mock.patch.object(
                checks, 'get_chassis_with_ovn_metadata_agent') as mock_get:
            result = checks.CoreChecks.ovn_metadata_agent_check(mock.ANY)
            self.assertEqual(Code.SUCCESS, result.code)
            mock_get.assert_not_called()

    @mock.patch.object(checks, 'get_chassis_with_ovn_metadata_agent')
    def test_ovn_metadata_agent_check_success(self, mock_get_chassis):
        cfg.CONF.set_override('mechanism_drivers', 'ovn', group='ml2')
        mock_get_chassis.return_value = []
        result = checks.CoreChecks.ovn_metadata_agent_check(mock.ANY)
        self.assertEqual(Code.SUCCESS, result.code)
        mock_get_chassis.assert_called_once_with()

    @mock.patch.object(checks, 'get_chassis_with_ovn_metadata_agent')
    def test_ovn_metadata_agent_check_warning(self, mock_get_chassis):
        cfg.CONF.set_override('mechanism_drivers', 'ovn', group='ml2')
        mock_get_chassis.return_value = ['compute1', 'compute2']
        result = checks.CoreChecks.ovn_metadata_agent_check(mock.ANY)
        self.assertEqual(Code.WARNING, result.code)
        self.assertIn('compute1', result.details)
        self.assertIn('compute2', result.details)

    @mock.patch.object(checks, 'get_chassis_with_ovn_metadata_agent')
    def test_ovn_metadata_agent_check_ovn_connection_error(self,
                                                           mock_get_chassis):
        cfg.CONF.set_override('mechanism_drivers', 'ovn', group='ml2')
        mock_get_chassis.side_effect = RuntimeError
        result = checks.CoreChecks.ovn_metadata_agent_check(mock.ANY)
        self.assertEqual(Code.WARNING, result.code)

    def test_ovn_chassis_name_uuid_check_not_ovn_backend(self):
        cfg.CONF.set_override('mechanism_drivers', 'openvswitch', group='ml2')
        with mock.patch.object(
                checks, 'get_non_uuid_chassis_names') as mock_get:
            result = checks.CoreChecks.ovn_chassis_name_uuid_check(mock.ANY)
            self.assertEqual(Code.SUCCESS, result.code)
            mock_get.assert_not_called()

    @mock.patch.object(checks, 'get_non_uuid_chassis_names')
    def test_ovn_chassis_name_uuid_check_success(self, mock_get_chassis):
        cfg.CONF.set_override('mechanism_drivers', 'ovn', group='ml2')
        mock_get_chassis.return_value = []
        result = checks.CoreChecks.ovn_chassis_name_uuid_check(mock.ANY)
        self.assertEqual(Code.SUCCESS, result.code)
        mock_get_chassis.assert_called_once_with()

    @mock.patch.object(checks, 'get_non_uuid_chassis_names')
    def test_ovn_chassis_name_uuid_check_warning(self, mock_get_chassis):
        cfg.CONF.set_override('mechanism_drivers', 'ovn', group='ml2')
        mock_get_chassis.return_value = ['compute1', 'compute2']
        result = checks.CoreChecks.ovn_chassis_name_uuid_check(mock.ANY)
        self.assertEqual(Code.WARNING, result.code)
        self.assertIn('compute1', result.details)
        self.assertIn('compute2', result.details)

    @mock.patch.object(checks, 'get_non_uuid_chassis_names')
    def test_ovn_chassis_name_uuid_check_ovn_connection_error(
            self, mock_get_chassis):
        cfg.CONF.set_override('mechanism_drivers', 'ovn', group='ml2')
        mock_get_chassis.side_effect = RuntimeError
        result = checks.CoreChecks.ovn_chassis_name_uuid_check(mock.ANY)
        self.assertEqual(Code.WARNING, result.code)

    @mock.patch.object(checks, 'get_ovn_sb_api')
    def test_get_non_uuid_chassis_names(self, mock_sb_api):
        # NOTE: ``name`` is a reserved keyword in ``mock.Mock``, the
        # attribute is set once the mock instance is created.
        mock_chassis = []
        for chassis_name in ('not-a-uuid', 'compute1',
                             'f81d4fae7dec11d0a76500a0c91e6bf6',
                             'f81d4fae-7dec-11d0-a765-00a0c91e6bf6'):
            chassis = mock.Mock()
            chassis.name = chassis_name
            mock_chassis.append(chassis)
        mock_sb_api.return_value.db_list_rows.return_value.execute.\
            return_value = mock_chassis
        names = checks.get_non_uuid_chassis_names()
        mock_sb_api.assert_called_once_with()
        # NOTE: only the canonical dashed 8-4-4-4-12 lowercase form is
        # considered UUID formatted; the 32-digit hex form is flagged
        # because ``get_controller_agent_id()`` derives the agent ID
        # from such a non-canonical chassis name.
        self.assertEqual(
            ['compute1', 'f81d4fae7dec11d0a76500a0c91e6bf6', 'not-a-uuid'],
            names)

    def test_port_forwarding_configuration_check_no_ovn_l3_router(self):
        cfg.CONF.set_override("service_plugins", 'router,some-other-plugin')
        with mock.patch.object(
                ovn_utils,
                'validate_port_forwarding_configuration') as validate_mock:
            result = checks.CoreChecks.ovn_port_forwarding_configuration_check(
                mock.ANY)
            self.assertEqual(Code.SUCCESS, result.code)
            validate_mock.assert_not_called()

    def test_ovn_port_forwarding_configuration_check_ovn_l3_success(self):
        cfg.CONF.set_override("service_plugins", 'ovn-router')
        with mock.patch.object(
                ovn_utils,
                'validate_port_forwarding_configuration') as validate_mock:
            result = checks.CoreChecks.ovn_port_forwarding_configuration_check(
                mock.ANY)
            self.assertEqual(Code.SUCCESS, result.code)
            validate_mock.assert_called_once_with()

    def test_ovn_port_forwarding_configuration_check_ovn_l3_failure(self):
        cfg.CONF.set_override("service_plugins", 'ovn-router')
        with mock.patch.object(
                ovn_utils,
                'validate_port_forwarding_configuration',
                side_effect=ovn_exc.InvalidPortForwardingConfiguration
        ) as validate_mock:
            result = checks.CoreChecks.ovn_port_forwarding_configuration_check(
                mock.ANY)
            self.assertEqual(Code.WARNING, result.code)
            validate_mock.assert_called_once_with()

    def test_tags_over_limit_check_success(self):
        with mock.patch.object(
            checks, 'is_tags_limit_reached_for_any_resource',
            return_value=False
        ) as is_tags_limit_reached_for_any_resource:
            result = checks.CoreChecks.tags_over_limit_check(mock.ANY)
            self.assertEqual(Code.SUCCESS, result.code)
            is_tags_limit_reached_for_any_resource.assert_called_once_with()

    def test_tags_over_limit_check_failure(self):
        with mock.patch.object(
            checks, 'is_tags_limit_reached_for_any_resource',
            return_value=True
        ) as is_tags_limit_reached_for_any_resource:
            result = checks.CoreChecks.tags_over_limit_check(mock.ANY)
            self.assertEqual(Code.WARNING, result.code)
            is_tags_limit_reached_for_any_resource.assert_called_once_with()

    def test_rbac_target_project_check_no_db_connection(self):
        cfg.CONF.set_override('connection', '', group='database')
        result = checks.CoreChecks.rbac_target_project_check(mock.ANY)
        self.assertEqual(Code.WARNING, result.code)

    @mock.patch.object(checks, 'get_rbac_policies_with_invalid_target_project')
    def test_rbac_target_project_check_success(self, mock_get_invalid):
        mock_get_invalid.return_value = []
        result = checks.CoreChecks.rbac_target_project_check(mock.ANY)
        self.assertEqual(Code.SUCCESS, result.code)
        mock_get_invalid.assert_called_once_with()

    @mock.patch.object(checks, 'get_rbac_policies_with_invalid_target_project')
    def test_rbac_target_project_check_warning(self, mock_get_invalid):
        mock_get_invalid.return_value = [
            {'id': 'rbac-1', 'object_type': 'network',
             'object_id': 'net-1', 'target_project': 'my-project-name'},
        ]
        result = checks.CoreChecks.rbac_target_project_check(mock.ANY)
        self.assertEqual(Code.WARNING, result.code)
        self.assertIn('my-project-name', result.details)
        self.assertIn('rbac-1', result.details)
        mock_get_invalid.assert_called_once_with()

    @mock.patch.object(checks, 'get_rbac_policies_with_invalid_target_project')
    def test_rbac_target_project_check_warning_multiple(
            self, mock_get_invalid):
        mock_get_invalid.return_value = [
            {'id': 'rbac-1', 'object_type': 'network',
             'object_id': 'net-1', 'target_project': 'project-name-1'},
            {'id': 'rbac-2', 'object_type': 'qos_policy',
             'object_id': 'qos-1', 'target_project': 'project-name-2'},
        ]
        result = checks.CoreChecks.rbac_target_project_check(mock.ANY)
        self.assertEqual(Code.WARNING, result.code)
        self.assertIn('project-name-1', result.details)
        self.assertIn('project-name-2', result.details)
        self.assertIn('rbac-1', result.details)
        self.assertIn('rbac-2', result.details)
