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

from neutron_lib import context
from oslo_utils import timeutils
from oslo_utils import uuidutils

from neutron.common.ovn import constants as ovn_const
from neutron.common.ovn import utils as ovn_utils
from neutron.plugins.ml2.drivers.ovn.agent import neutron_agent
from neutron.tests import base
from neutron.tests.unit.db import test_agents_db
from neutron.tests.unit import fake_resources as fakes
from neutron.tests.unit import testlib_api


def make_chassis_private(name=None, hostname='test-host', gw_chassis=False,
                         external_ids=None):
    name = name or uuidutils.generate_uuid()
    other_config = {}
    if gw_chassis:
        other_config = {'ovn-cms-options': 'enable-chassis-as-gw'}
    chassis = fakes.FakeOvsdbRow.create_one_ovsdb_row(
        attrs={'other_config': other_config,
               'hostname': hostname,
               'name': name})
    return fakes.FakeOvsdbRow.create_one_ovsdb_row(
        attrs={'name': name,
               'chassis': [chassis],
               'external_ids': external_ids or {}})


class TestNeutronAgentState(base.BaseTestCase):

    def _make_chassis_private(self, **kwargs):
        return make_chassis_private(**kwargs)

    def test_controller_agent_state(self):
        ch_private = self._make_chassis_private(hostname='compute-0')
        agent = neutron_agent.ControllerAgent(ch_private)
        state = agent.agent_state()
        self.assertEqual(ovn_const.OVN_CONTROLLER_AGENT, state['agent_type'])
        self.assertEqual('ovn-controller', state['binary'])
        self.assertEqual('compute-0', state['host'])
        self.assertEqual('n/a', state['topic'])
        self.assertEqual(ch_private.name, state['id'])
        self.assertIn('chassis_name', state['configurations'])
        self.assertNotIn('alive', state)
        self.assertNotIn('start_flag', state)

    def test_gateway_agent_state(self):
        ch_private = self._make_chassis_private(
            hostname='gw-0', gw_chassis=True)
        agent = neutron_agent.ControllerAgent(ch_private)
        self.assertIsInstance(agent, neutron_agent.ControllerGatewayAgent)
        state = agent.agent_state()
        self.assertEqual(ovn_const.OVN_CONTROLLER_GW_AGENT,
                         state['agent_type'])

    def test_ovn_neutron_agent_state(self):
        ext_ids = {ovn_const.OVN_AGENT_NEUTRON_ID_KEY: 'neutron-uuid'}
        ch_private = self._make_chassis_private(
            hostname='compute-2', external_ids=ext_ids)
        agent = neutron_agent.OVNNeutronAgent(ch_private)
        state = agent.agent_state()
        self.assertEqual(ovn_const.OVN_NEUTRON_AGENT, state['agent_type'])
        self.assertEqual('neutron-ovn-agent', state['binary'])
        self.assertEqual('compute-2', state['host'])
        self.assertEqual('neutron-uuid', state['id'])

    def test_controller_agent_id_is_chassis_name(self):
        name = uuidutils.generate_uuid()
        ch_private = self._make_chassis_private(name=name)
        agent = neutron_agent.ControllerAgent(ch_private)
        self.assertEqual(name, agent.agent_id)
        self.assertEqual(name, agent.agent_state()['id'])

    def test_controller_agent_id_non_uuid_chassis_name(self):
        # The OVN Chassis name (OVS "system-id") can be any string, e.g. the
        # hostname. The agent ID stored in the Neutron DB must be a UUID.
        ch_private = self._make_chassis_private(
            name='compute-0', hostname='compute-0', gw_chassis=True)
        state = neutron_agent.ControllerAgent(ch_private).agent_state()
        self.assertEqual(ovn_utils.get_controller_agent_id('compute-0'),
                         state['id'])
        self.assertEqual('compute-0', state['configurations']['chassis_name'])

    def test_agent_state_has_required_keys(self):
        ch_private = self._make_chassis_private()
        agent = neutron_agent.ControllerAgent(ch_private)
        state = agent.agent_state()
        for key in ('agent_type', 'binary', 'host', 'topic', 'id',
                    'configurations'):
            self.assertIn(key, state, f'Missing key: {key}')

    def test_description_from_external_ids(self):
        ext_ids = {ovn_const.OVN_AGENT_DESC_KEY: 'my description'}
        ch_private = self._make_chassis_private(external_ids=ext_ids)
        agent = neutron_agent.ControllerAgent(ch_private)
        self.assertEqual('my description', agent.agent_state()['description'])

    def test_description_default_empty(self):
        ch_private = self._make_chassis_private()
        agent = neutron_agent.ControllerAgent(ch_private)
        self.assertEqual('', agent.agent_state()['description'])

    def test_deleted_chassis_sentinel(self):
        ch_private = fakes.FakeOvsdbRow.create_one_ovsdb_row(
            attrs={'name': 'orphan',
                   'chassis': [],
                   'external_ids': {}})
        agent = neutron_agent.ControllerAgent(ch_private)
        self.assertEqual(neutron_agent.DeletedChassis, agent.chassis)

    def test_from_type(self):
        ch_private = self._make_chassis_private()
        agent = neutron_agent.NeutronAgent.from_type(
            ovn_const.OVN_CONTROLLER_AGENT, ch_private)
        self.assertIsInstance(agent, neutron_agent.ControllerAgent)

    def test_chassis_private_keys(self):
        self.assertEqual(
            (), neutron_agent.ControllerAgent.chassis_private_keys)
        self.assertEqual(
            (), neutron_agent.ControllerGatewayAgent.chassis_private_keys)
        self.assertEqual(ovn_const.OVN_AGENT_NEUTRON_KEYS,
                         neutron_agent.OVNNeutronAgent.chassis_private_keys)

    def test_subclass_without_chassis_private_keys_fails(self):
        missing_type = 'Missing keys agent'

        def _define_missing():
            class MissingKeysAgent(neutron_agent.NeutronAgent):
                agent_type = missing_type
                binary = 'missing-agent'

                @staticmethod
                def id_from_chassis_private(chassis_private):
                    return None

                @property
                def agent_id(self):
                    return None

                @property
                def description(self):
                    return ''

            return MissingKeysAgent

        self.assertRaises(TypeError, _define_missing)
        self.assertNotIn(missing_type, neutron_agent.NeutronAgent.types)

    def test_subclass_with_invalid_chassis_private_keys_fails(self):
        invalid_type = 'Invalid keys agent'

        def _define_string_keys():
            class StringKeysAgent(neutron_agent.NeutronAgent):
                agent_type = invalid_type
                binary = 'string-agent'
                chassis_private_keys = 'neutron:single-key'

                @staticmethod
                def id_from_chassis_private(chassis_private):
                    return None

                @property
                def agent_id(self):
                    return None

                @property
                def description(self):
                    return ''

            return StringKeysAgent

        self.assertRaises(TypeError, _define_string_keys)
        self.assertNotIn(invalid_type, neutron_agent.NeutronAgent.types)


class TestNeutronAgentDb(testlib_api.SqlTestCase):
    """Store the OVN agents in the Neutron DB, as the ML2/OVN driver does."""

    # The OVN Chassis name (OVS "system-id") is not required to be a UUID.
    CHASSIS_NAMES = (uuidutils.generate_uuid(), 'compute-0',
                     'compute-0.example.org')

    def setUp(self):
        super().setUp()
        self.context = context.get_admin_context()
        self.plugin = test_agents_db.FakePlugin()

    def test_create_or_update_controller_agent(self):
        for name in self.CHASSIS_NAMES:
            with self.subTest(name=name):
                ch_private = make_chassis_private(name=name, hostname=name)
                state = neutron_agent.ControllerAgent(
                    ch_private).agent_state()
                # Create and then update the agent.
                for _ in range(2):
                    self.plugin.create_or_update_agent(
                        self.context, state, timeutils.utcnow())

                agent = self.plugin.get_agent(self.context, state['id'])
                self.assertEqual(name, agent['host'])
                self.assertEqual(ovn_const.OVN_CONTROLLER_AGENT,
                                 agent['agent_type'])
                self.assertEqual(
                    name, agent['configurations']['chassis_name'])

    def test_update_controller_agent_by_chassis(self):
        # E.g. ChassisAgentDownEvent: the agent is updated using only the
        # Chassis_Private row.
        controller_agent = neutron_agent.ControllerAgent
        for name in self.CHASSIS_NAMES:
            with self.subTest(name=name):
                ch_private = make_chassis_private(name=name, hostname=name)
                self.plugin.create_or_update_agent(
                    self.context,
                    controller_agent(ch_private).agent_state(),
                    timeutils.utcnow())
                agent_id = controller_agent.id_from_chassis_private(
                    ch_private)
                self.plugin.update_agent(
                    self.context, agent_id,
                    {'agent': {'description': 'updated'}})
                self.assertEqual(
                    'updated',
                    self.plugin.get_agent(
                        self.context, agent_id)['description'])
