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

import random
from unittest import mock

from neutron.tests import base

from neutron.common.ovn import constants as ovn_const
from neutron.common.ovn import utils
from neutron.scheduler import l3_ovn_scheduler


class FakeOVNGatewaySchedulerNbOvnIdl:
    def __init__(self, chassis_gateway_mapping, gateway):
        self.chassis_bindings = chassis_gateway_mapping['Chassis_Bindings']
        self.get_all_chassis_gateway_bindings = mock.Mock(
            return_value=self.chassis_bindings)
        self.get_gateway_chassis_binding = mock.Mock(
            return_value=chassis_gateway_mapping['Gateways'].get(gateway,
                                                                 None))
        self.get_lrouter_by_lrouter_port = mock.Mock(
            return_value=None)


class FakeOVNGatewaySchedulerFilteringNbOvnIdl(
        FakeOVNGatewaySchedulerNbOvnIdl):
    """Same as the parent but honouring the ``priorities`` filter.

    ``OVNGatewayLeastLoadedScheduler`` only counts the bindings that sit
    on the priorities it asked for, so a fake returning everything would
    hide a wrong priority range. Like ``get_all_chassis_gateway_bindings()``
    it only returns entries for the candidate chassis it was given.
    """

    def __init__(self, chassis_gateway_mapping, gateway):
        super().__init__(chassis_gateway_mapping, gateway)
        self.get_all_chassis_gateway_bindings = mock.Mock(
            side_effect=self._get_all_chassis_gateway_bindings)

    def _get_all_chassis_gateway_bindings(self, chassis_candidate_list=None,
                                          priorities=None):
        bindings = {}
        for chassis in chassis_candidate_list or []:
            bindings[chassis] = [
                (lrp, prio)
                for lrp, prio in self.chassis_bindings.get(chassis, [])
                if priorities is None or prio in priorities]
        return bindings


class FakeOVNGatewaySchedulerSbOvnIdl:
    def __init__(self, chassis_and_azs):
        self.get_chassis_and_azs = mock.Mock(return_value=chassis_and_azs)


def chassis_to_fill(existing_chassis, candidates):
    """Number of chassis appended to an HA_Chassis_Group.

    Mirrors the ``chassis_count`` calculation in
    ``OVNGatewayScheduler._schedule_gateway()``.
    """
    return min(ovn_const.MAX_GW_CHASSIS - len(existing_chassis),
               len(set(candidates) - set(existing_chassis)))


class TestOVNGatewayScheduler(base.BaseTestCase):

    def setUp(self):
        super().setUp()
        self.mock_log = mock.patch.object(l3_ovn_scheduler, 'LOG').start()

        # Overwritten by derived classes
        self.l3_scheduler = None

        # Used for unit tests
        self.new_gateway_name = 'lrp_new'
        self.fake_chassis_gateway_mappings = {
            'None': {'Chassis': [],
                     'Gateways': {'g1': None}},
            'Multiple1': {'Chassis': ['hv1', 'hv2', 'hv3', 'hv4', 'hv5'],
                          'Gateways': {
                              'g1': ['hv1', 'hv2', 'hv4', 'hv3', 'hv5'],
                              'g2': ['hv2', 'hv3', 'hv5', 'hv1', 'hv4'],
                              'g3': ['hv3', 'hv5', 'hv1', 'hv4', 'hv2'],
                              'g4': ['hv4', 'hv1', 'hv2', 'hv5', 'hv3']}},
            'Multiple2': {'Chassis': ['hv1', 'hv2', 'hv3'],
                          'Gateways': {'g1': ['hv1', 'hv2', 'hv3'],
                                       'g2': ['hv2', 'hv1', 'hv3'],
                                       'g3': ['hv2', 'hv1', 'hv3']}},
            'Multiple3': {'Chassis': ['hv1', 'hv2', 'hv3'],
                          'Gateways': {'g1': ['hv3', 'hv2', 'hv1'],
                                       'g2': ['hv2', 'hv1', 'hv3'],
                                       'g3': ['hv2', 'hv1', 'hv3']}},
            'Multiple4': {'Chassis': ['hv1', 'hv2'],
                          'Gateways': {'g1': ['hv1', 'hv2'],
                                       'g2': ['hv1'],
                                       'g3': ['hv1'],
                                       'g4': ['hv1'],
                                       'g5': ['hv1'],
                                       'g6': ['hv1']}},
            'Multiple5': {'Chassis': ['hv1', 'hv2', 'hv3', 'hv4', 'hv5'],
                          'Gateways': {
                              'g1': ['hv1', 'hv2', 'hv3', 'hv4', 'hv5'],
                              'g2': ['hv3', 'hv2', 'hv4', 'hv5', 'hv1'],
                              'g3': ['hv4', 'hv5', 'hv1', 'hv2', 'hv3'],
                              'g4': ['hv5', 'hv1', 'hv2', 'hv3', 'hv4']}},
            'Multiple6': {'Chassis': ['hv1', 'hv2', 'hv3'],
                          'Gateways': {
                              'g1': ['hv1', 'hv2', 'hv3'],
                              'g2': ['hv1', 'hv2', 'hv3'],
                              'g3': ['hv3', 'hv2', 'hv1'],
                              'g4': ['hv3', 'hv2', 'hv1']}}}

        self.fake_chassis_and_azs = {
            'None': {},
            'Multiple1': {},
            'Multiple2': {},
            'Multiple3': {},
            'Multiple4': {},
            'Multiple5': {},
            'Multiple6': {}}

        # Determine the chassis to gateway list bindings
        for details in self.fake_chassis_gateway_mappings.values():
            self.assertNotIn(self.new_gateway_name, details['Gateways'])
            details.setdefault('Chassis_Bindings', {})
            for chassis in details['Chassis']:
                details['Chassis_Bindings'].setdefault(chassis, [])
            highest = ovn_const.HA_CHASSIS_GROUP_HIGHEST_PRIORITY
            for gw, chassis_list in details['Gateways'].items():
                chassis_list = chassis_list or []
                for idx, chassis in enumerate(chassis_list):
                    prio = highest - idx
                    if chassis in details['Chassis_Bindings']:
                        details['Chassis_Bindings'][chassis].append((gw, prio))

    def select(self, chassis_gateway_mapping, gateway_name,
               chassis_and_azs, candidates=None):
        nb_idl = FakeOVNGatewaySchedulerNbOvnIdl(chassis_gateway_mapping,
                                                 gateway_name)
        sb_idl = FakeOVNGatewaySchedulerSbOvnIdl(chassis_and_azs)
        return self.l3_scheduler.select(nb_idl, sb_idl, gateway_name,
                                        candidates=candidates)

    def select_with_existing_chassis(self, chassis_bindings, gateway_name,
                                     candidates, existing_chassis):
        """Schedule keeping ``existing_chassis`` and return the nb_idl."""
        mapping = {'Chassis': candidates, 'Gateways': {},
                   'Chassis_Bindings': chassis_bindings}
        nb_idl = FakeOVNGatewaySchedulerFilteringNbOvnIdl(
            mapping, gateway_name)
        sb_idl = FakeOVNGatewaySchedulerSbOvnIdl({})
        chassis = self.l3_scheduler.select(
            nb_idl, sb_idl, gateway_name, candidates=candidates,
            existing_chassis=existing_chassis)
        return chassis, nb_idl

    def filter_existing_chassis(self, *args, **kwargs):
        return self.l3_scheduler.filter_existing_chassis(
            gw_chassis=kwargs.pop('gw_chassis'), physnet=kwargs.pop('physnet'),
            chassis_physnets=kwargs.pop('chassis_physnets'),
            existing_chassis=kwargs.pop('existing_chassis'),
            az_hints=kwargs.pop('az_hints', []),
            chassis_with_azs=kwargs.pop('chassis_with_azs', {}))


class OVNGatewayChanceScheduler(TestOVNGatewayScheduler):

    def setUp(self):
        super().setUp()
        self.l3_scheduler = l3_ovn_scheduler.OVNGatewayChanceScheduler()

    def test_no_chassis_available_for_existing_gateway(self):
        mapping = self.fake_chassis_gateway_mappings['None']
        chassis_and_azs = self.fake_chassis_and_azs['None']
        gateway_name = random.choice(list(mapping['Gateways'].keys()))
        chassis = self.select(mapping, gateway_name, chassis_and_azs,
                              candidates=mapping['Chassis'])
        self.assertIsNone(chassis)

    def test_no_chassis_available_for_new_gateway(self):
        mapping = self.fake_chassis_gateway_mappings['None']
        chassis_and_azs = self.fake_chassis_and_azs['None']
        gateway_name = self.new_gateway_name
        chassis = self.select(mapping, gateway_name, chassis_and_azs,
                              candidates=mapping['Chassis'])
        self.assertIsNone(chassis)

    def test_random_chassis_available_for_new_gateway(self):
        mapping = self.fake_chassis_gateway_mappings['Multiple1']
        chassis_and_azs = self.fake_chassis_and_azs['Multiple1']
        gateway_name = self.new_gateway_name
        chassis = self.select(mapping, gateway_name, chassis_and_azs,
                              candidates=mapping['Chassis'])
        self.assertCountEqual(chassis, mapping.get('Chassis'))

    def test_no_candidates_provided(self):
        mapping = self.fake_chassis_gateway_mappings['None']
        chassis_and_azs = self.fake_chassis_and_azs['None']
        gateway_name = self.new_gateway_name
        chassis = self.select(mapping, gateway_name, chassis_and_azs)
        self.assertIsNone(chassis)
        self.mock_log.warning.assert_called_once_with(
            'Gateway %s was not scheduled on any chassis, no candidates are '
            'available', gateway_name)

    def test_filter_existing_chassis(self):
        # filter_existing_chassis is scheduler independent, but calling
        # it from Base class didnt seem right. Also, there is no need to have
        # another test in LeastLoadedScheduler.
        chassis_physnets = {'temp': ['phys-network-0', 'phys-network-1']}
        # Check if invalid chassis is removed
        self.assertEqual(
            ['temp'], self.filter_existing_chassis(
                gw_chassis=["temp"],
                physnet='phys-network-1',
                chassis_physnets=chassis_physnets,
                existing_chassis=['temp', None]))
        # Check if invalid is removed -II
        self.assertFalse(
            self.filter_existing_chassis(
                gw_chassis=["temp"],
                physnet='phys-network-1',
                chassis_physnets=chassis_physnets,
                existing_chassis=None))
        # Check if chassis removed when physnet doesnt exist
        self.assertFalse(
            self.filter_existing_chassis(
                gw_chassis=["temp"],
                physnet='phys-network-2',
                chassis_physnets=chassis_physnets,
                existing_chassis=['temp']))
        # Check if chassis removed when it doesnt exist in gw_chassis
        # or in chassis_physnets
        self.assertFalse(
            self.filter_existing_chassis(
                gw_chassis=["temp1"],
                physnet='phys-network-2',
                chassis_physnets=chassis_physnets,
                existing_chassis=['temp']))


class OVNGatewayChanceSchedulerWithAZ(OVNGatewayChanceScheduler):

    def setUp(self):
        super().setUp()

        self.fake_chassis_and_azs = {
            'None': {},
            'Multiple1': {'hv1': {'az-1'},
                          'hv2': {'az-0'},
                          'hv3': {'az-0'},
                          'hv4': {'az-0'},
                          'hv5': {'az-0'}},
            'Multiple2': {},
            'Multiple3': {},
            'Multiple4': {},
            'Multiple5': {},
            'Multiple6': {}}


class OVNGatewayLeastLoadedScheduler(TestOVNGatewayScheduler):

    def setUp(self):
        super().setUp()
        self.l3_scheduler = l3_ovn_scheduler.OVNGatewayLeastLoadedScheduler()

    def test_no_chassis_available_for_existing_gateway(self):
        mapping = self.fake_chassis_gateway_mappings['None']
        chassis_and_azs = self.fake_chassis_and_azs['None']
        gateway_name = random.choice(list(mapping['Gateways'].keys()))
        chassis = self.select(mapping, gateway_name, chassis_and_azs,
                              candidates=mapping['Chassis'])
        self.assertIsNone(chassis)

    def test_no_chassis_available_for_new_gateway(self):
        mapping = self.fake_chassis_gateway_mappings['None']
        chassis_and_azs = self.fake_chassis_and_azs['None']
        gateway_name = self.new_gateway_name
        chassis = self.select(mapping, gateway_name, chassis_and_azs,
                              candidates=mapping['Chassis'])
        self.assertIsNone(chassis)

    def test_least_loaded_chassis_available_for_new_gateway1(self):
        mapping = self.fake_chassis_gateway_mappings['Multiple1']
        chassis_and_azs = self.fake_chassis_and_azs['Multiple1']
        gateway_name = self.new_gateway_name
        chassis = self.select(mapping, gateway_name, chassis_and_azs,
                              candidates=mapping['Chassis'])
        self.assertCountEqual(chassis, mapping.get('Chassis'))
        # least loaded will be the first one in the list,
        # networking-ovn will assign highest priority to this first element
        self.assertEqual(['hv5', 'hv4', 'hv3', 'hv2', 'hv1'], chassis)

    def test_least_loaded_chassis_available_for_new_gateway2(self):
        mapping = self.fake_chassis_gateway_mappings['Multiple2']
        chassis_and_azs = self.fake_chassis_and_azs['Multiple2']
        gateway_name = self.new_gateway_name
        chassis = self.select(mapping, gateway_name, chassis_and_azs,
                              candidates=mapping['Chassis'])
        # hv3 will have highest priority
        self.assertEqual(chassis[0], 'hv3')
        self.assertIn(chassis[1], ['hv1', 'hv2', 'hv3'])
        self.assertIn(chassis[2], ['hv1', 'hv2', 'hv3'])

    def test_least_loaded_chassis_available_for_new_gateway3(self):
        mapping = self.fake_chassis_gateway_mappings['Multiple3']
        chassis_and_azs = self.fake_chassis_and_azs['Multiple3']
        gateway_name = self.new_gateway_name
        chassis = self.select(mapping, gateway_name, chassis_and_azs,
                              candidates=mapping['Chassis'])
        # least loaded chassis will be in the front of the list
        self.assertEqual(['hv1', 'hv3', 'hv2'], chassis)

    def test_least_loaded_chassis_with_rebalance(self):
        mapping = self.fake_chassis_gateway_mappings['Multiple4']
        chassis_and_azs = self.fake_chassis_and_azs['Multiple4']
        gateway_name = self.new_gateway_name
        chassis = self.select(mapping, gateway_name, chassis_and_azs,
                              candidates=mapping['Chassis'])
        # least loaded chassis will be in the front of the list
        self.assertEqual(['hv2', 'hv1'], chassis)

    def test_least_loaded_chassis_per_priority(self):
        mapping = self.fake_chassis_gateway_mappings['Multiple5']
        chassis_and_azs = self.fake_chassis_and_azs['Multiple5']
        gateway_name = self.new_gateway_name
        chassis = self.select(mapping, gateway_name, chassis_and_azs,
                              candidates=mapping['Chassis'])
        # we should now have the following hv's per priority:
        # p5: hv2 (since it currently does not have p5 ports)
        # p4: hv3 or hv4 (since both currently do not have p4 ports)
        # p3: hv5 (since it currently does not have p3 ports)
        # p2: hv1 (since it currently does not have p2 ports)
        # p1: hv3 or hv4 (since they only have one p1 port;
        #                 cant be hv2 since it was already selected)
        self.assertEqual(chassis[0], 'hv2')
        self.assertIn(chassis[1], ['hv3', 'hv4'])
        self.assertEqual(chassis[2], 'hv5')
        self.assertEqual(chassis[3], 'hv1')
        self.assertIn(chassis[4], ['hv3', 'hv4'])
        self.assertNotEqual(chassis[1], chassis[4])

    def test_least_loaded_chassis_per_priority2(self):
        mapping = self.fake_chassis_gateway_mappings['Multiple6']
        chassis_and_azs = self.fake_chassis_and_azs['Multiple6']
        gateway_name = self.new_gateway_name
        chassis = self.select(mapping, gateway_name, chassis_and_azs,
                              candidates=mapping['Chassis'])
        # we should now have the following hv's per priority:
        # p3: hv2 (since it currently does not have p3 ports)
        # p2: hv1 or hv3 (since both currently do not have p2 ports)
        # p1: hv1 or hv3 (since they only have two p1 ports;
        #                 cant be hv2 since it was already selected)
        self.assertEqual(chassis[0], 'hv2')
        self.assertIn(chassis[1], ['hv1', 'hv3'])
        self.assertIn(chassis[2], ['hv1', 'hv3'])
        self.assertNotEqual(chassis[1], chassis[2])

    def test_existing_chassis_available_for_existing_gateway(self):
        mapping = self.fake_chassis_gateway_mappings['Multiple1']
        chassis_and_azs = self.fake_chassis_and_azs['Multiple1']
        gateway_name = random.choice(list(mapping['Gateways'].keys()))
        chassis = self.select(mapping, gateway_name, chassis_and_azs,
                              candidates=mapping['Chassis'])
        self.assertEqual(ovn_const.MAX_GW_CHASSIS, len(chassis))

    def test_least_loaded_queries_highest_priorities(self):
        mapping = self.fake_chassis_gateway_mappings['Multiple2']
        nb_idl = FakeOVNGatewaySchedulerNbOvnIdl(
            mapping, self.new_gateway_name)
        sb_idl = FakeOVNGatewaySchedulerSbOvnIdl({})
        self.l3_scheduler.select(
            nb_idl, sb_idl, self.new_gateway_name,
            candidates=mapping['Chassis'])
        queried = nb_idl.get_all_chassis_gateway_bindings.call_args.kwargs[
            'priorities']
        highest = ovn_const.HA_CHASSIS_GROUP_HIGHEST_PRIORITY
        self.assertCountEqual(
            [highest, highest - 1, highest - 2], queried)

    def test_least_loaded_ignores_legacy_priorities(self):
        highest = ovn_const.HA_CHASSIS_GROUP_HIGHEST_PRIORITY
        # hv1 only hosts the previous 5..1 priorities. Those are not
        # counted, so hv1 is the least loaded chassis.
        mapping = {
            'Chassis': ['hv1', 'hv2', 'hv3', 'hv4', 'hv5'],
            'Gateways': {},
            'Chassis_Bindings': {
                'hv1': [('g1', 5), ('g2', 4), ('g3', 3)],
                'hv2': [('g4', highest)],
                'hv3': [('g5', highest)],
                'hv4': [('g6', highest)],
                'hv5': [('g7', highest)],
            },
        }
        chassis = self.select(mapping, self.new_gateway_name, {},
                              candidates=mapping['Chassis'])
        self.assertEqual('hv1', chassis[0])

    def test_least_loaded_shifts_priorities_with_existing_chassis(self):
        """The new chassis are appended below the existing ones.

        ``_schedule_gateway()`` keeps ``existing_chassis`` at the top of
        the ``HA_Chassis_Group`` and appends the selected ones below, so
        the priority of the first selected chassis is not
        ``HA_CHASSIS_GROUP_HIGHEST_PRIORITY`` but that value minus the
        number of existing chassis. The scheduler must count the load on
        the priorities the new chassis are going to get, not on the ones
        held by the existing chassis.
        """
        highest = ovn_const.HA_CHASSIS_GROUP_HIGHEST_PRIORITY
        existing_chassis = ['hv1', 'hv2']
        candidates = ['hv1', 'hv2', 'hv3', 'hv4']

        chassis, nb_idl = self.select_with_existing_chassis(
            {}, self.new_gateway_name, candidates, existing_chassis)

        self.assertEqual(existing_chassis, chassis[:len(existing_chassis)])
        queried = nb_idl.get_all_chassis_gateway_bindings.call_args.kwargs[
            'priorities']
        expected = [highest - len(existing_chassis) - idx
                    for idx in range(chassis_to_fill(existing_chassis,
                                                     candidates))]
        self.assertCountEqual(expected, queried)

    def test_least_loaded_ignores_existing_chassis_load(self):
        """The load of the existing chassis must not be counted.

        hv3 is the primary chassis of many routers while hv4 is the third
        chassis of many of them. The two new chassis are appended at the
        third and fourth position, so hv4 is the loaded one and hv3 must
        be selected first.
        """
        highest = ovn_const.HA_CHASSIS_GROUP_HIGHEST_PRIORITY
        existing_chassis = ['hv1', 'hv2']
        candidates = ['hv1', 'hv2', 'hv3', 'hv4']
        chassis_bindings = {
            'hv3': [('lrp-g%d' % idx, highest) for idx in range(5)],
            'hv4': [('lrp-h%d' % idx, highest - len(existing_chassis))
                    for idx in range(5)],
        }

        chassis, _nb_idl = self.select_with_existing_chassis(
            chassis_bindings, self.new_gateway_name, candidates,
            existing_chassis)

        selected = chassis[len(existing_chassis):]
        self.assertEqual(2, len(selected))
        self.assertEqual('hv3', selected[0])
        self.assertEqual('hv4', selected[1])

    def test_least_loaded_existing_chassis_order_preserved(self):
        """Adding a chassis must not reorder what is already scheduled."""
        highest = ovn_const.HA_CHASSIS_GROUP_HIGHEST_PRIORITY
        existing_chassis = ['hv1', 'hv2', 'hv3']
        candidates = existing_chassis + ['hv4', 'hv5']
        chassis_bindings = {
            chassis: [('lrp-g%d' % idx, highest - prio)
                      for idx in range(3)]
            for prio, chassis in enumerate(existing_chassis)}

        chassis, _nb_idl = self.select_with_existing_chassis(
            chassis_bindings, self.new_gateway_name, candidates,
            existing_chassis)

        self.assertEqual(existing_chassis,
                         chassis[:len(existing_chassis)])
        priorities = utils.get_chassis_priority(chassis)
        for idx, chassis_name in enumerate(chassis):
            self.assertEqual(highest - idx, priorities[chassis_name])


class OVNGatewayLeastLoadedSchedulerWithAZ(OVNGatewayLeastLoadedScheduler):

    def setUp(self):
        super().setUp()

        self.fake_chassis_and_azs = {
            'None': {},
            'Multiple1': {'hv1': {'az-0'},
                          'hv2': {'az-0'},
                          'hv3': {'az-1', 'az-3'},
                          'hv4': {'az-2'},
                          'hv5': {'az-1', 'az-2'}},
            'Multiple2': {},
            'Multiple3': {},
            'Multiple4': {},
            'Multiple5': {},
            'Multiple6': {}}

    def test_least_loaded_chassis_available_for_new_gateway1(self):
        mapping = self.fake_chassis_gateway_mappings['Multiple1']
        chassis_and_azs = self.fake_chassis_and_azs['Multiple1']
        gateway_name = self.new_gateway_name
        chassis = self.select(mapping, gateway_name, chassis_and_azs,
                              candidates=mapping['Chassis'])
        self.assertCountEqual(chassis, mapping.get('Chassis'))
        # least loaded will be the first one in the list,
        # networking-ovn will assign highest priority to this first element
        #
        # Order of chassis is now changed to take care of spreading over AZs :
        # hv5 is in az-1 and az-2 so it can stay first (priority order)
        # hv4 is in az-2, already in hv5 so it goes to the remaining
        # hv3 is in az-1, already in hv5 but az-3 is not, so hv3 is the next
        # one
        # hv2 is in az-0 which is new, so it's the next
        # After, hv4 and hv1 are remaining ones, stay in original order.
        self.assertEqual(['hv5', 'hv3', 'hv2', 'hv4', 'hv1'], chassis)
