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
from unittest import mock

import ddt
from neutron_lib.api.definitions import external_net
from neutron_lib.api.definitions import l3 as l3_apidef
from neutron_lib.api.definitions import portbindings
from neutron_lib.api.definitions import provider_net as pnet
from neutron_lib import constants as n_consts
from neutron_lib.plugins import directory
from oslo_db import exception as db_exc
from oslo_utils import uuidutils
from ovsdbapp.backend.ovs_idl import idlutils

from neutron.common.ovn import constants as ovn_const
from neutron.common.ovn import utils as ovn_utils
from neutron.common import utils as n_utils
from neutron.conf.plugins.ml2.drivers.ovn import ovn_conf
from neutron.extensions import l3agentscheduler
from neutron.scheduler import l3_ovn_scheduler as l3_sched
from neutron.tests.functional import base
from neutron.tests.functional.common.ovn import test_utils as ovn_test_utils
from neutron.tests.functional.resources.ovsdb import events


@ddt.ddt
class TestRouter(base.TestOVNFunctionalBase):
    def setUp(self, **kwargs):
        super().setUp(**kwargs)
        self.host1 = uuidutils.generate_uuid()
        self.host2 = uuidutils.generate_uuid()
        self.chassis1 = self.add_fake_chassis(
            self.host1, physical_nets=['physnet1', 'physnet3'],
            enable_chassis_as_gw=True, azs=[], wait_for_agent=True)
        self.chassis2 = self.add_fake_chassis(
            self.host2, physical_nets=['physnet2', 'physnet3'],
            enable_chassis_as_gw=True, azs=[], wait_for_agent=True)
        self.physnet_used = ['physnet1', 'physnet2', 'physnet3']
        self.cr_lrp_pb_event = events.WaitForCrLrpPortBindingEvent()
        self.sb_api.idl.notify_handler.watch_event(self.cr_lrp_pb_event)

    def _create_router(self, name, gw_info=None, az_hints=None,
                       enable_ecmp=None, enable_bfd=None):
        router = {'router':
                  {'name': name,
                   'admin_state_up': True,
                   'project_id': self._project_id}}
        if az_hints:
            router['router']['availability_zone_hints'] = az_hints
        if gw_info:
            router['router']['external_gateway_info'] = gw_info
        if enable_bfd:
            router['router']['enable_default_route_bfd'] = enable_bfd
        if enable_ecmp:
            router['router']['enable_default_route_ecmp'] = enable_ecmp
        return self.l3_plugin.create_router(self.context, router)

    def _add_external_gateways(self, router_id, external_gateways):
        router = {'router': {'external_gateways': external_gateways}}
        return self.l3_plugin.add_external_gateways(
            self.context, router_id, body=router)

    def _remove_external_gateways(self, router_id, external_gateways):
        router = {'router': {'external_gateways': external_gateways}}
        return self.l3_plugin.remove_external_gateways(
            self.context, router_id, body=router)

    def _create_ext_network(self, name, net_type, physnet, seg,
                            gateway, cidr):
        arg_list = (pnet.NETWORK_TYPE, external_net.EXTERNAL,)
        net_arg = {pnet.NETWORK_TYPE: net_type,
                   external_net.EXTERNAL: True}
        if seg:
            arg_list = arg_list + (pnet.SEGMENTATION_ID,)
            net_arg[pnet.SEGMENTATION_ID] = seg
        if physnet:
            arg_list = arg_list + (pnet.PHYSICAL_NETWORK,)
            net_arg[pnet.PHYSICAL_NETWORK] = physnet
        network = self._make_network(self.fmt, name, True, as_admin=True,
                                     arg_list=arg_list, **net_arg)
        if cidr:
            self._make_subnet(self.fmt, network, gateway, cidr,
                              ip_version=n_consts.IP_VERSION_4)
        return network

    def _unset_lrp_gw_chassis(self, ovn_client):
        with ovn_client._nb_idl.transaction(check_error=True) as txn:
            for lrp in self.nb_api.tables['Logical_Router_Port'].rows.values():
                txn.add(ovn_client._nb_idl.update_lrouter_port(
                    lrp.name, ha_chassis_group=[]))

    def _get_gwc_dict(self):
        sched_info = {}
        for row in self.nb_api.db_list_rows("Logical_Router_Port").execute(
                check_error=True):
            if row.ha_chassis_group:
                for hc in row.ha_chassis_group[0].ha_chassis:
                    chassis = sched_info.setdefault(hc.chassis_name, {})
                    chassis[hc.priority] = chassis.get(hc.priority, 0) + 1
        return sched_info

    def _create_routers_wait_pb(self, begin, n, gw_info=None,
                                bind_chassis=None):
        routers = []
        for i in range(begin, n + begin):
            try:
                router = self._create_router('router%d' % i, gw_info=gw_info)
                routers.append(router)
            except db_exc.DBReferenceError:
                # NOTE(ralonsoh): this is a workaround for LP#1956344. There
                # seems to be a bug in SQLite3. The "port" DB object is not
                # persistently stored in the DB and raises a "DBReferenceError"
                # exception occasionally.
                continue

            if bind_chassis:
                gw_port_id = router.get('gw_port_id')
                logical_port = ovn_utils.ovn_cr_lrouter_port_name(gw_port_id)
                self.assertTrue(self.cr_lrp_pb_event.wait(logical_port),
                                msg='lrp %s failed to bind' % logical_port)
                self.sb_api.lsp_bind(logical_port, bind_chassis,
                                     may_exist=True).execute(check_error=True)
        return routers

    def _add_chassis(self, begin, n, physical_nets):
        chassis_added = []
        for i in range(begin, begin + n):
            chassis_added.append(
                self.add_fake_chassis(
                    uuidutils.generate_uuid(),
                    name=f'chassis-{i:02d}',
                    physical_nets=physical_nets,
                    other_config={
                        'ovn-cms-options': 'enable-chassis-as-gw'}))
        return chassis_added

    def _get_router_chassis_priorities(self, router):
        lrp = self.nb_api.lookup(
            'Logical_Router_Port', ovn_utils.ovn_lrouter_port_name(
                router['gw_port_id']))
        self.assertEqual(1, len(lrp.ha_chassis_group))
        return {hc.chassis_name: hc.priority
                for hc in lrp.ha_chassis_group[0].ha_chassis}

    def _bind_router_gateway(self, router, chassis):
        logical_port = ovn_utils.ovn_cr_lrouter_port_name(router['gw_port_id'])
        n_utils.wait_until_true(
            lambda: self.sb_api.db_find_rows(
                'Port_Binding', ('logical_port', '=', logical_port)).execute(
                    check_error=True),
            timeout=10)
        chassis_row = self.sb_api.lookup('Chassis', chassis)
        # lsp_bind(may_exist=True) leaves an existing binding unchanged.
        # Replace it atomically so the failover event retains the old chassis;
        # unbinding first would lose the chassis that needs to be demoted.
        self.sb_api.db_set(
            'Port_Binding', logical_port,
            ('chassis', [chassis_row.uuid]), ('up', [True])).execute(
                check_error=True)

    def _wait_chassis_demoted(self, router, chassis):
        n_utils.wait_until_true(
            lambda: self._get_router_chassis_priorities(router)[chassis] ==
            ovn_const.HA_CHASSIS_GROUP_LOWEST_PRIORITY,
            timeout=10)

    @ddt.data((True, 1), (True, 2), (False, 1))
    @ddt.unpack
    def test_gateway_chassis_failover_priorities(self, enabled, num_routers):
        ovn_conf.cfg.CONF.set_override(
            'reset_crashed_chassis_priority', enabled, group='ovn')
        chassis = [self.chassis1, self.chassis2, self.add_fake_chassis(
            uuidutils.generate_uuid(), physical_nets=['physnet3'],
            enable_chassis_as_gw=True, azs=[])]
        ext_net = self._create_ext_network(
            'ext-failover', 'flat', 'physnet3', None,
            '192.0.2.1', '192.0.2.0/24')
        routers = [self._create_router(
            'router-failover-%s' % idx,
            gw_info={'network_id': ext_net['network']['id']})
            for idx in range(num_routers)]
        priorities = [self._get_router_chassis_priorities(router)
                      for router in routers]

        for router, expected in zip(routers, priorities):
            self.assertCountEqual(chassis, expected)
            self.assertEqual(len(chassis), len(set(expected.values())))
            self.assertGreater(min(expected.values()),
                               ovn_const.HA_CHASSIS_GROUP_LOWEST_PRIORITY)
            active_chassis = max(expected, key=expected.get)
            self._bind_router_gateway(router, active_chassis)

        # Initial bindings must not demote any chassis, including when the
        # feature is enabled. Use the actual scheduler's priorities.
        self.assertEqual(priorities, [self._get_router_chassis_priorities(r)
                                      for r in routers])
        ordered_chassis = sorted(priorities[0], key=priorities[0].get,
                                 reverse=True)
        crashed_chassis, next_chassis = ordered_chassis[:2]

        # There is no ovn-controller/BFD in this fixture. Emulate the SB
        # rebinding caused by a crash, keeping the failed Chassis row in SB.
        # Deleting it would exercise graceful removal/rescheduling instead.
        # Only rebind one router: the failed chassis must be demoted in all
        # its groups even if no rebinding event arrives for the other router.
        self._bind_router_gateway(routers[0], next_chassis)
        if enabled:
            # The demotion happens in PortBindingChassisEvent.run(), before
            # the router gateway port binding updates. Wait only for the
            # effect under test, the HA_Chassis priorities in the NB database;
            # waiting for the port binding updates would be a strictly
            # stronger and much slower condition.
            self._wait_chassis_demoted(routers[0], crashed_chassis)

        for router, original in zip(routers, priorities):
            expected = dict(original)
            if enabled:
                expected[crashed_chassis] = (
                    ovn_const.HA_CHASSIS_GROUP_LOWEST_PRIORITY)
            self.assertEqual(expected,
                             self._get_router_chassis_priorities(router))

        # The crashed chassis remains a candidate on recovery, below the
        # chassis now hosting the gateway; all other priorities are preserved.
        self.assertIsNotNone(self.sb_api.lookup('Chassis', crashed_chassis))
        current = self._get_router_chassis_priorities(routers[0])
        highest = max(current, key=current.get)
        self.assertEqual(next_chassis if enabled else crashed_chassis, highest)

    @ddt.data([], ['az1'])
    def test_gateway_chassis_on_router_gateway_port(self, az_hints):
        ch_name_list = [
            self.add_fake_chassis(
                uuidutils.generate_uuid(), physical_nets=['physnet50'],
                enable_chassis_as_gw=True, azs=az_hints),
            self.add_fake_chassis(
                uuidutils.generate_uuid(), physical_nets=['physnet50'],
                enable_chassis_as_gw=True, azs=az_hints),
        ]
        ext2 = self._create_ext_network(
            'ext2', 'flat', 'physnet50', None, "20.0.0.1", "20.0.0.0/24")
        gw_info = {'network_id': ext2['network']['id']}
        router = self._create_router('router1', gw_info=gw_info,
                                     az_hints=az_hints)
        for row in self.nb_api.tables[
                'Logical_Router_Port'].rows.values():
            chassis = [hc.chassis_name for hc in
                       row.ha_chassis_group[0].ha_chassis]
            self.assertCountEqual(ch_name_list, chassis)
        hcg = self.l3_plugin._ovn_client._nb_idl.lookup(
            'HA_Chassis_Group', ovn_utils.ovn_name(router['id']))
        self.assertEqual(
            router['id'],
            hcg.external_ids[ovn_const.OVN_ROUTER_ID_EXT_ID_KEY]
        )
        self.assertEqual(
            ','.join(az_hints),
            hcg.external_ids[ovn_const.OVN_AZ_HINTS_EXT_ID_KEY]
        )

    def _check_gateway_chassis_candidates(self, candidates,
                                          router_az_hints=None,
                                          physnet='physnet1'):
        # In this test, fake_select() is called once from _create_router()
        # and later from schedule_unhosted_gateways()
        ovn_client = self.l3_plugin._ovn_client
        net_type = 'vlan' if physnet else 'geneve'
        ext1 = self._create_ext_network(
            'ext1', net_type, physnet, 1, "10.0.0.1", "10.0.0.0/24")
        # mock select function and check if it is called with expected
        # candidates.

        def fake_select(*args, **kwargs):
            self.assertCountEqual(candidates, kwargs['candidates'])
            # We are not interested in further processing, let us return
            # a random chassis name to avoid errors. If there are no
            # candidates, this method returns None.
            return ['a-random-chassis'] if candidates else None

        def check_ha_chassis_group(router_id, az_hints):
            lr_name = ovn_utils.ovn_name(router_id)
            hcg = ovn_client._nb_idl.lookup('HA_Chassis_Group', lr_name)
            self.assertEqual(
                router_id,
                hcg.external_ids[ovn_const.OVN_ROUTER_ID_EXT_ID_KEY])
            self.assertEqual(
                ','.join(az_hints or []),
                hcg.external_ids[ovn_const.OVN_AZ_HINTS_EXT_ID_KEY])

        with mock.patch.object(self.l3_plugin.scheduler, 'select',
                               side_effect=fake_select) as plugin_select:
            gw_info = {'network_id': ext1['network']['id']}
            router = self._create_router('router1', gw_info=gw_info,
                                         az_hints=router_az_hints)
            # If the network is tunnelled, the scheduler is not called.
            check = self.assertTrue if physnet else self.assertFalse
            check(plugin_select.called)
            plugin_select.reset_mock()

            # Unset the redirect-chassis so that schedule_unhosted_gateways
            # will try to schedule it.
            self._unset_lrp_gw_chassis(ovn_client)
            self.l3_plugin.schedule_unhosted_gateways()
            check_ha_chassis_group(router['id'], router_az_hints)
            check = self.assertTrue if candidates else self.assertFalse
            check(plugin_select.called)

    def test_gateway_chassis_with_cms_and_bridge_mappings(self):
        # Both chassis1 and chassis3 are having proper bridge mappings,
        # but only chassis1 is having enable-chassis-as-gw.
        # Test if chassis1 is selected as candidate or not.
        self.chassis3 = self.add_fake_chassis(
            uuidutils.generate_uuid(), physical_nets=['physnet1'], azs=[])
        self._check_gateway_chassis_candidates([self.chassis1])

    def test_gateway_chassis_with_cms_and_no_bridge_mappings(self):
        # chassis1 is having proper bridge mappings.
        # chassis3 is having enable-chassis-as-gw, but no bridge mappings.
        self.chassis3 = self.add_fake_chassis(
            uuidutils.generate_uuid(),
            other_config={'ovn-cms-options': 'enable-chassis-as-gw'})
        ovn_client = self.l3_plugin._ovn_client
        ext1 = self._create_ext_network(
            'ext1', 'vlan', 'physnet1', 1, "10.0.0.1", "10.0.0.0/24")
        # As we have 'gateways' in the system, but without required
        # chassis we should not schedule gw in that case at all.
        self._unset_lrp_gw_chassis(ovn_client)
        with mock.patch.object(self.l3_plugin.scheduler, 'select',
                               side_effect=[self.chassis1]):
            gw_info = {'network_id': ext1['network']['id']}
            self._create_router('router1', gw_info=gw_info)

        with mock.patch.object(
                ovn_client._nb_idl, 'update_lrouter_port') as ulrp:
            self.l3_plugin.schedule_unhosted_gateways()
            # Make sure that we don't schedule on chassis3
            # and do not updated the lrp port.
            ulrp.assert_not_called()

    def test_gateway_chassis_with_cms_and_azs(self):
        # Both chassis3 and chassis4 are having azs,
        # but only chassis3's azs is ['ovn'].
        # Test if chassis3 is selected as candidate or not.
        self.chassis3 = self.add_fake_chassis(
            uuidutils.generate_uuid(), physical_nets=['physnet1'],
            azs=['ovn'], enable_chassis_as_gw=True)
        self.chassis4 = self.add_fake_chassis(
            uuidutils.generate_uuid(), physical_nets=['physnet1'],
            azs=['ovn2'], enable_chassis_as_gw=True)
        self._check_gateway_chassis_candidates([self.chassis3],
                                               router_az_hints=['ovn'])

    def test_gateway_chassis_with_cms_and_not_match_azs(self):
        # add chassis3 is having azs [ovn], match router az_hints,
        # if not add chassis3, create router will fail with
        # AvailabilityZoneNotFound. after create will delete if.
        # add chassis4 is having azs [ovn2], not match routers az_hints [ovn]
        self.chassis3 = self.add_fake_chassis(
            uuidutils.generate_uuid(), physical_nets=['physnet1'],
            enable_chassis_as_gw=True)
        self.chassis4 = self.add_fake_chassis(
            uuidutils.generate_uuid(), physical_nets=['physnet1'],
            enable_chassis_as_gw=True, azs=['ovn2'])
        ovn_client = self.l3_plugin._ovn_client
        ext1 = self._create_ext_network(
            'ext1', 'vlan', 'physnet1', 1, "10.0.0.1", "10.0.0.0/24")
        # As we have 'gateways' in the system, but without required
        # chassis we should not schedule gw in that case at all.
        self._unset_lrp_gw_chassis(ovn_client)
        with mock.patch.object(self.l3_plugin.scheduler, 'select',
                               side_effect=[self.chassis1]):
            gw_info = {'network_id': ext1['network']['id']}
            self._create_router('router1', gw_info=gw_info, az_hints=['ovn'])
        self.del_fake_chassis(self.chassis3)
        with mock.patch.object(
                ovn_client._nb_idl, 'update_lrouter_port') as ulrp:
            self.l3_plugin.schedule_unhosted_gateways()
            # Make sure that we don't schedule on chassis3
            # and do not updated the lrp port.
            ulrp.assert_not_called()

    def test_gateway_chassis_with_bridge_mappings_and_no_cms(self):
        # chassis1 is configured with proper bridge mappings,
        # but none of the chassis having enable-chassis-as-gw.
        # Test if chassis1 is selected as candidate or not.
        self._check_gateway_chassis_candidates([self.chassis1])

    def test_gateway_chassis_no_physnet_tunnelled_network(self):
        # The GW network is tunnelled, no physnet defined --> no possible
        # candidates.
        self._check_gateway_chassis_candidates(None, physnet=None)

    def _create_router_with_tunnelled_gw_and_internal_net(self):
        ext1 = self._create_ext_network(
            'ext1', 'geneve', None, None, "10.0.0.1", "10.0.0.0/24")
        gw_info = {'network_id': ext1['network']['id']}
        router = self._create_router('router1', gw_info=gw_info)
        router_id = router['id']

        int_net = self._make_network(self.fmt, 'int1', True)
        int_subnet = self._make_subnet(
            self.fmt, int_net, '20.0.0.1', '20.0.0.0/24',
            ip_version=n_consts.IP_VERSION_4)
        network_id = int_net['network']['id']
        self.l3_plugin.add_router_interface(
            self.context, router_id,
            {'subnet_id': int_subnet['subnet']['id']})
        return router_id, network_id

    def test_link_network_ha_chassis_group_tunnelled_gw_syncs(self):
        # The router's external gateway is on a tunnelled (geneve) network.
        # The GW LRP gets an "HA_Chassis_Group" via centralize_routing.
        # link_network_ha_chassis_group must sync the internal network's
        # unified HA_Chassis_Group from the GW LRP's HCG.
        ovn_client = self.l3_plugin._ovn_client
        router_id, network_id = (
            self._create_router_with_tunnelled_gw_and_internal_net())

        gw_lrps = ovn_client.get_router_gateway_ports(router_id)
        self.assertNotEqual([], gw_lrps[0].ha_chassis_group)
        gw_chassis = sorted(
            hc.chassis_name
            for hc in gw_lrps[0].ha_chassis_group[0].ha_chassis)

        hcg_name = ovn_utils.ovn_name(network_id)
        with ovn_client._nb_idl.transaction(check_error=True) as txn:
            ovn_utils.sync_ha_chassis_group_network_unified(
                self.context, ovn_client._nb_idl, ovn_client._sb_idl,
                network_id, router_id, {self.chassis1: 32767}, txn)
        hcg = self.nb_api.lookup('HA_Chassis_Group', hcg_name)
        self.assertEqual([self.chassis1],
                         [hc.chassis_name for hc in hcg.ha_chassis])

        ovn_client.link_network_ha_chassis_group(
            self.context, network_id, router_id)

        hcg = self.nb_api.lookup('HA_Chassis_Group', hcg_name)
        self.assertEqual(gw_chassis,
                         sorted(hc.chassis_name for hc in hcg.ha_chassis))

    def test_link_network_ha_chassis_group_tunnelled_gw_creates_network_hcg(
            self):
        # Same tunnelled-gateway setup, but with no pre-existing network HCG.
        # link_network_ha_chassis_group must create one synced from the GW
        # LRP's HA_Chassis_Group.
        ovn_client = self.l3_plugin._ovn_client
        router_id, network_id = (
            self._create_router_with_tunnelled_gw_and_internal_net())

        gw_lrps = ovn_client.get_router_gateway_ports(router_id)
        self.assertNotEqual([], gw_lrps[0].ha_chassis_group)
        gw_chassis = sorted(
            hc.chassis_name
            for hc in gw_lrps[0].ha_chassis_group[0].ha_chassis)

        hcg_name = ovn_utils.ovn_name(network_id)
        self.assertIsNone(
            self.nb_api.lookup('HA_Chassis_Group', hcg_name, default=None))

        ovn_client.link_network_ha_chassis_group(
            self.context, network_id, router_id)

        hcg = self.nb_api.lookup('HA_Chassis_Group', hcg_name)
        self.assertEqual(gw_chassis,
                         sorted(hc.chassis_name for hc in hcg.ha_chassis))

    @ddt.data([], ['az1'])
    def test_router_tunnelled_gw_and_gateway_chassis_with_azs(self, az_hints):
        # "chassis1" and "chassis2" do not belong to any AZ; add two more
        # gateway chassis belonging to the AZ "az1".
        az_chassis = []
        for hostname in ('ovs-host3', 'ovs-host4'):
            ch_event = ovn_test_utils.WaitForChassisCreate(hostname)
            self.sb_api.idl.notify_handler.watch_event(ch_event)
            az_chassis.append(self.add_fake_chassis(
                hostname, enable_chassis_as_gw=True, azs=['az1']))
            self.assertTrue(ch_event.wait())

        ext1 = self._create_ext_network(
            'ext1', 'geneve', None, None, "10.0.0.1", "10.0.0.0/24")
        gw_info = {'network_id': ext1['network']['id']}
        router = self._create_router('router1', gw_info=gw_info,
                                     az_hints=az_hints)

        # A router without AZ hints can be hosted on any gateway chassis.
        expected_chassis = list(az_chassis)
        if not az_hints:
            expected_chassis += [self.chassis1, self.chassis2]
        self.assertCountEqual(expected_chassis,
                              self._get_router_chassis_priorities(router))

        # The unified "HA_Chassis_Group" of a network without AZ hints
        # connected to the router has the same chassis as the router one.
        network_id = self._make_network(self.fmt, 'int1',
                                        True)['network']['id']
        self.l3_plugin._ovn_client.link_network_ha_chassis_group(
            self.context, network_id, router['id'])
        hcg = self.nb_api.lookup('HA_Chassis_Group',
                                 ovn_utils.ovn_name(network_id))
        self.assertCountEqual(expected_chassis,
                              [hc.chassis_name for hc in hcg.ha_chassis])

    def test_link_network_ha_chassis_group_gateway_chassis_still_syncs(self):
        # Sanity check: when the router's external gateway *does* have an
        # "HA_Chassis_Group" populated (VLAN/FLAT),
        # link_network_ha_chassis_group must still sync the internal
        # network's unified HA_Chassis_Group to match it -- the empty-check
        # guard must not affect this path.
        ovn_client = self.l3_plugin._ovn_client
        ext1 = self._create_ext_network(
            'ext1', 'vlan', 'physnet1', 1, "10.0.0.1", "10.0.0.0/24")
        gw_info = {'network_id': ext1['network']['id']}
        router = self._create_router('router1', gw_info=gw_info)
        router_id = router['id']

        int_net = self._make_network(self.fmt, 'int1', True)
        int_subnet = self._make_subnet(
            self.fmt, int_net, '20.0.0.1', '20.0.0.0/24',
            ip_version=n_consts.IP_VERSION_4)
        network_id = int_net['network']['id']
        self.l3_plugin.add_router_interface(
            self.context, router_id,
            {'subnet_id': int_subnet['subnet']['id']})

        gw_lrps = ovn_client.get_router_gateway_ports(router_id)
        self.assertEqual(
            [self.chassis1],
            [hc.chassis_name for hc in
             gw_lrps[0].ha_chassis_group[0].ha_chassis])

        ovn_client.link_network_ha_chassis_group(
            self.context, network_id, router_id)

        hcg_name = ovn_utils.ovn_name(network_id)
        hcg = self.nb_api.lookup('HA_Chassis_Group', hcg_name)
        self.assertEqual([self.chassis1],
                         [hc.chassis_name for hc in hcg.ha_chassis])

    def test_gateway_chassis_least_loaded_scheduler(self):
        # This test will create 4 routers each with its own gateway.
        # Using the least loaded policy for scheduling gateway ports, we
        # expect that they are equally distributed across the two available
        # chassis.
        ovn_client = self.l3_plugin._ovn_client
        ovn_client._ovn_scheduler = l3_sched.OVNGatewayLeastLoadedScheduler()
        ext1 = self._create_ext_network(
            'ext1', 'flat', 'physnet3', None, "20.0.0.1", "20.0.0.0/24")
        gw_info = {'network_id': ext1['network']['id']}

        # Create 4 routers with a gateway. Since we're using physnet3, the
        # chassis candidates will be chassis1 and chassis2.
        for i in range(1, 5):
            self._create_router('router%d' % i, gw_info=gw_info)

        # At this point we expect two gateways to be present in chassis1
        # and two in chassis2. Each chassis hosts 2 gateways at the
        # highest priority and 2 at the next lower priority.
        high = ovn_const.HA_CHASSIS_GROUP_HIGHEST_PRIORITY
        expected = {self.chassis1: {high: 2, high - 1: 2},
                    self.chassis2: {high: 2, high - 1: 2}}
        sched_info = {}
        for row in self.nb_api.tables[
                'Logical_Router_Port'].rows.values():
            for hc in row.ha_chassis_group[0].ha_chassis:
                chassis = sched_info.setdefault(hc.chassis_name, {})
                chassis[hc.priority] = chassis.get(hc.priority, 0) + 1
        self.assertEqual(expected, sched_info)

    def test_gateway_chassis_balanced_multiple_gw_networks_3_6(self):
        self._test_gateway_chassis_balanced_multiple_gw_networks(3, 6)

    def test_gateway_chassis_balanced_multiple_gw_networks_4_8(self):
        self._test_gateway_chassis_balanced_multiple_gw_networks(4, 8)

    def test_gateway_chassis_balanced_multiple_gw_networks_5_10(self):
        self._test_gateway_chassis_balanced_multiple_gw_networks(5, 10)

    def _test_gateway_chassis_balanced_multiple_gw_networks(
            self, num_chassis, num_networks):
        """Test that gateway_chassis registers are balanced across GW chassis.

        This test creates ``num_chassis`` GW chassis and a router with
        ``num_networks`` GW networks. The gateway_chassis registers
        (``num_chassis`` * ``num_networks``) should be balanced across all
        GW chassis.
        NOTE: to make a balanced distribution, the relation
        ``num_networks`` / ``num_chassis`` must be an integer.
        """
        ovn_client = self.l3_plugin._ovn_client
        ovn_client._ovn_scheduler = l3_sched.OVNGatewayLeastLoadedScheduler()

        ch_list = [self.chassis1, self.chassis2]
        for _ in range(3, num_chassis + 1):
            ch_list.append(self.add_fake_chassis(
                uuidutils.generate_uuid(), physical_nets=['physnet3'],
                enable_chassis_as_gw=True, azs=[]))

        # Create external network.
        ext_net = self._create_ext_network(
            uuidutils.generate_uuid(), 'vlan', 'physnet3',
            None, '30.0.0.1', '30.0.0.0/24')

        # Create router with 6 gateway networks.
        router = self._create_router('router-multi-gw')
        self._add_external_gateways(
            router['id'],
            [{'network_id': ext_net['network']['id']}
             for _ in range(num_networks)])

        # Verify the HA_Chassis_Group registers are balanced.
        # All LRPs of the same router share a single HA_Chassis_Group,
        # so each chassis has one priority counted num_networks times.
        sched_info = self._get_gwc_dict()
        self.assertEqual(set(ch_list), set(sched_info.keys()))
        all_prios = set()
        for ch in ch_list:
            self.assertEqual(1, len(sched_info[ch]))
            prio, count = next(iter(sched_info[ch].items()))
            self.assertEqual(num_networks, count)
            all_prios.add(prio)
        high = ovn_const.HA_CHASSIS_GROUP_HIGHEST_PRIORITY
        self.assertEqual(
            set(range(high - num_chassis + 1, high + 1)), all_prios)

    def test_gateway_chassis_least_loaded_scheduler_anti_affinity(self):
        ovn_client = self.l3_plugin._ovn_client
        ovn_client._ovn_scheduler = l3_sched.OVNGatewayLeastLoadedScheduler()
        ext1 = self._create_ext_network(
            'ext1', 'flat', 'physnet5', None, "10.10.50.1", "10.10.50.0/24")
        gw_info = {'network_id': ext1['network']['id']}

        chassis_list = []
        # first fill a few chassis with normal routers
        chassis_list.extend(
            self._add_chassis(0, ovn_const.MAX_GW_CHASSIS * 2, ['physnet5']))
        for i in range(0, (ovn_const.MAX_GW_CHASSIS * 4)):
            self._create_router('router%d' % i, gw_info=gw_info)

        # add more chassis and create a set of routers with multiple gateway
        # ports
        #
        # This will stage a situation where a few chassis have higher load
        # which we can use to confirm that the anti-affinity algorithm works as
        # expected.
        #
        # Each router created below will have three LRPs, which should fit
        # in ovn_const.MAX_GW_CHASSIS * 3 chassis without duplicates when
        # using the anti affinity scheduler.
        num_of_gws = 3
        chassis_list.extend(
            self._add_chassis(
                len(chassis_list), ovn_const.MAX_GW_CHASSIS, ['physnet5']))
        # All LRPs of the same router share a single HA_Chassis_Group.
        # Verify each router's HCG has MAX_GW_CHASSIS entries with
        # unique chassis and priorities starting at the highest priority.
        router_hcgs = {}
        for i in range(4):
            router = self._create_router('router-multi-gw%d' % i)
            self._add_external_gateways(
                router['id'],
                [{'network_id': ext1['network']['id']}
                 for _ in range(num_of_gws)])
            for row in self.nb_api.tables[
                    'Logical_Router_Port'].rows.values():
                if (ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY
                        not in row.external_ids):
                    continue
                ext_ids_rtr_name = row.external_ids[
                    ovn_const.OVN_ROUTER_NAME_EXT_ID_KEY]
                if ext_ids_rtr_name == ovn_utils.ovn_name(router['id']):
                    chassis = {hc.priority: hc.chassis_name
                               for hc in row.ha_chassis_group[0].ha_chassis}
                    router_hcgs[router['id']] = chassis
                    break

        high = ovn_const.HA_CHASSIS_GROUP_HIGHEST_PRIORITY
        for router_id, chassis_by_prio in router_hcgs.items():
            self.assertEqual(ovn_const.MAX_GW_CHASSIS, len(chassis_by_prio))
            self.assertEqual(
                set(range(high - ovn_const.MAX_GW_CHASSIS + 1, high + 1)),
                set(chassis_by_prio.keys()))

    def test_gateway_chassis_least_loaded_scheduler_anti_affinity_count(self):
        ovn_client = self.l3_plugin._ovn_client
        ovn_client._ovn_scheduler = l3_sched.OVNGatewayLeastLoadedScheduler()
        ext1 = self._create_ext_network(
            'ext1', 'flat', 'physnet5', None, "10.10.50.1", "10.10.50.0/24")
        gw_info = {'network_id': ext1['network']['id']}

        chassis_list = []
        # first fill a few chassis with normal routers
        chassis_list.extend(
            self._add_chassis(0, ovn_const.MAX_GW_CHASSIS * 2, ['physnet5']))
        for i in range(1, (ovn_const.MAX_GW_CHASSIS * 4) + 1):
            router = self._create_router('router%d' % i, gw_info=gw_info)

        # now that we have a few chassis with router ports associated,
        # we can test how many calls to the northbound idl we are using in
        # in order to create the new routers
        with mock.patch.object(ovn_client._nb_idl, 'get_lrouter_port',
                wraps=ovn_client._nb_idl.get_lrouter_port) as nb_glrp:
            router = self._create_router('router-multi-gw%d' % i)
            self._add_external_gateways(
                router['id'],
                [
                    {'network_id': ext1['network']['id']},
                    {'network_id': ext1['network']['id']},
                    {'network_id': ext1['network']['id']},
                ])
            # Ideally we count all calls to nb_idl
            self.assertLess(nb_glrp.call_count, ovn_const.MAX_GW_CHASSIS)

    def _get_gw_port(self, router_id):
        router = self.l3_plugin._get_router(self.context, router_id)
        gw_port_id = router.get('gw_port_id', '')
        for row in self.nb_api.tables['Logical_Router_Port'].rows.values():
            if row.name == 'lrp-%s' % gw_port_id:
                return row

    def test_gateway_chassis_with_subnet_changes(self):
        """Launchpad bug #1843485: logical router port is getting lost

        Test cases when subnets are added to an external network after router
        has been configured to use that network via "set --external-gateway"
        """
        with mock.patch.object(self.l3_plugin.scheduler, 'select',
                               return_value=[self.chassis1]) as plugin_select:
            router1 = self._create_router('router1', gw_info=None)
            router_id = router1['id']
            self.assertIsNone(self._get_gw_port(router_id),
                              "router logical port unexpected before ext net")

            # Create external network with no subnets and assign it to router
            ext1 = self._create_ext_network(
                'ext1', 'flat', 'physnet3', None, gateway=None, cidr=None)
            net_id = ext1['network']['id']

            gw_info = {'network_id': ext1['network']['id']}
            self.l3_plugin.update_router(
                self.context, router_id,
                {'router': {l3_apidef.EXTERNAL_GW_INFO: gw_info}})
            self.assertIsNotNone(self._get_gw_port(router_id),
                                 "router logical port must exist after gw add")

            # Add subnets to external network. This should percolate
            # into l3_plugin.update_router()
            kwargs = {'ip_version': n_consts.IP_VERSION_4,
                      'gateway_ip': '10.0.0.1', 'cidr': '10.0.0.0/24'}
            subnet4_res = self._create_subnet(
                self.fmt, net_id, **kwargs)
            subnet4 = self.deserialize(self.fmt, subnet4_res).get('subnet')
            self.assertIsNotNone(self._get_gw_port(router_id),
                                 "router logical port must exist after v4 add")

            kwargs = {'ip_version': n_consts.IP_VERSION_6,
                      'gateway_ip': 'fe81::1', 'cidr': 'fe81::/64',
                      'ipv6_ra_mode': n_consts.IPV6_SLAAC,
                      'ipv6_address_mode': n_consts.IPV6_SLAAC}
            subnet6_res = self._create_subnet(
                self.fmt, net_id, **kwargs)
            subnet6 = self.deserialize(self.fmt, subnet6_res).get('subnet')
            self.assertIsNotNone(self._get_gw_port(router_id),
                                 "router logical port must exist after v6 add")

            self.assertGreaterEqual(plugin_select.call_count, 3)

            # Verify that ports have had the subnets created
            kwargs = {'device_owner': n_consts.DEVICE_OWNER_ROUTER_GW}
            ports_res = self._list_ports(self.fmt, net_id=net_id, **kwargs)
            ports = self.deserialize(self.fmt, ports_res).get('ports')
            subnet4_ip = None
            subnet6_ip = None
            for port in ports:
                for fixed_ip in port.get('fixed_ips', []):
                    if fixed_ip.get('subnet_id') == subnet4['id']:
                        subnet4_ip = fixed_ip.get('ip_address')
                    if fixed_ip.get('subnet_id') == subnet6['id']:
                        subnet6_ip = fixed_ip.get('ip_address')
            self.assertIsNotNone(subnet4_ip)
            self.assertIsNotNone(subnet6_ip)

            # Verify that logical router port is properly configured
            gw_port = self._get_gw_port(router_id)
            self.assertIsNotNone(gw_port)

            expected_networks = ['%s/24' % subnet4_ip, '%s/64' % subnet6_ip]
            self.assertCountEqual(
                expected_networks, gw_port.networks,
                'networks in ovn port must match fixed_ips in neutron')

    def test_logical_router_port_creation(self):
        """Launchpad bug #1844652: Verify creation and removal of lrp

        This test verifies that logical router port is created and removed
        based on attaching and detaching the external network to a router.
        """
        router = self._create_router('router1', gw_info=None)
        router_id = router['id']
        self.assertIsNone(self._get_gw_port(router_id),
                          "router logical port unexpected before ext net")

        # Create external network and assign it to router
        ext1 = self._create_ext_network(
            'ext1', 'flat', 'physnet3', None, gateway=None, cidr=None)
        gw_info = {'network_id': ext1['network']['id']}
        self.l3_plugin.update_router(
            self.context, router_id,
            {'router': {l3_apidef.EXTERNAL_GW_INFO: gw_info}})
        self.assertIsNotNone(self._get_gw_port(router_id),
                             "router logical port missing after ext net add")

        # Un-assign external network from router
        self.l3_plugin.update_router(
            self.context, router_id,
            {'router': {l3_apidef.EXTERNAL_GW_INFO: None}})
        self.assertIsNone(self._get_gw_port(router_id),
                          "router logical port exists after ext net removal")

    def test_gateway_chassis_with_bridge_mappings(self):
        """Check selected ovn chassis based on external network

        This test sets different gateway values to ensure that the proper
        chassis are candidates, based on the physical network mappings.
        """

        ovn_client = self.l3_plugin._ovn_client
        # Create external networks with vlan, flat and geneve network types
        ext1 = self._create_ext_network(
            'ext1', 'vlan', 'physnet1', 1, "10.0.0.1", "10.0.0.0/24")
        ext2 = self._create_ext_network(
            'ext2', 'flat', 'physnet3', None, "20.0.0.1", "20.0.0.0/24")
        ext3 = self._create_ext_network(
            'ext3', 'geneve', None, 10, "30.0.0.1", "30.0.0.0/24")
        # mock select function and check if it is called with expected
        # candidates.
        self.candidates = []

        def fake_select(*args, **kwargs):
            self.assertCountEqual(self.candidates, kwargs['candidates'])
            # We are not interested in further processing, let us return
            # a random chassis name to avoid errors.
            return ['a-random-chassis']

        with mock.patch.object(self.l3_plugin.scheduler, 'select',
                               side_effect=fake_select) as plugin_select:
            self.candidates = [self.chassis1]
            gw_info = {'network_id': ext1['network']['id']}
            router1 = self._create_router('router1', gw_info=gw_info)

            # Unset the redirect-chassis so that schedule_unhosted_gateways
            # will try to schedule it.
            self._unset_lrp_gw_chassis(ovn_client)
            self.l3_plugin.schedule_unhosted_gateways()

            self.candidates = [self.chassis1, self.chassis2]
            gw_info = {'network_id': ext2['network']['id']}
            self.l3_plugin.update_router(
                self.context, router1['id'],
                {'router': {l3_apidef.EXTERNAL_GW_INFO: gw_info}})
            self._unset_lrp_gw_chassis(ovn_client)
            self.l3_plugin.schedule_unhosted_gateways()

            self.candidates = []
            gw_info = {'network_id': ext3['network']['id']}
            self.l3_plugin.update_router(
                self.context, router1['id'],
                {'router': {l3_apidef.EXTERNAL_GW_INFO: gw_info}})
            self._unset_lrp_gw_chassis(ovn_client)
            self.l3_plugin.schedule_unhosted_gateways()

            # We can't test call_count for these mocks, as we have disabled
            # maintenance_worker which will trigger chassis events
            # and eventually calling schedule_unhosted_gateways.
            # The router is created with a gateway port and updated twice.
            # However, the "plugin_select" is called only twice because the
            # third gateway network used is type "geneve" and the LRP are not
            # hosted in any chassis.
            self.assertGreaterEqual(plugin_select.call_count, 2)

    @ddt.data((False, False), (True, False), (False, True))
    @ddt.unpack
    def test_router_gateway_chassis_loss_and_rebind(
            self, multiple_gateways, delete_chassis):
        ext = self._create_ext_network(
            'ext-loss', 'vlan', 'physnet3', 11, '10.1.0.1', '10.1.0.0/24')
        router = self._create_router(
            'router-loss', gw_info={'network_id': ext['network']['id']})
        if multiple_gateways:
            second = self._create_ext_network(
                'ext-other', 'vlan', 'physnet3', 12,
                '10.2.0.1', '10.2.0.0/24')
            self._add_external_gateways(router['id'], [
                {'network_id': second['network']['id']}])
        ports = self.plugin.get_ports(self.context, filters={
            'device_id': [router['id']],
            'device_owner': [n_consts.DEVICE_OWNER_ROUTER_GW]})
        gateway_id = router['gw_port_id']

        def binding_matches(port_id, host, status):
            port = self.plugin.get_port(self.context, port_id)
            lsp = self.nb_api.lookup('Logical_Switch_Port', port_id)
            return (port[portbindings.HOST_ID] == host ==
                    lsp.external_ids.get(ovn_const.OVN_HOST_ID_EXT_ID_KEY) and
                    port['status'] == status)

        # Bind all gateways to the same chassis before removing one binding.
        for port in ports:
            name = ovn_utils.ovn_cr_lrouter_port_name(port['id'])
            self.assertTrue(self.cr_lrp_pb_event.wait(name))
            self.sb_api.lsp_bind(name, self.chassis1).execute(check_error=True)
        n_utils.wait_until_true(lambda: all(
            binding_matches(port['id'], self.host1,
                            n_consts.PORT_STATUS_ACTIVE) for port in ports))
        name = ovn_utils.ovn_cr_lrouter_port_name(gateway_id)
        if delete_chassis:
            self.sb_api.db_destroy('Chassis', self.chassis1).execute(
                check_error=True)
        else:
            self.sb_api.lsp_unbind(name).execute(check_error=True)
        n_utils.wait_until_true(lambda: all(
            binding_matches(
                port['id'], self.host1, n_consts.PORT_STATUS_DOWN
                if port['id'] == gateway_id else n_consts.PORT_STATUS_ACTIVE)
            for port in ports))

        host = self.host1 if multiple_gateways else self.host2
        chassis = self.chassis1 if multiple_gateways else self.chassis2
        self.sb_api.lsp_bind(name, chassis).execute(check_error=True)
        n_utils.wait_until_true(lambda: all(
            binding_matches(port['id'], host, n_consts.PORT_STATUS_ACTIVE)
            for port in ports))

    def _find_port_binding(self, port_id):
        cmd = self.sb_api.db_find_rows('Port_Binding',
                                       ('logical_port', '=', port_id))
        rows = cmd.execute(check_error=True)
        return rows[0] if rows else None

    @ddt.data(
        (n_consts.TYPE_FLAT, 'physnet1', None),
        (n_consts.TYPE_VLAN, 'physnet1', 1),
        (n_consts.TYPE_GENEVE, None, 100),
        (n_consts.TYPE_VXLAN, None, 100),
    )
    @ddt.unpack
    def test_router_gateway_chassisredirect_port(
            self, network_type, physnet, segmentation_id):
        external = self._create_ext_network(
            'ext', network_type, physnet, segmentation_id,
            '10.0.0.1', '10.0.0.0/24')
        router = self._create_router(
            'router', gw_info={'network_id': external['network']['id']})
        gateway_id = router['gw_port_id']
        gateway_port = ovn_utils.ovn_lrouter_port_name(gateway_id)
        redirect_port = ovn_utils.ovn_cr_lrouter_port_name(gateway_id)
        self.assertTrue(self.cr_lrp_pb_event.wait(redirect_port),
                        msg=f'No Southbound port binding for {redirect_port}')

        gateway = self._find_port_binding(gateway_port)
        redirect = self._find_port_binding(redirect_port)
        self.assertEqual(ovn_const.OVN_CHASSIS_REDIRECT, redirect.type)
        self.assertEqual(gateway_port,
                         redirect.options.get('distributed-port'))
        self.assertEqual(redirect_port,
                         gateway.options.get('chassis-redirect-port'))
        self.assertEqual(gateway.datapath, redirect.datapath)

    def test_router_gateway_port_binding_host_id(self):
        # Test setting chassis on chassisredirect port in Port_Binding table,
        # will update host_id of corresponding router gateway port
        # with this chassis.
        chassis = idlutils.row_by_value(self.sb_api.idl, 'Chassis',
                                        'name', self.chassis1)
        host_id = chassis.hostname
        ext = self._create_ext_network(
            'ext1', 'vlan', 'physnet1', 1, "10.0.0.1", "10.0.0.0/24")
        gw_info = {'network_id': ext['network']['id']}
        router = self._create_router('router1', gw_info=gw_info)
        core_plugin = directory.get_plugin()
        gw_port_id = router.get('gw_port_id')

        # Set chassis on chassisredirect port in Port_Binding table
        logical_port = ovn_utils.ovn_cr_lrouter_port_name(gw_port_id)
        self.assertTrue(self.cr_lrp_pb_event.wait(logical_port),
                        msg='lrp %s failed to bind' % logical_port)
        self.sb_api.lsp_bind(logical_port, self.chassis1,
                             may_exist=True).execute(check_error=True)

        def check_port_binding_host_id(port_id):
            # Get port from Neutron DB
            port = core_plugin.get_ports(
                self.context, filters={'id': [port_id]})[0]
            # Get port from OVN DB
            bp = self._find_port_binding(port_id)
            ovn_host_id = bp.external_ids.get(ovn_const.OVN_HOST_ID_EXT_ID_KEY)
            return port[portbindings.HOST_ID] == host_id == ovn_host_id

        # Test if router gateway port updated with this chassis
        n_utils.wait_until_true(lambda: check_port_binding_host_id(
            gw_port_id))

        # Simulate failover to another chassis and check host_id in Neutron DB
        # and external_ids:neutron:host_id in OVN DB are updated
        chassis = idlutils.row_by_value(
            self.sb_api.idl, "Chassis", "name", self.chassis2
        )
        host_id = chassis.hostname
        self.sb_api.lsp_unbind(logical_port).execute(check_error=True)
        self.sb_api.lsp_bind(logical_port, self.chassis2).execute(
            check_error=True
        )
        n_utils.wait_until_true(lambda: check_port_binding_host_id(gw_port_id))

    def _validate_router_ipv6_ra_configs(self, lrp_name, expected_ra_confs):
        lrp = idlutils.row_by_value(self.nb_api.idl,
                                    'Logical_Router_Port', 'name', lrp_name)
        self.assertEqual(expected_ra_confs, lrp.ipv6_ra_configs)

    def _test_router_port_ipv6_ra_configs_helper(
            self, cidr='aef0::/64', ip_version=6,
            address_mode=n_consts.IPV6_SLAAC,):
        router1 = self._create_router('router1')
        n1 = self._make_network(self.fmt, 'n1', True)
        if ip_version == 6:
            kwargs = {'ip_version': 6, 'cidr': 'aef0::/64',
                      'ipv6_address_mode': address_mode,
                      'ipv6_ra_mode': address_mode}
        else:
            kwargs = {'ip_version': 4, 'cidr': '10.0.0.0/24'}

        res = self._create_subnet(self.fmt, n1['network']['id'],
                                  **kwargs)

        n1_s1 = self.deserialize(self.fmt, res)
        n1_s1_id = n1_s1['subnet']['id']
        router_iface_info = self.l3_plugin.add_router_interface(
            self.context, router1['id'], {'subnet_id': n1_s1_id})

        lrp_name = ovn_utils.ovn_lrouter_port_name(
            router_iface_info['port_id'])
        if ip_version == 6:
            expected_ra_configs = {
                'address_mode': ovn_utils.get_ovn_ipv6_address_mode(
                    address_mode),
                'send_periodic': 'true',
                'mtu': '1442'}
        else:
            expected_ra_configs = {}
        self._validate_router_ipv6_ra_configs(lrp_name, expected_ra_configs)

    def test_router_port_ipv6_ra_configs_addr_mode_slaac(self):
        self._test_router_port_ipv6_ra_configs_helper()

    def test_router_port_ipv6_ra_configs_addr_mode_dhcpv6_stateful(self):
        self._test_router_port_ipv6_ra_configs_helper(
            address_mode=n_consts.DHCPV6_STATEFUL)

    def test_router_port_ipv6_ra_configs_addr_mode_dhcpv6_stateless(self):
        self._test_router_port_ipv6_ra_configs_helper(
            address_mode=n_consts.DHCPV6_STATELESS)

    def test_router_port_ipv6_ra_configs_ipv4(self):
        self._test_router_port_ipv6_ra_configs_helper(
            ip_version=4)

    def test_create_delete_router_multiple_gw_ports(self):
        ext4 = self._create_ext_network(
            'ext4', 'flat', self.physnet_used[0], None, '40.0.0.1',
            '40.0.0.0/24')
        router = self._create_router('router4')
        gws = self._add_external_gateways(
            router['id'],
            [
                {'network_id': ext4['network']['id']},
                {'network_id': ext4['network']['id']},
            ]
        )
        lr = self.nb_api.lookup('Logical_Router',
                                ovn_utils.ovn_name(router['id']))
        self.assertEqual(
            len(lr.ports),
            len(gws['router']['external_gateways']))

        self.assertEqual(
            len(lr.static_routes),
            1)

        self.l3_plugin.delete_router(self.context, id=router['id'])
        self.assertRaises(idlutils.RowNotFound, self.nb_api.lookup,
                          'Logical_Router', ovn_utils.ovn_name(router['id']))

    def test_create_router_multiple_gw_ports_ecmp(self):
        ext5 = self._create_ext_network(
            'ext5', 'flat', self.physnet_used[1], None, '10.0.50.1',
            '10.0.50.0/24')
        router = self._create_router('router5', enable_ecmp=True)
        gws = self._add_external_gateways(
            router['id'],
            [
                {'network_id': ext5['network']['id']},
                {'network_id': ext5['network']['id']},
            ]
        )
        lr = self.nb_api.lookup('Logical_Router',
                                ovn_utils.ovn_name(router['id']))
        # Check that the expected number of ports are created
        self.assertEqual(
            len(lr.ports),
            len(gws['router']['external_gateways']))
        # Check that the expected number of static routes are created
        self.assertEqual(
            len(lr.static_routes),
            len(gws['router']['external_gateways']))

    def test_create_delete_router_multiple_gw_ports_ecmp_and_bfd(self):
        default_gw = "10.0.60.1"
        ext6 = self._create_ext_network(
            'ext6', 'flat', 'physnet6', None, default_gw, "10.0.60.0/24")
        router = self._create_router('router6', gw_info=None,
                                     enable_bfd=True, enable_ecmp=True)
        gws = self._add_external_gateways(
            router['id'],
            [
                {'network_id': ext6['network']['id']},
                {'network_id': ext6['network']['id']},
            ])
        lr = self.nb_api.lookup('Logical_Router',
                                ovn_utils.ovn_name(router['id']))

        # Check that the expected number of ports are created
        self.assertEqual(
            len(lr.ports),
            len(gws['router']['external_gateways']))
        # Check that the expected number of static routes are created
        self.assertEqual(
            len(lr.static_routes),
            len(gws['router']['external_gateways']))
        # Check that static_route bfd and output_port attributes is set to the
        # expected values
        for static_route in lr.static_routes:
            self.assertNotEqual(
                [],
                static_route.bfd)
            self.assertNotEqual(
                [],
                static_route.output_port)
            self.assertIn(static_route.output_port[0],
                          [lrp.name
                           for lrp in lr.ports])
            self.assertIn(static_route.bfd[0].logical_port,
                          [lrp.name
                           for lrp in lr.ports])
            self.assertEqual(static_route.bfd[0].logical_port,
                             static_route.output_port[0])

        router_ips = set()
        for ext_gws in gws['router']['external_gateways']:
            for ext_fip in ext_gws['external_fixed_ips']:
                router_ips.add(ext_fip['ip_address'])

        lrps = set()
        for lrp in lr.ports:
            for network in lrp.networks:
                self.assertIn(
                    network.split('/')[0],
                    router_ips)
            lrps.add(lrp.name)
            bfd_rows = self.nb_api.bfd_find(
                    lrp.name, default_gw).execute(check_error=True)
            if not bfd_rows:
                raise AssertionError('None of the expected BFD rows found.')
            for bfd_row in bfd_rows:
                self.assertEqual(
                    bfd_row.logical_port,
                    lrp.name)
                self.assertEqual(
                    bfd_row.dst_ip,
                    default_gw)

        self.l3_plugin.delete_router(self.context, id=router['id'])
        self.assertRaises(idlutils.RowNotFound, self.nb_api.lookup,
                          'Logical_Router', ovn_utils.ovn_name(router['id']))
        for lrp_name in lrps:
            if self.nb_api.bfd_find(
                    lrp_name, default_gw).execute(check_error=True):
                raise AssertionError('Unexpectedly found BFD rows.')

    @ddt.data('remove', 'rebuild')
    def test_overlapping_default_routes(self, action):
        network = self._create_ext_network(
            'ext', 'flat', 'physnet3', None, '10.0.50.1', '10.0.50.0/24')
        gw_info = {'network_id': network['network']['id'],
                   'enable_snat': True,
                   'external_fixed_ips': [{'ip_address': '10.0.50.10'}]}
        router = self._create_router('router', gw_info=gw_info)
        router_id = router['id']
        lr = self.nb_api.lookup('Logical_Router',
                                ovn_utils.ovn_name(router_id))
        gateway, = ovn_utils.get_lrouter_ext_gw_static_route(lr)
        routes = [{'destination': n_consts.IPv4_ANY, 'nexthop': '10.0.50.1'}]
        self.l3_plugin.update_router(
            self.context, router_id, {'router': {'routes': routes}})
        self.assertEqual(routes, ovn_utils.get_lrouter_non_gw_routes(lr))
        user_route, = [r for r in lr.static_routes if r.uuid != gateway.uuid]

        if action == 'remove':
            self.l3_plugin.update_router(
                self.context, router_id, {'router': {'routes': []}})
            self.assertEqual([gateway.uuid],
                             [r.uuid for r in lr.static_routes])
        else:
            gw_info['external_fixed_ips'] = [{'ip_address': '10.0.50.15'}]
            self.l3_plugin.update_router(
                self.context, router_id,
                {'router': {l3_apidef.EXTERNAL_GW_INFO: gw_info}})
            new_gateway, = ovn_utils.get_lrouter_ext_gw_static_route(lr)
            self.assertNotEqual(gateway.uuid, new_gateway.uuid)
            self.assertCountEqual([user_route.uuid, new_gateway.uuid],
                                  [r.uuid for r in lr.static_routes])

    def test_update_router_single_gw_bfd(self):
        ext1 = self._create_ext_network(
            'ext7', 'flat', 'physnet1', None, "10.0.70.1", "10.0.70.0/24")
        gw_info = {'network_id': ext1['network']['id']}
        router = self._create_router('router7', gw_info=gw_info)
        self.assertFalse(router['enable_default_route_bfd'])
        lr = self.nb_api.lr_get(ovn_utils.ovn_name(router['id'])).execute()
        for route in ovn_utils.get_lrouter_ext_gw_static_route(lr):
            self.assertEqual(
                [],
                route.bfd)

        router = self.l3_plugin.update_router(
            self.context, router['id'],
            {'router': {'enable_default_route_bfd': True}})
        self.assertTrue(router['enable_default_route_bfd'])
        lr = self.nb_api.lr_get(ovn_utils.ovn_name(router['id'])).execute()
        for route in ovn_utils.get_lrouter_ext_gw_static_route(lr):
            self.assertNotEqual(
                [],
                route.bfd)

    def test_gateway_chassis_rebalance(self):
        ovn_client = self.l3_plugin._ovn_client
        chassis4 = self.add_fake_chassis(
            uuidutils.generate_uuid(), physical_nets=['physnet4'],
            other_config={'ovn-cms-options': 'enable-chassis-as-gw'})
        ovn_client._ovn_scheduler = l3_sched.OVNGatewayLeastLoadedScheduler()
        ext1 = self._create_ext_network(
            'ext1', 'flat', 'physnet4', None, "30.0.0.1", "30.0.0.0/24")
        gw_info = {'network_id': ext1['network']['id']}
        # Tries to create 5 routers with a gateway. Since we're using
        # physnet4, the chassis candidates will be chassis4 initially.
        num_routers = len(self._create_routers_wait_pb(
            1, 5, gw_info=gw_info, bind_chassis=chassis4))
        self.l3_plugin.schedule_unhosted_gateways()
        high = ovn_const.HA_CHASSIS_GROUP_HIGHEST_PRIORITY
        expected = {chassis4: {high: num_routers}}
        self.assertEqual(expected, self._get_gwc_dict())

        # Add another chassis as a gateway chassis
        chassis5 = self.add_fake_chassis(
            uuidutils.generate_uuid(), physical_nets=['physnet4'],
            other_config={'ovn-cms-options': 'enable-chassis-as-gw'})
        # Add a node as compute node. Compute node wont be
        # used to schedule the router gateway ports therefore
        # priority values wont be changed. chassis4 keeps the
        # highest priority.
        self.add_fake_chassis(
            uuidutils.generate_uuid(), physical_nets=['physnet4'])

        # Chassis4 keeps the highest priority. Chassis5 is below it.
        self.l3_plugin.schedule_unhosted_gateways()
        self.assertEqual({high: num_routers}, self._get_gwc_dict()[chassis4])
        self.assertEqual({high - 1: num_routers},
                         self._get_gwc_dict()[chassis5])

        # delete chassis that hosts all the gateways
        self.del_fake_chassis(chassis4)
        self.l3_plugin.schedule_unhosted_gateways()

        # Chassis4 has been removed. The remaining chassis is
        # rescheduled as the only member and takes the highest priority.
        self.assertEqual({high: num_routers}, self._get_gwc_dict()[chassis5])

    def test_gateway_chassis_rebalance_max_chassis(self):
        chassis_list = []
        # spawn 6 chassis and check if port has MAX_CHASSIS candidates.
        for _ in range(0, ovn_const.MAX_GW_CHASSIS + 1):
            chassis_list.append(
                self.add_fake_chassis(
                    uuidutils.generate_uuid(), physical_nets=['physnet1'],
                    other_config={'ovn-cms-options': 'enable-chassis-as-gw'}))

        ext1 = self._create_ext_network(
            'ext1', 'vlan', 'physnet1', 1, "10.0.0.1", "10.0.0.0/24")
        gw_info = {'network_id': ext1['network']['id']}
        router = self._create_router('router', gw_info=gw_info)
        gw_port_id = router.get('gw_port_id')
        logical_port = ovn_utils.ovn_cr_lrouter_port_name(gw_port_id)
        self.assertTrue(self.cr_lrp_pb_event.wait(logical_port),
                        msg='lrp %s failed to bind' % logical_port)
        self.sb_api.lsp_bind(logical_port, chassis_list[0],
                             may_exist=True).execute(check_error=True)

        self.l3_plugin.schedule_unhosted_gateways()
        for row in self.nb_api.tables[
                'Logical_Router_Port'].rows.values():
            hcg = getattr(row, 'ha_chassis_group', None)
            self.assertEqual(1, len(hcg))
            self.assertEqual(ovn_const.MAX_GW_CHASSIS,
                             len(hcg[0].ha_chassis))

    def test_set_router_mac_age_limit(self):
        name = "macage_router1"
        router = self._create_router(name)
        lr_name = ovn_utils.ovn_name(router['id'])
        options = self.nb_api.db_get(
            "Logical_Router", lr_name, "options").execute(check_error=True)
        self.assertEqual(ovn_conf.get_ovn_mac_binding_age_threshold(),
                         options[ovn_const.LR_OPTIONS_MAC_AGE_LIMIT])

    def test_schedule_unhosted_gateways_single_transaction(self):
        ext1 = self._create_ext_network(
            'ext1', 'flat', 'physnet6', None, "10.0.60.1", "10.0.60.0/24")
        gw_info = {'network_id': ext1['network']['id']}

        # Attempt to add 4 routers, since there are no chassis, none of them
        # will be scheduled on any chassis.
        num_routers = len(self._create_routers_wait_pb(1, 4, gw_info=gw_info))
        self.assertEqual({}, self._get_gwc_dict())

        # Add 2 chassis and rebalance gateways.
        #
        # The ovsdb_monitor.ChassisEvent handler will attempt to schedule
        # unhosted gateways as chassis are added.
        #
        # Temporarily mock it out while adding the chassis so that we can get a
        # predictable result for the purpose of this test.
        chassis_list = []
        with mock.patch.object(
                self.l3_plugin, 'schedule_unhosted_gateways'):
            chassis_list.extend(self._add_chassis(1, 2, ['physnet6']))
        self.assertEqual({}, self._get_gwc_dict())

        # Wrap `self.l3_plugin._nb_ovn.transaction` so that we can assert on
        # number of calls.
        with mock.patch.object(
                self.l3_plugin._nb_ovn, 'transaction',
                wraps=self.l3_plugin._nb_ovn.transaction) as wrap_txn:
            self.l3_plugin.schedule_unhosted_gateways()
            # The server is alive and we can't control the exact number of
            # calls made to `_nb_ovn.transaction`. We can however check that
            # the number of calls is less than number of unhosted gateways.
            self.assertLess(len(wrap_txn.mock_calls), num_routers)

        # Ensure the added gateways are spread evenly on the added chassis.
        high = ovn_const.HA_CHASSIS_GROUP_HIGHEST_PRIORITY
        self.assertEqual(
            {'chassis-01': {high: 2, high - 1: 2},
             'chassis-02': {high: 2, high - 1: 2}},
            self._get_gwc_dict())

    def test_update_subnet_gateway_ipv6(self):
        """Test updating IPv6 subnet gateway updates OVN routes correctly.

        Bug #2100294: When updating an IPv6 subnet's gateway, the default
        route in OVN should be updated with the correct IPv6 prefix (::/0)
        instead of IPv4 prefix (0.0.0.0/0).
        """
        # Create external network with IPv6 subnet
        net_arg = {pnet.NETWORK_TYPE: 'flat',
                   external_net.EXTERNAL: True,
                   pnet.PHYSICAL_NETWORK: 'physnet1'}
        network = self._make_network(
            self.fmt, 'ext_net', True, as_admin=True,
            arg_list=(pnet.NETWORK_TYPE, external_net.EXTERNAL,
                      pnet.PHYSICAL_NETWORK),
            **net_arg)

        # Create IPv6 subnet with initial gateway
        subnet = self._make_subnet(
            self.fmt, network, gateway='fd00::1', cidr='fd00::/64',
            allocation_pools=[{'start': 'fd00::10', 'end': 'fd00::100'}],
            ip_version=n_consts.IP_VERSION_6,
            ipv6_ra_mode=n_consts.IPV6_SLAAC,
            ipv6_address_mode=n_consts.IPV6_SLAAC)['subnet']

        # Create router with external gateway
        gw_info = {'network_id': network['network']['id']}
        router = self._create_router('test_router', gw_info=gw_info)

        # Get the logical router from OVN
        lr = self.nb_api.lr_get(ovn_utils.ovn_name(router['id'])).execute()

        # Verify initial default route exists with correct IPv6 prefix
        routes = ovn_utils.get_lrouter_ext_gw_static_route(lr)
        self.assertEqual(len(routes), 1)
        self.assertEqual(routes[0].ip_prefix, n_consts.IPv6_ANY)
        self.assertEqual(routes[0].nexthop, 'fd00::1')

        # Update subnet gateway
        new_gateway = 'fd00::2'
        data = {'subnet': {'gateway_ip': new_gateway}}
        req = self.new_update_request('subnets', data, subnet['id'])
        res = self.deserialize(self.fmt, req.get_response(self.api))
        self.assertEqual(new_gateway, res['subnet']['gateway_ip'])

        # Refresh logical router
        lr = self.nb_api.lr_get(ovn_utils.ovn_name(router['id'])).execute()

        # Verify the default route was updated with new gateway
        routes = ovn_utils.get_lrouter_ext_gw_static_route(lr)
        self.assertEqual(len(routes), 1)
        self.assertEqual(routes[0].ip_prefix, n_consts.IPv6_ANY)
        self.assertEqual(routes[0].nexthop, 'fd00::2')

    def test_update_subnet_gateway_ipv4(self):
        """Test updating IPv4 subnet gateway updates OVN routes correctly.

        This test ensures IPv4 gateway updates continue to work correctly
        with the fix for bug #2100294.
        """
        # Create external network with IPv4 subnet
        net_arg = {pnet.NETWORK_TYPE: 'flat',
                   external_net.EXTERNAL: True,
                   pnet.PHYSICAL_NETWORK: 'physnet1'}
        network = self._make_network(
            self.fmt, 'ext_net', True, as_admin=True,
            arg_list=(pnet.NETWORK_TYPE, external_net.EXTERNAL,
                      pnet.PHYSICAL_NETWORK),
            **net_arg)

        # Create IPv4 subnet with initial gateway
        subnet = self._make_subnet(
            self.fmt, network, gateway='120.0.0.1', cidr='120.0.0.0/24',
            allocation_pools=[{'start': '120.0.0.11', 'end': '120.0.0.20'}],
            ip_version=n_consts.IP_VERSION_4)['subnet']

        # Create router with external gateway
        gw_info = {'network_id': network['network']['id']}
        router = self._create_router('test_router', gw_info=gw_info)

        # Get the logical router from OVN
        lr = self.nb_api.lr_get(ovn_utils.ovn_name(router['id'])).execute()

        # Verify initial default route exists with correct IPv4 prefix
        routes = ovn_utils.get_lrouter_ext_gw_static_route(lr)
        self.assertEqual(len(routes), 1)
        self.assertEqual(routes[0].ip_prefix, n_consts.IPv4_ANY)
        self.assertEqual(routes[0].nexthop, '120.0.0.1')

        extra_routes = [{'destination': n_consts.IPv4_ANY,
                         'nexthop': '120.0.0.1'}]
        self.l3_plugin.update_router(
            self.context, router['id'], {'router': {'routes': extra_routes}})
        self.assertEqual(extra_routes, ovn_utils.get_lrouter_non_gw_routes(lr))

        # Update subnet gateway
        new_gateway = '120.0.0.2'
        data = {'subnet': {'gateway_ip': new_gateway}}
        req = self.new_update_request('subnets', data, subnet['id'])
        res = self.deserialize(self.fmt, req.get_response(self.api))
        self.assertEqual(new_gateway, res['subnet']['gateway_ip'])

        # Refresh logical router
        lr = self.nb_api.lr_get(ovn_utils.ovn_name(router['id'])).execute()

        # Verify the default route was updated with new gateway
        routes = ovn_utils.get_lrouter_ext_gw_static_route(lr)
        self.assertEqual(len(routes), 1)
        self.assertEqual(routes[0].ip_prefix, n_consts.IPv4_ANY)
        self.assertEqual(routes[0].nexthop, '120.0.0.2')
        self.assertEqual(extra_routes, ovn_utils.get_lrouter_non_gw_routes(lr))

    def _create_router_with_gw_chassis(self):
        """Helper to create a router with gateway and return chassis info."""
        ext = self._create_ext_network(
            'ext1', 'flat', 'physnet3', None, "20.0.0.1", "20.0.0.0/24")
        gw_info = {'network_id': ext['network']['id']}
        router = self._create_router('router1', gw_info=gw_info)
        return router

    def _is_chassis_scheduled_on_router(self, router_id, chassis_name):
        result = self.l3_plugin.list_l3_agents_hosting_router(
            self.context, router_id)
        return chassis_name in {a['id'] for a in result['agents']}

    def test_list_l3_agents_hosting_router(self):
        router = self._create_router_with_gw_chassis()
        result = self.l3_plugin.list_l3_agents_hosting_router(
            self.context, router['id'])

        agents = result['agents']
        self.assertEqual(2, len(agents))
        agent_ids = {a['id'] for a in agents}
        self.assertEqual({self.chassis1, self.chassis2}, agent_ids)
        high = ovn_const.HA_CHASSIS_GROUP_HIGHEST_PRIORITY
        for agent in agents:
            self.assertIn('ha_chassis_priority', agent)
            self.assertIn(agent['ha_chassis_priority'], (high - 1, high))

    def test_list_l3_agents_hosting_router_no_gateway(self):
        router = self._create_router('router_no_gw')
        result = self.l3_plugin.list_l3_agents_hosting_router(
            self.context, router['id'])
        self.assertEqual([], result['agents'])

    def test_list_routers_on_l3_agent(self):
        router = self._create_router_with_gw_chassis()
        result = self.l3_plugin.list_routers_on_l3_agent(
            self.context, self.chassis1)

        router_ids = [r['id'] for r in result['routers']]
        self.assertIn(router['id'], router_ids)

    def test_list_routers_on_l3_agent_no_routers(self):
        host3 = uuidutils.generate_uuid()
        ch_event = ovn_test_utils.WaitForChassisCreate(host3)
        self.sb_api.idl.notify_handler.watch_event(ch_event)
        chassis3 = self.add_fake_chassis(
            host3, physical_nets=['physnet3'],
            enable_chassis_as_gw=True, azs=[], wait_for_agent=True)
        ch_event.wait()
        result = self.l3_plugin.list_routers_on_l3_agent(
            self.context, chassis3)
        self.assertEqual([], result['routers'])

    def test_add_router_to_l3_agent(self):
        ext = self._create_ext_network(
            'ext1', 'flat', 'physnet3', None, "20.0.0.1", "20.0.0.0/24")
        gw_info = {'network_id': ext['network']['id']}
        router = self._create_router('router1', gw_info=gw_info)
        host3 = uuidutils.generate_uuid()
        ch_event = ovn_test_utils.WaitForChassisCreate(host3)
        self.sb_api.idl.notify_handler.watch_event(ch_event)
        chassis3 = self.add_fake_chassis(
            host3, physical_nets=['physnet3'],
            enable_chassis_as_gw=True, azs=[], wait_for_agent=True)
        ch_event.wait()

        # The ChassisEvent will automatically schedule the new gateway
        # chassis into the HA_Chassis_Group. Wait for that to happen,
        # then remove it so we can test add_router_to_l3_agent.
        n_utils.wait_until_true(
            lambda: self._is_chassis_scheduled_on_router(
                router['id'], chassis3),
            timeout=10)
        self.l3_plugin.remove_router_from_l3_agent(
            self.context, chassis3, router['id'])

        self.l3_plugin.add_router_to_l3_agent(
            self.context, chassis3, router['id'], ha_chassis_priority=100)

        result = self.l3_plugin.list_l3_agents_hosting_router(
            self.context, router['id'])
        agent_ids = {a['id'] for a in result['agents']}
        self.assertIn(chassis3, agent_ids)
        chassis3_agent = [a for a in result['agents']
                          if a['id'] == chassis3][0]
        self.assertEqual(100, chassis3_agent['ha_chassis_priority'])

    def test_add_router_to_l3_agent_invalid_chassis(self):
        ext = self._create_ext_network(
            'ext1', 'vlan', 'physnet1', 1, "10.0.0.1", "10.0.0.0/24")
        gw_info = {'network_id': ext['network']['id']}
        router = self._create_router('router1', gw_info=gw_info)
        # chassis2 has physnet2, not physnet1
        self.assertRaises(
            l3agentscheduler.InvalidL3Agent,
            self.l3_plugin.add_router_to_l3_agent,
            self.context, self.chassis2, router['id'],
            ha_chassis_priority=100)

    def test_add_router_to_l3_agent_already_hosted(self):
        router = self._create_router_with_gw_chassis()
        self.assertRaises(
            l3agentscheduler.RouterHostedByL3Agent,
            self.l3_plugin.add_router_to_l3_agent,
            self.context, self.chassis1, router['id'],
            ha_chassis_priority=100)

    def test_update_router_in_l3_agent(self):
        router = self._create_router_with_gw_chassis()
        result = self.l3_plugin.list_l3_agents_hosting_router(
            self.context, router['id'])
        agent = result['agents'][0]
        original_priority = agent['ha_chassis_priority']

        new_priority = 500
        self.assertNotEqual(original_priority, new_priority)
        self.l3_plugin.update_router_in_l3_agent(
            self.context, agent['id'], router['id'],
            ha_chassis_priority=new_priority)

        result = self.l3_plugin.list_l3_agents_hosting_router(
            self.context, router['id'])
        updated_agent = [a for a in result['agents']
                         if a['id'] == agent['id']][0]
        self.assertEqual(new_priority, updated_agent['ha_chassis_priority'])

    def test_update_router_in_l3_agent_not_hosted(self):
        router = self._create_router_with_gw_chassis()
        host3 = uuidutils.generate_uuid()
        ch_event = ovn_test_utils.WaitForChassisCreate(host3)
        self.sb_api.idl.notify_handler.watch_event(ch_event)
        # The chassis is NOT a gateway chassis. It cannot be assigned to
        # a router.
        chassis3 = self.add_fake_chassis(
            host3, physical_nets=['physnet3'],
            enable_chassis_as_gw=False, azs=[], wait_for_agent=True)
        ch_event.wait()
        self.assertRaises(
            l3agentscheduler.RouterNotHostedByL3Agent,
            self.l3_plugin.update_router_in_l3_agent,
            self.context, chassis3, router['id'],
            ha_chassis_priority=100)

    def test_update_router_in_l3_agent_priority_already_assigned(self):
        router = self._create_router_with_gw_chassis()
        result = self.l3_plugin.list_l3_agents_hosting_router(
            self.context, router['id'])
        agents = result['agents']
        other_agent = [a for a in agents
                       if a['id'] != agents[0]['id']][0]
        self.assertRaises(
            l3agentscheduler.HAChassisPriorityAlreadyAssigned,
            self.l3_plugin.update_router_in_l3_agent,
            self.context, agents[0]['id'], router['id'],
            ha_chassis_priority=other_agent['ha_chassis_priority'])

    def test_remove_router_from_l3_agent(self):
        router = self._create_router_with_gw_chassis()
        result = self.l3_plugin.list_l3_agents_hosting_router(
            self.context, router['id'])
        self.assertEqual(2, len(result['agents']))

        self.l3_plugin.remove_router_from_l3_agent(
            self.context, self.chassis1, router['id'])

        result = self.l3_plugin.list_l3_agents_hosting_router(
            self.context, router['id'])
        agent_ids = {a['id'] for a in result['agents']}
        self.assertNotIn(self.chassis1, agent_ids)
        self.assertIn(self.chassis2, agent_ids)

    def test_remove_router_from_l3_agent_not_hosted(self):
        router = self._create_router_with_gw_chassis()
        host3 = uuidutils.generate_uuid()
        ch_event = ovn_test_utils.WaitForChassisCreate(host3)
        self.sb_api.idl.notify_handler.watch_event(ch_event)
        # The chassis is NOT a gateway chassis. It cannot be assigned to
        # a router.
        chassis3 = self.add_fake_chassis(
            host3, physical_nets=['physnet3'],
            enable_chassis_as_gw=False, azs=[], wait_for_agent=True)
        ch_event.wait()
        self.assertRaises(
            l3agentscheduler.RouterNotHostedByL3Agent,
            self.l3_plugin.remove_router_from_l3_agent,
            self.context, chassis3, router['id'])

    def test_l3_agent_scheduling_non_uuid_chassis_name(self):
        # The OVN Chassis name (OVS "system-id") is not required to be a
        # UUID; deployment tools commonly use the hostname. The agent ID is
        # then derived from the Chassis name and differs from it.
        router = self._create_router_with_gw_chassis()
        chassis3 = 'ovs-host3.example.org'
        ch_event = ovn_test_utils.WaitForChassisCreate('ovs-host3')
        self.sb_api.idl.notify_handler.watch_event(ch_event)
        self.add_fake_chassis(
            'ovs-host3', name=chassis3, physical_nets=['physnet3'],
            enable_chassis_as_gw=True, azs=[], wait_for_agent=True)
        ch_event.wait()
        agent_id = ovn_utils.get_controller_agent_id(chassis3)
        self.assertNotEqual(chassis3, agent_id)

        # The ChassisEvent will automatically schedule the new gateway
        # chassis into the HA_Chassis_Group.
        n_utils.wait_until_true(
            lambda: self._is_chassis_scheduled_on_router(
                router['id'], agent_id),
            timeout=10)
        result = self.l3_plugin.list_routers_on_l3_agent(
            self.context, agent_id)
        self.assertIn(router['id'], [r['id'] for r in result['routers']])

        self.l3_plugin.remove_router_from_l3_agent(
            self.context, agent_id, router['id'])
        self.assertFalse(self._is_chassis_scheduled_on_router(
            router['id'], agent_id))

        self.l3_plugin.add_router_to_l3_agent(
            self.context, agent_id, router['id'], ha_chassis_priority=100)
        self.l3_plugin.update_router_in_l3_agent(
            self.context, agent_id, router['id'], ha_chassis_priority=200)

        hcg = self.nb_api.lookup('HA_Chassis_Group',
                                 ovn_utils.ovn_name(router['id']))
        self.assertEqual(
            200, {hc.chassis_name: hc.priority
                  for hc in hcg.ha_chassis}[chassis3])
        result = self.l3_plugin.list_l3_agents_hosting_router(
            self.context, router['id'])
        agent = [a for a in result['agents'] if a['id'] == agent_id][0]
        self.assertEqual(200, agent['ha_chassis_priority'])
