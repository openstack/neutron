# Copyright 2026 Red Hat, LLC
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

import io
from unittest import mock

from oslo_config import cfg

from neutron.agent.linux.evpn_router.frr import frr_driver
from neutron.agent.ovn.extensions import evpn as evpn_ext
from neutron.agent.ovn.extensions.evpn import executor as evpn_executor
from neutron.agent.ovn.extensions.evpn import frr as evpn_frr
from neutron.agent.ovn.extensions.evpn import l3
from neutron.agent.ovn.extensions.evpn import svd
from neutron.common import utils
from neutron.conf.agent.ovn.evpn import config as evpn_conf
from neutron.privileged.agent.linux import svd as privileged_svd
from neutron.tests import base

ASN = 64999
VRF = 'vr0a1b2c3d-ffff'
LRP = 'lrp-evpn'
MAC = 'aa:bb:cc:dd:ee:ff'
VNI = 10
VID = 1
VRF_ROUTER = 'router bgp %d vrf %s' % (ASN, VRF)
NO_VRF_ROUTER = 'no %s' % VRF_ROUTER


class FakeVtysh:
    """Stand-in for vtysh that records the configuration applied to FRR.

    The command files passed to vtysh are kept in memory instead of on disk.
    """

    def __init__(self):
        self.applied = []
        self._files = {}

    def named_temporary_file(self, *args, **kwargs):
        cmd_file = io.StringIO()
        cmd_file.name = 'vtysh-%d.cmd' % len(self._files)
        self._files[cmd_file.name] = cmd_file
        return cmd_file

    def __call__(self, cmd, **kwargs):
        if '-f' in cmd and '--dryrun' not in cmd:
            cmd_file = self._files[cmd[cmd.index('-f') + 1]]
            self.applied.append(cmd_file.getvalue())
        if cmd[-1] == 'show bgp summary json':
            return '{}'
        return ''

    def count(self, line):
        return sum(1 for config in self.applied
                   for applied_line in config.splitlines()
                   if applied_line.strip() == line)


class TestL3EvpnManagerLifecycle(base.BaseTestCase):

    def setUp(self):
        super().setUp()
        evpn_conf.register_opts()
        cfg.CONF.set_override('bgp_as', ASN, group='ovn_evpn')
        mock.patch.object(l3.nl_dispatcher, 'NetlinkDispatcher').start()
        self.add_vni = mock.patch.object(privileged_svd, 'add_vni').start()
        self.del_vni = mock.patch.object(privileged_svd, 'del_vni').start()
        self.vtysh = FakeVtysh()
        mock.patch.object(frr_driver.linux_utils, 'execute',
                          side_effect=self.vtysh).start()
        mock.patch.object(frr_driver.tempfile, 'NamedTemporaryFile',
                          side_effect=self.vtysh.named_temporary_file).start()

        self.manager = l3.L3EvpnManager()
        self.manager.setup(
            svd.EvpnSvd(br_evpn='br-evpn', vxlan_evpn='vxlan-evpn'),
            evpn_ext.EvpnConfig(local_ip='10.0.0.1', mac=MAC, br_mtu=1500),
            evpn_frr.EvpnFrrVtyshDriver(peer_interface='eth1',
                                        bgp_router_id='10.0.0.1'),
            evpn_executor.EvpnExecutor())

    def _wait_for_frr(self, line, count=1):
        utils.wait_until_true(lambda: self.vtysh.count(line) == count,
                              timeout=5, sleep=0.01)

    def _assert_nothing_configured(self):
        self.add_vni.assert_not_called()
        self.assertEqual([], self.vtysh.applied)

    def _provision(self):
        self.manager.port_binding_created(LRP, VRF, MAC, VNI, VID)
        self.manager.vrf_created(VRF)
        self._wait_for_frr(VRF_ROUTER)

    def test_port_binding_then_vrf_provisions(self):
        self.manager.port_binding_created(LRP, VRF, MAC, VNI, VID)
        self._assert_nothing_configured()

        self.manager.vrf_created(VRF)
        self._wait_for_frr(VRF_ROUTER)
        self.add_vni.assert_called_once()

    def test_vrf_then_port_binding_provisions(self):
        self.manager.vrf_created(VRF)
        self._assert_nothing_configured()

        self.manager.port_binding_created(LRP, VRF, MAC, VNI, VID)
        self._wait_for_frr(VRF_ROUTER)
        self.add_vni.assert_called_once()

    def test_port_binding_deleted_deprovisions(self):
        self._provision()

        self.manager.port_binding_deleted(LRP, VRF)
        self._wait_for_frr(NO_VRF_ROUTER)
        self.del_vni.assert_called_once()
        # The FSM clears the Port_Binding data on delete; deprovisioning
        # still removes the VNI that was provisioned.
        self.assertEqual(1, self.vtysh.count('no vni %d' % VNI))

    def test_vrf_deleted_deprovisions_until_vrf_returns(self):
        self._provision()

        self.manager.vrf_deleted(VRF)
        self._wait_for_frr(NO_VRF_ROUTER)
        self.del_vni.assert_called_once()

        # The Port_Binding is kept, so the VRF coming back provisions again.
        self.manager.vrf_created(VRF)
        self._wait_for_frr(VRF_ROUTER, count=2)
        self.assertEqual(2, self.add_vni.call_count)
