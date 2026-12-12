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

import socket
import threading
from unittest import mock

from oslo_utils import uuidutils
from pyroute2 import iproute
from pyroute2.netlink import rtnl

from neutron.agent.linux import ip_lib
from neutron.agent.linux import nl_constants as nl_const
from neutron.agent.linux import nl_dispatcher
from neutron.agent.linux import utils as agent_utils
from neutron.agent.ovn.extensions import evpn
from neutron.agent.ovn.extensions.evpn import constants as evpn_const
from neutron.agent.ovn.extensions.evpn import executor as evpn_executor
from neutron.agent.ovn.extensions.evpn import fsm
from neutron.agent.ovn.extensions.evpn import l3
from neutron.agent.ovn.extensions.evpn import netlink_monitor
from neutron.agent.ovn.extensions.evpn import svd
from neutron.agent.ovn.extensions.evpn import utils as evpn_utils
from neutron.common import utils
from neutron.privileged.agent.linux import ip_lib as privileged
from neutron.tests.functional.agent.linux import base
from neutron.tests.functional import base as functional_base


class TestVrfHandlerLifecycle(functional_base.BaseSudoTestCase):

    @staticmethod
    def _safe_delete(name):
        try:
            ip_lib.IPDevice(name).link.delete()
        except Exception:
            pass

    def _stop_dispatcher(self, dispatcher):
        dispatcher.RETRY_BACKOFF = 0
        with mock.patch.object(nl_dispatcher.os, '_exit',
                               side_effect=SystemExit):
            with mock.patch.object(iproute, 'IPRoute',
                                   side_effect=RuntimeError):
                ipr = dispatcher._ipr()
                if ipr:
                    ipr.close()
                try:
                    dispatcher._thread.join(timeout=5)
                except SystemExit:
                    pass

    def test_vrf_handler_lifecycle(self):
        vrf_handler = netlink_monitor.VrfHandler(l3.L3EvpnManager())

        dispatcher = nl_dispatcher.NetlinkDispatcher(rtnl.RTMGRP_LINK)
        dispatcher.register_handler(
            nl_const.RTM_NEWLINK, vrf_handler.handle_newlink)
        dispatcher.register_handler(
            nl_const.RTM_DELLINK, vrf_handler.handle_dellink)
        dispatcher.register_replay_callbacks(
            on_start=vrf_handler.replay_start,
            on_end=vrf_handler.replay_end)

        # Create a VRF before starting the dispatcher so replay discovers it.
        preexisting_vrf = evpn_utils.evpn_vrf_name(uuidutils.generate_uuid())
        privileged.create_interface(preexisting_vrf, None, 'vrf',
                                    vrf_table=100)
        self.addCleanup(self._safe_delete, preexisting_vrf)

        dispatcher.start()
        self.addCleanup(self._stop_dispatcher, dispatcher)
        utils.wait_until_true(
            lambda: preexisting_vrf in vrf_handler._known_vrfs,
            timeout=10, sleep=0.1)

        # Create a VRF after start — live newlink detection.
        live_vrf = evpn_utils.evpn_vrf_name(uuidutils.generate_uuid())
        privileged.create_interface(live_vrf, None, 'vrf', vrf_table=200)
        self.addCleanup(self._safe_delete, live_vrf)
        utils.wait_until_true(
            lambda: live_vrf in vrf_handler._known_vrfs,
            timeout=10, sleep=0.1)

        # Delete the live VRF — dellink detection.
        ip_lib.IPDevice(live_vrf).link.delete()
        utils.wait_until_true(
            lambda: live_vrf not in vrf_handler._known_vrfs,
            timeout=10, sleep=0.1)

        # Remember the baseline _known_vrfs which should not change after the
        # next two interface creations
        baseline = set(vrf_handler._known_vrfs)

        # Non-VRF interface is ignored.
        ip_lib.IPWrapper().add_dummy('testdummy')
        self.addCleanup(self._safe_delete, 'testdummy')
        utils.wait_until_true(
            lambda: ip_lib.device_exists('testdummy'),
            timeout=10, sleep=0.1)
        utils.wait_until_true(
            lambda: vrf_handler._known_vrfs.issubset(baseline),
            timeout=10, sleep=0.1)

        # VRF with non-EVPN name is ignored.
        non_evpn_vrf = 'myvrf-300'
        privileged.create_interface(non_evpn_vrf, None, 'vrf', vrf_table=300)
        self.addCleanup(self._safe_delete, non_evpn_vrf)
        utils.wait_until_true(
            lambda: ip_lib.device_exists(non_evpn_vrf),
            timeout=10, sleep=0.1)
        self.assertEqual(baseline, vrf_handler._known_vrfs)


class TestFsmSvdIntegration(base.BaseNetlinkTestCase):

    DSTPORT = 15000
    LOCAL_IP = '10.10.10.10'
    SVD_MAC = 'aa:bb:cc:dd:ee:ff'
    SVI_MAC = '00:11:22:33:44:55'

    @staticmethod
    def _safe_delete(name):
        try:
            ip_lib.IPDevice(name).link.delete()
        except Exception:
            pass

    @staticmethod
    def _set_link_up(name):
        agent_utils.execute(
            ['ip', 'link', 'set', name, 'up'],
            run_as_root=True, privsep_exec=True)

    def setUp(self):
        super().setUp()
        self.cfg = evpn.EvpnConfig(local_ip=self.LOCAL_IP,
                                   mac=self.SVD_MAC,
                                   br_mtu=evpn_const.EVPN_BR_MTU)

        self._vrf = utils.get_rand_device_name(prefix='evpnvrf-')
        privileged.create_interface(self._vrf, None, 'vrf', vrf_table=9999)
        self._set_link_up(self._vrf)
        self.addCleanup(self._safe_delete, self._vrf)

        self._br = utils.get_rand_device_name(prefix='evpnbr-')
        self._vx = utils.get_rand_device_name(prefix='evpnvx-')
        self.svd = svd.EvpnSvd(br_evpn=self._br, vxlan_evpn=self._vx)
        self.svd.create(local_ip=self.LOCAL_IP, mac=self.SVD_MAC,
                        dstport=self.DSTPORT, br_mtu=evpn_const.EVPN_BR_MTU)
        self.addCleanup(self._safe_delete, self._vx)
        self.addCleanup(self._safe_delete, self._br)

        # The tests drive the VRF events themselves, so keep netlink from
        # reporting the VRF created above.
        l3_manager = l3.L3EvpnManager()
        with mock.patch.object(l3.nl_dispatcher, 'NetlinkDispatcher'):
            l3_manager.setup(
                self.svd, self.cfg, mock.Mock(),
                evpn_executor.EvpnExecutor(initial_backoff=0, max_backoff=0))
        self._evpn_fsm = l3_manager._fsm

    def _advance_to_advertising(self, vni, vid):
        svi_name = evpn_const.EVPN_VLAN_IFNAME_PATTERN % {
            'index': 0, 'vid': vid}
        self._evpn_fsm.advance(
            fsm.EVPNEvent.VRF_CREATE, self._vrf)
        self._evpn_fsm.advance(
            fsm.EVPNEvent.PORT_BINDING_CREATE,
            self._vrf, mac=self.SVI_MAC, vni=vni, vid=vid)
        utils.wait_until_true(
            lambda: ip_lib.device_exists(svi_name),
            timeout=30, sleep=0.01)

    def test_fsm_advertise_creates_svi(self):
        vni = 1000
        vid = 10
        svi_name = evpn_const.EVPN_VLAN_IFNAME_PATTERN % {
            'index': 0, 'vid': vid}
        self._advance_to_advertising(vni, vid)

        evpn_inst = self._evpn_fsm.instances[self._vrf]
        self.assertEqual(fsm.EVPNState.ADVERTISING, evpn_inst.state)
        self.assertTrue(ip_lib.device_exists(svi_name))

    def test_fsm_port_binding_delete_deletes_svi(self):
        vni = 2000
        vid = 20
        svi_name = evpn_const.EVPN_VLAN_IFNAME_PATTERN % {
            'index': 0, 'vid': vid}
        self._advance_to_advertising(vni, vid)
        self.assertTrue(ip_lib.device_exists(svi_name))

        self._evpn_fsm.advance(
            fsm.EVPNEvent.PORT_BINDING_DELETE, self._vrf)
        utils.wait_until_true(
            lambda: not ip_lib.device_exists(svi_name),
            timeout=30, sleep=0.01)

        evpn_inst = self._evpn_fsm.instances[self._vrf]
        self.assertEqual(fsm.EVPNState.WAITING_FOR_PORT_BINDING,
                         evpn_inst.state)

    def test_fsm_vrf_delete_deletes_svi(self):
        vni = 3000
        vid = 30
        svi_name = evpn_const.EVPN_VLAN_IFNAME_PATTERN % {
            'index': 0, 'vid': vid}
        self._advance_to_advertising(vni, vid)
        self.assertTrue(ip_lib.device_exists(svi_name))

        self._evpn_fsm.advance(
            fsm.EVPNEvent.VRF_DELETE, self._vrf)
        utils.wait_until_true(
            lambda: not ip_lib.device_exists(svi_name),
            timeout=30, sleep=0.01)

        evpn_inst = self._evpn_fsm.instances[self._vrf]
        self.assertEqual(fsm.EVPNState.WAITING_FOR_VRF, evpn_inst.state)

    def test_evpn_svd_del_vni_idempotent_without_prior_add(self):
        """del_vni on EvpnSvd succeeds when VNI was never added."""
        vni = 4000
        vid = 40
        svi_name = evpn_const.EVPN_VLAN_IFNAME_PATTERN % {
            'index': 0, 'vid': vid}
        lo_name = evpn_const.EVPN_AD_IFNAME % {'vni': vni}

        self.svd.del_vni(vni, vid)

        self.assertFalse(ip_lib.device_exists(svi_name))
        self.assertFalse(ip_lib.device_exists(lo_name))

    def test_evpn_svd_del_vni_twice_idempotent(self):
        """del_vni called twice on EvpnSvd does not raise."""
        vni = 5000
        vid = 50
        svi_name = evpn_const.EVPN_VLAN_IFNAME_PATTERN % {
            'index': 0, 'vid': vid}
        lo_name = evpn_const.EVPN_AD_IFNAME % {'vni': vni}

        self.svd.add_vni(vni, vid, self._vrf, self.SVI_MAC,
                         evpn_const.EVPN_BR_MTU)
        self.assertTrue(ip_lib.device_exists(svi_name))

        self.svd.del_vni(vni, vid)
        self.assertFalse(ip_lib.device_exists(svi_name))
        self.assertFalse(ip_lib.device_exists(lo_name))

        self.svd.del_vni(vni, vid)
        self.assertFalse(ip_lib.device_exists(svi_name))
        self.assertFalse(ip_lib.device_exists(lo_name))

    def test_fsm_provision_retry_creates_svi(self):
        """Provision fails once then succeeds on retry — SVI is created."""
        vni = 6000
        vid = 60
        svi_name = evpn_const.EVPN_VLAN_IFNAME_PATTERN % {
            'index': 0, 'vid': vid}
        real_add_vni = self.svd.add_vni
        attempts = []

        def flaky_add_vni(*args, **kwargs):
            attempts.append(1)
            if len(attempts) == 1:
                raise RuntimeError('transient failure')
            return real_add_vni(*args, **kwargs)

        self.svd.add_vni = flaky_add_vni

        self._evpn_fsm.advance(fsm.EVPNEvent.VRF_CREATE, self._vrf)
        self._evpn_fsm.advance(
            fsm.EVPNEvent.PORT_BINDING_CREATE,
            self._vrf, mac=self.SVI_MAC, vni=vni, vid=vid)

        utils.wait_until_true(
            lambda: ip_lib.device_exists(svi_name),
            timeout=30, sleep=0.01)
        self.assertEqual(2, len(attempts))

    def test_fsm_cancel_provision_on_pb_delete(self):
        """PORT_BINDING_DELETE during provision cancels and deprovisions."""
        vni = 8000
        vid = 80
        worker_blocked = threading.Event()
        worker_proceed = threading.Event()

        def blocking_add_vni(*args, **kwargs):
            worker_blocked.set()
            worker_proceed.wait(timeout=30)
            raise RuntimeError('cancelled by test')

        self.svd.add_vni = blocking_add_vni

        self._evpn_fsm.advance(fsm.EVPNEvent.VRF_CREATE, self._vrf)
        self._evpn_fsm.advance(
            fsm.EVPNEvent.PORT_BINDING_CREATE,
            self._vrf, mac=self.SVI_MAC, vni=vni, vid=vid)

        worker_blocked.wait(timeout=5)
        evpn_inst = self._evpn_fsm.instances[self._vrf]
        self.assertEqual(fsm.EVPNState.ADVERTISING, evpn_inst.state)

        self._evpn_fsm.advance(
            fsm.EVPNEvent.PORT_BINDING_DELETE, self._vrf)
        self.assertEqual(fsm.EVPNState.WAITING_FOR_PORT_BINDING,
                         evpn_inst.state)
        self.assertIsNone(evpn_inst.mac)
        worker_proceed.set()

    def test_fsm_cancel_recovery_to_advertising(self):
        """Cancel provision -> deprovision -> WAITING -> re-provision."""
        vni = 10000
        vid = 100
        recovery_vni = 10001
        recovery_vid = 101
        svi_name = evpn_const.EVPN_VLAN_IFNAME_PATTERN % {
            'index': 0, 'vid': recovery_vid}
        worker_blocked = threading.Event()
        worker_proceed = threading.Event()

        def blocking_add_vni(*args, **kwargs):
            worker_blocked.set()
            worker_proceed.wait(timeout=30)
            raise RuntimeError('cancelled by test')

        self.svd.add_vni = blocking_add_vni

        self._evpn_fsm.advance(fsm.EVPNEvent.VRF_CREATE, self._vrf)
        self._evpn_fsm.advance(
            fsm.EVPNEvent.PORT_BINDING_CREATE,
            self._vrf, mac=self.SVI_MAC, vni=vni, vid=vid)

        worker_blocked.wait(timeout=5)
        self._evpn_fsm.advance(
            fsm.EVPNEvent.PORT_BINDING_DELETE, self._vrf)

        evpn_inst = self._evpn_fsm.instances[self._vrf]
        self.assertEqual(fsm.EVPNState.WAITING_FOR_PORT_BINDING,
                         evpn_inst.state)

        worker_proceed.set()

        real_add_vni = svd.EvpnSvd.add_vni
        self.svd.add_vni = lambda *a, **kw: real_add_vni(self.svd, *a, **kw)

        self._evpn_fsm.advance(
            fsm.EVPNEvent.PORT_BINDING_CREATE,
            self._vrf, mac=self.SVI_MAC, vni=recovery_vni, vid=recovery_vid)

        utils.wait_until_true(
            lambda: ip_lib.device_exists(svi_name),
            timeout=30, sleep=0.01)


class TestGetFreeUdpPort(functional_base.BaseLoggingTestCase):

    def test_returns_valid_port(self):
        port = evpn.EVPNAgentExtension._get_free_udp_port()
        self.assertGreater(port, 0)
        self.assertLessEqual(port, 65535)

    def test_returned_port_is_bindable(self):
        port = evpn.EVPNAgentExtension._get_free_udp_port()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.bind(('', port))
