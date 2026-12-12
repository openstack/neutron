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

from oslo_log import log
from pyroute2.netlink import rtnl

from neutron.agent.linux import nl_constants as nl_const
from neutron.agent.linux import nl_dispatcher
from neutron.agent.ovn.extensions.evpn import exceptions as evpn_exc
from neutron.agent.ovn.extensions.evpn import fsm
from neutron.agent.ovn.extensions.evpn import netlink_monitor

LOG = log.getLogger(__name__)


class L3EvpnManager:
    """Manage the EVPN Type-5 (L3) instances on the host.

    An L3 EVPN instance belongs to a router. It is provisioned once both the
    router's EVPN Port_Binding is bound to this chassis and OVN has created
    the router's Linux VRF. The FSM correlates the two event sources:
    Port_Binding events from the Southbound DB and VRF events from netlink.
    """

    def __init__(self):
        self._fsm = fsm.EvpnFSM(provision=self._provision,
                                deprovision=self._deprovision)
        self._svd = None
        self._config = None
        self._driver = None
        self._executor = None
        self._nl_dispatcher = None

    def setup(self, svd, config, driver, executor):
        """Start provisioning and VRF monitoring.

        Port_Binding events may be received before setup; VRF events are only
        received after it, once the netlink dispatcher is started. The FSM
        only provisions an instance once its VRF exists, so nothing is
        submitted to the executor before setup.
        """
        self._svd = svd
        self._config = config
        self._driver = driver
        self._executor = executor
        vrf_handler = netlink_monitor.VrfHandler(self)
        self._nl_dispatcher = nl_dispatcher.NetlinkDispatcher(
            rtnl.RTMGRP_LINK)
        self._nl_dispatcher.register_handler(
            nl_const.RTM_NEWLINK, vrf_handler.handle_newlink)
        self._nl_dispatcher.register_handler(
            nl_const.RTM_DELLINK, vrf_handler.handle_dellink)
        self._nl_dispatcher.register_replay_callbacks(
            on_start=vrf_handler.replay_start,
            on_end=vrf_handler.replay_end)
        self._nl_dispatcher.start()
        LOG.info("NetlinkDispatcher started as part of EVPN extension")

    def port_binding_created(self, logical_port, vrf, mac, vni, vid):
        try:
            self._fsm.advance(fsm.EVPNEvent.PORT_BINDING_CREATE,
                              vrf, mac=mac, vni=vni, vid=vid)
        except evpn_exc.FSMIllegalTransition as exc:
            LOG.error("Unexpected FSM transition for VRF %s on %s: %s",
                      vrf, logical_port, exc)

    def port_binding_deleted(self, logical_port, vrf):
        try:
            self._fsm.advance(fsm.EVPNEvent.PORT_BINDING_DELETE, vrf)
        except evpn_exc.FSMIllegalTransition as exc:
            LOG.error("Unexpected FSM transition for VRF %s on %s: %s",
                      vrf, logical_port, exc)

    def vrf_created(self, vrf):
        self._fsm.advance(fsm.EVPNEvent.VRF_CREATE, vrf)

    def vrf_deleted(self, vrf):
        self._fsm.advance(fsm.EVPNEvent.VRF_DELETE, vrf)

    # FSM callbacks. They run under the FSM lock, so the tasks reach the
    # executor in transition order. The instance fields are copied because
    # the FSM may change them before the task runs.
    def _provision(self, evpn):
        self._executor.submit(evpn.vrf, self._do_provision,
                              evpn.vrf, evpn.vni, evpn.vid, evpn.mac)

    def _deprovision(self, evpn):
        # NOTE: If deprovision fails in the FRR driver, the VNI can remain
        # mapped to the old VRF. A later provision of a different EVPN
        # instance that reuses the same VNI will then fail, e.g.
        # "Failed to create cfgdata: vni 100 is already mapped to another
        # vrf". FRR does not support force-updating a VNI mapping; the
        # stale mapping must be deleted before the VNI can be reused.
        # This is a known limitation and is not addressed yet.
        self._executor.submit(evpn.vrf, self._do_deprovision,
                              evpn.vrf, evpn.vni, evpn.vid)

    # Executor tasks, run on the executor's worker thread.
    def _do_provision(self, vrf, vni, vid, mac):
        self._svd.add_vni(vni, vid, vrf, mac, self._config.br_mtu)
        self._driver.create_router(vrf, vni)

    def _do_deprovision(self, vrf, vni, vid):
        self._svd.del_vni(vni, vid)
        self._driver.delete_router(vrf, vni)
