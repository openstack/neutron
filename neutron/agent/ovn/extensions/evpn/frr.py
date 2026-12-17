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

from oslo_config import cfg
from oslo_log import log

from neutron.agent.linux.evpn_router.frr import frr_driver
from neutron.agent.linux.evpn_router import interface as evpn_interface

LOG = log.getLogger(__name__)


class NoopVrfHandler(evpn_interface.EVPNRouterVrfHandler):
    """No-op VRF handler for the EVPN extension.

    The Linux VRFs are created and deleted by OVN, and the extension tracks
    their lifecycle through netlink RTM_NEWLINK / RTM_DELLINK events. FRR
    must therefore neither create nor delete VRFs itself; this handler
    satisfies the interface with no-ops.
    """

    def ensure_vrf_exists(self, vrf_name: str) -> None:
        LOG.debug("%s.%s: skipping for %s",
                  type(self).__name__, "ensure_vrf_exists", vrf_name)

    def ensure_vrf_deleted(self, vrf_name: str) -> None:
        LOG.debug("%s.%s: skipping for %s",
                  type(self).__name__, "ensure_vrf_deleted", vrf_name)


class EvpnFrrVtyshDriver:
    """FRR interface of the EVPN extension.

    Wraps a generic FrrVtyshDriver bound to the single ASN and BGP router ID
    shared by every EVPN instance on the host, so callers only deal with
    VRF names and VNIs.
    """

    def __init__(self, peer_interface: str, bgp_router_id: str):
        self._asn = cfg.CONF.ovn_evpn.bgp_as
        self._bgp_router_id = bgp_router_id
        self._bgp_password = cfg.CONF.ovn_evpn.bgp_password
        self._driver = frr_driver.FrrVtyshDriver(
            peer_interface, NoopVrfHandler())

    def _bgp_router_config(self) -> evpn_interface.BGPRouterConfig:
        return evpn_interface.BGPRouterConfig(
            asn=self._asn,
            bgp_router_id=self._bgp_router_id,
            bgp_password=self._bgp_password,
        )

    def _router_config(
        self, vrf_name: str, vni: int
    ) -> evpn_interface.EVPNRouterConfig:
        return evpn_interface.EVPNRouterConfig(
            asn=self._asn,
            bgp_router_id=self._bgp_router_id,
            vrf_name=vrf_name,
            vni=vni,
            bgp_password=self._bgp_password,
        )

    def ensure_bgp_router(self) -> None:
        """Ensure the default BGP router with the l2vpn evpn AF exists."""
        self._driver.ensure_bgp_router(self._bgp_router_config())

    def create_router(self, vrf_name: str, vni: int) -> None:
        self._driver.create_evpn_router(self._router_config(vrf_name, vni))

    def delete_router(self, vrf_name: str, vni: int) -> None:
        self._driver.delete_evpn_router(self._router_config(vrf_name, vni))
