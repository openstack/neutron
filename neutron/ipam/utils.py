# Copyright 2015 OpenStack LLC.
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

import netaddr
from neutron_lib import constants


def check_subnet_ip(cidr: str | netaddr.IPNetwork,
                    ip_address: str | netaddr.IPAddress,
                    port_owner: str = '') -> bool:
    """Validate that the IP address is on the subnet."""
    ip = netaddr.IPAddress(ip_address)
    net = netaddr.IPNetwork(cidr)
    if net.version == constants.IP_VERSION_4:
        # Match generate_pools(): all addresses in a /31 or /32 are usable.
        if net.prefixlen >= 31:
            return ip in net
        return ip != net.network and ip != net.broadcast and ip in net
    # NOTE(njohnston): In some cases the code cannot know the owner of the
    # port. In these cases port_owner should an empty string, and we pass it
    # through here.
    return (
        (port_owner in (constants.ROUTER_PORT_OWNERS + ('', )) or
         ip != net.network) and ip in net)


def check_gateway_invalid_in_subnet(
        cidr: str | netaddr.IPNetwork,
        gateway: str | netaddr.IPAddress) -> bool:
    """Check whether the gw IP address is invalid on the subnet."""
    ip = netaddr.IPAddress(gateway)
    net = netaddr.IPNetwork(cidr)
    # Check whether the gw IP is in-valid on subnet.
    # If gateway is in the subnet, it cannot be the
    # 'network' or the 'broadcast address (only in IPv4)'.
    # If gateway is out of subnet, there is no way to
    # check since we don't have gateway's subnet cidr.
    # A /31 has no network or broadcast address (RFC 3021), so both of its
    # addresses are valid. The only address of a /32 is not: it would leave
    # no address for the ports.
    return (ip in net and
            (net.version == constants.IP_VERSION_4 and
             net.prefixlen != 31 and
             ip in (net.network, net[-1])))


def generate_pools(
        cidr: str | netaddr.IPNetwork,
        gateway_ip: str | netaddr.IPAddress | None) -> list[netaddr.IPRange]:
    """Create IP allocation pools for a specified subnet

    The Neutron API defines a subnet's allocation pools as a list of
    IPRange objects for defining the pool range.
    """
    # Auto allocate the pool around gateway_ip
    net = netaddr.IPNetwork(cidr)
    ip_version = net.version
    first = netaddr.IPAddress(net.first, ip_version)
    last = netaddr.IPAddress(net.last, ip_version)
    if first == last:
        # handle single address subnet case
        return [netaddr.IPRange(first, last)]
    if ip_version == constants.IP_VERSION_4:
        if net.prefixlen <= 30:
            first_ip = first + 1
            # last address is broadcast in v4
            last_ip = last - (ip_version == 4)
        else:
            first_ip = first
            last_ip = last
    else:  # IPv6 case
        first_ip = first + 1
        last_ip = last
    ipset = netaddr.IPSet(netaddr.IPRange(first_ip, last_ip))
    if gateway_ip:
        ipset.remove(netaddr.IPAddress(gateway_ip, ip_version))
    return list(ipset.iter_ipranges())
