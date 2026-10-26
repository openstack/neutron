# Copyright 2019 Red Hat, Inc.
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

from neutron_lib import exceptions as n_exc

from neutron._i18n import _


class NoGatewayChassisCandidates(n_exc.Conflict):
    message = _('No gateway chassis candidates are available for router '
                '%(router_id)s with availability zone hints %(az_hints)s '
                'on physical network %(physnet)s. Existing gateway '
                'chassis assignments were left unchanged.')


class NoTunnelledGatewayChassisCandidates(n_exc.Conflict):
    message = _('No gateway chassis candidates are available for router '
                '%(router_id)s with availability zone hints %(az_hints)s '
                'for the gateway ports in tunnelled networks. Existing '
                'gateway chassis assignments were left unchanged.')


class RevisionConflict(n_exc.NeutronException):
    message = _('OVN revision number for %(resource_id)s (type: '
                '%(resource_type)s) is higher than the given '
                'resource. Skipping update')


class UnknownResourceType(n_exc.NeutronException):
    message = _('Unknown resource type: %(resource_type)s')


class StandardAttributeIDNotFound(n_exc.NeutronException):
    message = _('Standard attribute ID not found for %(resource_uuid)s')


class HashRingIsEmpty(n_exc.NeutronException):
    message = _('Hash Ring returned empty when hashing "%(key)s". All '
                '%(node_count)d nodes were found offline. This should never '
                'happen in a normal situation, please check the status '
                'of your cluster')


class InvalidPortForwardingConfiguration(n_exc.NeutronException):
    message = _('Neutron configuration is invalid. Port forwardings '
                'can not be used with ML2/OVN backend, distributed '
                'floating IPs and provider network type(s) used as '
                'tenant networks.')


class InvalidVirtualMACAddress(n_exc.InvalidInput):
    message = _('Virtual MAC address %(mac_address)s in allowed address pair '
                'does not belong to the RFC 5798 VRRP virtual MAC ranges '
                '(00:00:5e:00:01:XX for IPv4 or 00:00:5e:00:02:XX for IPv6).')
