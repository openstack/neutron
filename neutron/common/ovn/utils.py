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

import collections
import copy
import functools
import inspect
import os
import random
import threading
import typing
import uuid

import netaddr
from neutron_lib.api.definitions import external_net
from neutron_lib.api.definitions import extra_dhcp_opt as edo_ext
from neutron_lib.api.definitions import port_security as psec
from neutron_lib.api.definitions import portbindings
from neutron_lib.api.definitions import provider_net
from neutron_lib.api.definitions import segment as segment_def
from neutron_lib.api import validators
from neutron_lib import constants as const
from neutron_lib import context as n_context
from neutron_lib import exceptions as n_exc
from neutron_lib.plugins import constants as plugin_constants
from neutron_lib.plugins import directory
from neutron_lib.plugins import utils as p_utils
from neutron_lib.utils import net as n_utils
from oslo_concurrency import processutils
from oslo_config import cfg
from oslo_log import log
from oslo_serialization import jsonutils
from oslo_utils import netutils
from oslo_utils import strutils
from ovsdbapp.backend.ovs_idl import event as row_event
from ovsdbapp import constants as ovsdbapp_const
from pecan import util as pecan_util
import tenacity

from neutron._i18n import _
from neutron.common.ovn import constants
from neutron.common.ovn import exceptions as ovn_exc
from neutron.common import utils as common_utils
from neutron.conf.plugins.ml2.drivers.ovn import ovn_conf
from neutron.db import models_v2
from neutron.objects import ports as ports_obj

LOG = log.getLogger(__name__)

CONF = cfg.CONF

DNS_RESOLVER_FILE = "/etc/resolv.conf"

AddrPairsDiff = collections.namedtuple(
    'AddrPairsDiff', ['added', 'removed', 'changed'])

PortExtraDHCPValidation = collections.namedtuple(
    'PortExtraDHCPValidation', ['failed', 'invalid_ipv4', 'invalid_ipv6'])
BPInfo = collections.namedtuple(
    'BPInfo', ['bp_param', 'vnic_type', 'capabilities'])

_OVS_PERSIST_UUID = _SENTINEL = object()


class HAChassisGroupInfo:
    def __init__(self,
                 group_name: str,
                 chassis_list: list[typing.Any],
                 az_hints: list[str],
                 ignore_chassis: set[str],
                 external_ids: dict[str, typing.Any],
                 priority: dict[str, typing.Any] | None = None):
        if priority:
            # If present, the "priority" dictionary must contain all the
            # chassis names present in "chassis_list".
            ch_name_list = [ch.name for ch in chassis_list]
            if sorted(ch_name_list) != sorted(list(priority.keys())):
                raise RuntimeError(_(
                    'In a "HAChassisGroupInfo", the "chassis_list" must have '
                    'the same chassis as the "priority" dictionary'))

        self.group_name = group_name
        self.chassis_list = chassis_list
        self.az_hints = az_hints
        self.ignore_chassis = ignore_chassis
        self.external_ids = external_ids
        self.priority = priority


class OvsdbClientCommand:
    _CONNECTION = 0
    _PRIVATE_KEY = 1
    _CERTIFICATE = 2
    _CA_AUTHORITY = 3

    OVN_Northbound = "OVN_Northbound"
    OVN_Southbound = "OVN_Southbound"

    _db_settings = {
        OVN_Northbound: {
            _CONNECTION: ovn_conf.get_ovn_nb_connection,
            _PRIVATE_KEY: ovn_conf.get_ovn_nb_private_key,
            _CERTIFICATE: ovn_conf.get_ovn_nb_certificate,
            _CA_AUTHORITY: ovn_conf.get_ovn_nb_ca_cert,
        },
        OVN_Southbound: {
            _CONNECTION: ovn_conf.get_ovn_sb_connection,
            _PRIVATE_KEY: ovn_conf.get_ovn_sb_private_key,
            _CERTIFICATE: ovn_conf.get_ovn_sb_certificate,
            _CA_AUTHORITY: ovn_conf.get_ovn_sb_ca_cert,
        },
    }

    @classmethod
    def run(cls, command):
        """Run custom ovsdb protocol command.

        :param command: JSON object of ovsdb protocol command
        """
        try:
            db = command[0]
        except IndexError:
            raise KeyError(
                _("{} or {} schema must be specified in the "
                  "command {}").format(
                    cls.OVN_Northbound, cls.OVN_Southbound, command))

        if db not in (cls.OVN_Northbound, cls.OVN_Southbound):
            raise KeyError(
                _("{} or {} schema must be specified in the "
                  "command {}").format(
                    cls.OVN_Northbound, cls.OVN_Southbound, command))

        cmd = ['ovsdb-client',
               cls.COMMAND,
               cls._db_settings[db][cls._CONNECTION](),
               '--timeout',
               str(ovn_conf.get_ovn_ovsdb_timeout())]

        # SB relays never report themselves as leader and are a
        # supported deployment (bug 2022914); writes are forwarded to
        # the leader by the server. NB relays are not supported.
        if db == cls.OVN_Southbound:
            cmd.append('--no-leader-only')

        if cls._db_settings[db][cls._PRIVATE_KEY]():
            cmd += ['-p', cls._db_settings[db][cls._PRIVATE_KEY](),
                    '-c', cls._db_settings[db][cls._CERTIFICATE](),
                    '-C', cls._db_settings[db][cls._CA_AUTHORITY]()]

        cmd.append(jsonutils.dumps(command))

        return processutils.execute(
            *cmd,
            log_errors=processutils.LOG_FINAL_ERROR)


class OvsdbClientTransactCommand(OvsdbClientCommand):
    COMMAND = 'transact'


@tenacity.retry(
    retry=tenacity.retry_if_exception_type(RuntimeError),
    wait=tenacity.wait_random(min=0.5, max=2),
    stop=tenacity.stop_after_attempt(3),
    reraise=True)
def _run_with_retry(f, _idl, txn_var_name, txn_index, args, kwargs):
    with _idl.transaction(check_error=True, nested=False) as new_txn:
        # NOTE(ralonsoh): the method using this decorator can be called inside
        # an IDL transaction context, but this new transaction won't be nested
        # inside the other one but executed independently.
        if txn_index:
            args = (args[:txn_index] + (new_txn,) +
                    args[txn_index + 1:])
        else:
            kwargs[txn_var_name] = new_txn
        return f(*args, **kwargs)


def ovn_context(txn_var_name='txn', idl_var_name='idl'):
    """Provide an OVN IDL transaction context

    This decorator provides an OVN IDL database transaction context if the
    'txn_var_name' variable, that should have an
    ``ovsdbapp.backend.ovs_idl.transaction.Transaction`` derived object, is
    empty. In that case (an empty transaction), that means the decorated method
    has been called outside a transaction. In this case, the decorator creates
    a transaction from the provided IDL and assigns it to the 'txn_var_name'
    variable.

    When managing its own transaction (no external txn provided), the decorator
    retries on OVSDB constraint violations. This handles race conditions where
    concurrent workers attempt to create the same resource (e.g.,
    HA_Chassis_Group) simultaneously.
    """
    def decorator(f):
        signature = inspect.signature(f)
        if (txn_var_name not in signature.parameters or
                idl_var_name not in signature.parameters):
            raise RuntimeError(
                _('Could not find variables %(txn)s and %(idl)s in the method '
                  'signature') %
                {'txn': txn_var_name, 'idl': idl_var_name})

        def retrieve_parameter(param_name, _args, _kwargs):
            # Position of the parameter "param_name" in the "args" tuple.
            param_index = pecan_util.getargspec(f).args.index(param_name)
            try:  # Parameter passed as a positional argument.
                value = _args[param_index]
            except IndexError:  # Parameter passed as keyword argument.
                # Reset the "param_index" value, that means the parameter is
                # passed as keyword and if needed, it will be replaced in
                # "kwargs".
                param_index = None
                try:
                    value = _kwargs[param_name]
                except KeyError:
                    # Parameter is not passed as keyword nor positional, read
                    # the keyword default value.
                    value = signature.parameters[param_name].default

            return value, param_index

        @functools.wraps(f)
        def wrapped(*args, **kwargs):
            _txn, txn_index = retrieve_parameter(txn_var_name, args, kwargs)
            _idl, idl_index = retrieve_parameter(idl_var_name, args, kwargs)
            if not _txn and not _idl:
                msg = (_('If no transaction is defined, it is needed at least '
                         'an IDL connection'))
                raise RuntimeError(msg)

            if not _txn:
                return _run_with_retry(
                    f, _idl, txn_var_name, txn_index, args, kwargs)
            return f(*args, **kwargs)
        return wrapped
    return decorator


def ovn_name(id):
    # The name of the OVN entry will be neutron-<UUID>
    # This is due to the fact that the OVN application checks if the name
    # is a UUID. If so then there will be no matches.
    # We prefix the UUID to enable us to use the Neutron UUID when
    # updating, deleting etc.
    return f"{constants.OVN_NAME_PREFIX}{id}"


def ovn_lrouter_port_name(id):
    # The name of the OVN lrouter port entry will be lrp-<UUID>
    # This is to distinguish with the name of the connected lswitch patch port,
    # which is named with neutron port uuid, so that OVS patch ports are
    # generated properly. The pairing patch port names will be:
    #   - patch-lrp-<UUID>-to-<UUID>
    #   - patch-<UUID>-to-lrp-<UUID>
    # lrp stands for Logical Router Port
    return constants.LRP_PREFIX + '%s' % id


def ovn_cr_lrouter_port_name(id):
    # The name of the OVN chassisredirect lrouter port entry will be
    # cr-lrp-<UUID>
    return constants.CR_LRP_PREFIX + '%s' % id


def ovn_provnet_port_name(network_id):
    # The name of OVN lswitch provider network port entry will be
    # provnet-<Network-UUID>. The port is created for network having
    # provider:physical_network attribute.
    return constants.OVN_PROVNET_PORT_NAME_PREFIX + '%s' % network_id


def ovn_extport_chassis_group_name(port_id):
    # The name of the HA Chassis Group entry will be neutron-extport-<UUID>
    return constants.OVN_HA_CH_GROUP_EXTPORT_PREFIX + '%s' % port_id


def is_vlan_segment(segment):
    """Identify VLAN segments requiring separate logical switches.

    VLAN segments have both physical_network AND segmentation_id populated,
    distinguishing them from flat networks (which only have physical_network).

    :param segment: Segment dictionary
    :return: True if segment is a VLAN segment, False otherwise
    """
    return segment.get(segment_def.NETWORK_TYPE) == const.TYPE_VLAN


def network_needs_lswitch(context, network_id=None, network=None):
    """Determine if network needs its own logical switch.

    Called in one of two modes:
    - network_id provided, network is None: fetches network from DB
      (single DB access) and extracts segment info from it
    - network provided, network_id is None: uses the provided
      network dict directly (no DB access)

    :param context: Neutron context for DB operations
    :param network_id: Network ID to fetch network from DB
    :param network: Network dict (avoids DB lookup)
    :return: True if network needs its own logical switch
    """
    if not ovn_conf.is_logical_switch_per_vlan_segment_enabled():
        return True

    if not network:
        plugin = directory.get_plugin()
        network = plugin.get_network(context, network_id)

    if is_external_network(network):
        return True

    # Multi-segment: 'segments' key with provider-prefixed keys
    net_segments = network.get('segments')
    if net_segments:
        return any(s for s in net_segments
                   if (s.get(provider_net.NETWORK_TYPE) !=
                       const.TYPE_VLAN))

    # Single-segment: flat provider-prefixed keys
    net_type = network.get(provider_net.NETWORK_TYPE)
    if net_type is None:
        return True
    return net_type != const.TYPE_VLAN


def ovn_vhu_sockpath(sock_dir, port_id):
    # Frame the socket path of a virtio socket
    return os.path.join(
        sock_dir,
        # this parameter will become the virtio port name,
        # so it should not exceed IFNAMSIZ(16).
        (const.VHOST_USER_DEVICE_PREFIX + port_id)[:14])


def ovn_addrset_name(sg_id, ip_version):
    # The name of the address set for the given security group id and ip
    # version. The format is:
    #   as-<ip version>-<security group uuid>
    # with all '-' replaced with '_'. This replacement is necessary
    # because OVN doesn't support '-' in an address set name.
    return (f'as-{ip_version}-{sg_id}').replace('-', '_')


def ovn_pg_addrset_name(sg_id, ip_version):
    # The name of the address set for the given security group id modelled as a
    # Port Group and ip version. The format is:
    #   pg-<security group uuid>-<ip version>
    # with all '-' replaced with '_'. This replacement is necessary
    # because OVN doesn't support '-' in an address set name.
    return (f'pg-{sg_id}-{ip_version}').replace('-', '_')


def ovn_ag_addrset_name(ag_id, ip_version):
    # The name of the address set for the given address group id and ip
    # version. The format is:
    #   ag-<address group uuid>-<ip version>
    # with all '-' replaced with '_'. This replacement is necessary
    # because OVN doesn't support '-' in an address set name.
    return ('ag-{}-{}'.format(ag_id, ip_version)).replace('-', '_')


def ovn_port_group_name(sg_id):
    # The name of the port group for the given security group id.
    # The format is: pg-<security group uuid>.
    return ('pg-%s' % sg_id).replace('-', '_')


def is_network_device_port(port):
    return port.get('device_owner', '').startswith(
        const.DEVICE_OWNER_PREFIXES)


def _is_dhcp_disabled(dhcp_opt):
    return (dhcp_opt['opt_name'] == constants.DHCP_DISABLED_OPT and
            dhcp_opt.get('opt_value', '').lower() == 'true')


def validate_port_extra_dhcp_opts(port):
    """Validate port's extra DHCP options.

    :param port: A neutron port.
    :returns: A PortExtraDHCPValidation object.
    """
    # Get the right option mappings according to the port's vnic_type
    vnic_type = port.get(portbindings.VNIC_TYPE, portbindings.VNIC_NORMAL)
    mapping = constants.SUPPORTED_DHCP_OPTS_MAPPING
    if vnic_type == portbindings.VNIC_BAREMETAL:
        mapping = constants.SUPPORTED_BM_DHCP_OPTS_MAPPING

    invalid = {const.IP_VERSION_4: [], const.IP_VERSION_6: []}
    failed = False
    for edo in port.get(edo_ext.EXTRADHCPOPTS, []):
        ip_version = edo['ip_version']
        opt_name = edo['opt_name']

        # If DHCP is disabled for this port via this special option,
        # always succeed the validation
        if _is_dhcp_disabled(edo):
            failed = False
            break

        if opt_name not in mapping[ip_version]:
            invalid[ip_version].append(opt_name)
            failed = True

    return PortExtraDHCPValidation(
        failed=failed,
        invalid_ipv4=invalid[const.IP_VERSION_4] if failed else [],
        invalid_ipv6=invalid[const.IP_VERSION_6] if failed else [])


def is_dhcp_option_quoted(opt_value):
    return opt_value.startswith('"') and opt_value.endswith('"')


def is_dhcp_option_a_map(opt_value):
    return opt_value.startswith('{') and opt_value.endswith('}')


def get_lsp_dhcp_opts(port, ip_version):
    # Get dhcp options from Neutron port, for setting DHCP_Options row
    # in OVN.
    lsp_dhcp_disabled = False
    lsp_dhcp_opts = {}
    vnic_type = port.get(portbindings.VNIC_TYPE, portbindings.VNIC_NORMAL)
    is_baremetal = vnic_type == portbindings.VNIC_BAREMETAL

    if is_network_device_port(port):
        lsp_dhcp_disabled = True
    elif is_baremetal and ovn_conf.is_ovn_dhcp_disabled_for_baremetal():
        lsp_dhcp_disabled = True
    else:
        mapping = (constants.SUPPORTED_BM_DHCP_OPTS_MAPPING[ip_version]
                   if is_baremetal else
                   constants.SUPPORTED_DHCP_OPTS_MAPPING[ip_version])
        for edo in port.get(edo_ext.EXTRADHCPOPTS, []):
            if edo['ip_version'] != ip_version:
                continue

            if _is_dhcp_disabled(edo):
                # OVN native DHCP is disabled on this port
                lsp_dhcp_disabled = True
                # Make sure return value behavior not depends on the order and
                # content of the extra DHCP options for the port
                lsp_dhcp_opts.clear()
                break

            if edo['opt_name'] not in mapping:
                LOG.warning('The DHCP option %(opt_name)s on port %(port)s '
                            'is not supported by OVN, ignoring it',
                            {'opt_name': edo['opt_name'], 'port': port['id']})
                continue

            opt = mapping[edo['opt_name']]
            if (opt in constants.OVN_STR_TYPE_DHCP_OPTS and
                    not is_dhcp_option_quoted(edo['opt_value'])):
                edo['opt_value'] = '"%s"' % edo['opt_value']
            elif (opt in constants.OVN_MAP_TYPE_DHCP_OPTS and
                  not is_dhcp_option_a_map(edo['opt_value'])):
                edo['opt_value'] = '{%s}' % edo['opt_value']
            lsp_dhcp_opts[opt] = edo['opt_value']

    return (lsp_dhcp_disabled, lsp_dhcp_opts)


def is_lsp_trusted(port):
    return n_utils.is_port_trusted(port) if port.get('device_owner') else False


def is_lsp_ignored(port):
    # Since the floating IP port is not bound to any chassis, packets from vm
    # destined to floating IP will be dropped. To overcome this, we do not
    # create/update floating IP port in OVN.
    return port.get('device_owner') in [const.DEVICE_OWNER_FLOATINGIP]


def get_lsp_security_groups(port, skip_trusted_port=True):
    # In other agent link OVS, skipping trusted port is processed in security
    # groups RPC.  We haven't that step, so we do it here.
    return [] if (skip_trusted_port and is_lsp_trusted(port)
                  ) else port.get('security_groups', [])


def is_lsp_enabled(lsp):
    """Return if a Logical Switch Port is enabled

    This method mimics the OVN northd method ``lsp_is_enabled``. The "enabled"
    field can have three values:
    * []: from older OVN versions, in this case the LSP is enabled by default.
    * [True]: the LSP is enabled.
    * [False]: the LSP is disabled.

    :param lsp: ``ovs.db.Row`` with a Logical Switch Port register.
    :return: True if the port is enabled, False if not.
    """
    return not lsp.enabled or lsp.enabled == [True]


def is_lsp_up(lsp):
    """Return if a Logical Switch Port is UP

    This method mimics the OVN northd method ``lsp_is_up``.

    :param lsp: ``ovs.db.Row`` with a Logical Switch Port register.
    :return: True if the port is UP, False if not.
    """
    return lsp.up == [True]


def is_snat_enabled(router):
    return router['enable_snat']


def is_port_security_enabled(port):
    return port.get(psec.PORTSECURITY)


def is_security_groups_enabled(port):
    return port.get(constants.PORT_SECURITYGROUPS)


def validate_and_get_data_from_binding_profile(port):
    """Validate the port binding profile

    :param port: (dict) Neutron port dictionary.
    :returns: (namedtuple BPInfo: dict, string, list) a tuple with the
              dictionary of the port profile, the VNIC type and a list of port
              capabilities.
    """
    if (constants.OVN_PORT_BINDING_PROFILE not in port or
            not validators.is_attr_set(
                port[constants.OVN_PORT_BINDING_PROFILE])):
        return BPInfo({}, None, [])
    param_set = {}
    param_dict = {}
    vnic_type = port.get(portbindings.VNIC_TYPE, portbindings.VNIC_NORMAL)

    # A port's capabilities is listed as part of the binding profile, but we
    # treat it separately and do not want it to be included in the generic
    # validation.
    binding_profile = copy.deepcopy(port[constants.OVN_PORT_BINDING_PROFILE])
    capabilities = binding_profile.pop(constants.PORT_CAP_PARAM, [])
    if not isinstance(capabilities, list):
        msg = _('Invalid binding:profile. %s must be of type list.'
                ) % constants.PORT_CAP_PARAM
        raise n_exc.InvalidInput(error_message=msg)

    # Note that only the keys mentioned in each parameter set, as defined in
    # constants.OVN_PORT_BINDING_PROFILE_PARAMS, will be evaluated.
    #
    # Any surplus keys provided by Nova will be ignored and pruned from the
    # Dict returned by this function.
    for pbp_param_set in constants.OVN_PORT_BINDING_PROFILE_PARAMS:
        if pbp_param_set.vnic_type:
            if pbp_param_set.vnic_type != vnic_type:
                continue
            if (capabilities and
                    pbp_param_set.capability is not None and
                    pbp_param_set.capability not in capabilities):
                continue
        param_set = pbp_param_set.param_set
        param_keys = param_set.keys()
        for param_key in param_keys:
            try:
                param_dict[param_key] = binding_profile[param_key]
            except KeyError:
                pass
        if len(param_dict) == 0:
            continue
        if param_keys - binding_profile.keys():
            msg = _('Invalid binding:profile. %s are all '
                    'required.') % param_keys
            raise n_exc.InvalidInput(error_message=msg)
        break

    if not param_dict:
        return BPInfo({}, vnic_type, capabilities)

    # With this example param_set:
    #
    # param_set = {
    #     'do_not_check_this_key': None,
    #     'pci_slot': [str],
    #     'physical_network': [str, type(None)]
    # }
    #
    # We confirm that each binding_profile key is of one of the listed types,
    # allowing validation of polymorphic entries.
    #
    # 'physical_network' is polymorphic because:  When a VNIC_REMOTE_MANAGED or
    # VNIC_DIRECT with PORT_CAP_SWITCHDEV capability port is attached to a
    # project network backed by an overlay (tunneled) network the value will be
    # 'None'.  For the case of ports attached to a project network backed by
    # VLAN the value will be of type ``str``.  This comes from Nova and is
    # provided in the ``physical_network`` tag in the Nova PCI Passthrough
    # configuration.
    #
    # In the above example the type of the value behind 'do_not_check_this_key'
    # will not be checked, 'pci_slot' must be ``str``, 'physical_network  must
    # be either ``str`` or ``NoneType``.
    for param_key, param_types in param_set.items():
        if param_types is None:
            continue
        param_value = param_dict[param_key]
        for param_type in param_types:
            if isinstance(param_value, param_type):
                break
        else:
            msg = _('Invalid binding:profile. %(key)s %(value)s '
                    'value invalid type') % {'key': param_key,
                                             'value': param_value}
            raise n_exc.InvalidInput(error_message=msg)

    # Make sure we can successfully look up the port indicated by
    # parent_name.  Just let it raise the right exception if there is a
    # problem.
    if 'parent_name' in param_set:
        plugin = directory.get_plugin()
        plugin.get_port(n_context.get_admin_context(),
                        param_dict['parent_name'])

    if 'tag' in param_set:
        tag = int(param_dict['tag'])
        if tag < 0 or tag > 4095:
            msg = _('Invalid binding:profile. tag "%s" must be '
                    'an integer between 0 and 4095, inclusive') % tag
            raise n_exc.InvalidInput(error_message=msg)

    return BPInfo(param_dict, vnic_type, capabilities)


def is_dhcp_options_ignored(subnet):
    # Don't insert DHCP_Options entry for v6 subnet with 'SLAAC' as
    # 'ipv6_address_mode', since DHCPv6 shouldn't work for this mode.
    return (subnet['ip_version'] == const.IP_VERSION_6 and
            subnet.get('ipv6_address_mode') == const.IPV6_SLAAC)


def get_ovn_ipv6_address_mode(address_mode):
    return constants.OVN_IPV6_ADDRESS_MODES[address_mode]


def get_revision_number(resource, resource_type):
    """Get the resource's revision number based on its type."""
    if resource_type in (constants.TYPE_NETWORKS,
                         constants.TYPE_PORTS,
                         constants.TYPE_SECURITY_GROUP_RULES,
                         constants.TYPE_ROUTERS,
                         constants.TYPE_ROUTER_PORTS,
                         constants.TYPE_SECURITY_GROUPS,
                         constants.TYPE_ADDRESS_GROUPS,
                         constants.TYPE_FLOATINGIPS, constants.TYPE_SUBNETS):
        return resource['revision_number']
    raise ovn_exc.UnknownResourceType(resource_type=resource_type)


def remove_macs_from_lsp_addresses(addresses):
    """Remove the mac addresses from the Logical_Switch_Port addresses column.

    :param addresses: The list of addresses from the Logical_Switch_Port.
        Example: ["80:fa:5b:06:72:b7 158.36.44.22",
                  "ff:ff:ff:ff:ff:ff 10.0.0.2"]
    :returns: A list of IP addresses (v4 and v6)
    """
    ip_list = []
    for addr in addresses:
        ip_list.extend([x for x in addr.split() if netutils.is_valid_ip(x)])
    return ip_list


def get_allowed_address_pairs_ip_addresses(port):
    """Return a list of IP addresses from port's allowed_address_pairs.

    :param port: A neutron port
    :returns: A list of IP addresses (v4 and v6)
    """
    return [x['ip_address'] for x in port.get('allowed_address_pairs', [])
            if 'ip_address' in x]


def get_lsp_ips(ovn_port):
    """Return (primary_ips, port_security_ips) from an OVN port."""
    primary = remove_macs_from_lsp_addresses(ovn_port.addresses)
    ps = remove_macs_from_lsp_addresses(ovn_port.port_security)
    return primary, ps


def get_allowed_address_pairs_ip_addresses_from_ovn_port(ovn_port):
    """Return a list of IP addresses from ovn port.

    Return a list of IP addresses equivalent of Neutron's port
    allowed_address_pairs column using the data in the OVN port.

    :param ovn_port: A OVN port
    :returns: A list of IP addresses (v4 and v6)
    """
    primary, ps = get_lsp_ips(ovn_port)
    return [x for x in ps if x not in primary]


def get_ovn_port_security_groups(ovn_port, skip_trusted_port=True):
    info = {'security_groups': ovn_port.external_ids.get(
                constants.OVN_SG_IDS_EXT_ID_KEY, '').split(),
            'device_owner': ovn_port.external_ids.get(
                constants.OVN_DEVICE_OWNER_EXT_ID_KEY, '')}
    return get_lsp_security_groups(info, skip_trusted_port=skip_trusted_port)


def get_virtual_port_parents(context, virtual_ip, subnet_id, port_id):
    plugin = directory.get_plugin()
    filters = {'fixed_ips': {'subnet_id': [subnet_id]},
               'allowed_address_pairs': {'ip_address': virtual_ip}}
    ports = plugin.get_ports(context, filters=filters)
    parents = [p['id'] for p in ports]
    if parents:
        LOG.debug("Parents of %s are %s", port_id, ", ".join(parents))
    return parents


def is_lsp_router_port(neutron_port=None, lsp=None):
    if neutron_port:
        return neutron_port.get('device_owner') in const.ROUTER_PORT_OWNERS
    if lsp:
        return (lsp.external_ids.get(constants.OVN_DEVICE_OWNER_EXT_ID_KEY) in
                const.ROUTER_PORT_OWNERS)
    return False


def is_lrouter_gateway_route(route):
    external_ids = getattr(route, 'external_ids', {})
    return strutils.bool_from_string(
        external_ids.get(constants.OVN_ROUTER_IS_EXT_GW, 'false'))


def is_lrouter_extra_route(route):
    external_ids = getattr(route, 'external_ids', {})
    return (not is_lrouter_gateway_route(route) and
            strutils.bool_from_string(
                external_ids.get(constants.OVN_LRSR_EXT_ID_KEY, 'false')))


def get_lrouter_ext_gw_static_route(ovn_router):
    return [route for route in getattr(ovn_router, 'static_routes', [])
            if is_lrouter_gateway_route(route)]


def get_lrouter_snats(ovn_router):
    return [n for n in getattr(ovn_router, 'nat', []) if n.type == 'snat']


def get_lrouter_non_gw_routes(ovn_router):
    return [{'destination': route.ip_prefix, 'nexthop': route.nexthop}
            for route in getattr(ovn_router, 'static_routes', [])
            if is_lrouter_extra_route(route)]


def is_ovn_l3(l3_plugin):
    return hasattr(l3_plugin, '_ovn_client_inst')


def get_system_dns_resolvers(resolver_file=DNS_RESOLVER_FILE):
    resolvers = []
    if not os.path.exists(resolver_file):
        return resolvers

    with open(resolver_file) as rconf:
        for line in rconf.readlines():
            if not line.startswith('nameserver'):
                continue

            line = line.split('nameserver')[1].strip()
            valid_ip = (netutils.is_valid_ipv4(line, strict=True) or
                        netutils.is_valid_ipv6(line))
            if valid_ip:
                if netutils.is_valid_ipv6(line):
                    line = netutils.get_noscope_ipv6(line)
                resolvers.append(line)

    return resolvers


def get_dhcp_dns_servers(subnet, ip_version=const.IP_VERSION_4):
    """Retrieve the DHCP option DNS servers

    The DHCP should not announce any DNS resolver at all on the subnet if any
    configured DNS server is "0.0.0.0" (IPv4) or "::" (IPv6).
    https://docs.openstack.org/neutron/latest/admin/config-dns-res.html
    """
    def filter_ips(ips, ip_version=const.IP_VERSION_4):
        return [ip for ip in ips
                if netaddr.IPAddress(ip).version == ip_version]

    dns_servers = (subnet.get('dns_nameservers') or
                   filter_ips(ovn_conf.get_dns_servers(), ip_version) or
                   filter_ips(get_system_dns_resolvers(), ip_version))

    if common_utils.is_dns_servers_any_address(dns_servers, ip_version):
        return []

    return dns_servers


def get_port_subnet_ids(port):
    fixed_ips = list(port['fixed_ips'])
    return [f['subnet_id'] for f in fixed_ips]


def get_class(_object):
    """Returns the method parent class or the object/class definition"""
    if inspect.isclass(_object):
        return _object
    if inspect.ismethod(_object):
        return _object.__self__.__class__
    return _object.__class__


def ovn_metadata_name(id_):
    """Return the OVN metadata name based on an id."""
    return 'metadata-%s' % id_


def is_ovn_metadata_port(port):
    return (port.get('device_owner') == const.DEVICE_OWNER_DISTRIBUTED and
            (port.get('device_id') or '').startswith(
                constants.OVN_METADATA_PREFIX))


def is_ovn_lb_hm_port(port):
    return (port['device_owner'] == constants.OVN_LB_HM_PORT_DISTRIBUTED and
            port['device_id'].startswith('ovn-lb-hm'))


def is_gateway_chassis_invalid(chassis_name, gw_chassis,
                               physnet, chassis_physnets,
                               az_hints, chassis_with_azs):
    """Check if gateway chassis is invalid

    @param    chassis_name: gateway chassis name
    @type     chassis_name: string
    @param    gw_chassis: List of gateway chassis in the system
    @type     gw_chassis: []
    @param    physnet: physical network associated to chassis_name
    @type     physnet: string
    @param    chassis_physnets: Dictionary linking chassis with their physnets
    @type     chassis_physnets: {}
    @param   az_hints: available zone hints associated to chassis_name
    @type     az_hints: []
    @param    chassis_with_azs: Dictionary linking chassis with their azs
    @type     chassis_with_azs: {}
    @return   Boolean
    """
    if chassis_name not in chassis_physnets:
        return True
    if physnet and physnet not in chassis_physnets.get(chassis_name):
        return True
    if gw_chassis and chassis_name not in gw_chassis:
        return True
    if az_hints and not set(az_hints) & set(chassis_with_azs.get(
            chassis_name, [])):
        return True
    return False


def is_provider_network(network):
    """Check if given network is provider network
    :param network: (str, dict) it can be given as network object or as string
                    with network ID only. In the latter case, network object
                    will be loaded from the database
    """
    if isinstance(network, str):
        ctx = n_context.get_admin_context()
        plugin = directory.get_plugin()
        network = plugin.get_network(ctx, network)
    return network.get(provider_net.PHYSICAL_NETWORK, False)


def is_external_network(network):
    return network.get(external_net.EXTERNAL, False)


def compute_address_pairs_diff(ovn_port, neutron_port):
    """Compute the differences in the allowed_address_pairs field."""
    ovn_ap = get_allowed_address_pairs_ip_addresses_from_ovn_port(
        ovn_port)
    neutron_ap = get_allowed_address_pairs_ip_addresses(neutron_port)
    added = set(neutron_ap) - set(ovn_ap)
    removed = set(ovn_ap) - set(neutron_ap)
    return AddrPairsDiff(added, removed, changed=any(added or removed))


def get_ovn_cms_options(chassis):
    """Return the list of CMS options in a Chassis."""
    return [opt.strip() for opt in getattr(chassis, 'other_config', {}).get(
        constants.OVN_CMS_OPTIONS, '').split(',')]


def get_ovn_bridge_mappings(chassis):
    """Return the bridge mappings string configured in a Chassis."""
    return getattr(chassis, 'other_config', {}).get(
        constants.OVN_BRIDGE_MAPPINGS, '')


def get_datapath_type(sb_idl, hostname=None, _uuid=None):
    """Return the local OVS integration bridge datapath type

    If the datapath type is not stored in the ``Chassis`` register or
    the register is still not created, the default value returned is "".
    """
    col, val = ('hostname', hostname) if hostname else ('_uuid', _uuid)
    chassis = sb_idl.db_find(
        'Chassis', (col, '=', val)).execute(check_error=True)
    return (
        chassis[0]['other_config'].get(constants.OVN_DATAPATH_TYPE, '')
        if chassis else '')


def get_controller_agent_id(chassis_name):
    """Return the Neutron agent ID of the ovn-controller of a chassis."""
    if common_utils.is_uuid_like(chassis_name):
        return chassis_name
    # OVS system-id could be a non UUID formatted string.
    return str(uuid.uuid5(constants.OVN_CHASSIS_UUID_NAMESPACE,
                          chassis_name))


def is_gateway_chassis(chassis):
    """Check if the given chassis is a gateway chassis"""
    return constants.CMS_OPT_CHASSIS_AS_GW in get_ovn_cms_options(chassis)


def is_extport_host_chassis(chassis):
    """Check if the given Chassis is marked to host external ports"""
    return (constants.CMS_OPT_CHASSIS_AS_EXTPORT_HOST in
            get_ovn_cms_options(chassis))


def get_port_capabilities(port):
    """Return a list of port's capabilities"""
    return port.get(portbindings.PROFILE, {}).get(constants.PORT_CAP_PARAM, [])


def get_port_id_from_gwc_row(row):
    """Return a port_id from gwc row

    The Gateway_Chassis row stores router port_id in
    the row name attribute:

    <prefix>-<port_id>_<chassis_id>

    :param row: A Gateway_Chassis table row.
    :returns: String containing router port_id.
    """
    return constants.RE_PORT_FROM_GWC.search(row.name).group(2)


def get_chassis_availability_zones(chassis):
    """Return a list of availability zones from a given OVN Chassis."""
    azs = set()
    if not chassis:
        return azs

    opt_key = constants.CMS_OPT_AVAILABILITY_ZONES + '='
    for opt in get_ovn_cms_options(chassis):
        if not opt.startswith(opt_key):
            continue
        values = opt.split('=')[1]
        azs = {az.strip() for az in values.split(':') if az.strip()}
        break
    return azs


def get_az_hints_from_external_ids(external_ids):
    """Return the list of AZ hints from an OVN register external_ids.

    Read the ``OVN_AZ_HINTS_EXT_ID_KEY`` value from an OVN register
    ``external_ids`` dictionary and return the AZ hints as a list. The
    value is stored as a comma-separated string; empty entries and
    leading/trailing spaces are discarded.

    :param external_ids: the ``external_ids`` dictionary of an OVN
                         register; it can be ``None`` or empty
    :returns: a list of AZ hints
    """
    az_hints = (external_ids or {}).get(
        constants.OVN_AZ_HINTS_EXT_ID_KEY, '')
    return [az.strip() for az in az_hints.split(',') if az.strip()]


def get_chassis_in_azs(chassis_list, az_list):
    """Return a set of Chassis that belongs to the AZs.

    Given a list of Chassis and a list of availability zones (AZs),
    return a set of Chassis that belongs to one or more AZs.

    :param chassis_list: A list of Chassis objects
    :param az_list: A list of availability zones
    :returns: A set of Chassis names
    """
    chassis = set()
    for ch in chassis_list:
        chassis_azs = get_chassis_availability_zones(ch)
        if chassis_azs.intersection(az_list):
            chassis.add(ch.name)
    return chassis


def get_chassis_without_azs(chassis_list):
    """Return a set of Chassis that does not belong to any AZs.

    Filter a list of Chassis and return only the Chassis that does not
    belong to any availability zones.

    :param chassis_list: A list of Chassis objects
    :returns: A set of Chassis names
    """
    return {ch.name for ch in chassis_list if not
            get_chassis_availability_zones(ch)}


def get_chassis_priority(chassis_list):
    """Given a chassis list, returns a dictionary with chassis name and prio

    The chassis list is ordered according to the priority: the first one is the
    highest priority chassis, the last one is the lowest priority chassis.
    Priorities start at ``HA_CHASSIS_GROUP_HIGHEST_PRIORITY`` and decrease
    by one for each following chassis.
    """
    highest = constants.HA_CHASSIS_GROUP_HIGHEST_PRIORITY
    return {chassis: highest - idx
            for idx, chassis in enumerate(chassis_list)}


def parse_ovn_lb_port_forwarding(ovn_rtr_lb_pfs):
    """Return a dictionary compatible with port forwarding from OVN lb."""
    result = {}
    for ovn_lb in ovn_rtr_lb_pfs:
        ext_ids = ovn_lb.external_ids
        fip_id = ext_ids.get(constants.OVN_FIP_EXT_ID_KEY)
        protocol = (ovn_lb.protocol[0]
                    if ovn_lb.protocol else ovsdbapp_const.PROTO_TCP)
        fip_dict = result.get(fip_id, {})
        fip_dict_proto = fip_dict.get(protocol, set())
        ovn_vips = ovn_lb.vips
        for vip, ips in ovn_vips.items():
            for ip in ips.split(','):
                fip_dict_proto.add(f"{vip} {ip}")
        fip_dict[protocol] = fip_dict_proto
        result[fip_id] = fip_dict
    return result


def get_neutron_name(ovn_name):
    return ovn_name.replace('neutron-', '', 1)


def get_network_name_from_datapath(datapath):
    return get_neutron_name(datapath.external_ids['name'])


def is_port_external(port):
    # This port is represented in OVN DB as lsp.type=external
    capabilities = []
    vnic_type = portbindings.VNIC_NORMAL

    if isinstance(port, dict):
        capabilities = get_port_capabilities(port)
        vnic_type = port.get(portbindings.VNIC_TYPE,
                             portbindings.VNIC_NORMAL)
    else:
        if isinstance(port, models_v2.Port):
            bindings = port.port_bindings
        elif isinstance(port, ports_obj.Port):
            bindings = port.bindings
        else:  # What else could be "port"?
            bindings = []

        binding = p_utils.get_port_binding_by_status_and_host(
            bindings, const.ACTIVE, port_id=port.id)
        if binding:
            profile = binding.get('profile')
            if profile:
                # DB object, not OVO, stores the dict in JSON.
                profile = (jsonutils.loads(profile) if isinstance(profile, str)
                           else profile)
                capabilities = profile.get(constants.PORT_CAP_PARAM, [])
            vnic_type = binding.get('vnic_type', portbindings.VNIC_NORMAL)

    return (vnic_type in constants.EXTERNAL_PORT_TYPES and
            constants.PORT_CAP_SWITCHDEV not in capabilities)


def retry(max_=None):
    def inner(func):
        def wrapper(*args, **kwargs):
            local_max = max_ or ovn_conf.get_ovn_ovsdb_retry_max_interval()
            return tenacity.retry(
                wait=tenacity.wait_exponential(max=local_max),
                reraise=True)(func)(*args, **kwargs)
        return wrapper
    return inner


def create_neutron_pg_drop():
    """Create neutron_pg_drop Port Group.

    It uses ovsdb-client to send to server transact command using ovsdb
    protocol that checks if the neutron_pg_drop row exists. If it exists
    it times out immediatelly. If it doesn't exist then it creates the
    Port_Group and default ACLs to drop all ingress and egress traffic.
    """
    command = [
        "OVN_Northbound", {
            "op": "wait",
            "timeout": 0,
            "table": "Port_Group",
            "where": [
                ["name", "==", constants.OVN_DROP_PORT_GROUP_NAME]
            ],
            "until": "==",
            "rows": []
        }, {
            "op": "insert",
            "table": "ACL",
            "row": {
                "action": "drop",
                "direction": "to-lport",
                "match": "outport == @neutron_pg_drop && ip",
                "priority": constants.ACL_PRIORITY_DROP
            },
            "uuid-name": "droptoport"
        }, {
            "op": "insert",
            "table": "ACL",
            "row": {
                "action": "drop",
                "direction": "from-lport",
                "match": "inport == @neutron_pg_drop && ip",
                "priority": constants.ACL_PRIORITY_DROP
            },
            "uuid-name": "dropfromport"
        }, {
            "op": "insert",
            "table": "Port_Group",
            "row": {
                "name": constants.OVN_DROP_PORT_GROUP_NAME,
                "acls": ["set", [
                    ["named-uuid", "droptoport"],
                    ["named-uuid", "dropfromport"]
                ]]
            }
        }]

    OvsdbClientTransactCommand.run(command)


def get_subnets_address_scopes(context, subnets_by_id, fixed_ips, ml2_plugin):
    """Returns the IPv4 and IPv6 address scopes of several subnets.

    The subnets hosted on the same network must be allocated from the same
    subnet pool (from ``NetworkSubnetPoolAffinityError`` exception). That
    applies per IP version (it means it is possible to have two subnet pools,
    one for IPv4 and one for IPv6).

    :param context: neutron api request context
    :param subnets_by_id: (dict) of subnets {subnet_id: subnet, ...}
    :param fixed_ips: (list of dict) fixed IPs of several subnets (usually
                      belonging to a network but not mandatory)
    :param ml2_plugin: (``Ml2Plugin``) ML2 plugin instance
    :return: (tuple of 2 strings) IPv4 and IPv6 address scope IDs
    """
    address4_scope_id, address6_scope_id = '', ''
    if not subnets_by_id:
        return address4_scope_id, address6_scope_id

    for fixed_ip in fixed_ips:
        subnet_id = fixed_ip.get('subnet_id')
        subnet = subnets_by_id.get(subnet_id)
        if not subnet or not subnet['subnetpool_id']:
            continue

        try:
            subnet_pool = ml2_plugin.get_subnetpool(context,
                                                    id=subnet['subnetpool_id'])
            if subnet_pool['address_scope_id']:
                if subnet_pool['ip_version'] == const.IP_VERSION_4:
                    address4_scope_id = subnet_pool['address_scope_id']
                else:
                    address6_scope_id = subnet_pool['address_scope_id']
        except n_exc.SubnetPoolNotFound:
            # swallow the exception and just continue if the
            # lookup failed
            pass

    return address4_scope_id, address6_scope_id


def get_high_prio_chassis_in_ha_chassis_group(ha_chassis_group):
    """Returns (name, priority) of the highest priority HA_Chassis"""
    hc_list = []
    for ha_chassis in ha_chassis_group.ha_chassis:
        hc_list.append((ha_chassis.chassis_name, ha_chassis.priority))
    hc_list = sorted(hc_list, key=lambda x: x[1], reverse=True)
    try:
        return hc_list[0]
    except IndexError:
        return None, None


def filter_candidates_for_ha_chassis_group(hcg_info):
    """Filter chassis candidates for a given HA Chassis Group.

    If availability zone hints are set, only chassis in those zones are kept.

    If the hints are empty, the behaviour depends on the resource the group
    is bound to:

    * Groups tagged with ``OVN_ROUTER_ID_EXT_ID_KEY`` in ``external_ids``
      (router groups and router-linked unified network groups): any chassis
      in ``chassis_list``. This matches the OVN L3 scheduler, which accepts
      any gateway chassis for a router without AZ hints.
    * Network or external-port groups without a router: only the chassis
      that do not belong to any availability zone.

    :param hcg_info: A instance of HAChassisGroupInfo
    :returns: A set of chassis names
    """
    if hcg_info.az_hints:
        candidates = get_chassis_in_azs(hcg_info.chassis_list,
                                        hcg_info.az_hints)
        LOG.debug('Taking in consideration the AZs "%s" for HA '
                  'Chassis Group %s', ','.join(hcg_info.az_hints),
                  hcg_info.group_name)
    elif hcg_info.external_ids.get(constants.OVN_ROUTER_ID_EXT_ID_KEY):
        candidates = {ch.name for ch in hcg_info.chassis_list}
    else:
        candidates = get_chassis_without_azs(hcg_info.chassis_list)

    # Remove the ignored Chassis, if present
    if hcg_info.ignore_chassis:
        LOG.debug('Ignoring chassis %s for HA Chassis Group %s',
                  ', '.join(hcg_info.ignore_chassis), hcg_info.group_name)
        candidates = candidates - hcg_info.ignore_chassis

    return candidates


def _sync_ha_chassis_group(nb_idl, hcg_info, txn):
    """Return the UUID of the HA Chassis Group or the HA Chassis Group cmd.

    This method will return (or create and then return) the appropriate HA
    Chassis Group for the resource specified in ``HAChassisGroupInfo``,
    which can be generated from a network or a router.

    :param nb_idl: OVN NB IDL
    :param hcg_info: HA Chassis Group information named tuple
                     (``HAChassisGroupInfo``)
    :param txn: The ovsdbapp transaction object
    :returns: The HA Chassis Group UUID or the HA Chassis Group command object,
              The name of the Chassis with the highest priority (could be None)
    """
    def get_priority(ch_name):
        nonlocal priority
        if hcg_info.priority:
            return hcg_info.priority[ch_name]

        _priority = int(priority)
        priority -= 1
        return _priority

    # If there are Chassis marked for hosting external ports create a HA
    # Chassis Group per external port, otherwise do it at the network level
    candidates = filter_candidates_for_ha_chassis_group(hcg_info)

    # Try to get the HA Chassis Group or create if it doesn't exist
    ha_ch_grp_cmd = None
    ha_ch_grp = nb_idl.lookup('HA_Chassis_Group', hcg_info.group_name,
                              default=None)
    if ha_ch_grp is None:
        ha_ch_grp_cmd = txn.add(nb_idl.ha_chassis_group_add(
            hcg_info.group_name, may_exist=True,
            external_ids=hcg_info.external_ids))
    else:
        # Update the external_ids.
        txn.add(nb_idl.db_set('HA_Chassis_Group', hcg_info.group_name,
                              ('external_ids', hcg_info.external_ids)))

    max_chassis_number = constants.MAX_CHASSIS_IN_HA_GROUP
    priority = constants.HA_CHASSIS_GROUP_HIGHEST_PRIORITY
    high_prio_ch_name = None

    # Check if the HA Chassis Group existed before. If so, re-calculate
    # the candidates in case something changed and keep the highest priority
    # chassis in the group (if it's an eligible candidate) with the highest
    # priority to avoid external ports from moving around
    ch_existing_dict = {
        ha_chassis.chassis_name: ha_chassis.priority for
        ha_chassis in ha_ch_grp.ha_chassis} if ha_ch_grp else {}
    ch_delete = set(ch_existing_dict) - candidates
    ch_keep = set(ch_existing_dict) & candidates

    # The maximum number of HA_Chassis is MAX_CHASSIS_IN_HA_GROUP; check the
    # HCG doesn't have more than this number. In that case, remove the lower
    # priority ones.
    if len(ch_keep) > constants.MAX_CHASSIS_IN_HA_GROUP:
        ch_keep_dict = {k: ch_existing_dict[k] for k in ch_keep}
        ch_keep_list_ordered = sorted(list(ch_keep_dict.items()),
                                      key=lambda x: x[1], reverse=True)
        ch_keep_list_ordered = [k[0] for k in ch_keep_list_ordered]
        ch_excess_list = ch_keep_list_ordered[
            constants.MAX_CHASSIS_IN_HA_GROUP:]
        # Reduce the ch_keep list to just MAX_CHASSIS_IN_HA_GROUP length by
        # removing lower priority HA_Chassis.
        ch_keep -= set(ch_excess_list)
        # Add the removed HA_Chassis to the list to be deleted.
        ch_delete |= set(ch_excess_list)

    # The number of chassis to add will depend on the chassis to keep and the
    # maximum chassis number.
    ch_add_list = list(candidates - set(ch_existing_dict))
    if ch_add_list:
        num_to_add = min(max_chassis_number - len(ch_keep), len(ch_add_list))
        ch_add_list = random.sample(ch_add_list, num_to_add)

    # Delete chassis.
    for ch in ch_delete:
        txn.add(nb_idl.ha_chassis_group_del_chassis(
            hcg_info.group_name, ch, if_exists=True))

    # Create an ordered list (by priority) of chassis names. This list will
    # contain:
    # * First the current chassis to be kept and this list will be ordered
    #   with the current order; if the highest priority chassis is present,
    #   it will keep the highest priority again.
    # * Second, the new chassis to be added. Because "ch_add" has been randomly
    #   generated, this order will be used.
    for _delete in ch_delete:
        ch_existing_dict.pop(_delete)
    ch_ordered_list = sorted(list(ch_existing_dict.items()),
                             key=lambda x: x[1], reverse=True)
    ch_ordered_list = [ch[0] for ch in ch_ordered_list] + ch_add_list
    for ch in ch_ordered_list:
        txn.add(nb_idl.ha_chassis_group_add_chassis(
            hcg_info.group_name, ch, priority=get_priority(ch)))
        if not high_prio_ch_name:
            high_prio_ch_name = ch

    LOG.info('HA Chassis Group %s synchronized; highest priority chassis %s',
             hcg_info.group_name, high_prio_ch_name)
    # Return the existing register UUID or the HA chassis group creation
    # command (see ovsdbapp ``HAChassisGroupAddChassisCommand`` class).
    return ha_ch_grp.uuid if ha_ch_grp else ha_ch_grp_cmd, high_prio_ch_name


@ovn_context(idl_var_name='nb_idl')
def sync_ha_chassis_group_router(context, nb_idl, sb_idl, router_id, txn):
    """Syncs the HA Chassis Group for a given router"""
    chassis_list = sb_idl.get_gateway_chassis_from_cms_options(
        name_only=False)
    group_name = ovn_name(router_id)
    LOG.debug('HA Chassis Group %s is based on router %s',
              group_name, router_id)
    plugin = directory.get_plugin(plugin_constants.L3)
    resource = plugin.get_router(context, router_id,
                                 fields=['availability_zone_hints'])
    az_hints = common_utils.get_az_hints(resource)
    external_ids = {constants.OVN_AZ_HINTS_EXT_ID_KEY: ','.join(az_hints),
                    constants.OVN_ROUTER_ID_EXT_ID_KEY: router_id}
    hcg_info = HAChassisGroupInfo(
        group_name=group_name, chassis_list=chassis_list, az_hints=az_hints,
        ignore_chassis=set(), external_ids=external_ids)
    return _sync_ha_chassis_group(nb_idl, hcg_info, txn)


@ovn_context(idl_var_name='nb_idl')
def sync_ha_chassis_group_network(context, nb_idl, sb_idl, port_id,
                                  network_id, txn):
    """Syncs the HA_Chassis_Group for a given network"""
    # If there is a network associated HA_Chassis_Group, the port will use it
    # instead of creating a new one or updating it.
    group_name = ovn_name(network_id)
    hcg = nb_idl.lookup('HA_Chassis_Group', group_name, default=None)
    if hcg:
        router_id = hcg.external_ids.get(constants.OVN_ROUTER_ID_EXT_ID_KEY)
        if router_id:
            # If the HA_Chassis_Group is linked to a router, do not modify it.
            ch_name, _ = get_high_prio_chassis_in_ha_chassis_group(hcg)
            return hcg.uuid, ch_name

    # If there are Chassis marked for hosting external ports create a HA
    # Chassis Group per external port, otherwise do it at the network
    # level
    chassis_list = sb_idl.get_extport_chassis_from_cms_options()
    if chassis_list:
        group_name = ovn_extport_chassis_group_name(port_id)
        # Check if the port is bound to a host and if so, ignore the
        # chassis of that host when building the HA Chassis Group to
        # ensure the external port is bound to a different chassis than the
        # VM. The OVN Port_Binding chassis of an external port cannot be
        # used: it is the chassis elected from this HA Chassis Group, never
        # the VM host.
        hosts = set(
            ports_obj.PortBinding.get_values(context, 'host',
                                             port_id=port_id,
                                             status=const.ACTIVE)) - {''}
        ignore_chassis = {ch.name for ch in chassis_list
                          if ch.hostname in hosts}
        LOG.debug('HA Chassis Group %s is based on external port %s '
                  '(network %s)', group_name, port_id, network_id)
    else:
        chassis_list = sb_idl.get_gateway_chassis_from_cms_options(
            name_only=False)
        ignore_chassis = set()
        # Filter out chassis with not matching physnets
        chassis_physnets = sb_idl.get_chassis_and_physnets()
        ls = nb_idl.get_lswitch(group_name)
        physnet = ls.external_ids.get(constants.OVN_PHYSNET_EXT_ID_KEY)
        if physnet:
            for ch in chassis_list:
                if physnet not in chassis_physnets[ch.name]:
                    ignore_chassis.add(ch.name)
        LOG.debug('HA Chassis Group %s is based on network %s',
                  group_name, network_id)

    plugin = directory.get_plugin()
    resource = plugin.get_network(context, network_id)
    az_hints = common_utils.get_az_hints(resource)
    external_ids = {constants.OVN_AZ_HINTS_EXT_ID_KEY: ','.join(az_hints),
                    constants.OVN_NETWORK_ID_EXT_ID_KEY: network_id,
                    }
    hcg_info = HAChassisGroupInfo(
        group_name=group_name, chassis_list=chassis_list, az_hints=az_hints,
        ignore_chassis=ignore_chassis, external_ids=external_ids)
    return _sync_ha_chassis_group(nb_idl, hcg_info, txn)


@ovn_context(idl_var_name='nb_idl')
def sync_ha_chassis_group_network_unified(context, nb_idl, sb_idl, network_id,
                                          router_id, chassis_prio, txn):
    """Creates a single HA_Chassis_Group for a given network

    This method creates a single HA_Chassis_Group for a network. This method
    is called when a network with external ports is connected to a router;
    in order to provide N/S connectivity all external ports need to be bound
    to the same chassis as the gateway Logical_Router_Port.

    The chassis list and the priority is already provided. This method checks
    if all gateway chassis provided have external connectivity to this network.
    """
    chassis_physnets = sb_idl.get_chassis_and_physnets()
    group_name = ovn_name(network_id)
    ls = nb_idl.get_lswitch(group_name)

    # It is expected to be called for a non-tunnelled network with a physical
    # network assigned.
    physnet = ls.external_ids.get(constants.OVN_PHYSNET_EXT_ID_KEY)
    if physnet:
        missing_mappings = set()
        for ch_name in chassis_prio:
            if physnet not in chassis_physnets[ch_name]:
                missing_mappings.add(ch_name)

        if missing_mappings:
            LOG.warning('The following chassis do not have mapped the '
                        'physical network %s: %s', physnet, missing_mappings)

    chassis_list = [sb_idl.lookup('Chassis', ch_name, None)
                    for ch_name in chassis_prio.keys()]
    plugin = directory.get_plugin()
    resource = plugin.get_network(context, network_id)
    az_hints = common_utils.get_az_hints(resource)
    external_ids = {constants.OVN_AZ_HINTS_EXT_ID_KEY: ','.join(az_hints),
                    constants.OVN_NETWORK_ID_EXT_ID_KEY: network_id,
                    constants.OVN_ROUTER_ID_EXT_ID_KEY: router_id,
                    }
    hcg_info = HAChassisGroupInfo(
        group_name=group_name, chassis_list=chassis_list, az_hints=az_hints,
        ignore_chassis=set(), external_ids=external_ids, priority=chassis_prio)
    return _sync_ha_chassis_group(nb_idl, hcg_info, txn)


def get_port_type_virtual_and_parents(context, subnets_by_id, fixed_ips,
                                      port_id):
    """Returns if a port is type virtual and its corresponding parents.

    :param subnets_by_id: (dict) of subnets {subnet_id: subnet, ...}
    :param fixed_ips: (list of dict) fixed IPs of several subnets (usually
                      belonging to a network but not mandatory)
    :param port_id: (string) port ID
    :return: (tuple, three strings) (1) the virtual type ('' if not virtual),
             (2) the virtual IP address and (3) the virtual parents
    """
    port_type, virtual_ip, virtual_parents = '', None, None
    if not subnets_by_id:
        return port_type, virtual_ip, virtual_parents

    for fixed_ip in fixed_ips:
        if fixed_ip.get('subnet_id') not in subnets_by_id:
            continue

        # Check if the port being created is a virtual port
        parents = get_virtual_port_parents(context,
            fixed_ip['ip_address'], fixed_ip['subnet_id'], port_id)
        if not parents:
            continue

        port_type = constants.LSP_TYPE_VIRTUAL
        virtual_ip = fixed_ip['ip_address']
        virtual_parents = ','.join(parents)
        break

    return port_type, virtual_ip, virtual_parents


def determine_bind_host(sb_idl, port, port_context=None):
    """Determine which host the port should be bound to.

    Traditionally it has been Nova's responsibility to create Virtual
    Interfaces (VIFs) as part of instance life cycle, and subsequently
    manage plug/unplug operations on the Open vSwitch integration bridge.
    For the traditional topology the bind host will be the same as the
    hypervisor hosting the instance.

    With the advent of SmartNIC DPUs which are connected to multiple
    distinct CPUs we can have a topology where the instance runs on one
    host and Open vSwitch and OVN runs on a different host, the SmartNIC
    DPU control plane CPU.  In the SmartNIC DPU topology the bind host will
    be different than the hypervisor host.

    This helper accepts both a port Dict and optionally a PortContext
    instance so that it can be used both before and after a port is bound.

    :param sb_idl: OVN Southbound IDL
    :type sb_idl: ``OvsdbSbOvnIdl``
    :param port: Port Dictionary
    :type port: Dict[str,any]
    :param port_context: PortContext instance describing the port
    :type port_context: api.PortContext
    :returns: FQDN or Hostname to bind port to.
    :rtype: str
    :raises: n_exc.InvalidInput, RuntimeError
    """
    # Note that we use port_context.host below when called from bind_port
    port = port_context.current if port_context else port
    vnic_type = port.get(portbindings.VNIC_TYPE, portbindings.VNIC_NORMAL)
    if vnic_type != portbindings.VNIC_REMOTE_MANAGED:
        # The ``PortContext`` ``host`` property contains handling of
        # special cases.
        return port_context.host if port_context else port.get(
            portbindings.HOST_ID, '')

    bp_info = validate_and_get_data_from_binding_profile(port)
    if constants.VIF_DETAILS_CARD_SERIAL_NUMBER in bp_info.bp_param:
        return sb_idl.get_chassis_by_card_serial_from_cms_options(
            bp_info.bp_param[
                constants.VIF_DETAILS_CARD_SERIAL_NUMBER]).hostname
    return ''


def validate_port_binding_and_virtual_port(
        port_context, ml2_plugin, port, original_port):
    """If the port is type=virtual and it is bound, raise BadRequest"""
    # If the port receives an update of the device ID and the binding profile
    # host ID fields, at the same time, this is because Nova is trying to bind
    # the port to a VM (device ID) in a host (host ID).
    if not (port['device_id'] != original_port['device_id'] and
            port[portbindings.HOST_ID] != original_port[portbindings.HOST_ID]):
        return

    fixed_ips = port.get('fixed_ips', [])
    subnet_ids = {fixed_ip['subnet_id'] for fixed_ip in fixed_ips
                  if 'subnet_id' in fixed_ip}
    if not subnet_ids:
        # If the port has no fixed_ips/subnets, it cannot be virtual.
        return

    subnets = ml2_plugin.get_subnets(port_context.plugin_context,
                                     filters={'id': list(subnet_ids)})
    subnets_by_id = {subnet['id']: subnet for subnet in subnets}
    port_type, _, _ = get_port_type_virtual_and_parents(
        port_context.plugin_context, subnets_by_id, fixed_ips, port['id'])
    if port_type == constants.LSP_TYPE_VIRTUAL:
        raise n_exc.BadRequest(
            resource='port',
            msg='A virtual logical switch port cannot be bound to a host')


def validate_port_allowed_address_pairs_vrrp_mac(port):
    """Validate that virtual MACs in allowed address pairs are RFC 5798 VRRP.

    When an allowed address pair has a MAC address different from the port's
    MAC address, it is treated as a VRRP virtual MAC. This function validates
    that such MACs belong to the RFC 5798 ranges:
      - IPv4 VRRP: 00:00:5e:00:01:XX
      - IPv6 VRRP: 00:00:5e:00:02:XX
    """
    port_mac = port.get('mac_address', '')
    for aap in port.get('allowed_address_pairs', []):
        aap_mac = aap.get('mac_address', '')
        if not aap_mac or aap_mac == port_mac:
            continue
        mac_lower = aap_mac.lower()
        # An AAP always have "ip_address".
        ip_version = common_utils.get_ip_version(aap['ip_address'])
        if ip_version == const.IP_VERSION_4:
            expected_prefix = constants.VRRP_VIRTUAL_MAC_PREFIX_IPV4
        else:
            expected_prefix = constants.VRRP_VIRTUAL_MAC_PREFIX_IPV6
        if not mac_lower.startswith(expected_prefix):
            raise ovn_exc.InvalidVirtualMACAddress(mac_address=aap_mac)


def get_requested_chassis(requested_chassis):
    """Returns a list with the items in the LSP.options:requested-chassis"""
    if isinstance(requested_chassis, str):
        return requested_chassis.split(',')
    return []


def is_ovn_provider_router(router):
    flavor_id = router.get('flavor_id')
    return flavor_id is None or flavor_id is const.ATTR_NOT_SPECIFIED


def validate_port_forwarding_configuration():
    if not ovn_conf.is_ovn_distributed_floating_ip():
        return

    pf_plugin_names = [
        'port_forwarding',
        'neutron.services.portforwarding.pf_plugin.PortForwardingPlugin']
    if not any(plugin in pf_plugin_names
               for plugin in cfg.CONF.service_plugins):
        return

    provider_network_types = ['vlan', 'flat']
    if any(net_type in provider_network_types
           for net_type in cfg.CONF.ml2.project_network_types):
        raise ovn_exc.InvalidPortForwardingConfiguration()


def ovs_persist_uuid_supported(nb_idl):
    # OVS 3.1+ contain the persist_uuid feature that allows choosing the UUID
    # that will be stored in the DB. It was broken prior to 3.1.5/3.2.3/3.3.1
    # so this will return True only for the fixed version. As actually testing
    # the fix requires committing a transaction, an implementation detail is
    # tested. This can be removed once a fixed version is required.
    global _OVS_PERSIST_UUID
    if _OVS_PERSIST_UUID is _SENTINEL:
        _OVS_PERSIST_UUID = isinstance(
            next(iter(nb_idl.tables["NB_Global"].rows.data.values())), list)
        LOG.debug("OVS persist_uuid supported=%s", _OVS_PERSIST_UUID)
    return _OVS_PERSIST_UUID


def get_logical_router_port_ha_chassis(nb_idl, lrp, priorities=None):
    """Get the list of chassis hosting this Logical_Router_Port.

    :param nb_idl: (``OvsdbNbOvnIdl``) OVN Northbound IDL
    :param lrp: Logical_Router_Port
    :param priorities: (list of int) a list of HA_Chassis chassis priorities
           to search for
    :return: List of tuples (chassis_name, priority) sorted by priority. If
             ``priorities`` is set then only chassis matching of these
             priorities are returned.
    """
    chassis = []
    lrp = nb_idl.lookup('Logical_Router_Port', lrp.name, default=None)
    if not lrp or not lrp.ha_chassis_group:
        return chassis

    for hc in lrp.ha_chassis_group[0].ha_chassis:
        if priorities and hc.priority not in priorities:
            continue
        chassis.append((hc.chassis_name, hc.priority))

    return chassis


def get_mac_and_ips_from_port_binding(port_binding):
    """Get the MAC address and IP addresses from a Port_Binding row.

    :param port_binding: Port_Binding row
    :return: Tuple (MAC address, list of IP addresses)
    :raises: ValueError if the MAC address is invalid
    """
    try:
        mac_list = port_binding.mac[0].split(' ')
        mac = mac_list[0]
    except IndexError:
        raise ValueError(_("mac column is empty"))
    if not netaddr.valid_mac(mac):
        raise ValueError(_("Invalid MAC address: %s"), mac)
    return mac, mac_list[1:]


def setkeys(row, column, key_values):
    """Merge key-value pairs into an OVSDB row's map column via setkey."""
    for key, value in key_values.items():
        row.setkey(column, key, value)


class TimedOnetimeEvent(row_event.RowEvent):
    """A one-time event that auto-unwatches after a timeout.

    This event fires at most once. If it does not match within the specified
    timeout, it is automatically removed from the event handler.
    """
    ONETIME = True

    def __init__(self, events, table, conditions, old_conditions=None,
                 timeout=None):
        super().__init__(events, table, conditions, old_conditions)
        self._timeout = timeout
        self._timer = None
        self._handler = None

    def watch(self, handler):
        """Register this event with a handler and start the expiry timer."""
        self._handler = handler
        handler.watch_event(self)
        if self._timeout is not None:
            self._timer = threading.Timer(self._timeout, self._expire)
            self._timer.daemon = True
            self._timer.start()

    def _expire(self):
        """Called when the timeout elapses without the event firing."""
        if self._handler:
            LOG.debug("Timed event %r expired after %s seconds without "
                      "firing, unwatching.", self, self._timeout)
            self._handler.unwatch_event(self)

    def run(self, event, row, old):
        if self._timer:
            self._timer.cancel()
