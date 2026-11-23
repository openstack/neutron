.. _ovn_virtual_ips:

Virtual IPs
===========

It is common practice to create an unbound port in a Neutron network to
allocate (reserve) an IP address that will be used as a Virtual IP (VIP)
by other ports in the same network.  Such IP addresses are then added as
``allowed_address_pairs`` to the ports used by Virtual Machines.

Applications, such as keepalived, running inside these Virtual Machines can
then configure the VIP on one of the VMs and move it between VMs dynamically.

Implementation in OVN
~~~~~~~~~~~~~~~~~~~~~

For Virtual IP addresses to work properly in the OVN backend, Neutron needs to
mark the ``Logical Switch Port`` corresponding to the port with the Virtual IP
as ``virtual``.  Neutron does this for ports that are unbound and have a fixed
IP address that is also configured in the ``allowed_address_pairs`` of any
other port in the same network.

Limitations
~~~~~~~~~~~

* In the case when a Virtual IP address is going to be used in Virtual Machines
  and configured as ``allowed_address_pairs``, it is necessary to also create
  such an unbound port in Neutron in order to:

  * reserve that IP address for that use case so that it will not be later
    allocated for another port in the same network as the fixed IP,
  * let OVN know that this IP and ``Logical Switch Port`` is ``virtual`` so
    that OVN can configure it accordingly.

* A port created in Neutron in order to allocate virtual IP address has to be
  ``unbound``, it can not be attached directly to any Virtual Machine.

* Because of how Virtual IP addresses are implemented in the ML2/OVN backend,
  the Virtual IP address must be set in the ``allowed_address_pairs`` of the VM
  port as a single IP address (/32 for IPv4 or /128 for IPv6).
  Setting a larger CIDR as ``allowed_address_pairs``, even if it contains
  the Virtual IP address, will not mark the ``Logical Switch Port``
  corresponding to the port with that IP address as ``virtual``.

* Another limitation is that setting an IP address that belongs to the
  distributed metadata port in the same network as ``allowed_address_pairs`` is
  not allowed.


Usage example
~~~~~~~~~~~~~

To use a Virtual IP address in Neutron, you need to create an unbound port in a
Neutron network and add the Virtual IP address to the ``allowed_address_pairs``
of the port(s) that belong to the Virtual Machine(s).

* Create an unbound port in the Neutron network to allocate the Virtual IP
  address:

  .. code-block:: console

    $ openstack port create --network private virtual-ip-port
    +-------------------------+-----------------------------------------------------------------------------------------------------+
    | Field                   | Value                                                                                               |
    +-------------------------+-----------------------------------------------------------------------------------------------------+
    | admin_state_up          | UP                                                                                                  |
    | allowed_address_pairs   |                                                                                                     |
    | binding_host_id         |                                                                                                     |
    | binding_profile         |                                                                                                     |
    | binding_vif_details     |                                                                                                     |
    | binding_vif_type        | unbound                                                                                             |
    | binding_vnic_type       | normal                                                                                              |
    | created_at              | 2025-11-28T14:39:06Z                                                                                |
    | data_plane_status       | None                                                                                                |
    | description             |                                                                                                     |
    | device_id               |                                                                                                     |
    | device_owner            |                                                                                                     |
    | device_profile          | None                                                                                                |
    | dns_assignment          |                                                                                                     |
    | dns_domain              | None                                                                                                |
    | dns_name                | None                                                                                                |
    | extra_dhcp_opts         |                                                                                                     |
    | fixed_ips               | ip_address='10.0.0.20', subnet_id='866305cc-26db-48d7-8471-cbd267321b8b'                            |
    |                         | ip_address='fde7:7c8e:8883:0:f816:3eff:feb6:559f', subnet_id='b8b0a413-6229-4c64-9d6e-65906a33b056' |
    | hardware_offload_type   | None                                                                                                |
    | hints                   |                                                                                                     |
    | id                      | 3f078d1b-2f6e-41d8-99d7-70bc801f3979                                                                |
    | ip_allocation           | None                                                                                                |
    | mac_address             | fa:16:3e:b6:55:9f                                                                                   |
    | name                    | virtual-ip-port                                                                                     |
    | network_id              | c8e5e81c-d318-43f6-a45e-056f22a518e6                                                                |
    | numa_affinity_policy    | None                                                                                                |
    | port_security_enabled   | True                                                                                                |
    | project_id              | b7907ac4c9794e5787a8d6bac0e5b80b                                                                    |
    | propagate_uplink_status | None                                                                                                |
    | resource_request        | None                                                                                                |
    | revision_number         | 1                                                                                                   |
    | qos_network_policy_id   | None                                                                                                |
    | qos_policy_id           | None                                                                                                |
    | security_group_ids      | 876d4c44-e2fd-48fc-bbd4-4bd295676a0e                                                                |
    | status                  | DOWN                                                                                                |
    | tags                    |                                                                                                     |
    | trunk_details           | None                                                                                                |
    | trusted                 | None                                                                                                |
    | updated_at              | 2025-11-28T14:39:06Z                                                                                |
    +-------------------------+-----------------------------------------------------------------------------------------------------+

* Create a Virtual Machine

  .. code-block:: console

    openstack server create --flavor m1.micro --image cirros-0.5.1-x86_64-disk --network private virtual-machine
    +-------------------------------------+------------------------------------------------------------------------------------------------------------------------------------------------------+
    | Field                               | Value                                                                                                                                                |
    +-------------------------------------+------------------------------------------------------------------------------------------------------------------------------------------------------+
    | OS-DCF:diskConfig                   | MANUAL                                                                                                                                               |
    | OS-EXT-AZ:availability_zone         | None                                                                                                                                                 |
    | OS-EXT-SRV-ATTR:host                | None                                                                                                                                                 |
    | OS-EXT-SRV-ATTR:hostname            | virtual-machine                                                                                                                                      |
    | OS-EXT-SRV-ATTR:hypervisor_hostname | None                                                                                                                                                 |
    | OS-EXT-SRV-ATTR:instance_name       | None                                                                                                                                                 |
    | OS-EXT-SRV-ATTR:kernel_id           | None                                                                                                                                                 |
    | OS-EXT-SRV-ATTR:launch_index        | None                                                                                                                                                 |
    | OS-EXT-SRV-ATTR:ramdisk_id          | None                                                                                                                                                 |
    | OS-EXT-SRV-ATTR:reservation_id      | None                                                                                                                                                 |
    | OS-EXT-SRV-ATTR:root_device_name    | None                                                                                                                                                 |
    | OS-EXT-SRV-ATTR:user_data           | None                                                                                                                                                 |
    | OS-EXT-STS:power_state              | N/A                                                                                                                                                  |
    | OS-EXT-STS:task_state               | scheduling                                                                                                                                           |
    | OS-EXT-STS:vm_state                 | building                                                                                                                                             |
    | OS-SRV-USG:launched_at              | None                                                                                                                                                 |
    | OS-SRV-USG:terminated_at            | None                                                                                                                                                 |
    | accessIPv4                          | None                                                                                                                                                 |
    | accessIPv6                          | None                                                                                                                                                 |
    | addresses                           | N/A                                                                                                                                                  |
    | adminPass                           | QNkLbpeZ72LF                                                                                                                                         |
    | config_drive                        | None                                                                                                                                                 |
    | created                             | 2025-11-28T14:41:22Z                                                                                                                                 |
    | description                         | None                                                                                                                                                 |
    | flavor                              | description=, disk='1', ephemeral='0', extra_specs.hw_rng:allowed='True', id='m1.micro', is_disabled=, is_public='True', location=, name='m1.micro', |
    |                                     | original_name='m1.micro', ram='256', rxtx_factor=, swap='0', vcpus='1'                                                                               |
    | hostId                              | None                                                                                                                                                 |
    | host_status                         | None                                                                                                                                                 |
    | id                                  | d2573702-b79c-46a3-bd7a-d8aa50341082                                                                                                                 |
    | image                               | cirros-0.5.1-x86_64-disk (7b920c82-0879-4526-9ee8-7e3b77e7fe28)                                                                                      |
    | key_name                            | None                                                                                                                                                 |
    | locked                              | None                                                                                                                                                 |
    | locked_reason                       | None                                                                                                                                                 |
    | name                                | virtual-machine                                                                                                                                      |
    | pinned_availability_zone            | None                                                                                                                                                 |
    | progress                            | None                                                                                                                                                 |
    | project_id                          | b7907ac4c9794e5787a8d6bac0e5b80b                                                                                                                     |
    | properties                          | None                                                                                                                                                 |
    | scheduler_hints                     |                                                                                                                                                      |
    | security_groups                     | name='default'                                                                                                                                       |
    | server_groups                       | None                                                                                                                                                 |
    | status                              | BUILD                                                                                                                                                |
    | tags                                |                                                                                                                                                      |
    | trusted_image_certificates          | None                                                                                                                                                 |
    | updated                             | 2025-11-28T14:41:22Z                                                                                                                                 |
    | user_id                             | d46c7955bea644c9a45e5d95bb462e29                                                                                                                     |
    | volumes_attached                    |                                                                                                                                                      |
    +-------------------------------------+------------------------------------------------------------------------------------------------------------------------------------------------------+


* List ports of the Virtual Machine

  .. code-block:: console

    $ openstack port list --device-id d2573702-b79c-46a3-bd7a-d8aa50341082
    +--------------------------------------+------+-------------------+-----------------------------------------------------------------------------------------------------+--------+
    | ID                                   | Name | MAC Address       | Fixed IP Addresses                                                                                  | Status |
    +--------------------------------------+------+-------------------+-----------------------------------------------------------------------------------------------------+--------+
    | 692c7f41-0497-4d4c-9766-3d71ffd229df |      | fa:16:3e:b6:44:9a | ip_address='10.0.0.30', subnet_id='866305cc-26db-48d7-8471-cbd267321b8b'                            | ACTIVE |
    |                                      |      |                   | ip_address='fde7:7c8e:8883:0:f816:3eff:feb6:449a', subnet_id='b8b0a413-6229-4c64-9d6e-65906a33b056' |        |
    +--------------------------------------+------+-------------------+-----------------------------------------------------------------------------------------------------+--------+

* Set the Virtual IP address as an allowed address pair to the port of the
  Virtual Machine

  .. code-block:: console

    $ openstack port set --allowed-address ip-address=10.0.0.20 692c7f41-0497-4d4c-9766-3d71ffd229df


After these steps, the Virtual IP address will be available on the port of the
Virtual Machine.

If a CIDR such as ``10.0.0.0/24`` is set in the ``allowed_address_pairs``
instead of the IP address ``10.0.0.20``, then the ``Logical Switch Port``
related to the port with IP address ``10.0.0.20`` would
not be marked as a Virtual IP address due to the limitations mentioned above.


Virtual MAC addresses
~~~~~~~~~~~~~~~~~~~~~

An ``allowed_address_pairs`` entry can also carry a ``mac_address``. When
that MAC address differs from the MAC address of the port, the ML2/OVN
mechanism driver interprets the pair as a VRRP virtual MAC (VMAC) and
programs the port security of the port to accept traffic that uses it.

This is the mechanism that routing protocols such as VRRP use to keep a
stable MAC address for the Virtual IP address while the address moves
between Virtual Machines.

Note that the port security of the parent ports must be enabled and the
ports must not be ``trusted``. Otherwise Neutron does not program any
port security entry and the VMAC is not accepted.

RFC 5798 support
----------------

``keepalived`` implements VRRP version 3 (VRRPv3), defined in RFC 5798.
The RFC assigns the virtual router MAC address from the following ranges,
where ``XX`` is the virtual router identifier (VRID) in hexadecimal:

* IPv4: ``00:00:5e:00:01:XX``
* IPv6: ``00:00:5e:00:02:XX``

ML2/OVN validates every MAC address in an allowed address pair against
those ranges when the pair is added to a bound port. A MAC address
outside them is rejected with an ``InvalidVirtualMACAddress`` error.
Allowing such a pair would not work anyway, because ``ovn-controller``
discards the port security entry it generates and the port stops
accepting traffic for that IP and MAC address pair.

For every pair that carries a VMAC, Neutron adds two entries to
``Logical_Switch_Port.port_security``:

* ``VRRPv3 <port-mac> <vmac> <ip>``, the OVN ``VRRPv3`` port security
  entry, which binds the physical MAC address of the port, the virtual
  router MAC address and the IP address together.
* ``<vmac> <ip>``, so traffic that uses the VMAC as the Ethernet source
  address is also accepted. This is required because ``keepalived`` with
  ``use_vmac`` sends its ARP and gratuitous ARP packets with the virtual
  MAC as the source address.

The ``VRRPv3`` port security keyword is provided by OVN. With a version
of OVN that does not support it, ``ovn-controller`` rejects the entry as
invalid syntax and the port does not accept traffic for that IP and MAC
address pair.


keepalived with VRRPv3
~~~~~~~~~~~~~~~~~~~~~~

``keepalived`` is a common implementation of VRRP. Running it inside the
Virtual Machines lets the Virtual IP address move between them while the
MAC address seen by the peers stays the same, so ``keepalived`` is the
usual companion of the Virtual MAC address support described above.

Neutron side configuration
--------------------------

* Create the unbound port that reserves the Virtual IP address, as
  explained in the usage example above. Do not assign the VMAC to this
  port: keep the MAC address that Neutron generates. The virtual
  ``Logical Switch Port`` must keep the Virtual IP address as the only
  address. If the VMAC is also part of the ``addresses`` column of the
  virtual port, OVN installs a static L2 lookup entry for that MAC that
  competes with the entries of the parent ports, and traffic to the
  Virtual IP address may be delivered to the wrong port.

* Add both the Virtual IP address and the VMAC to the port of every
  Virtual Machine that runs ``keepalived``:

  .. code-block:: console

    $ openstack port set \
        --allowed-address \
        ip-address=10.0.0.20,mac-address=00:00:5e:00:01:33 \
        692c7f41-0497-4d4c-9766-3d71ffd229df

* Allow the VRRP protocol in the security group of those ports. VRRP
  uses IP protocol 112, accepted as ``vrrp`` by the security group API:

  .. code-block:: console

    $ openstack security group rule create --protocol vrrp \
        --ethertype IPv4 --direction ingress <security-group>
    $ openstack security group rule create --protocol vrrp \
        --ethertype IPv4 --direction egress <security-group>

  For multicast VRRP adverts the destination is the ``224.0.0.18``
  multicast group, so the ingress rule also has to allow that address
  as ``remote_ip_prefix``.

Guest side configuration
------------------------

The following is a VRRPv3 instance that uses a virtual MAC address and
unicast adverts:

.. code-block:: ini

  global_defs {
      vrrp_version 3
  }

  vrrp_instance vrrp_1 {
      state MASTER
      interface eth0
      virtual_router_id 51
      priority 101
      use_vmac
      vmac_xmit_base
      advert_int 1
      unicast_src_ip 10.0.0.30
      unicast_peer {
          10.0.0.40
      }
      virtual_ipaddress {
          10.0.0.20/32
      }
  }

The ``virtual_router_id`` must match the ``XX`` of the VMAC configured in
the allowed address pairs. For IPv4, ``virtual_router_id 51`` corresponds
to the VMAC ``00:00:5e:00:01:33``.

Use a host prefix in ``virtual_ipaddress``. With ``use_vmac``,
``keepalived`` creates a ``macvlan`` interface on top of the base
interface, ``vrrp.51`` by default, and moves the Virtual IP address there.
If the address is configured with the subnet prefix, the guest kernel
adds a second connected route for the whole subnet on that interface::

  10.0.0.0/24 dev eth0    proto kernel scope link src 10.0.0.30
  10.0.0.0/24 dev vrrp.51 proto kernel scope link src 10.0.0.20

While the Virtual Machine owns the Virtual IP address, the reverse path
lookup of an address in that subnet may resolve to ``vrrp.51`` instead of
``eth0``. With the strict reverse path filter enabled,
``net.ipv4.conf.<interface>.rp_filter=1``, the guest then discards the
VRRP adverts that arrive through ``eth0``. ``arp_filter`` has the same
effect on the ARP replies for the Virtual IP address. The discarded
adverts can hide a peer with a higher priority, which leaves both Virtual
Machines in ``MASTER`` state.

A host prefix avoids the extra route and keeps the reverse path lookup
unambiguous. If the subnet prefix has to be kept, relax the filters in the
Virtual Machine instead, either with the loose mode ``rp_filter=2`` or by
disabling them. The effective value is the maximum of the ``all`` value
and the interface value, so both have to be set:

.. code-block:: console

  $ sysctl -w net.ipv4.conf.all.rp_filter=0
  $ sysctl -w net.ipv4.conf.eth0.rp_filter=0
  $ sysctl -w net.ipv4.conf.vrrp/51.rp_filter=0
  $ sysctl -w net.ipv4.conf.all.arp_filter=0
  $ sysctl -w net.ipv4.conf.eth0.arp_filter=0
  $ sysctl -w net.ipv4.conf.vrrp/51.arp_filter=0

Interface names that contain a dot, such as ``vrrp.51``, are written with
a slash in a ``sysctl`` key, because the dot separates the key components.
These values have to be persisted in the Virtual Machine image, so that
they are applied before ``keepalived`` starts.

Verification
------------

The virtual ``Logical Switch Port`` does not have a binding of its own.
OVN assigns one when the Virtual Machine holding the Virtual IP address
announces it, and the port can then be inspected in the southbound
database. After a failover, ``virtual_parent`` must point to the port of
the Virtual Machine that owns the Virtual IP address now:

.. code-block:: console

  $ vip_port=3f078d1b-2f6e-41d8-99d7-70bc801f3979
  $ openstack port show $vip_port -c allowed_address_pairs
  $ ovn-nbctl list logical_switch_port $vip_port
  $ ovn-sbctl find port_binding logical_port=$vip_port

