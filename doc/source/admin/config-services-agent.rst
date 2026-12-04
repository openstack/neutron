.. _config-services-agent:

===================
Agents and Services
===================

A usual neutron setup consists of multiple services and agents running on one
or multiple nodes (though some setups may not need any agents).
Each of these services provide some of the networking or API services.
Among those of special interest are:

#. The neutron-server that provides API endpoints and serves as a single point
   of access to the database. It usually runs on the controller nodes.
#. Layer2 agent that can utilize Open vSwitch or other
   vendor-specific technology to provide network segmentation and isolation
   for project networks.
   The L2 agent should run on every node where it is deemed
   responsible for wiring and securing virtual interfaces (usually both
   compute and network nodes).
#. Layer3 agent that runs on network node and provides east-west and
   north-south routing plus some advanced services such as FWaaS or VPNaaS.

Configuration options
~~~~~~~~~~~~~~~~~~~~~

The neutron configuration options are segregated between
neutron-server and agents. Both services and agents may load the main
``neutron.conf`` since this file should contain the oslo.messaging
configuration for internal neutron RPCs and may contain host specific
configuration, such as file paths. The ``neutron.conf`` contains the
database, keystone, nova credentials, and endpoints strictly for
neutron-server to use.

In addition, neutron-server may load a plugin-specific configuration file, yet
the agents should not. As the plugin configuration is primarily site wide
options and the plugin provides the persistence layer for neutron, agents
should be instructed to act upon these values through RPC.

Each individual agent may have its own configuration file. This file should be
loaded after the main ``neutron.conf`` file, so the agent configuration takes
precedence. The agent-specific configuration may contain configurations which
vary between hosts in a neutron deployment such as the ``local_ip`` for an L2
agent. If any agent requires access to additional external services beyond the
neutron RPC, those endpoints should be defined in the agent-specific
configuration file (for example, nova metadata for metadata agent).

Agent's admin state specific config options
-------------------------------------------

When creating a new agent the ``admin_state_up`` field will be set to the
value of ``enable_new_agents`` config option, the default value of this config
option is ``true``:

.. code-block:: ini

    [DEFAULT]
    enable_new_agents = true

It is possible to set the ``admin_state_up`` value of an agent to ``False``
via the API, or CLI:

.. code-block:: console

    $ openstack network agent set agent-uuid --disable

The effect of this varies by agent type:

L2 agents
~~~~~~~~~

The ``admin_state_up`` field of the agent in the Neutron database is set to
``False``, but the agent is still capable of binding ports.
This is true for openvswitch-agent and sriov-agent.

.. note::

    In case of OVN based deployment Neutron doesn't keep track of OVN
    controllers in the ``agents`` db table, so setting the ``admin_state_up``
    is not allowed as Neutron has no control over OVN entities.
    The possiblity to delete an OVN agent via Neutron REST API, is to clean
    up bad chassis information.

Metadata agent
~~~~~~~~~~~~~~

Setting ``admin_state_up`` to False has no effect to the Metadata agent.

DHCP agent
~~~~~~~~~~

DHCP agent scheduler will schedule networks to agents whose ``admin_state_up``
is ``True``.

L3 agent
~~~~~~~~

L3 scheduler will schedule routers to L3 agents whose ``admin_state_up`` field
is ``True``.

External processes run by agents
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Some neutron agents, like DHCP, Metadata or L3, often run external
processes to provide some of their functionalities. It may be keepalived,
dnsmasq, haproxy or some other process.
Neutron agents are responsible for spawning and killing such processes when
necessary.  By default, to kill such processes, agents use a simple ``kill``
command, but in some cases, like for example when those additional services
are running inside containers, it may be not a good solution.
To address this problem, operators should use the ``AGENT`` config group option
``kill_scripts_path`` to configure a path to where ``kill scripts`` for such
processes live. By default, it is set to ``/etc/neutron/kill_scripts/``.
If option ``kill_scripts_path`` is changed in the config to the different
location, the scripts must be reachable by the root user (through the
``root_helper``, by default ``sudo``). If ``kill_scripts_path`` is set, every
time neutron has to kill a
process, for example ``dnsmasq``, it will look in this directory for a file
with the name ``<process_name>-kill``. So for ``dnsmasq`` process it will look
for a ``dnsmasq-kill`` script. If such a file exists there, it will be called
instead of using the ``kill`` command.

Kill scripts are called with two parameters:

.. code-block::

    <process>-kill <sig> <pid>

where: ``<sig>`` is the signal, same as with the ``kill`` command, for example
``9`` or ``SIGKILL``; and ``<pid>`` is pid of the process to kill.

This external script should then handle killing of the given process as neutron
will not call the ``kill`` command for it anymore.

Security considerations for the long-lived processes
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Most privileged commands executed by the neutron agents run inside an
``oslo.privsep`` context. The agent passes the command to the privileged
helper, which executes it as root. The helper applies no allowlist of
commands or arguments. Only a process that can connect to the helper
can invoke it.

The long-lived daemons are started with the ``[AGENT] root_helper``
command, which defaults to ``sudo``. The daemons are ``dnsmasq``,
``radvd``, ``keepalived``, ``haproxy``, ``conntrackd`` and
``neutron-keepalived-state-change``.

The program that ``sudo`` executes depends on how the daemon is started:

* Inside a network namespace, ``sudo`` runs ``ip netns exec`` with the
  namespace, then ``env`` with ``PROCESS_TAG=<service>-<uuid>``, then
  the daemon and its arguments. This is the path for ``dnsmasq``,
  ``radvd``, ``keepalived``, the metadata ``haproxy`` and
  ``conntrackd``.
* The host metadata ``haproxy`` has no namespace. ``sudo`` runs ``env``
  with ``PROCESS_TAG=<service>-<uuid>``, then ``haproxy`` and its
  arguments.
* ``neutron-keepalived-state-change`` is started directly. ``sudo``
  runs that program and its arguments.

``oslo.rootwrap`` allowed only a fixed list of commands and argument
patterns. ``sudo`` allows any arguments of the program it runs. For
the namespaced daemons and the host metadata proxy, that program is
``ip`` or ``env``. Both programs can start any other command, so a
sudoers rule that lists only the daemon paths does not match the
command the agent runs. A sudoers rule that allows ``ip`` or ``env``
with any arguments leaves those arguments unrestricted.

The profile that applies is the profile of the program that remains
running. For example, for ``dnsmasq`` that program is the last command
of:

.. code-block:: console

   sudo ip netns exec qdhcp-<network_id> \
       env PROCESS_TAG=dnsmasq-<network_id> \
       dnsmasq --no-hosts --no-resolv \
       --pid-file=/var/lib/neutron/dhcp/<network_id>/pid \
       --dhcp-hostsfile=/var/lib/neutron/dhcp/<network_id>/host \
       --addn-hosts=/var/lib/neutron/dhcp/<network_id>/addn_hosts \
       --dhcp-optsfile=/var/lib/neutron/dhcp/<network_id>/opts \
       --dhcp-leasefile=/var/lib/neutron/dhcp/<network_id>/leases \
       --dhcp-match=set:ipxe,175 \
       --dhcp-userclass=set:ipxe6,iPXE \
       --local-service --bind-dynamic \
       --dhcp-range=set:subnet-<subnet_id>,<network>,static,<netmask>,<lease> \
       --dhcp-lease-max=<n> \
       --conf-file=/etc/neutron/dnsmasq-neutron.conf

``sudo`` runs ``ip``. ``ip netns exec`` enters the ``qdhcp-<network_id>``
namespace and executes ``env``. ``env`` sets ``PROCESS_TAG`` and
executes ``dnsmasq``. ``<network_id>`` is the network UUID. With a
routed provider segment, ``PROCESS_TAG`` and the directory under
``dhcp`` use ``<segmentation_id>/<network_id>``. The namespace name
stays ``qdhcp-<network_id>``.

The paths above are the defaults: ``state_path`` is ``/var/lib/neutron``
and ``dhcp_confs`` is ``$state_path/dhcp``. ``--no-resolv`` is omitted
when ``dnsmasq_local_resolv`` is true and ``dnsmasq_dns_servers`` is
empty. ``--conf-file`` is ``/dev/null`` when ``dnsmasq_config_file`` is
empty. One ``--dhcp-range`` is added for each DHCP-enabled subnet.
The command above shows the IPv4 form. An IPv6 range uses the prefix
length in place of the netmask.
``--domain``, ``--server``, ``--dhcp-option-force``,
``--dhcp-broadcast``, ``--txt-record``, ``--bridge-interface`` and
``--log-facility`` are added only when the matching option is set.
``--log-facility`` points at
``$dnsmasq_base_log_dir/<network_id>/dhcp_dns_log``.

**AppArmor.** The distribution profile for ``/usr/sbin/dnsmasq``
confines the daemon. ``sudo``, ``ip`` and ``env`` are usually
unconfined and need no profile of their own. The profile is declared
with ``flags=(attach_disconnected)``, which AppArmor needs because
``ip netns exec`` runs ``dnsmasq`` inside a network namespace. Leave
that flag on the distribution profile. The profile includes
``/etc/apparmor.d/local/usr.sbin.dnsmasq``. Add the Neutron paths
there:

.. code-block:: text

   /etc/neutron/dnsmasq-neutron.conf r,
   /var/lib/neutron/dhcp/**/host r,
   /var/lib/neutron/dhcp/**/addn_hosts r,
   /var/lib/neutron/dhcp/**/opts r,
   /var/lib/neutron/dhcp/**/leases rw,
   /var/lib/neutron/dhcp/**/pid rw,

Use the real ``dnsmasq_config_file`` path when it is not
``/etc/neutron/dnsmasq-neutron.conf``. When ``dnsmasq_base_log_dir``
is set, allow write access to ``dhcp_dns_log`` under that directory.
Reload the profile:

.. code-block:: console

   # apparmor_parser -r /etc/apparmor.d/usr.sbin.dnsmasq

**SELinux.** ``ip`` is labeled ``ifconfig_exec_t``, so the command
enters ``ifconfig_t``. ``/usr/bin/env`` is ``bin_t`` and stays in
``ifconfig_t``. ``dnsmasq`` is ``dnsmasq_exec_t`` and must enter
``dnsmasq_t``. With the OpenStack policy installed,
``/var/lib/neutron`` is ``neutron_var_lib_t`` and
``/etc/neutron/dnsmasq-neutron.conf`` is ``neutron_conf_t``. This
local module allows ``ifconfig_t`` to execute ``env`` and to
transition to ``dnsmasq_t``, and allows ``dnsmasq_t`` to read the
configuration and to read and write the DHCP state files. Check
``ausearch -m avc -ts recent`` first: the distribution policy often
already lets ``dnsmasq_t`` manage ``neutron_var_lib_t``. The module
requires the ``neutron_conf_t`` and ``neutron_var_lib_t`` types.

.. code-block:: text

   module neutron_dnsmasq_netns 1.0;

   require {
       type ifconfig_t;
       type bin_t;
       type dnsmasq_t;
       type dnsmasq_exec_t;
       type neutron_var_lib_t;
       type neutron_conf_t;
       class file { getattr open read write execute
                     execute_no_trans entrypoint map };
       class dir { getattr open read search };
       class process transition;
   }

   # ip netns exec runs as ifconfig_t. env is bin_t and stays there.
   allow ifconfig_t bin_t:file { getattr open read execute
                                 execute_no_trans map };

   # env executes dnsmasq, which enters dnsmasq_t.
   type_transition ifconfig_t dnsmasq_exec_t:process dnsmasq_t;
   allow ifconfig_t dnsmasq_exec_t:file { getattr open read execute map };
   allow ifconfig_t dnsmasq_t:process transition;
   allow dnsmasq_t dnsmasq_exec_t:file { getattr open read execute
                                         entrypoint map };

   allow dnsmasq_t neutron_conf_t:dir { getattr open read search };
   allow dnsmasq_t neutron_conf_t:file { getattr open read };
   allow dnsmasq_t neutron_var_lib_t:dir { getattr open read search };
   allow dnsmasq_t neutron_var_lib_t:file { getattr open read write };

.. code-block:: console

   # checkmodule -M -m -o neutron_dnsmasq_netns.mod \
       neutron_dnsmasq_netns.te
   # semodule_package -o neutron_dnsmasq_netns.pp \
       -m neutron_dnsmasq_netns.mod
   # semodule -i neutron_dnsmasq_netns.pp
