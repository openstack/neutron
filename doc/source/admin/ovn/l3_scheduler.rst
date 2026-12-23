.. _l3_scheduler:

================
OVN L3 scheduler
================

Introduction
------------

The OVN L3 scheduler assigns the router gateway ports to a list of chassis.
Having more than one chassis assigned allows the service to have high
availability: if the ``Logical_Router_Port`` acting as gateway is assigned
to a failed chassis, OVN will bind this port to the next chassis in the list.
This list of chassis is prioritized; the ``Logical_Router_Port`` will be bound
to the chassis in the defined order.

This is done by creating an ``HA_Chassis_Group`` with multiple
``HA_Chassis`` rows, and associating the group with a
``Logical_Router_Port`` in the OVN Northbound database. An ``HA_Chassis``
register is a link to a ``Chassis`` register and a priority. For the
same ``Logical_Router_Port``, all ``HA_Chassis`` assigned will have
a different priority. The active chassis uses
``HA_CHASSIS_GROUP_HIGHEST_PRIORITY`` (32767). Each backup chassis
uses the next lower value.

The maximum number of ``HA_Chassis`` that can be assigned to a
``Logical_Router_Port`` is 5. This number is hardcoded.

.. note::

   Previous versions assigned router gateway priorities in the range
   1..5. A maintenance task rewrites those groups onto the 32767
   ladder without changing the chassis order, so the active gateway
   does not move.

If no gateway chassis are available during the ``Logical_Router_Port``
scheduling, no ``HA_Chassis_Group`` will be created and no value will be set
in the "options" column of the ``Logical_Router`` register; that will be used
to detect an unhosted router gateway port.

.. note::

   Previous versions of Neutron used the ``Gateway_Chassis`` table for
   scheduling gateway router ports. This has been replaced by the
   ``HA_Chassis_Group`` and ``HA_Chassis`` tables, which is the preferred
   method for HA scheduling in OVN. A maintenance task automatically
   migrates any existing ``Gateway_Chassis`` references to
   ``HA_Chassis_Group``.


Types of schedulers
-------------------

The OVN L3 scheduler is configurable and allows us to implement several types
of algorithms. There are currently two implemented in the in-tree repository:

* ``OVNGatewayChanceScheduler``
* ``OVNGatewayLeastLoadedScheduler``


``OVNGatewayChanceScheduler``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The scheduler algorithm in this class is very simple: from the list of gateway
chassis provided (candidate chassis), it shuffles and returns the list.


``OVNGatewayLeastLoadedScheduler``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The goal of this scheduler is to balance the available chassis to host the same
number of ``Logical_Router_Port``. Since [1]_, the scheduler will retrieve the
list of available candidates and will assign, per priority, the least loaded
chassis. That means this scheduler will not only consider the chassis with
bound ``Logical_Router_Port`` (highest priority gateway chassis), but it will
balance also the lower priority assignations. This is done by (1) iterating
over the priority slots from the highest priority down, (2) creating a list
of ``Logical_Router_Port`` assigned to each ``Chassis`` **on the selected
priority** and (3) selecting the least loaded ``Chassis``. Only priorities
starting at ``HA_CHASSIS_GROUP_HIGHEST_PRIORITY`` are counted. Groups that
still use the previous 1..5 range are ignored until the maintenance task
rewrites them.


Re-schedule ``Logical_Router_Port`` if a ``Chassis`` is removed
---------------------------------------------------------------

When a gateway ``Chassis`` is removed from the environment, it creates a "hole"
in the ``HA_Chassis`` assignation for a ``Logical_Router_Port``. The
``HA_Chassis`` register associated to the removed ``Chassis`` is deleted
and removed from the ``HA_Chassis_Group``. This event is captured
by Neutron, which re-schedules the ``HA_Chassis`` to create a balanced list
of assignations, same as done in ``OVNGatewayLeastLoadedScheduler``. This was
implemented in [2]_.

This process only applies to the lower priority ``HA_Chassis`` registers,
never the upper one; this is because the ``Logical_Router_Port`` is bound to
this ``Chassis`` and could be transmitting. If the highest ``HA_Chassis``
is changed, the ``Logical_Router_Port`` is bound to the new ``Chassis`` and
could break any active sessions.

.. note::

   Neutron does not support adding or modifying the ``HA_Chassis_Group``
   or ``HA_Chassis`` registers with the "ovn-nbctl" commands. Operators
   should not use these commands to modify the ``HA_Chassis_Group``
   registers because Neutron will not be able to re-schedule the
   corresponding ``Logical_Router_Port`` properly.

.. end


Demote a ``Chassis`` that crashed
---------------------------------

A ``Chassis`` can stop forwarding traffic without being removed from the
environment, for example if the node crashes or loses connectivity. In that
case OVN detects the failure (BFD) and binds the ``Logical_Router_Port``
registers to the next ``HA_Chassis`` in the group, but the ``HA_Chassis``
priorities are not modified. Once the failed ``Chassis`` is back, it still
holds the highest priority and preempts the currently active one, bouncing
the gateway ports a second time.

The ``[ovn]reset_crashed_chassis_priority`` configuration option (disabled
by default) enables the following behaviour: when a router gateway port is
bound to a different ``Chassis``, Neutron demotes the previously active
``Chassis`` to the lowest priority (0) in **all** the ``HA_Chassis_Group``
registers it belongs to. The rebinding event reports only the
``Logical_Router_Port`` that triggered it, but the same ``Chassis`` can be a
member of several groups with a high priority; demoting it everywhere
prevents any other gateway port from bouncing when the ``Chassis`` recovers.

The ``Chassis`` is not removed from the ``HA_Chassis_Group``: it remains as a
valid, lowest priority candidate and will be promoted again by the
re-scheduling process described above, if needed.

.. note::

   This option changes the priorities of the ``HA_Chassis`` registers when a
   gateway ``Chassis`` fails. If the deployment relies on a fixed, preferred
   gateway ``Chassis`` per router, this option should be kept disabled.


Availability Zones (AZ) distribution
------------------------------------

Both the ``OVNGatewayChanceScheduler`` and the
``OVNGatewayLeastLoadedScheduler`` schedulers have the Availability Zones (AZ)
in consideration. If a router has any AZ defined, the schedulers will select
only those chassis located in the AZs. If no chassis meets this condition, the
``Logical_Router_Port`` won't be assigned to any chassis and won't be bound.

If the router has no AZ defined, and the ``default_availability_zones``
parameter is not set, the schedulers can select any available gateway chassis,
regardless of the AZs the ``Chassis`` belong to. Similarly, the router
``HA_Chassis_Group`` will include any gateway chassis and won't be modified
when the ``Chassis`` AZs change.

Once the list of candidate ``Chassis`` (depending on the scheduler selected)
is created, this list is reordered to prioritize these ``Chassis`` from
different AZs. That will spread the allocation choices to all AZs; if the
current (and highest) ``Chassis`` binding fails, the next ``Chassis`` in the
list will belong to another AZ.

This improvement was implemented in [3]_.


Soft Anti-Affinity for ``Logical_Router`` with multiple ``Logical_Router_Port``
-------------------------------------------------------------------------------

Support for multiple gateway ports [4]_ was implemented to support
configurations that provide resiliency and load sharing across multiple router
ports at the layer 3 level.

In addition to external dependencies such as BFD for liveness detection and
ECMP for load sharing accross default routes, the feature required changes to
the scheduler, the goal being that each ``Logical_Router_Port`` record for a
``Logical_Router`` would have a different set of ``Chassis`` for each
priority in their ``HA_Chassis_Group``.

The Anti-Affinity is accomplished by having the OVN driver provide the router
object subject to scheduling to the scheduler. The scheduler then checks
whether there already exists ``Logical_Router_Port`` records for the target
router, and makes any ``Chassis`` involed in the already existing ports
appear as having higher load, making it less likely that the already used
``Chassis`` gets picked for a new ``Logical_Router_Port``.

Since the algorithm is based on load and priority, Anti-Affinity is only
supported for the ``OVNGatewayLeastLoadedScheduler``.


This improvement was implemented in [5]_.


References
----------

.. [1] https://review.opendev.org/c/openstack/neutron/+/893653
.. [2] https://review.opendev.org/c/openstack/neutron/+/893654
.. [3] https://review.opendev.org/c/openstack/neutron/+/892604
.. [4] https://review.opendev.org/c/openstack/neutron-specs/+/870030
.. [5] https://review.opendev.org/c/openstack/neutron/+/873699
