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

from neutron_lib.api.definitions import availability_zone as az_def
from neutron_lib.api.definitions import l3 as l3_apidef
from neutron_lib.api import extensions
from neutron_lib.callbacks import events
from neutron_lib.callbacks import registry
from neutron_lib.callbacks import resources
from neutron_lib.db import resource_extend
from neutron_lib.plugins import constants
from neutron_lib.plugins import directory

from neutron.common import utils
from neutron.db import l3_attrs_db


@resource_extend.has_resource_extenders
@registry.has_registry_receivers
class RouterAvailabilityZoneMixin(l3_attrs_db.ExtraAttributesMixin):
    """Mixin class to enable router's availability zone attributes."""

    @staticmethod
    @resource_extend.extends([l3_apidef.ROUTERS])
    def _add_az_to_response(router_res, router_db):
        l3_plugin = directory.get_plugin(constants.L3)
        if not extensions.is_extension_supported(
                l3_plugin, 'router_availability_zone'):
            return
        router_res['availability_zones'] = (
            l3_plugin.get_router_availability_zones(router_db))

    @registry.receives(resources.ROUTER,
                       [events.PRECOMMIT_CREATE, events.PRECOMMIT_UPDATE])
    def _process_az_request(self, resource, event, trigger, payload):
        context = payload.context
        if event == events.PRECOMMIT_CREATE:
            router = payload.latest_state
            router_db = payload.metadata['router_db']
        elif event == events.PRECOMMIT_UPDATE:
            router = payload.request_body
            if not router or az_def.AZ_HINTS not in router:
                return
            router_db = payload.desired_state

        az_hints = utils.get_az_hints(router)
        if event == events.PRECOMMIT_UPDATE:
            old_az_hints = payload.states[0].get(az_def.AZ_HINTS) or []
            if set(az_hints) == set(old_az_hints):
                # The hints are not changing, do not validate them again.
                return

        if az_hints:
            self.validate_availability_zones(context, 'router',
                                             az_hints)
            self.set_extra_attr_value(router_db, az_def.AZ_HINTS, az_hints)
        elif event == events.PRECOMMIT_UPDATE:
            self.set_extra_attr_value(router_db, az_def.AZ_HINTS, [])
