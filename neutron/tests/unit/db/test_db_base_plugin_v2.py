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

import subprocess
import sys

from neutron.tests import base


class PortLazyFieldsTestCase(base.BaseTestCase):

    def _call_in_fresh_interpreter(self, method, *args):
        # Like a new API worker, a fresh interpreter has not configured the
        # mappers yet, whereas the test process may have.
        code = ('import inspect\n'
                'from unittest import mock\n'
                'from neutron.db.migration.models import head\n'
                'from neutron.db import db_base_plugin_v2\n'
                'from neutron.db import models_v2\n'
                'assert not hasattr(models_v2.Port, "port_forwardings")\n'
                'method = inspect.unwrap(\n'
                '    db_base_plugin_v2.NeutronDbPluginV2.%s)\n'
                'method(mock.MagicMock(), mock.Mock(), *%r)\n' %
                (method, args))
        proc = subprocess.run(  # noqa: S603
            [sys.executable, '-c', code], capture_output=True, text=True,
            check=False)
        self.assertEqual(0, proc.returncode, proc.stderr)

    def test_get_ports_before_mappers_are_configured(self):
        self._call_in_fresh_interpreter('get_ports')

    def test_get_port_before_mappers_are_configured(self):
        self._call_in_fresh_interpreter('get_port', 'port-id')
