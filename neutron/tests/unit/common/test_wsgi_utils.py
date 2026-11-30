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

import os
import tempfile
import types
from unittest import mock

from oslo_config import cfg

from neutron.common import wsgi_utils
from neutron.tests import base


def _temp_path(prefix, ppid):
    return os.path.join(tempfile.gettempdir(), prefix + str(ppid))


def _remove_file(path):
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass


class TestWriteTempFile(base.BaseTestCase):

    def test_creates_file_returns_true(self):
        path = _temp_path('neutron_test_wt_', 301)
        self.addCleanup(_remove_file, path)
        with mock.patch('os.getppid', return_value=301):
            created, result_path = wsgi_utils._write_temp_file(
                'neutron_test_wt_', 'hello')
        self.assertTrue(created)
        self.assertEqual(path, result_path)
        with open(path) as f:
            self.assertEqual('hello', f.read())

    def test_existing_file_returns_false(self):
        path = _temp_path('neutron_test_wt_', 302)
        self.addCleanup(_remove_file, path)
        with mock.patch('os.getppid', return_value=302):
            wsgi_utils._write_temp_file('neutron_test_wt_', 'first')
            created, result_path = wsgi_utils._write_temp_file(
                'neutron_test_wt_', 'second')
        self.assertFalse(created)
        self.assertEqual(path, result_path)
        with open(path) as f:
            self.assertEqual('first', f.read())

    def test_returns_path_with_ppid(self):
        path = _temp_path('neutron_test_wt_', 303)
        self.addCleanup(_remove_file, path)
        with mock.patch('os.getppid', return_value=303):
            _, result_path = wsgi_utils._write_temp_file(
                'neutron_test_wt_', 'x')
        self.assertTrue(result_path.endswith('neutron_test_wt_303'))


class TestUwsgiStartTime(base.BaseTestCase):

    def test_returns_configured_start_time(self):
        uwsgi_mod = types.ModuleType('uwsgi')
        uwsgi_mod.opt = {'start-time': b'1700000000'}
        with mock.patch.dict('sys.modules', uwsgi=uwsgi_mod):
            self.assertEqual(1700000000, wsgi_utils._uwsgi_start_time())

    def test_missing_option_returns_none(self):
        uwsgi_mod = types.ModuleType('uwsgi')
        uwsgi_mod.opt = {}
        with mock.patch.dict('sys.modules', uwsgi=uwsgi_mod):
            self.assertIsNone(wsgi_utils._uwsgi_start_time())

    def test_uwsgi_not_available_returns_none(self):
        with mock.patch.dict('sys.modules', uwsgi=None):
            self.assertIsNone(wsgi_utils._uwsgi_start_time())


class TestUwsgiIsFirstWorker(base.BaseTestCase):

    def test_first_worker_returns_true(self):
        uwsgi_mod = types.ModuleType('uwsgi')
        uwsgi_mod.worker_id = lambda: 1
        with mock.patch.dict('sys.modules', uwsgi=uwsgi_mod):
            self.assertTrue(wsgi_utils._uwsgi_is_first_worker())

    def test_other_worker_returns_false(self):
        uwsgi_mod = types.ModuleType('uwsgi')
        uwsgi_mod.worker_id = lambda: 2
        with mock.patch.dict('sys.modules', uwsgi=uwsgi_mod):
            self.assertFalse(wsgi_utils._uwsgi_is_first_worker())

    def test_uwsgi_not_available_returns_none(self):
        with mock.patch.dict('sys.modules', uwsgi=None):
            self.assertIsNone(wsgi_utils._uwsgi_is_first_worker())


class TestGetApiWorkerCount(base.BaseTestCase):

    def test_get_api_worker_count_with_uwsgi(self):
        uwsgi_mod = types.ModuleType('uwsgi')
        uwsgi_mod.numproc = 4
        with mock.patch.dict('sys.modules', uwsgi=uwsgi_mod):
            self.assertEqual(4, wsgi_utils.get_api_worker_count())

    def test_get_api_worker_count_with_mod_wsgi(self):
        mod_wsgi_mod = types.ModuleType('mod_wsgi')
        mod_wsgi_mod.maximum_processes = 6
        with mock.patch.dict('sys.modules', uwsgi=None,
                             mod_wsgi=mod_wsgi_mod):
            self.assertEqual(6, wsgi_utils.get_api_worker_count())

    def test_get_api_worker_count_no_wsgi_server(self):
        with mock.patch.dict('sys.modules', uwsgi=None, mod_wsgi=None):
            self.assertIsNone(wsgi_utils.get_api_worker_count())

    def test_get_api_worker_count_uwsgi_takes_precedence(self):
        uwsgi_mod = types.ModuleType('uwsgi')
        uwsgi_mod.numproc = 4
        mod_wsgi_mod = types.ModuleType('mod_wsgi')
        mod_wsgi_mod.maximum_processes = 6
        with mock.patch.dict('sys.modules', uwsgi=uwsgi_mod,
                             mod_wsgi=mod_wsgi_mod):
            self.assertEqual(4, wsgi_utils.get_api_worker_count())

    def test_get_api_worker_count_asgi_env(self):
        with mock.patch.dict('sys.modules', uwsgi=None, mod_wsgi=None), \
                mock.patch.dict(os.environ, {'ASGI_WORKERS': '3'}):
            self.assertEqual(3, wsgi_utils.get_api_worker_count())

    def test_get_api_worker_count_uwsgi_over_asgi(self):
        uwsgi_mod = types.ModuleType('uwsgi')
        uwsgi_mod.numproc = 4
        with mock.patch.dict('sys.modules', uwsgi=uwsgi_mod), \
                mock.patch.dict(os.environ, {'ASGI_WORKERS': '3'}):
            self.assertEqual(4, wsgi_utils.get_api_worker_count())

    def test_get_api_worker_count_no_server_no_env(self):
        with mock.patch.dict('sys.modules', uwsgi=None, mod_wsgi=None), \
                mock.patch.dict(os.environ, {}, clear=True):
            self.assertIsNone(wsgi_utils.get_api_worker_count())


class TestGetStartTime(base.BaseTestCase):

    def setUp(self):
        super().setUp()
        self._orig_start_time = wsgi_utils._start_time
        wsgi_utils._start_time = None
        self._paths = []

    def tearDown(self):
        wsgi_utils._start_time = self._orig_start_time
        for path in self._paths:
            _remove_file(path)
        super().tearDown()

    def _track(self, ppid):
        path = _temp_path('neutron_start_time', ppid)
        self._paths.append(path)
        return path

    def test_first_worker_creates_file(self):
        path = self._track(401)
        with mock.patch('os.getppid', return_value=401), \
                mock.patch.object(wsgi_utils.utils, 'datetime_to_ts',
                                  return_value=1700000000):
            result = wsgi_utils.get_start_time()
        self.assertEqual(1700000000, result)
        self.assertTrue(os.path.exists(path))
        with open(path) as f:
            self.assertEqual('1700000000', f.read())

    def test_second_worker_reads_file(self):
        self._track(402)
        with mock.patch('os.getppid', return_value=402), \
                mock.patch.object(wsgi_utils.utils, 'datetime_to_ts',
                                  return_value=1700000000):
            first = wsgi_utils.get_start_time()

        wsgi_utils._start_time = None
        with mock.patch('os.getppid', return_value=402), \
                mock.patch.object(wsgi_utils.utils, 'datetime_to_ts',
                                  return_value=1799999999):
            second = wsgi_utils.get_start_time()

        self.assertEqual(1700000000, first)
        self.assertEqual(1700000000, second)

    def test_cached_value_returned(self):
        self._track(403)
        with mock.patch('os.getppid', return_value=403), \
                mock.patch.object(wsgi_utils.utils, 'datetime_to_ts',
                                  return_value=1700000000) as ts_mock:
            first = wsgi_utils.get_start_time()
            second = wsgi_utils.get_start_time()
        self.assertEqual(first, second)
        ts_mock.assert_called_once()

    def test_different_ppid_creates_new_file(self):
        path1 = self._track(404)
        path2 = self._track(405)
        with mock.patch('os.getppid', return_value=404), \
                mock.patch.object(wsgi_utils.utils, 'datetime_to_ts',
                                  return_value=1700000000):
            first = wsgi_utils.get_start_time()

        wsgi_utils._start_time = None
        with mock.patch('os.getppid', return_value=405), \
                mock.patch.object(wsgi_utils.utils, 'datetime_to_ts',
                                  return_value=1700099999):
            second = wsgi_utils.get_start_time()

        self.assertEqual(1700000000, first)
        self.assertEqual(1700099999, second)
        self.assertTrue(os.path.exists(path1))
        self.assertTrue(os.path.exists(path2))

    def test_raises_runtime_error_on_unreadable_file(self):
        with mock.patch.object(wsgi_utils, '_write_temp_file',
                               return_value=(False, '/bad/path')), \
                mock.patch.object(wsgi_utils.utils, 'datetime_to_ts',
                                  return_value=1700000000):
            self.assertRaises(RuntimeError, wsgi_utils.get_start_time)

    def test_container_init_ppid_uses_uwsgi_start_time(self):
        # When the parent is PID 1 (container without hostPID), the
        # PID-based temp file can never detect a restart. uWSGI's own
        # start-time option should be preferred instead.
        uwsgi_mod = types.ModuleType('uwsgi')
        uwsgi_mod.opt = {'start-time': b'1700000000'}
        with mock.patch('os.getppid', return_value=1), \
                mock.patch.dict('sys.modules', uwsgi=uwsgi_mod), \
                mock.patch.object(wsgi_utils, '_write_temp_file') as wt_mock:
            result = wsgi_utils.get_start_time()
        self.assertEqual(1700000000, result)
        wt_mock.assert_not_called()

    def test_container_init_ppid_without_uwsgi_falls_back_to_file(self):
        # No uWSGI available while PPID == 1: fall back to the
        # (documented-as-unreliable) temp-file approach rather than
        # failing outright.
        path = self._track(1)
        with mock.patch('os.getppid', return_value=1), \
                mock.patch.dict('sys.modules', uwsgi=None), \
                mock.patch.object(wsgi_utils.utils, 'datetime_to_ts',
                                  return_value=1700000000):
            result = wsgi_utils.get_start_time()
        self.assertEqual(1700000000, result)
        self.assertTrue(os.path.exists(path))


class TestElectFirstWsgiWorker(base.BaseTestCase):

    def setUp(self):
        super().setUp()
        self._orig = wsgi_utils._first_worker
        wsgi_utils._first_worker = None

    def tearDown(self):
        wsgi_utils._first_worker = self._orig
        super().tearDown()

    def test_first_caller_wins(self):
        flag_path = _temp_path('neutron_first_worker', 501)
        self.addCleanup(_remove_file, flag_path)
        with mock.patch('os.getppid', return_value=501):
            self.assertTrue(wsgi_utils._elect_first_wsgi_worker())
            self.assertTrue(os.path.exists(flag_path))

    def test_second_caller_loses(self):
        flag_path = _temp_path('neutron_first_worker', 502)
        self.addCleanup(_remove_file, flag_path)
        with mock.patch('os.getppid', return_value=502):
            self.assertTrue(wsgi_utils._elect_first_wsgi_worker())

        wsgi_utils._first_worker = None
        with mock.patch('os.getppid', return_value=502):
            self.assertFalse(wsgi_utils._elect_first_wsgi_worker())

    def test_result_is_cached(self):
        flag_path = _temp_path('neutron_first_worker', 503)
        self.addCleanup(_remove_file, flag_path)
        with mock.patch('os.getppid', return_value=503):
            self.assertTrue(wsgi_utils._elect_first_wsgi_worker())
            self.assertTrue(wsgi_utils._elect_first_wsgi_worker())

    def test_container_init_ppid_uses_uwsgi_worker_id(self):
        uwsgi_mod = types.ModuleType('uwsgi')
        uwsgi_mod.worker_id = lambda: 1
        with mock.patch('os.getppid', return_value=1), \
                mock.patch.dict('sys.modules', uwsgi=uwsgi_mod), \
                mock.patch.object(wsgi_utils, '_write_temp_file') as wt_mock:
            self.assertTrue(wsgi_utils._elect_first_wsgi_worker())
        wt_mock.assert_not_called()

    def test_container_init_ppid_non_first_uwsgi_worker(self):
        uwsgi_mod = types.ModuleType('uwsgi')
        uwsgi_mod.worker_id = lambda: 2
        with mock.patch('os.getppid', return_value=1), \
                mock.patch.dict('sys.modules', uwsgi=uwsgi_mod), \
                mock.patch.object(wsgi_utils, '_write_temp_file') as wt_mock:
            self.assertFalse(wsgi_utils._elect_first_wsgi_worker())
        wt_mock.assert_not_called()

    def test_container_init_ppid_without_uwsgi_falls_back_to_file(self):
        flag_path = _temp_path('neutron_first_worker', 1)
        self.addCleanup(_remove_file, flag_path)
        with mock.patch('os.getppid', return_value=1), \
                mock.patch.dict('sys.modules', uwsgi=None):
            self.assertTrue(wsgi_utils._elect_first_wsgi_worker())
        self.assertTrue(os.path.exists(flag_path))

    def test_different_ppid_resets_election(self):
        path1 = _temp_path('neutron_first_worker', 504)
        path2 = _temp_path('neutron_first_worker', 505)
        self.addCleanup(_remove_file, path1)
        self.addCleanup(_remove_file, path2)

        with mock.patch('os.getppid', return_value=504):
            self.assertTrue(wsgi_utils._elect_first_wsgi_worker())

        wsgi_utils._first_worker = None
        with mock.patch('os.getppid', return_value=505):
            self.assertTrue(wsgi_utils._elect_first_wsgi_worker())


class TestInitApiWorker(base.BaseTestCase):

    def setUp(self):
        super().setUp()
        self.get_start_time = mock.patch.object(
            wsgi_utils, 'get_start_time').start()
        self.is_first = mock.patch.object(
            wsgi_utils, 'is_first_api_worker').start()
        self.addCleanup(mock.patch.stopall)

    def _uwsgi(self, opt):
        uwsgi_mod = types.ModuleType('uwsgi')
        uwsgi_mod.opt = opt
        uwsgi_mod.worker_id = lambda: 1
        return uwsgi_mod

    def _assert_initialized(self):
        self.get_start_time.assert_called_once_with()
        self.is_first.assert_called_once_with()

    def test_host_pid_without_uwsgi(self):
        with mock.patch('os.getppid', return_value=1234), \
                mock.patch.dict('sys.modules', uwsgi=None):
            wsgi_utils.init_api_worker()
        self._assert_initialized()

    def test_container_init_ppid_with_uwsgi(self):
        uwsgi_mod = self._uwsgi({'start-time': b'1700000000'})
        with mock.patch('os.getppid', return_value=1), \
                mock.patch.dict('sys.modules', uwsgi=uwsgi_mod):
            wsgi_utils.init_api_worker()
        self._assert_initialized()

    def test_container_init_ppid_without_uwsgi_fails(self):
        with mock.patch('os.getppid', return_value=1), \
                mock.patch.dict('sys.modules', uwsgi=None):
            self.assertRaises(RuntimeError, wsgi_utils.init_api_worker)
        self.get_start_time.assert_not_called()
        self.is_first.assert_not_called()

    def test_container_init_ppid_uwsgi_without_start_time_fails(self):
        with mock.patch('os.getppid', return_value=1), \
                mock.patch.dict('sys.modules', uwsgi=self._uwsgi({})):
            self.assertRaises(RuntimeError, wsgi_utils.init_api_worker)
        self.get_start_time.assert_not_called()
        self.is_first.assert_not_called()

    def test_container_init_ppid_without_uwsgi_skip_check(self):
        # With [DEFAULT] api_skip_container_pid_check = true and an
        # ephemeral, container-internal temporary directory, the
        # PID-keyed temp files cannot survive a container restart and
        # the election is correct; the check can be skipped.
        with mock.patch('os.getppid', return_value=1), \
                mock.patch.dict('sys.modules', uwsgi=None), \
                mock.patch.object(wsgi_utils, '_skip_container_pid_check',
                                  return_value=True):
            wsgi_utils.init_api_worker()
        self._assert_initialized()

    def test_container_init_ppid_uwsgi_without_start_time_skip_check(self):
        with mock.patch('os.getppid', return_value=1), \
                mock.patch.dict('sys.modules', uwsgi=self._uwsgi({})), \
                mock.patch.object(wsgi_utils, '_skip_container_pid_check',
                                  return_value=True):
            wsgi_utils.init_api_worker()
        self._assert_initialized()

    def test_container_init_ppid_without_uwsgi_default_fails(self):
        # Default (option not set / false): the check still applies.
        with mock.patch('os.getppid', return_value=1), \
                mock.patch.dict('sys.modules', uwsgi=None), \
                mock.patch.object(wsgi_utils, '_skip_container_pid_check',
                                  return_value=False):
            self.assertRaises(RuntimeError, wsgi_utils.init_api_worker)
        self.get_start_time.assert_not_called()
        self.is_first.assert_not_called()


class TestSkipContainerPidCheck(base.BaseTestCase):

    # NOTE: the core options, including
    # ``[DEFAULT] api_skip_container_pid_check``, are registered by
    # ``neutron.tests.base.DietTestCase.setUp``.

    def test_default_is_false(self):
        self.assertFalse(cfg.CONF.api_skip_container_pid_check)
        self.assertFalse(wsgi_utils._skip_container_pid_check())

    def test_option_override(self):
        self.config(api_skip_container_pid_check=True)
        self.assertTrue(wsgi_utils._skip_container_pid_check())

    def test_option_not_registered_returns_false(self):
        # The option is not registered in this config (e.g. a tool or
        # a test context that did not load the core options): the
        # check must not be skipped.
        conf = cfg.ConfigOpts()
        self.assertFalse(wsgi_utils._skip_container_pid_check(conf))
