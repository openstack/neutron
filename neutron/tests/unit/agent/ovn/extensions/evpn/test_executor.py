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

import threading
from unittest import mock

from neutron.agent.ovn.extensions.evpn import executor as evpn_executor
from neutron.common import utils
from neutron.tests import base


def _wait_until_true(predicate):
    utils.wait_until_true(predicate, timeout=5, sleep=0.01)


class TestEvpnExecutor(base.BaseTestCase):

    MAX_RETRIES = 5

    def setUp(self):
        super().setUp()
        self.executor = evpn_executor.EvpnExecutor(
            max_retries=self.MAX_RETRIES, initial_backoff=0, max_backoff=0)

    def _submit_blocking(self, key, fail=False):
        """Submit a task under *key* that holds the worker until released.

        Returns the task's action and the event that releases it.
        """
        started = threading.Event()
        release = threading.Event()
        # Do not leave the worker blocked if the test fails early.
        self.addCleanup(release.set)

        def block():
            started.set()
            release.wait(timeout=10)
            if fail:
                raise RuntimeError('interrupted')

        action = mock.Mock(side_effect=block)
        self.executor.submit(key, action)
        self.assertTrue(started.wait(timeout=5))
        return action, release

    def test_tasks_run_in_submission_order(self):
        _, release = self._submit_blocking('vrf0')
        calls = []
        self.executor.submit('vrf1', calls.append, 'vrf1')
        self.executor.submit('vrf2', calls.append, 'vrf2')

        release.set()
        _wait_until_true(lambda: len(calls) == 2)
        self.assertEqual(['vrf1', 'vrf2'], calls)

    def test_newer_task_replaces_pending_task(self):
        _, release = self._submit_blocking('vrf0')
        action = mock.Mock()
        for vni in (10, 20, 30):
            self.executor.submit('vrf1', action, vni)

        release.set()
        _wait_until_true(lambda: action.called)
        action.assert_called_once_with(30)

    def test_failed_task_retried_after_other_tasks(self):
        _, release = self._submit_blocking('vrf0')
        calls = []
        failures_left = 2

        def flaky(name):
            nonlocal failures_left
            if failures_left:
                failures_left -= 1
                raise RuntimeError('transient failure')
            calls.append(name)

        self.executor.submit('vrf1', flaky, 'vrf1')
        self.executor.submit('vrf2', calls.append, 'vrf2')

        release.set()
        _wait_until_true(lambda: len(calls) == 2)
        self.assertEqual(['vrf2', 'vrf1'], calls)

    def test_task_dropped_after_max_retries(self):
        action = mock.Mock(side_effect=RuntimeError('always fails'))

        self.executor.submit('vrf1', action)
        _wait_until_true(lambda: action.call_count == self.MAX_RETRIES)

        # Retries have no backoff, so another attempt would come right away.
        self.assertRaises(
            utils.WaitTimeout, utils.wait_until_true,
            lambda: action.call_count > self.MAX_RETRIES,
            timeout=1, sleep=0.1)

    def test_failed_inflight_task_not_retried_when_newer_queued(self):
        old, release = self._submit_blocking('vrf1', fail=True)
        new = mock.Mock()
        self.executor.submit('vrf1', new)

        release.set()
        _wait_until_true(lambda: new.called)
        old.assert_called_once_with()
        new.assert_called_once_with()

    def test_succeeded_inflight_task_followed_by_newer(self):
        old, release = self._submit_blocking('vrf1')
        new = mock.Mock()
        self.executor.submit('vrf1', new)

        # The running task is not interrupted; the newer one runs after it.
        release.set()
        _wait_until_true(lambda: new.called)
        old.assert_called_once_with()

    def test_newer_task_cancels_deferred_retry(self):
        # Keep the failed task deferred long enough to cancel it.
        self.executor = evpn_executor.EvpnExecutor(
            max_retries=5, initial_backoff=60.0, max_backoff=60.0)
        old = mock.Mock(side_effect=RuntimeError('fail'))
        new = mock.Mock()

        self.executor.submit('vrf1', old)
        _wait_until_true(lambda: 'vrf1' in self.executor._deferred)
        self.executor.submit('vrf1', new)

        _wait_until_true(lambda: new.called)
        old.assert_called_once_with()
        self.assertEqual({}, self.executor._deferred)
