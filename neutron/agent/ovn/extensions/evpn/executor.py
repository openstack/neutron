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

import collections
import dataclasses
import threading
import time
import typing

from oslo_log import log

LOG = log.getLogger(__name__)


@dataclasses.dataclass
class _Task:
    """A queued action and its retry state."""
    action: typing.Callable
    args: tuple
    retries_left: int
    backoff: float
    retry_after: float = 0.0


class EvpnExecutor:
    """Single-threaded EVPN provisioning executor with dedup queue.

    ``submit(key, action, *args)`` is fire-and-forget: it places a task
    on the ``_ready`` queue and returns immediately.  A single daemon
    worker thread runs the queued tasks in FIFO order, so all host
    configuration (SVD, FRR) is serialized.

    Tasks are keyed by an opaque, hashable key chosen by the caller.
    Submitting a new task for the same key overwrites any pending task
    in both ``_ready`` and ``_deferred`` (automatic dedup), so callers
    must make sure the latest task for a key brings it to the desired
    state on its own.  The executor is shared, so a key must identify
    one resource across all callers; otherwise one caller's task can
    silently replace another's.  Callers must also pass the arguments
    by value: they are used later, on the worker thread.

    On failure, a task is moved to ``_deferred`` with an exponential
    backoff.  The worker continues processing other ready tasks while
    deferred ones wait.
    """

    def __init__(self, max_retries=4, initial_backoff=1.0, max_backoff=60.0):
        self._max_retries = max_retries
        self._initial_backoff = initial_backoff
        self._max_backoff = max_backoff
        self._ready = collections.OrderedDict()   # key -> _Task
        self._deferred = {}                        # key -> _Task
        self._cond = threading.Condition()
        self._worker = threading.Thread(target=self._run, daemon=True)
        self._worker.start()

    def submit(self, key, action, *args):
        """Queue action(*args) under *key*, replacing any pending task."""
        task = _Task(
            action=action,
            args=args,
            retries_left=self._max_retries,
            backoff=self._initial_backoff)
        with self._cond:
            self._ready[key] = task
            self._ready.move_to_end(key)
            self._deferred.pop(key, None)
            self._cond.notify()

    def _promote_deferred(self):
        """Move deferred items whose retry_after has passed into _ready.

        Must be called with self._cond held.
        """
        now = time.monotonic()
        due = [key for key, task in self._deferred.items()
               if task.retry_after <= now]
        for key in due:
            task = self._deferred.pop(key)
            self._ready[key] = task
            self._ready.move_to_end(key)

    def _earliest_retry(self):
        """Return seconds until the soonest deferred item is due.

        Must be called with self._cond held.  Returns None if
        _deferred is empty.
        """
        if not self._deferred:
            return None
        now = time.monotonic()
        earliest = min(task.retry_after for task in self._deferred.values())
        return max(0, earliest - now)

    def _run(self):
        while True:
            with self._cond:
                self._promote_deferred()
                while not self._ready:
                    if self._deferred:
                        timeout = self._earliest_retry()
                        self._cond.wait(timeout=timeout)
                        self._promote_deferred()
                    else:
                        self._cond.wait()
                key, task = self._ready.popitem(last=False)

            # A newer task for the same key may have been submitted
            # between the two lock acquisitions; skip the stale task.
            with self._cond:
                if key in self._ready:
                    continue
            try:
                task.action(*task.args)
            except Exception:
                task.retries_left -= 1
                if task.retries_left <= 0:
                    LOG.exception("Exhausted %d retries for %s",
                                  self._max_retries, key)
                    continue
                LOG.warning("Attempt for %s failed (%d retries left)",
                            key, task.retries_left, exc_info=True)
                with self._cond:
                    if key not in self._ready:
                        task.retry_after = time.monotonic() + task.backoff
                        task.backoff = min(
                            task.backoff * 2, self._max_backoff)
                        self._deferred[key] = task
