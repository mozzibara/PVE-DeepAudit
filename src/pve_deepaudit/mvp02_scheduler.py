"""MVP02 C06: pure admission/deadline and finite fair plan primitives.

No command launcher, process watchdog, cgroup, persistence or resume authority.
The live supervisor must supply verified boot/session ownership and accounting.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass
import time

NS = 1_000_000_000
SESSION_SECONDS = 86_400
COLLECTION_SECONDS = 82_800
FINALIZATION_SECONDS = 3_600
BATCH_SECONDS = 600
BATCH_CPU_SOFT_USEC = 60_000_000
BATCH_CPU_HARD_USEC = 90_000_000
TERMINAL = frozenset({"OBSERVED", "PARTIAL", "NOT_APPLICABLE", "UNSUPPORTED", "ACCESS_UNAVAILABLE", "COMMAND_FAILED", "RESOURCE_LIMIT", "UNCERTAIN_EXECUTION", "NOT_ATTEMPTED"})


def _boottime_ns():
    # Do not silently fall back to a clock which excludes system suspend.
    if not hasattr(time, "CLOCK_BOOTTIME"):
        raise RuntimeError("Suspend-accounting clock unavailable")
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME)


class SessionDeadline:
    """One absolute in-boot deadline; no restart/resume constructor."""

    def __init__(self, *, clock_ns=None):
        self._clock = _boottime_ns if clock_ns is None else clock_ns
        self._last = self._read()
        self._start = self._last

    def _read(self):
        now = self._clock()
        if type(now) is not int or now < 0:
            raise RuntimeError("Invalid monotonic clock")
        return now

    def elapsed_ns(self):
        now = self._read()
        if now < self._last:
            raise RuntimeError("Monotonic clock regressed")
        self._last = now
        return now - self._start

    def absolute_ns(self, *, collection=False):
        """Fixed boot-clock endpoint, never derived from a later sample."""
        seconds = COLLECTION_SECONDS if collection else SESSION_SECONDS
        return self._start + seconds * NS

    def remaining_ns(self, *, collection=False):
        seconds = COLLECTION_SECONDS if collection else SESSION_SECONDS
        return max(0, seconds * NS - self.elapsed_ns())

    def command_timeout_ns(self, requested_seconds):
        if type(requested_seconds) is not int or requested_seconds not in (30, 120, 300):
            raise ValueError("Unregistered command timeout")
        return min(requested_seconds * NS, self.remaining_ns(collection=True))


@dataclass(frozen=True)
class Unit:
    key: str
    target: str
    generation: str
    stage: int
    requires: tuple[str, ...] = ()


class FairPlan:
    """Finite single-flight plan; round-first and target round-robin.

    Input is an already validated, finite in-memory list from R0. Keys must
    bind source, target generation, page/cursor and policy before admission.
    Only OBSERVED prerequisites qualify further dependent work. Independent
    targets may proceed after a failed unit; uncertainty blocks its target.
    """

    def __init__(self, units: list[Unit], *, deadline: SessionDeadline):
        if type(deadline) is not SessionDeadline:
            raise ValueError("Session deadline required")
        self._deadline = deadline
        if type(units) is not list:
            raise ValueError("Finite list required")
        self._units = {}
        self._states = {}
        self._reasons = {}
        self._blocked = set()
        self._active = None
        self._queues = {}
        self._turns = {}
        generations = {}
        for unit in units:
            if (type(unit) is not Unit or any(type(v) is not str or not v or len(v) > 512 for v in (unit.key, unit.target, unit.generation))
                    or type(unit.stage) is not int or unit.stage not in (1, 2, 3, 4)
                    or type(unit.requires) is not tuple or any(type(v) is not str for v in unit.requires)
                    or len(set(unit.requires)) != len(unit.requires) or unit.key in self._units):
                raise ValueError("Invalid or duplicate work unit")
            if generations.setdefault(unit.target, unit.generation) != unit.generation:
                raise ValueError("Mixed target generations")
            self._units[unit.key] = unit
            self._states[unit.key] = "PLANNED"
            self._queues.setdefault(unit.stage, {}).setdefault(unit.target, deque()).append(unit.key)
        dependents = {key: [] for key in self._units}
        indegree = {}
        for key, unit in self._units.items():
            indegree[key] = len(unit.requires)
            for dep in unit.requires:
                if dep not in self._units or self._units[dep].stage > unit.stage:
                    raise ValueError("Invalid prerequisite")
                dependents[dep].append(key)
        ready = deque(k for k, degree in indegree.items() if degree == 0)
        seen = 0
        while ready:
            key = ready.popleft()
            seen += 1
            for dependent in dependents[key]:
                indegree[dependent] -= 1
                if indegree[dependent] == 0:
                    ready.append(dependent)
        if seen != len(self._units):
            raise ValueError("Cyclic work plan")
        for stage, targets in self._queues.items():
            self._turns[stage] = deque(targets)

    def next_unit(self):
        if self._active is not None:
            raise RuntimeError("Single-flight work still active")
        if self._deadline.remaining_ns(collection=True) == 0:
            for key, state in self._states.items():
                if state == "PLANNED":
                    self._states[key] = "NOT_ATTEMPTED"
                    self._reasons[key] = "SESSION_COLLECTION_CUTOFF"
            self._turns.clear()
            return None
        for stage in sorted(self._turns):
            turns = self._turns[stage]
            while turns:
                changed = False
                for _ in range(len(turns)):
                    target = turns.popleft()
                    queue = self._queues[stage][target]
                    for _ in range(len(queue)):
                        key = queue.popleft()
                        unit = self._units[key]
                        deps = [self._states[d] for d in unit.requires]
                        if target in self._blocked or any(s in TERMINAL and s != "OBSERVED" for s in deps):
                            self._states[key] = "NOT_ATTEMPTED"
                            self._reasons[key] = "TARGET_BLOCKED" if target in self._blocked else "PREREQUISITE_NOT_OBSERVED"
                            changed = True
                            continue
                        if all(s == "OBSERVED" for s in deps):
                            self._active = key
                            self._states[key] = "STARTED"
                            if queue:
                                turns.append(target)
                            return unit
                        queue.append(key)
                    if queue:
                        turns.append(target)
                if turns and not changed:
                    raise RuntimeError("Work plan cannot progress")
        return None

    def settle(self, key, state):
        if self._active is None or key != self._active or type(state) is not str or state not in TERMINAL or state == "NOT_ATTEMPTED":
            raise ValueError("Invalid terminal transition")
        self._states[key] = state
        self._active = None
        if state == "UNCERTAIN_EXECUTION":
            self._blocked.add(self._units[key].target)

    def abandon_active(self):
        if self._active is not None:
            self.settle(self._active, "UNCERTAIN_EXECUTION")

    def dispositions(self):
        return {key: (state, self._reasons.get(key)) for key, state in self._states.items()}
