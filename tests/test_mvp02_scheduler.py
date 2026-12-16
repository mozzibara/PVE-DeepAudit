"""C06 synthetic primitives only: no live or cgroup acceptance claim."""
import unittest

from pve_deepaudit.mvp02_scheduler import NS, FairPlan, SessionDeadline, Unit


def new_plan(units):
    return FairPlan(units, deadline=SessionDeadline(clock_ns=lambda: 0))


class SchedulerTests(unittest.TestCase):
    def test_t17_absolute_cutoff_and_finalization(self):
        clock = [100 * NS]
        d = SessionDeadline(clock_ns=lambda: clock[0])
        self.assertEqual(d.remaining_ns(), 86400 * NS)
        clock[0] += 82799 * NS
        self.assertEqual(d.command_timeout_ns(30), NS)
        clock[0] += NS
        self.assertEqual(d.command_timeout_ns(300), 0)
        self.assertEqual(d.remaining_ns(), 3600 * NS)
        clock[0] += 3600 * NS
        self.assertEqual(d.remaining_ns(), 0)
        clock[0] -= 1
        with self.assertRaises(RuntimeError):
            d.remaining_ns()

    def test_t17_unregistered_timeout(self):
        d = SessionDeadline(clock_ns=lambda: 0)
        for seconds in (0, 31, 86400, True):
            with self.assertRaises(ValueError):
                d.command_timeout_ns(seconds)

    def test_t18_more_than_900_units_and_8_targets(self):
        units = [Unit(f"core-{i}-{j}", f"target-{i}", "synthetic-generation", 1) for i in range(12) for j in range(80)]
        units += [Unit(f"detail-{i}", f"target-{i}", "synthetic-generation", 2, (f"core-{i}-0",)) for i in range(12)]
        plan = new_plan(units)
        seen = []
        while (unit := plan.next_unit()) is not None:
            seen.append(unit)
            plan.settle(unit.key, "OBSERVED")
        self.assertEqual(len(seen), 972)
        self.assertEqual(len({unit.key for unit in seen}), 972)
        self.assertEqual(len({unit.target for unit in seen[:12]}), 12)
        self.assertTrue(all(unit.stage == 1 for unit in seen[:960]))
        self.assertEqual(set(plan.dispositions().values()), {("OBSERVED", None)})

    def test_t18_no_retry_and_uncertain_target(self):
        plan = new_plan([Unit("a", "x", "g", 1), Unit("b", "y", "g", 1), Unit("c", "x", "g", 1), Unit("d", "y", "g", 2, ("b",)), Unit("e", "y", "g", 2)])
        self.assertEqual(plan.next_unit().key, "a")
        with self.assertRaises(RuntimeError):
            plan.next_unit()
        plan.abandon_active()
        self.assertEqual(plan.next_unit().key, "b")
        plan.settle("b", "COMMAND_FAILED")
        self.assertEqual(plan.next_unit().key, "e")
        plan.settle("e", "OBSERVED")
        self.assertIsNone(plan.next_unit())
        self.assertEqual(plan.dispositions()["a"], ("UNCERTAIN_EXECUTION", None))
        self.assertEqual(plan.dispositions()["c"], ("NOT_ATTEMPTED", "TARGET_BLOCKED"))
        self.assertEqual(plan.dispositions()["d"], ("NOT_ATTEMPTED", "PREREQUISITE_NOT_OBSERVED"))
        with self.assertRaises(ValueError):
            plan.settle("a", "OBSERVED")

    def test_t18_invalid_plans(self):
        for units in ([Unit("a", "x", "g", 1), Unit("a", "x", "g", 1)], [Unit("a", "x", "g", 1, ("b",)), Unit("b", "x", "g", 1, ("a",))], [Unit("a", "x", "g", 1, ("b",)), Unit("b", "x", "g", 2)], [Unit("a", "x", "g", 1), Unit("b", "x", "other", 1)]):
            with self.assertRaises(ValueError):
                new_plan(units)

    def test_t17_cutoff_disposes_pending_units(self):
        clock = [0]
        plan = FairPlan([Unit("a", "x", "g", 1), Unit("b", "y", "g", 1)], deadline=SessionDeadline(clock_ns=lambda: clock[0]))
        self.assertEqual(plan.next_unit().key, "a")
        plan.settle("a", "OBSERVED")
        clock[0] = 82800 * NS
        self.assertIsNone(plan.next_unit())
        self.assertEqual(plan.dispositions()["a"], ("OBSERVED", None))
        self.assertEqual(plan.dispositions()["b"], ("NOT_ATTEMPTED", "SESSION_COLLECTION_CUTOFF"))
        self.assertIsNone(plan.next_unit())
