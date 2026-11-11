"""Source-inspired check_pve_health PSI and visible-vCPU counter fixtures."""
import json
import unittest

from pve_deepaudit.command import allowed
from pve_deepaudit.pressure import (
    pressure_metrics, pressure_checks, vcpu_allocation, vcpu_allocation_checks,
)


def r(eid, text, status="ok"):
    return {"id": eid, "status": status, "truncated": False, "_stdout": text}


def j(eid, body):
    return r(eid, json.dumps(body))


class PsiNativeTests(unittest.TestCase):
    def test_exact_proc_reads_allowed_only(self):
        for key in ("cpu", "memory", "io"):
            self.assertTrue(allowed(("cat", f"/proc/pressure/{key}")))
        self.assertFalse(allowed(("cat", "/proc/pressure/random")))
        self.assertFalse(allowed(("cat", "/etc/shadow")))

    def test_cpu_memory_io_pressure_percentages(self):
        records = {
            "pressure-cpu": r("001", "some avg10=23.50 avg60=10.00 avg300=1.00 total=100\n"),
            "pressure-memory": r("002", "some avg10=1.00 avg60=1.00 avg300=1.00 total=10\n"
                                       "full avg10=55.00 avg60=20.00 avg300=3.00 total=2\n"),
            "pressure-io": r("003", "some avg10=1.00 avg60=3.00 avg300=1.00 total=20\n"
                                   "full avg10=0.00 avg60=0.00 avg300=0.00 total=1\n"),
        }
        metrics = pressure_metrics(records)
        self.assertTrue(all(x["status"] == "observed" for x in metrics))
        findings = pressure_checks(metrics)
        self.assertEqual({f["target"] for f in findings},
                         {"pressure/cpu/some", "pressure/memory/full"})
        self.assertEqual({f["severity"] for f in findings},
                         {"warning", "critical"})
        self.assertEqual({tuple(f["evidence_ids"]) for f in findings},
                         {("001",), ("002",)})

    def test_bad_psi_is_unknown_not_clean(self):
        data = pressure_metrics({
            "pressure-cpu": r("001", "some avg10=NaN total=4\n"),
            "pressure-memory": r("002", "some avg10=5000 total=5\n"),
            "pressure-io": r("003", "", "error"),
        })
        self.assertEqual([x["status"] for x in data],
                         ["unknown", "unknown", "unknown"])
        self.assertEqual([x["severity"] for x in pressure_checks(data)],
                         ["unknown", "unknown", "unknown"])

    def test_partial_parse_does_not_suppress_known_critical(self):
        data = pressure_metrics({
            "pressure-cpu": r("001", "some avg10=99.01 avg60=3 total=4\n"
                                     "full avg10=garbage avg60=0 total=1\n"),
        })
        self.assertEqual(data[0]["status"], "partial")
        findings = pressure_checks(data)
        self.assertIn("critical", [f["severity"] for f in findings])
        self.assertIn("unknown", [f["severity"] for f in findings])

    def test_no_pressure_sources_is_explicit_unknown(self):
        self.assertEqual(len([x for x in pressure_checks(pressure_metrics({}))
                              if x["severity"] == "unknown"]), 3)


class VirtualCpuRatioTests(unittest.TestCase):
    def test_visible_running_qemu_only(self):
        records = {
            "node-status": j("010", {"data": {"cpuinfo": {"cpus": 4}}}),
            "resources": j("011", {"data": [
                {"type": "qemu", "status": "running", "node": "pve", "maxcpu": 8},
                {"type": "qemu", "status": "stopped", "node": "pve", "maxcpu": 16},
                {"type": "lxc", "status": "running", "node": "pve", "maxcpu": 32},
                {"type": "qemu", "status": "running", "node": "other", "maxcpu": 2},
            ]}),
        }
        metric = vcpu_allocation(records, "pve")
        self.assertEqual(metric["status"], "observed-visible-only")
        self.assertEqual(metric["assigned_vcpu"], 8)
        self.assertEqual(metric["logical_host_cpus"], 4)
        self.assertEqual(metric["ratio"], 2)
        self.assertEqual(metric["evidence_ids"], ["010", "011"])
        self.assertEqual(vcpu_allocation_checks(metric), [])
        warning = vcpu_allocation_checks(metric, warn=1.5, critical=4)
        self.assertEqual([f["severity"] for f in warning], ["warning"])

    def test_missing_node_status_is_not_zero_cores(self):
        metric = vcpu_allocation({"resources": j("011", [])}, "pve")
        self.assertEqual(metric["status"], "unknown")
        self.assertIsNone(metric["ratio"])
        self.assertEqual(vcpu_allocation_checks(metric, warn=2)[0]["severity"],
                         "unknown")

    def test_invalid_running_guest_cpu_is_unknown(self):
        records = {
            "node-status": j("010", {"cpuinfo": {"cpus": 8}}),
            "resources": j("011", [{"type": "qemu", "status": "running",
                                     "node": "pve", "maxcpu": "eight"}]),
        }
        self.assertEqual(vcpu_allocation(records, "pve")["status"], "unknown")

    def test_critical_threshold_opt_in(self):
        metric = {"node": "pve", "status": "observed-visible-only",
                  "ratio": 4.5, "assigned_vcpu": 18, "logical_host_cpus": 4,
                  "evidence_ids": ["010", "011"]}
        findings = vcpu_allocation_checks(metric, warn=2, critical=4)
        self.assertEqual(findings[0]["severity"], "critical")
        self.assertIn("not a measurement of actual CPU pressure",
                      findings[0]["detail"])


if __name__ == "__main__":
    unittest.main()
