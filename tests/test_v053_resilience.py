"""Proxmox official HA/replication/Ceph GET and evidence minimization."""
import json
import unittest
from pathlib import Path
import tempfile
from unittest.mock import patch
from pve_deepaudit.command import SafeRunner
from pve_deepaudit.evidence import EvidenceStore
from pve_deepaudit.command import allowed
from pve_deepaudit.pve_resilience import (
    project_resilience_source, resilience_metrics, resilience_checks)


def rec(id, data, status="ok"):
    return {"id": id, "status": status, "truncated": False, "_stdout": data}


class ResilienceTests(unittest.TestCase):
    def test_only_gets_allowlisted(self):
        for path in ("/cluster/ha/status/current", "/cluster/ha/resources",
                     "/cluster/ceph/status", "/nodes/pve/replication"):
            self.assertTrue(allowed(("pvesh", "get", path, "--output-format", "json")))
            self.assertFalse(allowed(("pvesh", "create", path, "--output-format", "json")))

    def test_status_projection_and_privacy(self):
        payload = {
            "ha-current": [{"id": "hidden-id", "type": "quorum", "quorate": 0},
                           {"type": "service", "state": "error", "node": "hidden-node"}],
            "ha-resources": [{"sid": "hidden-vm", "errors": {"group": "hidden-group"}}],
            "replication-status": [{"id": "hidden-job", "error": "password=hidden-secret"}],
            "ceph-health": {"health": {"status": "HEALTH_WARN", "detail": "hidden"},
                            "fsid": "hidden-fsid", "osdmap": {"osdmap": {"num_osds": 3}}},
        }
        records = {}
        for i, (key, body) in enumerate(payload.items()):
            projected = project_resilience_source(key, json.dumps({"data": body}))
            self.assertIsInstance(projected, str)
            self.assertNotIn("hidden", projected)
            records[key] = rec(f"{i+1:04}", projected)
        meta = resilience_metrics(records)
        self.assertEqual(meta["successful"], 4)
        self.assertEqual(meta["probes"]["ceph-health"]["osd_total"], 3)
        rules = {f["rule_id"] for f in resilience_checks(meta)}
        self.assertTrue({"PVE_HA_QUORUM_ABSENT", "PVE_HA_SERVICE_ERROR",
                         "PVE_HA_CONFIG_ERROR", "PVE_REPLICATION_ERROR",
                         "PVE_CEPH_HEALTH_WARN"} <= rules)

    def test_malformed_replication_errors_never_prove_clean_state(self):
        projected = project_resilience_source("replication-status", json.dumps([
            {"error": {"detail": "PASSWORD=hidden-secret"}},
            {"error": ["hidden-failure"]},
            {"error": "ERROR", "id": "hidden-id"}]))
        self.assertIsInstance(projected, str)
        self.assertNotIn("hidden", projected)
        self.assertEqual(json.loads(projected)["unknown_error_fields"], 2)
        self.assertEqual(json.loads(projected)["explicit_errors"], 1)

    @patch("pve_deepaudit.command.shutil.which", return_value="/usr/bin/pvesh")
    @patch("pve_deepaudit.command.bounded_capture")
    def test_runner_never_persists_raw_sensitive_ha_and_error(self, capture, which):
        payload = [{"type": "service", "node": "private-node",
                    "id": "vm:101", "state": "error",
                    "status": "secret=SHOULD-NOT-PERSIST"}]
        capture.return_value = (json.dumps({"data": payload}), "", 0, False, False)
        with tempfile.TemporaryDirectory() as temp:
            store = EvidenceStore(Path(temp))
            runner = SafeRunner(store)
            result = runner.run("host", "ha-current", (
                "pvesh", "get", "/cluster/ha/status/current",
                "--output-format", "json"))
            self.assertEqual(result["status"], "ok")
            text = " ".join((store.path / entry["path"]).read_text()
                            for entry in store.manifest())
            self.assertNotIn("private-node", text)
            self.assertNotIn("SHOULD-NOT-PERSIST", text)
            self.assertNotIn("vm:101", text)
            capture.return_value = ("SECRET_RAW_API", "token=PRIVATE", 1, False, False)
            runner.run("host", "replication-status", (
                "pvesh", "get", "/nodes/pve/replication", "--output-format", "json"))
            text = " ".join((store.path / entry["path"]).read_text()
                            for entry in store.manifest())
            self.assertNotIn("SECRET_RAW_API", text)
            self.assertNotIn("token=PRIVATE", text)

    def test_errors_uninstalled_remain_unknown(self):
        meta = resilience_metrics({"ceph-health": rec("0001", "failure", "error")})
        self.assertEqual(meta["successful"], 0)
        self.assertTrue(all(v["state"] == "unknown" for v in meta["probes"].values()))
        self.assertIn("PVE_RESILIENCE_SOURCE_UNKNOWN",
                      {f["rule_id"] for f in resilience_checks(meta)})


    def test_ceph_osd_down_out_require_consistent_counters(self):
        data = project_resilience_source("ceph-health", json.dumps({
            "health": {"status": "HEALTH_OK", "detail": "hidden-private-detail"},
            "fsid": "hidden-fsid",
            "osdmap": {"osdmap": {"num_osds": 4, "num_up_osds": 2,
                                   "num_in_osds": 3}}}))
        self.assertNotIn("hidden", data)
        metrics = resilience_metrics({"ceph-health": rec("1", data)})
        ceph = metrics["probes"]["ceph-health"]
        self.assertTrue(ceph["osd_counts_coherent"])
        self.assertEqual((ceph["osd_down"], ceph["osd_out"]), (2, 1))
        codes = {item["rule_id"] for item in resilience_checks(metrics)}
        self.assertIn("PVE_CEPH_OSDS_DOWN", codes)
        self.assertIn("PVE_CEPH_OSDS_OUT", codes)

    def test_ceph_inconsistent_counts_fail_closed(self):
        data = project_resilience_source("ceph-health", json.dumps({
            "health": {"status": "HEALTH_OK"},
            "osdmap": {"num_osds": 2, "num_up_osds": 5, "num_in_osds": 1}}))
        metrics = resilience_metrics({"ceph-health": rec("2", data)})
        ceph = metrics["probes"]["ceph-health"]
        self.assertIs(ceph["osd_counts_coherent"], False)
        self.assertIsNone(ceph["osd_down"])
        codes = {item["rule_id"] for item in resilience_checks(metrics)}
        self.assertIn("PVE_CEPH_OSD_COUNTER_CONTRADICTION", codes)
        self.assertNotIn("PVE_CEPH_OSDS_DOWN", codes)
        self.assertNotIn("PVE_CEPH_OSDS_OUT", codes)

    def test_ceph_missing_osd_counter_never_claims_no_down_osds(self):
        data = project_resilience_source("ceph-health", json.dumps({
            "health": {"status": "HEALTH_OK"}, "osdmap": {"num_osds": 2}}))
        metrics = resilience_metrics({"ceph-health": rec("3", data)})
        ceph = metrics["probes"]["ceph-health"]
        self.assertIsNone(ceph["osd_counts_coherent"])
        self.assertIsNone(ceph["osd_down"])
        self.assertNotIn("PVE_CEPH_OSDS_DOWN",
                         {item["rule_id"] for item in resilience_checks(metrics)})


if __name__ == "__main__":
    unittest.main()
