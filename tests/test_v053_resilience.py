"""Proxmox official HA/replication/Ceph GET and evidence minimization."""
import json
import unittest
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

    def test_errors_uninstalled_remain_unknown(self):
        meta = resilience_metrics({"ceph-health": rec("0001", "failure", "error")})
        self.assertEqual(meta["successful"], 0)
        self.assertTrue(all(v["state"] == "unknown" for v in meta["probes"].values()))
        self.assertIn("PVE_RESILIENCE_SOURCE_UNKNOWN",
                      {f["rule_id"] for f in resilience_checks(meta)})

if __name__ == "__main__":
    unittest.main()
