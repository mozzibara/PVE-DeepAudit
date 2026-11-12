"""Global audit regression: JSON-key leakage and evidence reference coverage."""
import json
from pathlib import Path
import tempfile
import unittest

from pve_deepaudit.evidence import EvidenceStore, redact
from pve_deepaudit.verify import verify_run
from pve_deepaudit.docker_inventory import docker_changes

class RedactionKeyTests(unittest.TestCase):
    def test_secret_bearing_json_keys_are_masked_not_only_values(self):
        raw = {
            "password=should-never-appear": 1,
            "nested": {"Authorization: Bearer dont-expose": "safe"},
            "api_key": "obvious"}
        clean = redact(json.dumps(raw))
        self.assertNotIn("should-never-appear", clean)
        self.assertNotIn("dont-expose", clean)
        self.assertNotIn("obvious", clean)
        obj = json.loads(clean)
        self.assertEqual(obj["api_key"], "[REDACTED]")
        self.assertTrue(any(key.startswith("[REDACTED-KEY") for key in obj))

    def test_pct_escaped_secret_key_in_report_is_masked(self):
        original = json.dumps({"password%3Dbad-token": 5})
        output = redact(original)
        self.assertNotIn("bad-token", output)

class EvidenceReferencesTests(unittest.TestCase):
    def test_snapshot_and_inventory_refs_are_verified(self):
        with tempfile.TemporaryDirectory() as dirname:
            store = EvidenceStore(Path(dirname))
            good = store.record("guest", "snapshot", ["pvesh", "get"], "ok",
                                "[]", "", 0, 0, 1000)
            report = {"evidence_manifest": store.manifest(),
                      "summary": {"guests": [{"type": "qemu", "vmid": "101",
                                               "config_evidence": good["id"],
                                               "snapshot_evidence": "9999",
                                               "inventory_source": "9998"}]},
                      "findings": [], "metrics": {"disks": []}}
            (store.path / "report.json").write_text(json.dumps(report))
            verdict = verify_run(store.path)
            self.assertFalse(verdict["ok"])
            self.assertTrue(any(".snapshot_evidence" in x for x in verdict["problems"]))
            self.assertTrue(any(".inventory_source" in x for x in verdict["problems"]))

    def test_other_metric_ref_integrity(self):
        with tempfile.TemporaryDirectory() as dirname:
            store = EvidenceStore(Path(dirname))
            report = {"evidence_manifest": [], "findings": [],
                      "metrics": {"disks": [],
                                  "storages": [{"evidence_id": "9999"}],
                                  "docker": {"sources": [{"evidence_id": "9998"}]},
                                  "vcpu_allocation": {"evidence_ids": ["9997"]}}}
            (store.path / "report.json").write_text(json.dumps(report))
            verdict = verify_run(store.path)
            self.assertFalse(verdict["ok"])
            self.assertTrue(any("metrics[storages]" in x for x in verdict["problems"]))
            self.assertTrue(any("metrics[docker]" in x for x in verdict["problems"]))
            self.assertTrue(any("metrics[vcpu_allocation]" in x for x in verdict["problems"]))

class DockerConfidenceTests(unittest.TestCase):
    def test_identity_missing_does_not_report_same_container_state_change(self):
        base = {"status": "observed", "sources": [{"name": "host-docker",
                                                   "status": "observed"}]}
        old = {**base, "containers": [{"source": "host-docker", "name": "web",
                                      "state": "running", "container_id_hash": None}]}
        new = {**base, "containers": [{"source": "host-docker", "name": "web",
                                      "state": "exited", "container_id_hash": None}]}
        changes = docker_changes(old, new)
        self.assertEqual(changes["state_changes"], [])
        self.assertEqual(changes["no_longer_observed"][0]["classification"],
                         "container-identity-missing-not-a-state-transition")


if __name__ == "__main__":
    unittest.main()
