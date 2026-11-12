"""Regression fixtures: partial task visibility and encoded evidence secrets."""
import base64
import json
from pathlib import Path
import tempfile
import unittest

from pve_deepaudit.backup import backup_checks
from pve_deepaudit.evidence import EvidenceStore, redact


def rec(eid, value):
    return {"id": eid, "status": "ok", "truncated": False,
            "_stdout": json.dumps(value)}


class BackupTaskScopeTests(unittest.TestCase):
    def _records(self, perms, count=1):
        return {"backup-tasks": rec("01", [{"type": "vzdump", "exitstatus": "OK"}] * count),
                "backup-jobs": rec("02", []),
                "pve-effective-permissions": rec("03", perms)}

    def _codes(self, records, node="pve"):
        return {f["rule_id"] for f in backup_checks(records, [], node_name=node)}

    def test_only_caller_tasks_can_be_visible_without_sys_audit(self):
        codes = self._codes(self._records({"/vms": {"VM.Audit": 1}}))
        self.assertIn("BACKUP_HISTORY_VISIBILITY_UNKNOWN", codes)

    def test_node_sys_audit_distinct_from_backup_storage_permissions(self):
        codes = self._codes(self._records({"/nodes/pve": {"Sys.Audit": 1}}))
        self.assertNotIn("BACKUP_HISTORY_VISIBILITY_UNKNOWN", codes)

    def test_node_override_and_missing_identity_fail_closed(self):
        perms = {"/": {"Sys.Audit": 1}, "/nodes/pve": {"Sys.Audit": 0}}
        self.assertIn("BACKUP_HISTORY_VISIBILITY_UNKNOWN",
                      self._codes(self._records(perms)))
        self.assertIn("BACKUP_HISTORY_VISIBILITY_UNKNOWN",
                      self._codes(self._records({"/": {"Sys.Audit": 1}}), node=""))

    def test_bounded_history_is_not_complete_history(self):
        codes = self._codes(self._records({"/": {"Sys.Audit": 1}}, count=200))
        self.assertIn("BACKUP_HISTORY_WINDOW_LIMIT", codes)


class EvidenceAdversarialTests(unittest.TestCase):
    def test_nested_json_string_recursively_redacted(self):
        doc = {"name": "ok", "inner": json.dumps(
            {"token": "hidden-credential-abc", "stats": {"cpu": 8}})}
        result = json.loads(redact(json.dumps(doc)))
        nested = json.loads(result["inner"])
        self.assertEqual(nested["token"], "[REDACTED]")
        self.assertEqual(nested["stats"]["cpu"], 8)
        self.assertNotIn("hidden-credential", json.dumps(result))

    def test_encoded_json_url_and_basic_auth_leak_blocked(self):
        secret = base64.b64encode(b'{"api_key":"encoded-secret-123"}').decode()
        doc = {"opaque": secret, "url": "https://user:password123@example.net/file",
               "error": "Authorization: Bearer what-a-token",
               "escaped": "password%3Durlencoded123"}
        output = redact(json.dumps(doc))
        for value in (secret, "encoded-secret-123", "password123",
                      "what-a-token", "urlencoded123"):
            self.assertNotIn(value, output)
        self.assertEqual(json.loads(output)["opaque"],
                         "[REDACTED: encoded credential]")

    def test_private_key_and_serialized_log_not_persisted(self):
        raw = "-----BEGIN PRIVATE KEY-----\nABCD-secret-material\n-----END PRIVATE KEY-----"
        self.assertNotIn("secret-material", redact(raw))
        raw = r'event={\\"token\\":\\"embedded-value\\"}'
        self.assertNotIn("embedded-value", redact(raw))

    def test_manifest_and_evidence_args_are_redacted(self):
        with tempfile.TemporaryDirectory() as temp:
            store = EvidenceStore(Path(temp))
            record = store.record("audit", "raw", ["cmd", "password=argv-123"],
                                 "error", '{"detail":"ok"}',
                                 "token=stderr-123", 1, 0.1, 1024)
            body = (store.path / record["path"]).read_text()
            self.assertNotIn("argv-123", body)
            self.assertNotIn("stderr-123", body)
            self.assertNotIn("argv-123", json.dumps(store.manifest()))

    def test_normal_inventory_stays_machine_readable(self):
        value = {"smart_status": {"passed": True},
                 "temperature": {"current": 36}, "name": "sda"}
        self.assertEqual(json.loads(redact(json.dumps(value))), value)


if __name__ == "__main__":
    unittest.main()
