"""v0.5.30 RED → GREEN: direct EvidenceStore callers must pre-project all payloads.

These tests never access Proxmox, PBS, external HTTPS, guest binaries, or SMART.
"""
from __future__ import annotations

import ast
import json
from pathlib import Path
import tempfile
import unittest

from pve_deepaudit.evidence import EvidenceStore


DIRECT_MODULES = frozenset({
    "adapters", "cli", "compliance_profiles", "config_archive",
    "external_security_adapters", "management_remote_tls",
    "osquery_adapter", "pbs_readonly", "recovery_assurance",
})
SRC = Path(__file__).resolve().parents[1] / "src" / "pve_deepaudit"


class DirectEvidenceRedTests(unittest.TestCase):
    def test_all_production_direct_record_calls_are_routed(self):
        """No future direct write may escape the source-wide common boundary."""
        direct_sites = {}
        for file in sorted(SRC.glob("*.py")):
            if file.stem in {"command", "evidence", "direct_evidence"}:
                continue
            tree = ast.parse(file.read_text(encoding="utf-8"))
            calls = [
                node.lineno for node in ast.walk(tree)
                if isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "record"
            ]
            if calls:
                direct_sites[file.stem] = calls
        self.assertEqual(direct_sites, {},
                         "Every direct EvidenceStore.record call must use record_direct()")
        for module in DIRECT_MODULES:
            self.assertTrue((SRC / (module + ".py")).is_file())

    def test_opaque_private_value_and_key_are_not_saved(self):
        from pve_deepaudit.direct_evidence import record_direct
        with tempfile.TemporaryDirectory() as tmp:
            store = EvidenceStore(Path(tmp))
            raw = json.dumps({
                "reported_rows": 2,
                "disk_label": "opaque-private-disk-829",
                "PRIVATE_SERVER_IDENTIFIER_829": {"note": "opaque-private-host-829"},
                "status": "ok",
                "secret_nested": [{"identifier": "opaque-private-user-829"}],
                "source_sha256": "a" * 64,
            })
            rec = record_direct(
                store, "pbs-readonly", "pbs-private-datastore-829",
                ["pbs-get", "datastore-private-829", "--host=opaque-private-host-829"],
                "ok", raw, "opaque-private-stderr-829", 0, 0.0, 4000)
            saved = (store.path / rec["path"]).read_text(encoding="utf-8")
            for marker in ("opaque-private-", "PRIVATE_SERVER_", "datastore-private-829"):
                self.assertNotIn(marker, saved)
            self.assertEqual(rec["_stdout"], raw)
            data = json.loads(saved)
            self.assertEqual(data["category"], "pbs-readonly")
            self.assertEqual(json.loads(data["stdout"])["reported_rows"], 2)
            self.assertIn("source_sha256", json.loads(data["stdout"]))

    def test_arbitrary_text_is_not_accepted_as_a_direct_projected_object(self):
        from pve_deepaudit.direct_evidence import record_direct
        with tempfile.TemporaryDirectory() as tmp:
            store = EvidenceStore(Path(tmp))
            rec = record_direct(
                store, "adapter", "lynis-import-failed", ["import-lynis-report", "private-X"],
                "error", "private-caller-text-974", "private-caller-err-974",
                None, 0, 250)
            saved = (store.path / rec["path"]).read_text(encoding="utf-8")
            self.assertNotIn("private-caller-", saved)
            self.assertEqual(json.loads(saved)["status"], "error")

    def test_unlisted_category_must_fail_closed_before_writing(self):
        from pve_deepaudit.direct_evidence import record_direct
        with tempfile.TemporaryDirectory() as tmp:
            store = EvidenceStore(Path(tmp))
            with self.assertRaises(ValueError):
                record_direct(store, "private-user-group", "private-name",
                              ["source", "private"], "ok",
                              '{"state":"ok"}', "", 0, 0.0, 1000)
            self.assertEqual(store.manifest(), [])

    def test_an_oversized_or_unstructured_json_structure_is_never_persisted(self):
        from pve_deepaudit.direct_evidence import record_direct
        with tempfile.TemporaryDirectory() as tmp:
            store = EvidenceStore(Path(tmp))
            # Independently pin the explicit input bound in addition to malformed
            # and unsupported structure checks below.
            with self.assertRaises(ValueError):
                record_direct(store, "external-security", "scanner-import-rejected",
                              ["import-security-report", "private-target"],
                              "ok", "x" * 150001, "", 0, 0.0, 2000)
            self.assertEqual(store.manifest(), [])
            cases = (
                '{"nested":' + '["sensitive-unknown"]' * 40 + "}",
                '{"weird":"opaque-private-long-847", "weird2":[1,2,3]',
                'private-raw-stdout-438',
            )
            for raw in cases:
                rec = record_direct(store, "external-security", "scanner-import-rejected",
                                    ["import-security-report", "private-target"],
                                    "ok", raw, "", 0, 0.0, 2000)
                saved = (store.path / rec["path"]).read_text(encoding="utf-8")
                self.assertNotIn("private-", saved)
                self.assertNotIn("sensitive-unknown", saved)

    def test_all_source_category_operation_pairs_are_closed(self):
        from pve_deepaudit.direct_evidence import (
            CATEGORY_OPERATIONS, OPERATIONS, FIXED_NAMES, record_direct,
        )
        self.assertEqual(set().union(*CATEGORY_OPERATIONS.values()),
                         OPERATIONS)
        self.assertEqual(len(CATEGORY_OPERATIONS), 9)
        self.assertEqual(CATEGORY_OPERATIONS["admin-observation"],
                         frozenset({"admin-projected-observation"}))
        self.assertIn("admin-target-receipt", FIXED_NAMES)
        self.assertEqual(CATEGORY_OPERATIONS["autonomous-decision"],
                         frozenset({"audit-decision"}))
        self.assertIn("autonomous-decision-trace", FIXED_NAMES)
        with tempfile.TemporaryDirectory() as tmp:
            store = EvidenceStore(Path(tmp))
            for category, operations in CATEGORY_OPERATIONS.items():
                for operation in operations:
                    with self.subTest(category=category, operation=operation):
                        row = record_direct(
                            store, category, "fixture-test",
                            [operation, "PRIVATE-ARGUMENT"], "error", "",
                            "PRIVATE-PROCESS-ERROR", None, 0.0, 200)
                        body = (store.path / row["path"]).read_text()
                        self.assertNotIn("PRIVATE", body)
            before = len(store.manifest())
            with self.assertRaises(ValueError):
                record_direct(store, "operator-policy", "unbound",
                              ["pbs-get"], "ok", "{}", "", 0, 0.0, 200)
            with self.assertRaises(ValueError):
                record_direct(store, "admin-observation", "admin-target-receipt",
                              ["pbs-get"], "ok", "{}", "", 0, 0.0, 200)
            with self.assertRaises(ValueError):
                record_direct(store, "pbs-readonly", "admin-target-receipt",
                              ["admin-projected-observation"], "ok", "{}", "", 0, 0.0, 200)
            self.assertEqual(len(store.manifest()), before)

    def test_legacy_adapter_integrity_metadata_is_bounded_and_preserved(self):
        from pve_deepaudit.direct_evidence import record_direct
        with tempfile.TemporaryDirectory() as tmp:
            store = EvidenceStore(Path(tmp))
            good = (
                "source_sha256=" + "c" * 64 + "; size=125; "
                "version=3.0.7; hardening_index=71; "
                "complete=True; malformed_rows=2"
            )
            row = record_direct(store, "adapter", "lynis-private-label",
                                ["import-lynis-report", "private-label"],
                                "ok", good, "", 0, 0.0, 1024)
            saved = json.loads((store.path / row["path"]).read_text())
            projected = json.loads(saved["stdout"])
            self.assertEqual(projected["hardening_index"], 71)
            self.assertEqual(projected["source_sha256"], "c" * 64)
            self.assertEqual(projected["complete"], True)
            self.assertEqual(projected["version"], "3.0.7")
            self.assertNotIn("private-label", json.dumps(saved))

    def test_projected_output_exceeding_cap_is_sealed_not_cut_mid_json(self):
        from pve_deepaudit.direct_evidence import record_direct
        with tempfile.TemporaryDirectory() as tmp:
            store = EvidenceStore(Path(tmp))
            row = record_direct(store, "pbs-readonly", "pbs-big",
                                ["pbs-get", "private-datastore"],
                                "ok", json.dumps({"rows": list(range(300))}),
                                "", 0, 0.0, 200)
            saved = json.loads((store.path / row["path"]).read_text())
            projected = json.loads(saved["stdout"])
            self.assertEqual(projected["interpreted"], False)
            self.assertEqual(projected["projected_payload_exceeded_cap"], True)
            self.assertFalse(saved["truncated"])

    def test_distinct_store_runs_use_distinct_private_hmac_names(self):
        from pve_deepaudit.direct_evidence import record_direct
        names = []
        for _ in range(2):
            with tempfile.TemporaryDirectory() as tmp:
                store = EvidenceStore(Path(tmp))
                rec = record_direct(store, "adapter", "private-target-same",
                                    ["import-json", "private-target-same"],
                                    "ok", '{"rows":1}', "", 0, 0.0, 500)
                names.append(store.manifest()[0]["name"])
                self.assertEqual(rec["_stdout"], '{"rows":1}')
        self.assertNotEqual(names[0], names[1])

    def test_no_duplicate_key_or_malformed_object_persists_as_credible_json(self):
        from pve_deepaudit.direct_evidence import record_direct
        for payload in ('{"rows":2,"rows":3}',
                        '{"PRIVATE-HOSTNAME": "PRIVATE-HOST-002"'):
            with self.subTest(payload=payload), tempfile.TemporaryDirectory() as tmp:
                store = EvidenceStore(Path(tmp))
                rec = record_direct(store, "external-security",
                                    "scanner-import-rejected",
                                    ["import-security-report"], "ok",
                                    payload, "", 0, 0.0, 1000)
                body = json.loads((store.path / rec["path"]).read_text())
                self.assertNotIn("PRIVATE-HOST", json.dumps(body))
                self.assertFalse(json.loads(body["stdout"])["interpreted"])

    def test_existing_external_adapter_cannot_store_input_label_in_evidence(self):
        from pve_deepaudit.adapters import import_findings
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "external.json"
            report.write_text(json.dumps({"findings": [
                {"severity": "low", "title": "observation", "detail": "safe"}]}))
            store = EvidenceStore(Path(tmp) / "audit")
            findings, metadata = import_findings(
                "privatehost829=" + str(report), store)
            self.assertEqual(len(findings), 1)
            self.assertIn("evidence_id", metadata)
            stored = (store.path / store.manifest()[0]["path"]).read_text()
            self.assertNotIn("privatehost829", stored)


if __name__ == "__main__":
    unittest.main()
