"""v0.5.33 automatically generated field-level privacy/semantic differential tests.

Test cases are created from the reviewed, source-derived registry at import
time. Each field is exercised independently and visible in unittest logs.
This is schema-level coverage; AST discovery is not runtime branch coverage.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import tempfile
import unittest
from pathlib import Path

from pve_deepaudit.portable_persistence import project_report
from pve_deepaudit.semantic_registry import source_registry, source_fields
from pve_deepaudit.reports import write_reports
from tools.audit_report_semantics import inventory

KEY_A = b"S" * 32
KEY_B = b"T" * 32
PRIVATE = "synthetic-private-coral-bay-564229"
# Pin the reviewed identifier policy in the test, not the producer's mutable
# classification or regular expression. These are independent expectations.
ID_FIELDS = frozenset({"vmid", "ctid", "guest_id", "nodeid", "owner", "username", "userid",
                       "owner_vmid", "principal_id", "uid", "gid", "host_id", "node_id",
                       "backup_id", "container_id"})


def _independent_token_shape(value):
    if type(value) is not str:
        return False
    prefix, sep, digest = value.partition(":")
    if sep != ":" or not prefix.endswith("-hmac"):
        return False
    domain = prefix[:-5]
    return (1 <= len(domain) <= 49 and domain[0] in "abcdefghijklmnopqrstuvwxyz"
            and all(c in "abcdefghijklmnopqrstuvwxyz0123456789_-" for c in domain)
            and 16 <= len(digest) <= 64
            and all(c in "0123456789abcdef" for c in digest))

GRAPH_FIELDS = {
    "topology": {"device", "from", "to"},
    "network_topology": {"name", "from", "to", "bridge"},
}
STATE_FIELDS = {"status", "state", "smart_status", "health", "result"}
EVIDENCE_FIELDS = {"id", "evidence_id", "evidence_ids"}


def _input(domain: str, item: dict) -> dict:
    if domain.startswith("metrics."):
        return {"metrics": {domain.removeprefix("metrics."): item}}
    return {domain: item}


def _select(projected: dict, domain: str) -> dict:
    if domain.startswith("metrics."):
        return projected["metrics"][domain.removeprefix("metrics.")]
    return projected[domain]


class GeneratedReportFieldDifferentialTests(unittest.TestCase):
    """Dynamically receives one independent test per source-declared field."""


def _field_case(domain: str, field: str):
    def test(self):
        # An analyzer's registered structural field name is not an
        # authorization to persist its arbitrary value or use the wrong type.
        integer_value = 0
        raw = _input(domain, {field: integer_value})
        projected = project_report(raw, KEY_A)
        output = _select(projected, domain)
        self.assertIn(field, output, (domain, field))
        saved_number = output[field]
        if field in ID_FIELDS or field in GRAPH_FIELDS.get(domain, ()):
            self.assertIsInstance(saved_number, str)
            self.assertRegex(saved_number, r"^(id|graph)-hmac:[a-f0-9]{32}$")
        else:
            self.assertIs(type(saved_number), int, (domain, field))
            self.assertEqual(saved_number, integer_value, (domain, field))
        # Unstructured strings are not given privacy exemptions by having a
        # valid source-declared *key*. Including encoded values is deliberate.
        injected = _input(domain, {field: PRIVATE})
        saved = _select(project_report(injected, KEY_A), domain)
        self.assertIn(field, saved, (domain, field))
        self.assertIsInstance(saved[field], str)
        if field in STATE_FIELDS | {"severity", "type"}:
            # Invalid states are UNKNOWN rather than a legitimate observation;
            # they should never be mistaken for a passing status.
            self.assertEqual(saved[field], "unknown", (domain, field))
        else:
            self.assertTrue(_independent_token_shape(saved[field]),
                            (domain, field, saved[field]))
        self.assertNotIn(PRIVATE, json.dumps(saved, ensure_ascii=False))
        # Preserve literal UNKNOWN where it is an approved diagnostic state.
        if field in STATE_FIELDS:
            status = _select(project_report(
                _input(domain, {field: "unknown"}), KEY_A), domain)
            self.assertEqual(status[field], "unknown")
        # Nested structures are not silently flattened.
        nested = _select(project_report(
            _input(domain, {"nested-unknown": [{field: 0}]}), KEY_A), domain)
        holder = next(value for key, value in nested.items()
                      if key.startswith("field-hmac:"))
        self.assertIn(field, holder[0])
    test.__doc__ = "Source-declared field differential: " + domain + "." + field
    return test


REGISTERED_CASES = 0
for _domain, _info in sorted(source_registry().items()):
    for _field in _info["fields"]:
        _name = ("test_field_%04d_" % REGISTERED_CASES +
                 _domain.replace(".", "_").replace("-", "_") + "_" +
                 _field.replace("-", "_"))
        setattr(GeneratedReportFieldDifferentialTests, _name,
                _field_case(_domain, _field))
        REGISTERED_CASES += 1


class ReportSchemaGenerationSafetyTests(unittest.TestCase):
    def test_actual_mocked_analyzer_output_before_and_after_durable_projection(self):
        # Exercise the *real* CLI report assembly and production analyzer
        # functions with an inert runner. No host command or network call is
        # permitted, even if this unittest runs on a Proxmox machine.
        import contextlib
        import io
        import socket
        import subprocess
        from unittest.mock import patch
        from pve_deepaudit import cli
        from pve_deepaudit.command import SafeRunner
        from pve_deepaudit.verify import verify_run

        captured = []
        original_write = cli.write_reports
        def observe(folder, report, **kwargs):
            captured.append((report, kwargs["secret"]))
            return original_write(folder, report, **kwargs)

        def inert_run(self, category, name, args):
            return self.store.record(
                category, name, ["synthetic-inert-collector"], "unavailable",
                "", "", None, 0.0, 8192)

        with tempfile.TemporaryDirectory() as tmp:
            output = io.StringIO()
            with (patch.object(SafeRunner, "run", inert_run),
                  patch.object(cli, "write_reports", observe),
                  patch.object(subprocess, "Popen",
                               side_effect=AssertionError("Host subprocess prohibited")),
                  patch.object(socket, "create_connection",
                               side_effect=AssertionError("Network prohibited")),
                  contextlib.redirect_stdout(output)):
                exit_code = cli.main(["scan", "--output", tmp])
            self.assertEqual(exit_code, 0)
            self.assertEqual(len(captured), 1)
            raw, run_secret = captured[0]
            projected = project_report(raw, run_secret,
                                       trusted_manifest=raw["evidence_manifest"])
            run = next(p for p in Path(tmp).iterdir() if p.is_dir())
            durable = json.loads((run / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(durable, projected)
            self.assertEqual(set(raw["metrics"]),
                             {p.removeprefix("metrics.") for p in source_fields()
                              if p.startswith("metrics.")})
            self.assertTrue(verify_run(run)["ok"])
            for section, obj in raw["metrics"].items():
                approved = source_fields().get("metrics." + section, ())
                def walk(before, after, depth=0):
                    if depth > 22:
                        return
                    if isinstance(before, dict) and isinstance(after, dict):
                        for key, val in before.items():
                            if key in approved and key not in {"name", "source", "target"}:
                                self.assertIn(key, after, (section, key))
                                if type(val) in (bool, int, float) and key not in ID_FIELDS:
                                    self.assertEqual(after[key], val, (section, key))
                            if key in after:
                                walk(val, after[key], depth + 1)
                    elif isinstance(before, list) and isinstance(after, list):
                        for item, saved in zip(before, after):
                            walk(item, saved, depth + 1)
                walk(obj, durable["metrics"][section])

    def test_schema_matches_every_cli_metric_producer_and_ast(self):
        result = inventory()
        self.assertTrue(result["ok"], {
            "missing_domains": result["missing_domains"],
            "extra_domains": result["extra_domains"],
            "unregistered": [(r["domain"], r["unregistered_static_keys"])
                             for r in result["entries"] if r["unregistered_static_keys"]],
            "unproven": [(r["domain"], r["unproven_declared_fields"])
                         for r in result["entries"] if r["unproven_declared_fields"]],
        })
        self.assertEqual(result["cli_metric_domains"], 27)
        self.assertEqual(result["registered_domains"], 29)
        self.assertEqual(result["registered_field_cases"], REGISTERED_CASES)
        self.assertGreater(REGISTERED_CASES, 700)
        self.assertFalse(result["runtime_branches_proven"])

    def test_scope_does_not_inherit_other_analyzer_literal_fields(self):
        # A known field under the wrong analyzer is still a dynamic field.
        report = _input("metrics.docker", {
            "zfs_vdev_nonzero_error_rows": 99,
            "count": 0, "status": "unknown",
        })
        out = _select(project_report(report, KEY_A), "metrics.docker")
        self.assertNotIn("zfs_vdev_nonzero_error_rows", out)
        self.assertTrue(any(k.startswith("field-hmac:") for k in out))
        self.assertEqual(out["count"], 0)
        self.assertEqual(out["status"], "unknown")

    def test_unregistered_secret_dynamic_key_and_value_fail_closed(self):
        for domain in source_fields():
            with self.subTest(domain=domain):
                report = _input(domain, {
                    PRIVATE: PRIVATE,
                    "count": 0,
                    "status": "unknown",
                })
                saved = _select(project_report(report, KEY_A), domain)
                self.assertNotIn(PRIVATE, json.dumps(saved, ensure_ascii=False))
                self.assertTrue(any(k.startswith("field-hmac:") for k in saved))
                self.assertEqual(saved["count"], 0)
                self.assertEqual(saved["status"], "unknown")

    def test_graph_links_survive_with_hidden_identifiers(self):
        for domain, graph in {
            "topology": {"nodes": [{"device": "/dev/sdz"}],
                         "edges": [{"from": "/dev/sdz", "to": "/dev/sdz1"}]},
            "network_topology": {
                "interfaces": [{"name": "vmbrSynthetic"}],
                "edges": [{"from": "vmbrSynthetic", "to": "ethSynthetic"}],
                "guest_links": [{"bridge": "vmbrSynthetic"}],
            },
        }.items():
            with self.subTest(domain=domain):
                a = _select(project_report({domain: graph}, KEY_A), domain)
                b = _select(project_report({domain: graph}, KEY_B), domain)
                if domain == "topology":
                    label, edge = a["nodes"][0]["device"], a["edges"][0]["from"]
                    other = b["nodes"][0]["device"]
                    raw = "/dev/sdz"
                else:
                    label, edge = a["interfaces"][0]["name"], a["edges"][0]["from"]
                    other = b["interfaces"][0]["name"]
                    raw = "vmbrSynthetic"
                    self.assertEqual(a["guest_links"][0]["bridge"], label)
                self.assertEqual(label, edge)
                self.assertNotEqual(label, other)
                self.assertTrue(_independent_token_shape(label))
                # Literal graph-node domain and standard-library HMAC oracle.
                expected = "graph-hmac:" + hmac.new(KEY_A, ("graph-node:" + domain + "\0" + raw).encode(),
                                                     hashlib.sha256).hexdigest()[:32]
                self.assertEqual(label, expected)
                self.assertNotIn(raw, json.dumps(a))

    def test_counter_zero_unknown_and_sensitive_numeric_identity(self):
        report = _input("metrics.volume_references", {
            "owner_vmid": 101,
            "volumes_visible": 0,
            "verification_state": "unknown",
            "unreferenced_candidate_total": None,
        })
        saved = _select(project_report(report, KEY_A), "metrics.volume_references")
        self.assertTrue(saved["owner_vmid"].startswith("id-hmac:"))
        self.assertEqual(saved["volumes_visible"], 0)
        self.assertEqual(saved["verification_state"], "unknown")
        self.assertIsNone(saved["unreferenced_candidate_total"])

    def test_three_formats_match_source_projected_semantics(self):
        example = {
            "created_at": "2026-11-14T00:00:00+00:00",
            "summary": {"node": PRIVATE, "guests": []},
            "findings": [], "coverage": {},
            "metrics": {
                "disks": [], "storages": [],
                "storage_correlations": {
                    "zfs_reported_data_errors": 3,
                    "zfs_error_summary_complete": False,
                    PRIVATE: PRIVATE,
                },
                "backup_history_quality": {
                    "visible_vzdump_tasks": 0, "status": "unknown",
                },
            },
            "topology": {"status": "unavailable", "nodes": [], "edges": []},
            "network_topology": {"status": "unavailable",
                                 "interfaces": [], "edges": [], "guest_links": []},
            "evidence_manifest": [],
        }
        with tempfile.TemporaryDirectory() as tmp:
            write_reports(Path(tmp), example, secret=KEY_A)
            artifacts = [(Path(tmp) / file).read_text(encoding="utf-8")
                         for file in ("report.json", "report.md", "report.html")]
            for body in artifacts:
                self.assertNotIn(PRIVATE, body)
            saved = json.loads(artifacts[0])
            ref = project_report(example, KEY_A)
            self.assertEqual(saved, ref)
            self.assertEqual(saved["metrics"]["storage_correlations"]
                             ["zfs_reported_data_errors"], 3)
            self.assertFalse(saved["metrics"]["storage_correlations"]
                             ["zfs_error_summary_complete"])
            self.assertEqual(saved["metrics"]["backup_history_quality"]
                             ["visible_vzdump_tasks"], 0)
            self.assertEqual(saved["metrics"]["backup_history_quality"]
                             ["status"], "unknown")
            self.assertIn("3", artifacts[1])


if __name__ == "__main__":
    unittest.main()
