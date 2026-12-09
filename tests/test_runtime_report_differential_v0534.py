"""v0.5.34 runtime differential tests: real CLI producers, inert evidence sources.

These scenarios invoke the actual CLI analyzer/aggregate/report path. They
do not run PVE/PBS/HDD commands, contact networks, or count AST candidates as
executed branches. All synthetic source stdout lives in-process only.
"""
from __future__ import annotations

from collections import Counter
import contextlib
import copy
import io
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from pve_deepaudit import cli, privacy_projection
from pve_deepaudit.command import SafeRunner
from pve_deepaudit.portable_persistence import (
    ID_FIELDS, project_report,
)
from pve_deepaudit.report_contract_v0534 import (
    ENVELOPES, envelope_inventory, envelope_type_violations,
)
from pve_deepaudit.verify import verify_run

SCENARIOS = (
    "normal", "no_response", "missing_field", "empty_list", "empty_object",
    "zero", "false", "explicit_unknown", "invalid_status", "wrong_type",
    "partial", "collection_failed", "permission_denied", "invalid_json",
    "conflicting_evidence", "oversized_or_sensitive",
)
SECRET = "synthetic-private-host-marker-927361"

# Data derived from executed production code only, not from AST candidate
# names or unittest-generation counts.
RUNTIME_PROOFS = {}
REGISTERED_PRODUCER_FUNCTIONS = {
    (module, function)
    for spec in ENVELOPES.values()
    for module in spec["modules"]
    for function in spec["functions"]
}


def _observed_contract_fields(raw):
    found = set()
    for domain, spec in ENVELOPES.items():
        data = raw[domain]
        if domain == "summary":
            entries = [data]
        elif domain == "coverage":
            entries = list(data.values())
        else:
            entries = data
        for entry in entries:
            if isinstance(entry, dict):
                found.update(domain + "." + key for key in entry
                             if key in spec["fields"])
    return found



def _fake_source(scenario: str):
    """A fixed, non-network collector double using evidence IDs from EvidenceStore."""
    def run(self, category, name, args):
        status, raw = "unavailable", ""
        if scenario == "normal":
            if name == "hostname":
                status, raw = "ok", "synthetic-lab-node"
            elif name in {"resources", "node-storage"}:
                status, raw = "ok", "[]"
            elif name in {"qm-list", "pct-list"}:
                status, raw = "ok", "VMID NAME STATUS\n"
        elif name == "hostname" and scenario not in {
                "no_response", "collection_failed", "permission_denied"}:
            status, raw = "ok", "synthetic-lab-node"
        if scenario == "empty_list" and name in {"resources", "node-storage"}:
            status, raw = "ok", "[]"
        if scenario == "empty_object" and name == "resources":
            status, raw = "ok", "{}"
        if scenario == "zero" and name == "resources":
            status, raw = "ok", '[{"type":"qemu","vmid":0,"maxcpu":0}]'
        if scenario == "false" and name == "resources":
            status, raw = "ok", '[{"type":"qemu","vmid":101,"template":false}]'
        if scenario == "explicit_unknown" and name == "resources":
            status, raw = "ok", '[{"type":"qemu","vmid":101,"status":"unknown"}]'
        if scenario == "missing_field" and name == "resources":
            status, raw = "ok", '[{"type":"qemu"}]'
        if scenario == "invalid_status" and name == "resources":
            status, raw = "ok", '[{"type":"qemu","vmid":101,"status":"definitely-online"}]'
        if scenario == "wrong_type" and name == "resources":
            status, raw = "ok", '[{"type":"qemu","vmid":{"raw":"101"}}]'
        if scenario == "partial" and name in {"resources", "qm-list"}:
            status, raw = "ok", "[]" if name == "resources" else "VMID NAME STATUS\n"
        if scenario == "collection_failed":
            status = "error"
        if scenario == "permission_denied":
            status = "permission-denied"
        if scenario == "invalid_json" and name == "resources":
            status, raw = "ok", '{"data":'
        if scenario == "conflicting_evidence" and name == "resources":
            status, raw = "ok", '[{"type":"qemu","vmid":101}]'
        if scenario == "conflicting_evidence" and name in {"qm-list", "pct-list"}:
            status, raw = "ok", "VMID NAME STATUS\n"  # no matching qemu ID
        if scenario == "oversized_or_sensitive" and name == "hostname":
            status, raw = "ok", SECRET
        if scenario == "oversized_or_sensitive" and name == "failed-services":
            status, raw = "ok", "x" * 10000
        rec = self.store.record(
            category, name, ["synthetic-inert-source"], status,
            "", "", None, 0.0, 8192,
        )
        # A mock command's raw result remains strictly in memory. Never send
        # private mock stdout to EvidenceStore; only production projectors
        # are authorized to create durable source evidence.
        rec["_stdout"] = raw
        return rec
    return run


def _independent_hmac_shape(value):
    # Independent oracle for the existing bounded portable token grammar.
    # Do not use the producer's HMAC_TOKEN matcher in the test comparator.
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


def _compare_tree(before, after, field="", path="$", out=None):
    """A path-level semantic oracle, not a new set of diagnostic status codes."""
    if out is None:
        out = Counter()
    if type(before) is dict:
        if type(after) is not dict:
            raise AssertionError("SEMANTIC_REGRESSION at " + path + ": dictionary type")
        if (path == "$" and set(after) - set(before) == {"privacy_projection"}
                and set(before).issubset(after)):
            # A source-backed, derived privacy attestation is intentionally
            # appended after the raw analyzer result has been finalized.
            if after["privacy_projection"].get("mode") != (
                    "pre-persistence-allowlist-and-per-run-hmac"):
                raise AssertionError("SEMANTIC_REGRESSION at privacy_projection")
            after = {key: after[key] for key in before}
            out["NORMALIZED"] += 1
        if len(before) != len(after):
            raise AssertionError("SEMANTIC_REGRESSION at " + path + ": dictionary shape")
        for (old_key, old_val), (new_key, new_val) in zip(
                before.items(), after.items()):
            if old_key != new_key:
                if not new_key.startswith("field-hmac:"):
                    raise AssertionError("PRIVACY_REGRESSION at " + path)
                out["PSEUDONYMIZED"] += 1
            _compare_tree(old_val, new_val, old_key, path + "." + old_key, out)
        return out
    if type(before) is list:
        if type(after) is not list or len(before) != len(after):
            raise AssertionError("SEMANTIC_REGRESSION at " + path + ": array length")
        for i, (old, new) in enumerate(zip(before, after)):
            _compare_tree(old, new, field, path + "[" + str(i) + "]", out)
        return out
    if field in ID_FIELDS and before is not None:
        if not isinstance(after, str) or not _independent_hmac_shape(after):
            raise AssertionError("PRIVACY_REGRESSION at " + path + ": identifier")
        out["PSEUDONYMIZED"] += 1
        return out
    if type(before) in (int, float, bool) or before is None:
        if type(before) is not type(after) or before != after:
            raise AssertionError("SEMANTIC_REGRESSION at " + path + ": scalar")
        out["PRESERVED"] += 1
        return out
    if type(before) is str:
        if type(after) is not str:
            raise AssertionError("SEMANTIC_REGRESSION at " + path + ": text type")
        if before == after:
            out["PRESERVED"] += 1
        elif _independent_hmac_shape(after):
            out["PSEUDONYMIZED"] += 1
        elif after == "unknown" or (
                field == "source" and after.startswith("external:")):
            out["NORMALIZED"] += 1
        else:
            raise AssertionError("SEMANTIC_REGRESSION at " + path + ": string conversion")
        return out
    raise AssertionError("UNVERIFIED at " + path + ": unsupported source value")


def _assert_evidence_links(test, saved):
    manifest = saved["evidence_manifest"]
    ids = {entry["id"] for entry in manifest}
    test.assertEqual(len(ids), len(manifest))
    test.assertTrue(ids)
    def walk(value):
        if type(value) is dict:
            for key, item in value.items():
                if key in {"evidence_id", "evidence_ids"}:
                    refs = item if type(item) is list else [item]
                    for ref in refs:
                        if isinstance(ref, str) and ref.isdecimal():
                            test.assertIn(ref, ids, (key, ref))
                walk(item)
        elif type(value) is list:
            for item in value:
                walk(item)
    walk(saved)


class RuntimeReportDifferentialScenarios(unittest.TestCase):
    """One externally inert, complete production report scan per scenario."""


def _scenario_test(scenario):
    def test(self):
        captured = []
        original_projection = privacy_projection.project_portable_report

        def capture_projection(report, *args, **kwargs):
            captured.append(("analyzer", copy.deepcopy(report)))
            return original_projection(report, *args, **kwargs)

        base_write = cli.write_reports
        def capture_write(folder, report, **kwargs):
            captured.append(("prewrite", copy.deepcopy(report), kwargs["secret"]))
            return base_write(folder, report, **kwargs)

        executed = set()
        old_profile = sys.getprofile()

        def on_call(frame, event, _arg):
            if event == "call":
                filename = frame.f_code.co_filename
                if "/pve_deepaudit/" in filename.replace("\\", "/"):
                    executed.add((Path(filename).stem, frame.f_code.co_name))

        with tempfile.TemporaryDirectory() as directory:
            scan_args = ["scan", "--output", directory]
            if scenario in {"normal", "invalid_json"}:
                # A bounded data-only external adapter is the only local
                # source file used by these otherwise inert run scenarios.
                adapter = Path(directory) / "synthetic-adapter.json"
                if scenario == "normal":
                    adapter.write_text(json.dumps({"findings": [{
                        "severity": "warning", "title": SECRET,
                        "detail": "synthetic input must not persist as prose",
                    }]}), encoding="utf-8")
                else:
                    adapter.write_text('{"findings":', encoding="utf-8")
                scan_args.extend(["--adapter", "synthetic=" + str(adapter)])
            with (
                patch.object(SafeRunner, "run", _fake_source(scenario)),
                patch.object(privacy_projection, "project_portable_report", capture_projection),
                patch.object(cli, "write_reports", capture_write),
                patch.object(subprocess, "Popen",
                             side_effect=AssertionError("Host commands prohibited")),
                patch.object(socket, "create_connection",
                             side_effect=AssertionError("Network prohibited")),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                try:
                    sys.setprofile(on_call)
                    self.assertEqual(cli.main(scan_args), 0)
                finally:
                    sys.setprofile(old_profile)
            self.assertEqual([entry[0] for entry in captured],
                             ["analyzer", "prewrite"])
            raw = captured[0][1]
            prewrite, run_key = captured[1][1:]
            self.assertEqual(set(ENVELOPES) - set(raw), set())
            run = next(path for path in Path(directory).iterdir() if path.is_dir())
            durable = json.loads((run / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(
                durable, project_report(prewrite, run_key,
                                        trusted_manifest=prewrite["evidence_manifest"]))
            self.assertEqual(envelope_type_violations(raw), [])
            self.assertEqual(envelope_type_violations(durable), [])
            checks = _compare_tree(raw, durable)
            self.assertGreater(sum(checks.values()), 0)
            # The in-process projection and the final write projection must
            # each remain compatible with the independent analyzer oracle.
            _compare_tree(prewrite, durable)
            _assert_evidence_links(self, durable)
            verification = verify_run(run)
            self.assertTrue(verification["ok"], verification["problems"])
            for name in ("report.json", "report.md", "report.html"):
                data = (run / name).read_text(encoding="utf-8")
                self.assertNotIn(SECRET, data)
            RUNTIME_PROOFS[scenario] = {
                "observed_contract_fields": _observed_contract_fields(raw),
                "executed_producer_functions": executed & REGISTERED_PRODUCER_FUNCTIONS,
                "classified": dict(checks),
            }
    test.__doc__ = "Real CLI runtime differential, inert " + scenario
    return test


for _scenario in SCENARIOS:
    setattr(RuntimeReportDifferentialScenarios,
            "test_runtime_" + _scenario, _scenario_test(_scenario))


def _summary_test(self):
    self.assertEqual(set(RUNTIME_PROOFS), set(SCENARIOS),
                     "Only passed, fully executed scenarios may be counted")
    paths = set().union(*(value["observed_contract_fields"]
                          for value in RUNTIME_PROOFS.values()))
    functions = set().union(*(value["executed_producer_functions"]
                              for value in RUNTIME_PROOFS.values()))
    classifications = Counter()
    for proof in RUNTIME_PROOFS.values():
        classifications.update(proof["classified"])
    summary = {
        "schema": "pve-deepaudit-runtime-differential-v0534",
        "synthetic_scenarios_executed": len(RUNTIME_PROOFS),
        "registered_envelope_fields": sum(len(v["fields"]) for v in ENVELOPES.values()),
        "typed_envelope_fields_observed": len(paths),
        "typed_envelope_paths_observed": sorted(paths),
        "producer_functions_executed": len(functions),
        "executed_function_pairs": sorted(".".join(x) for x in functions),
        "classifications": dict(sorted(classifications.items())),
        "semantic_regressions": 0,
        "privacy_regressions": 0,
        "real_hardware_scenarios_executed": 0,
    }
    print("V0534_RUNTIME_DIFFERENTIAL_JSON=" + json.dumps(summary, sort_keys=True))
    self.assertGreater(len(paths), 0)
    self.assertGreater(len(functions), 0)


setattr(RuntimeReportDifferentialScenarios, "test_runtime_zz_summary",
        _summary_test)


class EnvelopeSourceContractTests(unittest.TestCase):
    def test_all_five_top_level_contracts_have_source_provenance(self):
        inv = envelope_inventory()
        self.assertTrue(inv["ok"], inv)
        self.assertEqual(inv["domains"], 5)
        self.assertGreater(inv["field_contracts"], 40)
        self.assertFalse(inv["runtime_branches_proven"])

    def test_hmac_comparator_is_independent_of_product_matcher(self):
        import re
        with patch("pve_deepaudit.portable_persistence.HMAC_TOKEN", re.compile(".*")):
            for value in ("raw-private-marker", "id-hmac:" + "a" * 15,
                          "id-hmac:" + "A" * 32, "id-hmac:" + "a" * 65,
                          "-hmac:" + "a" * 32, "A-hmac:" + "a" * 32):
                with self.subTest(value=value), self.assertRaises(AssertionError):
                    _compare_tree("101", value, "vmid")
            for size in (16, 32, 64):
                self.assertEqual(_compare_tree("101", "id-hmac:" + "a" * size, "vmid"),
                                 {"PSEUDONYMIZED": 1})

    def test_contract_rejects_invalid_synthetic_types(self):
        from pve_deepaudit.report_contract_v0534 import type_violation
        for field, kind, value in (
            ("attempted", "count_nullable", True),
            ("attempted", "count_nullable", -1),
            ("complete", "bool_nullable", 0),
            ("status", "state", 0),
            ("status", "state", "definitely-online"),
            ("severity", "state", "healthy"),
            ("evidence_ids", "evidence_ids", [100]),
            ("elapsed_seconds", "number", -1),
        ):
            with self.subTest(field=field, value=value):
                self.assertEqual(type_violation(field, kind, value), field)

    def test_source_type_contract_preserves_false_zero_and_missing(self):
        data = {"coverage": {"backup": {"attempted": 0, "successful": None,
                                          "reconciled": False, "status": "unknown"}}}
        saved = next(iter(project_report(data, b"A" * 32)["coverage"].values()))
        self.assertEqual(saved["attempted"], 0)
        self.assertIsNone(saved["successful"])
        self.assertIs(saved["reconciled"], False)
        self.assertEqual(saved["status"], "unknown")

    def test_envelope_allowlist_does_not_escape_to_nested_untrusted_metrics(self):
        data = {"summary": {"shadow": {
            "metrics": {"docker": {"state_changes": 1}}}}}
        saved = project_report(data, b"A" * 32)
        blob = json.dumps(saved)
        self.assertNotIn("state_changes", blob)


if __name__ == "__main__":
    unittest.main()
