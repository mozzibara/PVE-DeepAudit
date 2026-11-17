"""P0-4 contract tests: operator-private documents, conservative semantics."""
from __future__ import annotations

import copy
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import tempfile
import unittest

from pve_deepaudit.technical_reports import (
    build_technical_bundle, render_technical_markdown, write_technical_bundle,
)
from test_guest_evidence_import_p0_1 import fixture, NOW


def host():
    return {
        "created_at": NOW.isoformat(), "schema_version": "1",
        "summary": {"node": "synthetic-pve", "guests": [
            {"type": "qemu", "vmid": "101", "status": "running"},
            {"type": "lxc", "vmid": "102", "status": "running"},
            {"type": "qemu", "vmid": "103", "status": "stopped"}]},
        "metrics": {}, "coverage": {"storage": {"status": "not-collected"}},
        "findings": [], "evidence_manifest": [],
    }


def inputs():
    vm = fixture()
    ct = fixture()
    ct["os"]["packages"][0]["version"] = "2"
    ct["systemd"]["runtime"] = [{"unit": "app.service", "active": "inactive"}]
    ct["docker"] = {"status": "observed", "sources": {
        "images": "observed", "containers": "observed",
        "volumes": "not-enabled", "networks": "not-enabled"},
        "images": [{"image_id": "sha256:" + "a"*64, "tags": ["example/app:2"]}],
        "containers": [{"id": "b"*64, "image_id": "sha256:" + "a"*64,
                        "state": "running", "volumes": ["db"], "networks": ["lan"],
                        "compose": {"project": "demo", "service": "api"}}],
        "volumes": [], "networks": []}
    return {("qemu", "101"): vm, ("lxc", "102"): ct}


class TechnicalReportsP04Tests(unittest.TestCase):
    def build(self, report=None, payloads=None):
        return build_technical_bundle(host() if report is None else report,
                                      inputs() if payloads is None else payloads,
                                      secret=b"p0-4-test-private-run-key-0000000000",
                                      now=NOW)

    def test_multi_guest_version_identity_and_stopped_unknown(self):
        bundle = self.build()
        self.assertEqual(bundle["schema"], "pve-deepaudit-technical-bundle-v1")
        self.assertEqual(set(bundle["guests"]), {"qemu:101", "lxc:102", "qemu:103"})
        self.assertEqual(bundle["guests"]["qemu:101"]["packages"][0]["installed_version"], "1")
        self.assertEqual(bundle["guests"]["lxc:102"]["packages"][0]["installed_version"], "2")
        self.assertIsNone(bundle["guests"]["qemu:103"]["packages"])
        self.assertEqual(bundle["guests"]["qemu:103"]["coverage"]["guest_os"], "not-collected")
        self.assertEqual(bundle["guests"]["qemu:103"]["state"], "stopped")
        self.assertEqual(bundle["guests"]["qemu:101"]["packages"][0]["usage"], "unknown")
        self.assertFalse(bundle["guests"]["qemu:101"]["inventory_complete"])

    def test_systemd_docker_separate_and_no_use_or_exposure_inference(self):
        bundle = self.build()
        doc = bundle["guests"]["lxc:102"]
        self.assertEqual(doc["systemd"]["runtime"][0]["active"], "inactive")
        self.assertEqual(doc["docker"]["containers"][0]["state"], "running")
        self.assertEqual(doc["package_assurance"]["vulnerability_status"],
                         "unknown-not-live-verified")
        self.assertEqual(doc["packages"][0]["usage"], "unknown")
        self.assertEqual(doc["relations"]["backup"]["status"], "unknown")
        self.assertEqual(doc["relations"]["storage"]["status"], "unknown")
        self.assertEqual(doc["relations"]["network"]["status"], "unknown")
        self.assertEqual(doc["services"]["app.service"]["reported_state"], "inactive")
        self.assertEqual(doc["services"]["app.service"]["package_usage"], "unknown")
        self.assertIn("docker:demo/api", doc["services"])
        self.assertEqual(bundle["services"]["lxc:102/docker:demo/api"]["guest"], "lxc:102")

    def test_missing_does_not_look_like_zero_or_healthy(self):
        bundle = self.build(payloads={("qemu", "101"): fixture()})
        doc = bundle["guests"]["lxc:102"]
        self.assertIsNone(doc["packages"])
        self.assertIsNone(doc["docker"]["containers"])
        self.assertEqual(doc["coverage"]["guest_os"], "not-collected")
        self.assertEqual(doc["evaluation"], "UNKNOWN")
        self.assertIn("UNKNOWN", render_technical_markdown(doc))
        self.assertNotIn("healthy", render_technical_markdown(doc).lower())

    def test_no_fabricated_evidence_and_explicit_unknown_graph_links(self):
        bundle = self.build()
        self.assertEqual(bundle["guests"]["qemu:101"]["evidence_ids"], [])
        self.assertEqual(bundle["diagram"]["nodes"][0]["id"], "host")
        self.assertTrue(any(edge["from"] == "host" and edge["to"] == "qemu:101"
                            for edge in bundle["diagram"]["edges"]))
        self.assertNotIn("0001", json.dumps(bundle))
        self.assertFalse(bundle["host"]["restore_verified"])

    def test_external_summary_never_contains_names_versions_or_raw_guest_ids(self):
        bundle = self.build()
        exposed = json.dumps(bundle["external_summary"])
        for forbidden in ("synthetic-pve", "app.service", "example/app",
                          "interpreter-current", "101", "102", "agent", "PRIVATE"):
            self.assertNotIn('"' + forbidden + '"', exposed)
        self.assertEqual(bundle["external_summary"]["guest_count"], 3)
        self.assertFalse(bundle["external_summary"]["real_host_verified"])

    def test_reject_cross_guest_duplicate_untrusted_payload_and_secret(self):
        r = host()
        r["summary"]["guests"].append(dict(r["summary"]["guests"][0]))
        with self.assertRaises(ValueError):
            self.build(report=r)
        with self.assertRaises(ValueError):
            self.build(payloads={("qemu", "999"): fixture()})
        bad = inputs()
        bad[("qemu", "101")]["token"] = "HIGHLY-SENSITIVE"
        with self.assertRaises(ValueError):
            self.build(payloads=bad)

    def test_reject_mismatched_evidence_references(self):
        r = host()
        r["summary"]["guests"][0]["inventory_source"] = "9999"
        with self.assertRaises(ValueError):
            self.build(report=r)

    def test_owner_only_outputs_and_no_arbitrary_write(self):
        bundle = self.build()
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "private"
            p.mkdir(mode=0o700)
            p.chmod(0o700)
            write_technical_bundle(p, bundle)
            self.assertTrue((p / "system.json").exists())
            self.assertTrue((p / "system.md").exists())
            self.assertTrue((p / "guests" / "qemu-101.json").exists())
            self.assertTrue((p / "services" / "lxc-102-docker-demo-api.json").exists())
            self.assertEqual(os.stat(p / "system.json").st_mode & 0o777, 0o600)
            self.assertEqual(os.stat(p / "guests").st_mode & 0o777, 0o700)
            self.assertEqual(json.loads((p / "system.json").read_text())["schema"],
                             bundle["schema"])
            with self.assertRaises((ValueError, FileExistsError)):
                write_technical_bundle(p, bundle)
            world = Path(td) / "open"
            world.mkdir()
            world.chmod(0o755)
            with self.assertRaises(PermissionError):
                write_technical_bundle(world, bundle)

    def test_p03_unverified_advisory_and_optional_dependency_are_not_upgraded(self):
        from pve_deepaudit.guest_package_assurance import build_guest_package_input
        overlay = build_guest_package_input(inputs()[("qemu", "101")], now=NOW)
        app = next(p for p in overlay["packages"] if p["name"] == "app")
        app["dependency_groups"] = [
            {"alternatives": ["missing-a", "missing-b"], "condition": "required"},
            {"alternatives": ["opt-lib"], "condition": "extra-unselected"}]
        overlay["advisories"] = [{
            "id": "CVE-2026-12345", "ecosystem": "deb", "environment": "os",
            "package": "app", "version": "1", "status": "affected",
            "source": "osv", "database_as_of": "2026-11-17"}]
        overlay["services"] = [{
            "service": "app.service", "ecosystem": "deb", "environment": "os",
            "package": "app", "state": "running", "basis": "verified-file-owner"}]
        bundle = build_technical_bundle(host(), inputs(), secret=b"P"*32,
                                        now=NOW, package_inputs={("qemu", "101"): overlay})
        doc = bundle["guests"]["qemu:101"]
        app_report = next(p for p in doc["packages"] if p["name"] == "app")
        self.assertEqual(app_report["advisories"][0]["state"],
                         "reported-affected-unverified")
        self.assertEqual(app_report["usage"], "reported-runtime-use")
        self.assertEqual(doc["package_assurance"]["vulnerability_status"],
                         "unknown-not-live-verified")
        self.assertEqual(len(doc["package_assurance"]["dependency_uncertainties"]), 2)
        self.assertEqual(doc["services"]["app.service"]["package_usage"], "unknown")
        self.assertEqual(doc["services"]["app.service"]["reported_package_claims"][0]["trust"],
                         "external-unverified")
        self.assertIn("reported-affected-unverified", render_technical_markdown(doc))
        self.assertNotIn("CVE-2026-12345", json.dumps(bundle["external_summary"]))

    def test_p03_package_overlay_must_have_same_guest_and_version(self):
        from pve_deepaudit.guest_package_assurance import build_guest_package_input
        base = build_guest_package_input(inputs()[("qemu", "101")], now=NOW)
        wrong = copy.deepcopy(base)
        wrong["packages"][0]["version"] = "99"
        for override in (wrong, {**base, "inventory_complete": True},
                         {**base, "packages": [dict(base["packages"][0],
                                                  direct=True), *base["packages"][1:]]}):
            with self.subTest(overlay=override), self.assertRaises(ValueError):
                build_technical_bundle(host(), inputs(), secret=b"P"*32,
                                       now=NOW,
                                       package_inputs={("qemu", "101"): override})

    def test_pve_projected_config_and_evidence_are_not_fabricated(self):
        r = host()
        r["summary"]["guests"][0]["config_status"] = "unknown"
        r["summary"]["guests"][0]["pending_status"] = "not-collected:limit"
        bundle = self.build(report=r)
        doc = bundle["guests"]["qemu:101"]
        self.assertIn("pve_inventory", doc)
        self.assertEqual(doc["evidence_ids"], [])
        md = render_technical_markdown(doc)
        self.assertIn("pending", md)
        self.assertIn("not-collected", md)

    def test_private_markdown_has_material_fields_and_unverified_names_never_export(self):
        bundle = self.build()
        host_md = render_technical_markdown(bundle["host"])
        guest_md = render_technical_markdown(bundle["guests"]["lxc:102"])
        service_md = render_technical_markdown(bundle["services"]["lxc:102/docker:demo/api"])
        system_md = render_technical_markdown(bundle)
        for expected in ("Host configuration", "Network topology", "Existing evidence"):
            self.assertIn(expected, host_md)
        for expected in ("Python", "systemd", "Docker", "installed package", "Package dependencies"):
            self.assertIn(expected.lower(), guest_md.lower())
        self.assertIn("Package usage", service_md)
        self.assertIn("flowchart TD", system_md)
        self.assertNotIn("app.service", json.dumps(bundle["external_summary"]))

    def test_python_epoch_versions_preserved_in_private_document(self):
        observed = inputs()
        observed[("qemu", "101")]["python"]["environments"][0]["packages"][0]["version"] = "1!2.3"
        bundle = self.build(payloads=observed)
        package = next(p for p in bundle["guests"]["qemu:101"]["packages"]
                       if p["ecosystem"] == "pypi")
        self.assertEqual(package["installed_version"], "1!2.3")
        self.assertEqual(package["usage"], "unknown")


if __name__ == "__main__":
    unittest.main()
