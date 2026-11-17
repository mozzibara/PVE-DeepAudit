"""P0-5/6 RED: signed local guest bridge -> private reports -> verified AI-safe export.

The tests never run privileged commands or operate live PVE; all evidence is
synthetic and signed with test-only nonce/key material.
"""
from __future__ import annotations

from datetime import datetime, timezone
import copy
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from pve_deepaudit.command import SafeRunner
from pve_deepaudit.collect import Collector
from pve_deepaudit.evidence import EvidenceStore
from pve_deepaudit.guest_evidence_import import seal_guest_inventory
from pve_deepaudit.predeploy_integration import assemble_signed_reports
from pve_deepaudit.reports import write_reports
from pve_deepaudit.technical_reports import write_technical_bundle
from pve_deepaudit.ai_audit_tools import export_safe_bundle
from pve_deepaudit.verify import verify_run

from test_guest_evidence_import_p0_1 import NOW, fixture as guest_fixture

KEY_Q, KEY_L = b"Q" * 32, b"L" * 32
NONCE_Q, NONCE_L = "a" * 32, "b" * 32
SECRET = b"synthetic-predeploy-only-hmac-key--000000000"

def host_document(store: EvidenceStore) -> dict:
    source = store.record(
        "host", "resources", ["pvesh", "get", "/cluster/resources"],
        "ok", "[]", "", 0, 0.01, 1000)
    eid = source["id"]
    return {
        "schema_version": "1", "created_at": NOW.isoformat(),
        "summary": {"node": "test-pve", "guests": [
            {"type": "qemu", "vmid": "101", "status": "running", "inventory_source": eid},
            {"type": "lxc", "vmid": "102", "status": "running", "inventory_source": eid},
            {"type": "qemu", "vmid": "103", "status": "stopped", "inventory_source": eid},
            {"type": "lxc", "vmid": "104", "status": "unknown", "inventory_source": eid},
        ]},
        "metrics": {}, "findings": [],
        "topology": {"status": "not-collected"},
        "network_topology": {"status": "not-collected"},
        "coverage": {"backup": {"status": "not-collected"}},
        "adapters": [], "evidence_manifest": store.manifest(),
    }

def signed_payload(kind: str, vmid: str, *, data=None, key=None, nonce=None) -> bytes:
    payload = guest_fixture() if data is None else data
    if kind == "lxc":
        payload = copy.deepcopy(payload)
        payload["os"]["packages"][0]["version"] = "2"
    return seal_guest_inventory(
        payload, kind=kind, vmid=vmid, key=key or (KEY_Q if kind == "qemu" else KEY_L),
        nonce=nonce or (NONCE_Q if kind == "qemu" else NONCE_L))

class OfflineP05P06Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = EvidenceStore(Path(self.tmp.name))
        self.host = host_document(self.store)
        self.collector = Collector(SafeRunner(self.store))
        self.collector.guests = self.host["summary"]["guests"]
        self.keys = {("qemu", "101"): KEY_Q, ("lxc", "102"): KEY_L}
        self.nonces = {("qemu", "101"): NONCE_Q, ("lxc", "102"): NONCE_L}

    def build(self, *envelopes, host=None, keys=None, nonces=None, collector=None):
        return assemble_signed_reports(
            self.collector if collector is None else collector,
            self.host if host is None else host,
            list(envelopes), self.keys if keys is None else keys,
            self.nonces if nonces is None else nonces,
            now=NOW)

    def test_01_signed_vm_lxc_stopped_and_missing_retain_distinct_coverage(self):
        detailed, coverage = self.build(
            signed_payload("qemu", "101"), signed_payload("lxc", "102"))
        self.assertEqual(detailed["guests"]["qemu:101"]["packages"][0]["installed_version"], "1")
        self.assertEqual(detailed["guests"]["lxc:102"]["packages"][0]["installed_version"], "2")
        for key in ("qemu:103", "lxc:104"):
            self.assertIsNone(detailed["guests"][key]["packages"])
            self.assertEqual(detailed["guests"][key]["evaluation"], "UNKNOWN")
        self.assertEqual(coverage["schema"], "pve-deepaudit-guest-import-coverage-v1")
        # Sorted (kind, vmid): lxc 102, lxc 104, qemu 101, qemu 103
        self.assertEqual([x["status"] for x in coverage["items"]],
                         ["partial", "not-evaluated", "partial", "not-evaluated"])
        self.assertTrue(all(item["vmid"].startswith("id-hmac:")
                            for item in coverage["items"]))
        self.assertEqual(detailed["external_summary"]["guests_with_private_detail"], 2)

    def test_02_bad_hmac_nonce_version_or_cross_guest_never_attaches_details(self):
        good_lxc = signed_payload("lxc", "102")
        for forged in (signed_payload("qemu", "101", key=KEY_L),
                       signed_payload("qemu", "101", nonce="c"*32),
                       signed_payload("qemu", "999"),
                       b'{"schema":1,"schema":2}',
                       b"password=DO-NOT-PERSIST"):
            with self.subTest(kind=forged[:18]):
                store = EvidenceStore(Path(self.tmp.name))
                h = host_document(store)
                c = Collector(SafeRunner(store))
                c.guests = h["summary"]["guests"]
                detailed, minimal = assemble_signed_reports(
                    c, h, [forged, good_lxc], self.keys, self.nonces,
                    now=NOW)
                self.assertIsNone(detailed["guests"]["qemu:101"]["packages"])
                self.assertNotIn("DO-NOT-PERSIST", json.dumps(minimal))
                self.assertNotIn("DO-NOT-PERSIST", json.dumps(detailed["external_summary"]))

    def test_03_duplicated_signed_guest_is_unverified_not_double_assigned(self):
        signed = signed_payload("qemu", "101")
        detailed, coverage = self.build(signed, signed)
        self.assertIsNone(detailed["guests"]["qemu:101"]["packages"])
        self.assertTrue(any(x["status"] == "unverified" for x in coverage["items"]))

    def test_04_host_manifest_and_collector_identity_cannot_be_swapped(self):
        fake = copy.deepcopy(self.host)
        fake["evidence_manifest"] = []
        with self.assertRaises(ValueError):
            self.build(signed_payload("qemu", "101"), host=fake)
        fake = copy.deepcopy(self.host)
        fake["summary"]["guests"][0]["vmid"] = "999"
        with self.assertRaises(ValueError):
            self.build(signed_payload("qemu", "101"), host=fake)

    def test_05_evidence_tampering_forces_unknown_not_healthy(self):
        record = self.host["evidence_manifest"][0]["id"]
        file = self.store.path / "evidence" / (record + ".json")
        file.write_text('{"tampered":true}')
        with self.assertRaises(ValueError):
            self.build(signed_payload("qemu", "101"))
        self.assertFalse((self.store.path / "report.json").exists())

    def test_06_full_host_guest_assessment_private_docs_and_safe_export(self):
        guest = guest_fixture()
        guest["os"]["packages"][0]["name"] = "internal-only-package"
        signed = signed_payload("qemu", "101", data=guest)
        detailed, coverage = self.build(signed, signed_payload("lxc", "102"))
        write_reports(self.store.path, self.host,
                      secret=self.collector.runner._volume_join_key,
                      trusted_manifest=self.store.manifest())
        docdir = self.store.path / "technical"
        docdir.mkdir(mode=0o700)
        write_technical_bundle(docdir, detailed)
        self.assertTrue(verify_run(self.store.path)["ok"])
        self.assertIn("internal-only-package",
                      (docdir / "guests" / "qemu-101.md").read_text())
        self.assertEqual(
            json.loads((docdir / "guests" / "qemu-103.json").read_text())["packages"], None)
        export_dir = Path(self.tmp.name) / "export"
        export_dir.mkdir(mode=0o700)
        safe_path = export_safe_bundle(self.store.path, export_dir)
        serialized = safe_path.read_text()
        for forbidden in ("internal-only-package", "app.service",
                          "password=", "test-pve"):
            self.assertNotIn(forbidden, serialized)
        self.assertTrue(json.loads(serialized)["source_integrity"]["verified"])
        self.assertIn("not-collected", json.dumps(coverage))
        self.assertFalse(detailed["external_summary"]["real_host_verified"])

    def test_07_no_host_commands_or_secret_writes_during_offline_assembly(self):
        with patch("pve_deepaudit.command.bounded_capture",
                   side_effect=AssertionError("unexpected host command")),              patch("subprocess.Popen",
                   side_effect=AssertionError("unexpected subprocess")):
            bundle, _ = self.build(signed_payload("qemu", "101"))
        self.assertIsNotNone(bundle["guests"]["qemu:101"]["packages"])

    def test_08_signed_worker_broker_and_ssh_gates_are_independently_closed(self):
        from ops.worker import autodeploy as gate
        from pve_deepaudit.privileged_broker import validate_request, BrokerDenied
        from test_privileged_broker_v0539 import policy, request
        from pve_deepaudit.ssh_gateway import dispatch_gateway, GatewayPolicyError
        allowed_level = gate.classify_changes([{
            "path": "src/pve_deepaudit/predeploy_integration.py", "status": "A"}])
        self.assertFalse(allowed_level["automatic"])  # unreviewed L3, never autodeploy
        self.assertEqual(allowed_level["level"], "L3")
        for command in (
            ("pvesh", "post", "/nodes", "--output-format", "json"),
            ("pvesh", "get", "/nodes/elsewhere/qemu/101/config", "--output-format", "json")):
            with self.assertRaises(BrokerDenied):
                validate_request(policy(), request(command, "nodes-list"))
        config = {"enabled_commands": frozenset({"capabilities"})}
        with self.assertRaises(GatewayPolicyError):
            dispatch_gateway(config, "bash -c whoami")
        with self.assertRaises(GatewayPolicyError):
            dispatch_gateway(config, "audit-stdio")

    def test_09_real_collector_scan_path_simulated_no_host_command_execution(self):
        """P0-6 includes Collector.scan, SafeRunner projectors and evidence."""
        with TemporaryDirectory() as td:
            store = EvidenceStore(Path(td))
            runner = SafeRunner(store)
            runner.wake_disks = False
            calls = []

            def offline_capture(argv, timeout, cap):
                calls.append((Path(argv[0]).name, *argv[1:]))
                command = (Path(argv[0]).name, *argv[1:])
                if command == ("hostname",):
                    return "test-pve\n", "", 0, False, False
                if command[:3] == ("pvesh", "get", "/nodes"):
                    return '[{"node":"test-pve"}]', "", 0, False, False
                if command[:3] == ("pvesh", "get", "/cluster/resources"):
                    return json.dumps([
                        {"type":"qemu", "vmid":101, "status":"running"},
                        {"type":"lxc", "vmid":102, "status":"running"},
                        {"type":"qemu", "vmid":103, "status":"stopped"}
                    ]), "", 0, False, False
                if command == ("qm", "list"):
                    return "VMID NAME STATUS\n101 VM running\n103 VM stopped", "", 0, False, False
                if command == ("pct", "list"):
                    return "VMID Status Lock Name\n102 running - CT", "", 0, False, False
                return "", "", 127, False, False

            with patch("pve_deepaudit.command.bounded_capture",
                       side_effect=offline_capture), patch(
                           "pve_deepaudit.command.shutil.which",
                           side_effect=lambda binary, **kwargs: "/usr/bin/" + binary):
                collector = Collector(runner)
                observed = collector.scan()
            self.assertTrue(any(c[:2] == ("pvesh", "get") for c in calls))
            self.assertFalse(any(c[:2] == ("pvesh", "post") for c in calls))
            self.assertFalse(any(c[:2] == ("pct", "exec") for c in calls))
            self.assertIn("resources", collector.collected,
                          msg=str({"hostname": collector.collected["hostname"]["_stdout"],
                                   "node_name": collector.node_name,
                                   "nodes_status": collector.collected["nodes-list"]["status"],
                                   "nodes_data": collector.collected["nodes-list"]["_stdout"]}))
            self.assertEqual(collector.collected["resources"]["status"], "ok")
            self.assertCountEqual([(g["type"], g["vmid"]) for g in observed["guests"]],
                                  [("qemu","101"), ("lxc","102"), ("qemu","103")])
            host = {
                "schema_version": "1", "created_at": NOW.isoformat(),
                "summary": observed,
                "metrics": {}, "coverage": {"backup":{"status":"not-collected"}},
                "findings": [], "topology": {"status":"not-collected"},
                "network_topology": {"status":"not-collected"}, "adapters": [],
                "evidence_manifest": store.manifest(),
            }
            docs, receipt = assemble_signed_reports(
                collector, host,
                [signed_payload("qemu", "101"), signed_payload("lxc", "102")],
                self.keys, self.nonces, now=NOW)
            self.assertEqual(docs["external_summary"]["guest_count"], 3)
            self.assertIsNone(docs["guests"]["qemu:103"]["packages"])
            self.assertEqual(docs["guests"]["qemu:101"]["packages"][0]["installed_version"],"1")
            write_reports(store.path, host, secret=runner._volume_join_key,
                          trusted_manifest=store.manifest())
            private = store.path / "technical"
            private.mkdir(mode=0o700)
            write_technical_bundle(private, docs)
            verified = verify_run(store.path)
            self.assertTrue(verified["ok"], msg=verified["problems"][:8])
            self.assertEqual(receipt["items"][0]["type"], "lxc")

    def test_10_unregistered_guest_internal_evidence_ref_fails_before_report_write(self):
        fake = copy.deepcopy(self.host)
        fake["summary"]["guests"][0]["internal_evidence"] = ["9999"]
        with self.assertRaises(ValueError):
            write_reports(self.store.path, fake,
                          secret=self.collector.runner._volume_join_key,
                          trusted_manifest=self.store.manifest())
        self.assertFalse((self.store.path / "report.json").exists())

if __name__ == "__main__":
    unittest.main()
