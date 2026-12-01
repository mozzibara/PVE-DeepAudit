"""P0-6 RED: source-bound host storage/SMART/RAID/PBS/backup evidence E2E.

All inventory and network/PBS responses here are synthetic. The real
SafeRunner is patched at its fixed command capture boundary; no PVE/USB,
Docker/guest command or external socket is executed.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from pve_deepaudit.backup_proof_chain import build_backup_proof_chain
from pve_deepaudit.collect import Collector
from pve_deepaudit.command import SafeRunner
from pve_deepaudit.evidence import EvidenceStore
from pve_deepaudit.metrics import disk_metrics
from pve_deepaudit.mdraid_state import mdraid_metrics
from pve_deepaudit.smart_model_assurance import smart_model_assurance
from pve_deepaudit.topology import build_topology
from pve_deepaudit.predeploy_integration import assemble_signed_reports
from pve_deepaudit.reports import write_reports
from pve_deepaudit.technical_reports import write_technical_bundle, render_technical_markdown
from pve_deepaudit.verify import verify_run
from pve_deepaudit.ai_audit_tools import export_safe_bundle

from test_guest_evidence_import_p0_1 import NOW
from test_predeploy_p0_5_6 import host_document, signed_payload, KEY_Q, KEY_L, NONCE_Q, NONCE_L

DISK_A = "SYNTHETIC-PRIVATE-USB-DISK-A"
DISK_B = "SYNTHETIC-PRIVATE-USB-DISK-B"
PRIVATE_PATH = "/home/operator/DO-NOT-EXPORT"


class HostEvidenceP06Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = EvidenceStore(Path(self.tmp.name) / "run")
        self.host = host_document(self.store)
        self.runner = SafeRunner(self.store)
        self.collector = Collector(self.runner)
        self.collector.guests = self.host["summary"]["guests"]
        self.keys = {("qemu", "101"): KEY_Q, ("lxc", "102"): KEY_L}
        self.challenges = {("qemu", "101"): NONCE_Q, ("lxc", "102"): NONCE_L}

    def assemble(self, host=None, *, guest_data=None):
        return assemble_signed_reports(
            self.collector, self.host if host is None else host,
            [signed_payload("qemu", "101", data=guest_data), signed_payload("lxc", "102")],
            self.keys, self.challenges, now=NOW)

    def test_01_orphan_evidence_rejected_in_all_host_source_families_before_guest_import(self):
        # Receipt hashes alone cannot certify arbitrary nested report ref IDs.
        # Every such field is a claimed link to evidence in this SAME run.
        orphan = "99999999"
        examples = [
            ("disks", {"metrics": {"disks": [{"device": "/dev/sda",
                                             "evidence_id": orphan}]}}),
            ("smart", {"metrics": {"smart_model_assurance": {
                "status": "partial", "detail": {"evidence_ids": [orphan]}}}}),
            ("raid", {"metrics": {"mdraid": {
                "status": "observed", "arrays": [{"evidence_id": orphan}]}}}),
            ("pbs", {"metrics": {"pbs_readonly": {
                "status": "partial", "namespaces": [{"evidence_ids": [orphan]}]}}}),
            ("backup", {"metrics": {"backup_proof_chain": {
                "status": "partial", "guests": [{"evidence_id": orphan}]}}}),
            ("topology", {"topology": {"status": "partial", "evidence_ids": [orphan]}}),
            ("network", {"network_topology": {
                "status": "partial", "guest_links": [{"evidence_ids": [orphan]}]}}),
            ("coverage", {"coverage": {"backup": {"status": "partial",
                                                  "evidence_ids": [orphan]}}}),
            ("finding", {"findings": [{"severity": "unknown", "evidence_ids": [orphan]}]}),
        ]
        for name, changes in examples:
            with self.subTest(area=name):
                candidate = copy.deepcopy(self.host)
                for root, values in changes.items():
                    if root in ("metrics", "coverage"):
                        candidate[root].update(values)
                    else:
                        candidate[root] = values
                with self.assertRaises(ValueError, msg=name):
                    self.assemble(candidate)
                self.assertFalse((self.store.path / "metadata" / "guest-import.json").exists())
                self.assertFalse((self.store.path / "report.json").exists())

    def test_02_invalid_reference_shape_and_overlarge_ref_graph_denied(self):
        examples = [
            {"metrics": {"backup_proof_chain": {"evidence_ids": "1000"}}},
            {"metrics": {"pbs_readonly": {"evidence_ids": [False]}}},
            {"metrics": {"smart_model_assurance": {"evidence_id": 1000}}},
            {"topology": {"evidence_ids": [None]}},
            {"network_topology": {"evidence_ids": "not-an-array"}},
            {"findings": [{"evidence_ids": [1234]}]},
            {"metrics": {"mdraid": {"arrays": [{"evidence_ids": ["1000"] * 4001}]}}},
        ]
        for change in examples:
            with self.subTest(case=repr(change)[:100]):
                candidate = copy.deepcopy(self.host)
                for key, value in change.items():
                    if key == "metrics":
                        candidate[key].update(value)
                    else:
                        candidate[key] = value
                with self.assertRaises(ValueError):
                    self.assemble(candidate)
                self.assertFalse((self.store.path / "metadata" / "guest-import.json").exists())

    def test_03_real_analyzer_source_records_to_private_documents_with_backup_unknown(self):
        """SafeRunner projection -> actual storage analyzers -> signed VM/LXC docs."""
        self._exercise_storage_scenario()

    def test_04_combined_real_pbs_network_docker_projections(self):
        """Exercise production PBS, network and Docker projections in one run."""
        self._exercise_storage_scenario(combined=True)

    def _exercise_storage_scenario(self, *, combined=False):
        lsblk_data = {"blockdevices": [
            {"name": "sda", "type": "disk", "size": 3000000000000, "tran": "usb",
             "model": "SYNTHETIC-MODEL", "serial": DISK_A, "wwn": None},
            {"name": "sdb", "type": "disk", "size": 3000000000000, "tran": "usb",
             "model": "SYNTHETIC-MODEL", "serial": DISK_B, "wwn": None},
            {"name": "md0", "type": "raid1", "size": 3000000000000,
             "mountpoint": PRIVATE_PATH},
        ]}
        mdstat = ("Personalities : [raid1]\n"
                  "md0 : active raid1 sda[0] sdb[1]\n"
                  "     2930000000 blocks super 1.2 [2/1] [U_]\n"
                  "unused devices: <none>\n")
        smart = lambda serial: json.dumps({
            "serial_number": serial, "model_name": "SYNTHETIC-MODEL",
            "device": {"protocol": "ATA"}, "smart_status": {"passed": True},
            "ata_smart_attributes": {"table": [
                {"id": 5, "value": 100, "worst": 100, "thresh": 36,
                 "raw": {"value": 0}}]},
            "power_on_time": {"hours": 100},
        })
        data = {
            "lsblk": json.dumps(lsblk_data),
            "mdstat": mdstat,
            "smart-sda": smart(DISK_A),
            "smart-sdb": smart(DISK_B),
            "node-storage": json.dumps([
                {"storage": "pbs-test", "type": "pbs", "content": "backup", "active": 1}]),
            "backup-content-pbs-test": json.dumps([
                {"vmid": 101, "volid": "pbs-test:backup/vzdump-qemu-101.vma.zst",
                 "ctime": 1784342400, "size": 2048, "verification": {"state": "ok"}}]),
            "backup-jobs": json.dumps([{
                "id": "daily", "enabled": 1, "schedule": "daily",
                "storage": "pbs-test", "vmid": "101"}]),
            "ip-links": "[]",
        }
        args = {
            "lsblk": ("lsblk", "-b", "-J", "-o",
                      "NAME,TYPE,SIZE,MOUNTPOINT,FSTYPE,MODEL,TRAN,SERIAL,WWN,RM,RO,PKNAME"),
            "mdstat": ("cat", "/proc/mdstat"),
            "smart-sda": ("smartctl", "-j", "-a", "-n", "standby", "/dev/sda"),
            "smart-sdb": ("smartctl", "-j", "-a", "-n", "standby", "/dev/sdb"),
            "node-storage": ("pvesh", "get", "/nodes/test-pve/storage",
                             "--output-format", "json"),
            "backup-content-pbs-test": ("pvesh", "get",
                "/nodes/test-pve/storage/pbs-test/content", "--content",
                "backup", "--output-format", "json"),
            "backup-jobs": ("pvesh", "get", "/cluster/backup", "--output-format", "json"),
            "ip-links": ("ip", "-j", "-d", "link", "show"),
        }
        if combined:
            data["node-network"] = json.dumps([
                {"iface": "eno1", "type": "eth"},
                {"iface": "vmbr0", "type": "bridge", "bridge_ports": "eno1",
                 "bridge_vlan_aware": 1, "bridge_vids": "100-200"}])
            args["node-network"] = ("pvesh", "get", "/nodes/test-pve/network",
                                    "--output-format", "json")
            for kind, vmid, tag in (("qemu", "101", 123), ("lxc", "102", 124)):
                label = f"{kind}-{vmid}-config"
                data[label] = json.dumps({"net0": f"bridge=vmbr0,tag={tag}"})
                args[label] = ("pvesh", "get", f"/nodes/test-pve/{kind}/{vmid}/config",
                               "--output-format", "json")
        calls = []
        def capture(argv, timeout, cap):
            calls.append(tuple(argv))
            normalized = (Path(argv[0]).name, *argv[1:])
            name = next((k for k, v in args.items() if v == normalized), None)
            if name is None:
                raise AssertionError("unregistered synthetic read-only command")
            return data[name], "", 0, False, False
        with patch("pve_deepaudit.command.bounded_capture", side_effect=capture), \
             patch("pve_deepaudit.command.shutil.which",
                   side_effect=lambda binary, **kwargs: "/usr/bin/" + binary):
            for label, command in args.items():
                self.collector.take(label, command)
        self.assertEqual(len(calls), len(args))
        self.assertTrue(all(c[0] not in ("bash", "sh", "pct", "qm") for c in calls))
        self.assertTrue(all("post" not in c and "delete" not in c for c in calls))
        records = self.collector.collected
        disks = disk_metrics(records)
        raid = mdraid_metrics(records)
        topology = build_topology(records, disks)
        smart_summary, smart_findings = smart_model_assurance(disks)
        guest_data = None
        pbs_findings = []
        if combined:
            from pve_deepaudit.pbs_readonly import collect_pbs_readonly
            from pve_deepaudit.network_topology import build_network_topology
            from pve_deepaudit.guest_readonly_collector import docker_inventory
            from pve_deepaudit.docker_proxy_guard import ALLOWED_PATHS, minimize_docker_response
            from test_docker_proxy_contract_p0_5 import daemon_fixture
            from test_guest_evidence_import_p0_1 import fixture

            token = Path(self.tmp.name) / "fixture-token"
            token.write_text("PBSAPIToken=synthetic@pbs!fixture:synthetic-test-only-123")
            token.chmod(0o600)
            def pbs_get(origin, path, auth, ctx, timeout):
                if path == "admin/gc":
                    raise ValueError("SYNTHETIC-PBS-ERROR-NOT-EXPORTED")
                self.assertIn(path, ("admin/verify", "admin/prune"))
                return [{"id": "SYNTHETIC-PBS-PRIVATE-JOB", "status": {
                    "last-run-state": "OK"}}], "f" * 64
            with patch("pve_deepaudit.pbs_readonly._get_json", side_effect=pbs_get) as getter:
                pbs, pbs_findings = collect_pbs_readonly("https://pbs.invalid:8007", token, self.store)
            self.assertEqual(getter.call_count, 3)
            self.assertFalse(pbs["restore_proven"])
            self.assertEqual(pbs["jobs"]["gc"]["status"], "unknown")
            self.assertEqual(pbs["jobs"]["verify"]["last_run_state_counts"]["ok"], 1)
            for row in self.collector.guests:
                label = f"{row['type']}-{row['vmid']}-config"
                if label in records:
                    row["config_evidence"] = records[label]["id"]
                    row["config"] = json.loads(records[label]["_stdout"])
            network = build_network_topology(records, self.collector.guests)
            self.assertEqual(network["status"], "partial")
            self.assertEqual([x["vlan_tag"] for x in network["guest_links"]], [123, 124])
            self.assertTrue(all(x["uplink_scope"] == "configured-links-only-not-connectivity"
                                for x in network["guest_links"]))
            sanitized = {p: json.loads(minimize_docker_response(p, daemon_fixture(p)))
                         for p in ALLOWED_PATHS}
            with patch("pve_deepaudit.guest_readonly_collector._docker_get",
                       side_effect=lambda p: (sanitized[p], "observed")) as getter:
                inventory = docker_inventory(enabled=True)
            self.assertEqual(getter.call_count, 4)
            guest_data = fixture()
            guest_data["docker"] = inventory
        else:
            pbs_source = self.store.record("pbs", "offline-synthetic-pbs-verify",
                    ["synthetic-approved-GET-summary"], "ok",
                    '{"jobs":{"verify":{"last_run_state_counts":{"ok":1}}}}',
                    "", 0, 0.01, 1024)
            pbs = {"status": "partial", "evidence_ids": [pbs_source["id"]],
                   "jobs": {"verify": {"last_run_state_counts": {"ok": 1}}},
                   "namespaces": [], "datastores": [],
                   "snapshot_integrity_proven": False}
            network = {
                "status": "partial", "evidence_ids": [records["ip-links"]["id"]],
                "guest_links": [], "edges": [], "missing": ["PVE node network unavailable"]}
        proof, findings = build_backup_proof_chain(
            records, self.collector.guests, pbs, [], {
                "status": "not-collected", "policies": [], "evidence_ids": []})
        self.assertEqual(len(disks), 2)
        self.assertEqual({x["smart_status"] for x in disks}, {"passed"})
        self.assertEqual(raid["status"], "observed")
        self.assertEqual(raid["arrays"][0]["degraded"], 1)
        self.assertEqual(proof["artifacts_listed"], 1)
        self.assertEqual(proof["guests"][0]["pve_pbs_last_verification_observation"],
                         "reported-ok-on-all-visible-artifacts")
        self.assertFalse(proof["independently_verified_restore"])
        if not combined:
            self.assertFalse(pbs["snapshot_integrity_proven"])
        self.assertEqual(smart_summary["disks_seen"], 2)

        self.host["metrics"] = {
            "disks": disks, "mdraid": raid, "smart_model_assurance": smart_summary,
            "backup_proof_chain": proof, "pbs_readonly": pbs,
        }
        self.host["topology"] = topology
        self.host["network_topology"] = network
        self.host["coverage"] = {
            "storage": {"status": "partial", "evidence_ids": [records["lsblk"]["id"]]},
            "raid": {"status": "partial", "evidence_ids": [records["mdstat"]["id"]]},
            "smart": {"status": "partial", "evidence_ids": [
                records["smart-sda"]["id"], records["smart-sdb"]["id"]]},
            "backup": {"status": "partial", "evidence_ids": proof["evidence_ids"]},
            "pbs": {"status": "partial", "evidence_ids": pbs["evidence_ids"]},
            "network": {"status": "partial", "evidence_ids": network["evidence_ids"]},
        }
        self.host["findings"] = smart_findings + findings + pbs_findings
        self.host["evidence_manifest"] = self.store.manifest()
        detailed, receipt = self.assemble(guest_data=guest_data)
        if combined:
            doc = detailed["guests"]["qemu:101"]
            self.assertEqual(doc["services"]["docker:app/db"]["volumes"], ["db-data"])
            self.assertEqual(doc["services"]["docker:app/db"]["networks"], ["internal"])
            self.assertEqual(doc["services"]["docker:app/db"]["backup_restored"], "UNKNOWN")
            self.assertIsNone(detailed["guests"]["qemu:103"]["packages"])
            self.assertIsNone(detailed["guests"]["lxc:104"]["packages"])
        host_doc = detailed["host"]
        self.assertEqual(len(host_doc["metrics"]["disks"]), 2)
        self.assertEqual(host_doc["metrics"]["mdraid"]["arrays"][0]["degraded"], 1)
        self.assertFalse(host_doc["metrics"]["backup_proof_chain"]["independently_verified_restore"])
        self.assertFalse(host_doc["restore_verified"])
        self.assertEqual(host_doc["network_topology"]["status"], "partial")
        self.assertEqual(len(host_doc["evidence_manifest"]), len(self.store.manifest()))
        self.assertEqual(set(detailed["guests"]),
                         {"qemu:101", "lxc:102", "qemu:103", "lxc:104"})
        for key in ("qemu:101", "lxc:102", "qemu:103", "lxc:104"):
            self.assertEqual(detailed["guests"][key]["relations"]["backup"]["status"],
                             "unknown")
        host_md = render_technical_markdown(host_doc)
        for section in ("Host configuration", "Disk and volume topology",
                        "Network topology", "Existing evidence manifest",
                        "Backup restore verified: NO"):
            self.assertIn(section, host_md)
        self.assertTrue(all(x["vmid"].startswith("id-hmac:") for x in receipt["items"]))
        technical = self.store.path / "technical"
        technical.mkdir(mode=0o700)
        write_technical_bundle(technical, detailed)
        write_reports(self.store.path, self.host, secret=self.runner._volume_join_key,
                      trusted_manifest=self.store.manifest())
        verified = verify_run(self.store.path)
        self.assertTrue(verified["ok"], msg=str(verified["problems"])[:1600])
        external = Path(self.tmp.name) / "external"
        external.mkdir(mode=0o700)
        export = export_safe_bundle(self.store.path, external).read_text()
        for private in (DISK_A, DISK_B, PRIVATE_PATH, "pbs-test",
                        "vzdump-qemu-101.vma.zst", "SYNTHETIC-MODEL",
                        "SYNTHETIC-PBS-PRIVATE-JOB", "SYNTHETIC-PBS-ERROR-NOT-EXPORTED",
                        "synthetic-test-only-123", "docker:app/db", "db-data"):
            self.assertNotIn(private, export)
            self.assertNotIn(private, json.dumps(detailed["external_summary"]))
        self.assertTrue(all(not any(private in x.read_text()
                                    for private in (DISK_A, DISK_B, PRIVATE_PATH))
                            for x in (self.store.path / "evidence").glob("*.json")))


if __name__ == "__main__":
    unittest.main()
