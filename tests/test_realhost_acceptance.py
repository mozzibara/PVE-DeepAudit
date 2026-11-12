"""Acceptance gate fixtures simulate PVE versions; NOT real-host verification."""
import json
from pathlib import Path
import tempfile
import unittest
from pve_deepaudit.evidence import EvidenceStore
from pve_deepaudit.realhost import evaluate_run


class RealHostAcceptanceTests(unittest.TestCase):
    def _run(self, directory, major, bad_command=False):
        store = EvidenceStore(Path(directory))
        entries = [
            ("pveversion", ["pveversion", "-v"], f"pve-manager/{major}.4.1/fixture"),
            ("nodes-list", ["pvesh", "get", "/nodes", "--output-format", "json"], "[]"),
            ("node-status", ["pvesh", "get", "/nodes/pve/status", "--output-format", "json"], "{}"),
            ("resources", ["pvesh", "get", "/cluster/resources", "--type", "vm", "--output-format", "json"], "[]"),
            ("qm-list", ["qm", "list"], " VMID NAME STATUS"),
            ("pct-list", ["pct", "list"], " VMID NAME STATUS"),
            ("node-storage", ["pvesh", "get", "/nodes/pve/storage", "--output-format", "json"], "[]"),
            ("backup-jobs", ["pvesh", "get", "/cluster/backup", "--output-format", "json"], "[]"),
            ("backup-tasks", ["pvesh", "get", "/nodes/pve/tasks", "--typefilter", "vzdump",
                              "--source", "all", "--limit", "200", "--output-format", "json"], "[]"),
            ("pve-effective-permissions", ["pvesh", "get", "/access/permissions", "--output-format", "json"], "{}"),
            ("time-sync", ["timedatectl", "show", "--property=NTP", "--property=NTPSynchronized"], "NTP=yes\nNTPSynchronized=yes\n"),
            ("pve-tfa-metadata", ["pvesh", "get", "/access/tfa", "--output-format", "json"], "{}"),
            ("pve-default-cert", ["openssl", "x509", "-in", "/etc/pve/local/pve-ssl.pem", "-noout", "-text"], "Certificate"),
            ("pve-custom-cert", ["openssl", "x509", "-in", "/etc/pve/local/pveproxy-ssl.pem", "-noout", "-text"], "Certificate"),
            ("pve-custom-cert-key-present", ["test", "-f", "/etc/pve/local/pveproxy-ssl.key"], ""),
            ("legacy-firewall-unit", ["systemctl", "is-enabled", "pve-firewall"], "disabled"),
            ("nft-firewall-unit", ["systemctl", "is-enabled", "proxmox-firewall"], "enabled"),
            ("legacy-firewall-active", ["systemctl", "is-active", "pve-firewall"], "inactive"),
            ("nft-firewall-active", ["systemctl", "is-active", "proxmox-firewall"], "active"),
            ("nft-tables", ["nft", "-j", "list", "tables"], '{"total_tables":1,"proxmox_tables":1}'),
            ("nft-ruleset", ["nft", "-j", "list", "ruleset"], '{"hook_chains":1,"rule_count":12}'),
            ("pve-live-tls", ["tls-local", "127.0.0.1:8006"],
             '{"state":"observed","sha256":"' + "a" * 64 + '"}'),
            ("pve-certificates-info", ["pvesh", "get",
                                      "/nodes/pve/certificates/info", "--output-format", "json"], "[]"),
        ]
        if bad_command:
            entries.append(("unexpected", ["pvesh", "delete", "/nodes/pve"], "oops"))
        for key, argv, stdout in entries:
            store.record("host", key, argv, "ok", stdout, "", 0, 0.1, 120000)
        report = {"summary": {"node": "pve", "guests": []},
                  "metrics": {"disks": []}, "coverage": {
                      "guest-inventory": {"status": "complete"}},
                  "topology": {}, "adapters": [], "findings": [],
                  "guest_probes_enabled": False,
                  "evidence_manifest": store.manifest()}
        store.json("report.json", report)
        return store.path

    def test_both_versions_are_only_fixture_consistent(self):
        for major in (8, 9):
            with tempfile.TemporaryDirectory() as root:
                run = self._run(root, major)
                result = evaluate_run(run, expected_major=major)
                self.assertEqual(result["state"], "needs-operator-review")
                self.assertTrue(result["integrity_ok"])
                self.assertEqual(result["observed_major"], major)

    def test_version_mismatch_rejected(self):
        with tempfile.TemporaryDirectory() as root:
            run = self._run(root, 8)
            self.assertEqual(evaluate_run(run, expected_major=9)["state"], "rejected")

    def test_disallowed_mutation_detected_even_with_valid_hashes(self):
        with tempfile.TemporaryDirectory() as root:
            run = self._run(root, 9, bad_command=True)
            result = evaluate_run(run, expected_major=9)
            self.assertEqual(result["state"], "rejected")
            self.assertTrue(result["integrity_ok"])

    def test_strict_live_host_gates_reject_unverified_context(self):
        with tempfile.TemporaryDirectory() as root:
            run = self._run(root, 9)
            for flags in ({"require_usb_smart": True}, {"require_sys_audit": True},
                          {"require_live_tls": True}, {"require_tls_san_match": True}):
                verdict = evaluate_run(run, expected_major=9, **flags)
                self.assertEqual(verdict["state"], "rejected", flags)
                self.assertTrue(verdict["blockers"])

    def test_requested_mixed_guest_fixture_is_not_faked(self):
        with tempfile.TemporaryDirectory() as root:
            run = self._run(root, 9)
            result = evaluate_run(run, expected_major=9, require_mixed_guests=True)
            self.assertEqual(result["state"], "rejected")


if __name__ == "__main__":
    unittest.main()
