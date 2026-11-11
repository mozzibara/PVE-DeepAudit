"""Proxmox VM and LXC snapshot API semantics and redacted report identifiers."""
import unittest
from datetime import datetime, timezone

from pve_deepaudit.command import allowed
from pve_deepaudit.health import guest_checks


NOW = datetime(2026, 11, 11, tzinfo=timezone.utc)


class SnapshotAuditTests(unittest.TestCase):
    def test_old_snapshots_are_independent_findings(self):
        guest = {
            "type": "qemu", "vmid": "101", "status": "stopped",
            "config": {}, "config_evidence": "1001",
            "snapshot_status": "ok", "snapshot_evidence": "1002",
            "snapshots": [
                {"name_hash": "AAA", "created_unix": int(NOW.timestamp()) - 45 * 86400},
                {"name_hash": "BBB", "created_unix": int(NOW.timestamp()) - 90 * 86400},
            ],
        }
        findings = guest_checks([guest], now=NOW, max_snapshot_age_days=30)
        old = [f for f in findings if f["rule_id"] == "GUEST_SNAPSHOT_STALE"]
        self.assertEqual(len(old), 2)
        self.assertEqual({f["target"] for f in old},
                         {"qemu/101/snapshot/AAA", "qemu/101/snapshot/BBB"})
        self.assertTrue(all(f["evidence_ids"] == ["1002"] for f in old))
        disabled = guest_checks([guest], now=NOW, max_snapshot_age_days=0)
        self.assertFalse(any(f["rule_id"] == "GUEST_SNAPSHOT_STALE" for f in disabled))

    def test_failed_snapshot_enumeration_remains_unknown(self):
        guest = {
            "type": "lxc", "vmid": "200", "status": "stopped",
            "config": {"unprivileged": "1"},
            "config_evidence": "42",
            "snapshot_status": "unavailable", "snapshot_evidence": "43",
        }
        findings = guest_checks([guest], now=NOW)
        f = [x for x in findings if x["rule_id"] == "GUEST_SNAPSHOT_UNKNOWN"]
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0]["severity"], "unknown")

    def test_read_only_snapshot_routes(self):
        for kind in ("lxc", "qemu"):
            path = f"/nodes/pve/{kind}/100/snapshot"
            self.assertTrue(allowed(("pvesh", "get", path, "--output-format", "json")))
            self.assertFalse(allowed(("pvesh", "create", path, "--output-format", "json")))


if __name__ == "__main__":
    unittest.main()
