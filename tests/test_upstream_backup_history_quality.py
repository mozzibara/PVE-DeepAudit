"""Pulse per-node complete/reason backup history semantics for bounded PVE task pages."""
import json
import unittest
from pve_deepaudit.backup_history_quality import backup_history_quality


def r(i, obj):
    return {"id": i, "status": "ok", "truncated": False,
            "_stdout": json.dumps(obj)}


class BackupHistoryQualityTests(unittest.TestCase):
    def test_empty_but_authorized_window_not_lifetime(self):
        data = {"backup-tasks": r("1", []),
                "pve-effective-permissions": r("2", {"/nodes/pve": {"Sys.Audit": 1}})}
        # v0.5.11 requires a pinned until boundary for observed-window.
        q = backup_history_quality(data, "pve", 1790000000, 1790000100)
        self.assertEqual(q["status"], "observed-window")
        self.assertFalse(q["gap_free_proven"])
        self.assertFalse(q["lifetime_history_complete"])
        self.assertFalse(q["restore_proven"])

    def test_missing_permissions_and_pages_are_partial(self):
        data = {"backup-tasks": r("1", [{"type": "vzdump", "upid":
                 f"UPID:pve:{i+1:08X}:00000001:673387C4:vzdump:101:root@pam:"}
                 for i in range(200)]),
                "pve-effective-permissions": r("2", {})}
        q = backup_history_quality(data, "pve", None)
        self.assertEqual(q["status"], "partial")
        self.assertIn("sys-audit-unconfirmed", q["reasons"])
        self.assertIn("bounded-page-limit", q["reasons"])
        self.assertIn("failed-or-truncated-page", q["reasons"])
        self.assertIn("window-start-not-recorded", q["reasons"])

if __name__ == "__main__":
    unittest.main()
