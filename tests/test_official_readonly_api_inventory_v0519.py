"""Audit-inventory integrity regression; does not execute upstream REST APIs."""
from __future__ import annotations

import csv
import json
from pathlib import Path
import unittest


BASE = Path(__file__).resolve().parents[1] / "docs" / "audits"
UPSTREAM = {
    "proxmox/pve-manager": (46, 139),
    "proxmox/pve-storage": (11, 30),
    "proxmox/qemu-server": (7, 39),
    "proxmox/pve-container": (4, 16),
    "proxmox/proxmox-backup": (80, 132),
}


class OfficialReadOnlyInventoryTests(unittest.TestCase):
    def test_pinned_modules_have_source_identity_and_expected_count(self):
        for path in BASE.glob("READONLY_API_*.json"):
            if path.name == "READONLY_API_1TO1_MAP_V0519.json":
                continue
            with self.subTest(path=path.name):
                doc = json.loads(path.read_text(encoding="utf-8"))
                self.assertIn(doc["upstream"], UPSTREAM)
                self.assertEqual(
                    (len(doc["files_processed"]), len(doc["entries"])),
                    UPSTREAM[doc["upstream"]],
                )
                self.assertEqual(len(set(doc["files_processed"])),
                                 len(doc["files_processed"]))
                self.assertEqual(len(doc["commit"]), 40)

    def test_356_source_get_references_have_1to1_trace(self):
        doc = json.loads((BASE / "READONLY_API_1TO1_MAP_V0519.json")
                         .read_text(encoding="utf-8"))
        rows = doc["rows"]
        self.assertEqual(len(rows), 356)
        identities = [(r["upstream"], r["file"], r["line"], r["source_symbol"])
                      for r in rows]
        self.assertEqual(len(set(identities)), len(identities))
        for row in rows:
            self.assertEqual(row["http_method"], "GET")
            self.assertTrue(row["source_url"].startswith(
                f"https://github.com/{row['upstream']}/blob/{row['upstream_commit']}/"))
            self.assertIn(row["mapping_status"], {
                "collected", "conditional-collected", "partial-alternate",
                "missing", "excluded-context", "excluded-destructive",
            })
            if row["mapping_status"] == "collected":
                self.assertIsInstance(row["deepaudit_collector"], str)
                self.assertTrue(row["deepaudit_collector"])
        expected = {
            "pve-manager": 139, "pve-storage": 30, "qemu-server": 39,
            "pve-container": 16, "proxmox-backup": 132,
        }
        self.assertEqual({k: v["total"] for k, v in doc["counts"].items()}, expected)
        self.assertEqual(sum(doc["counts"][key].get("missing", 0)
                             for key in expected), 275)

    def test_destructive_get_excluded_and_current_pbs_not_claimed(self):
        doc = json.loads((BASE / "READONLY_API_1TO1_MAP_V0519.json")
                         .read_text(encoding="utf-8"))
        matches = [r for r in doc["rows"] if
                   r["upstream"] == "proxmox/proxmox-backup"
                   and r["source_symbol"] == "DESTROY_MEDIA"]
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["mapping_status"], "excluded-destructive")
        self.assertIn("remove_media", matches[0]["safety_or_caveat"])
        self.assertIn("historical", doc["scope"].lower())

    def test_csv_matches_json_identities(self):
        doc = json.loads((BASE / "READONLY_API_1TO1_MAP_V0519.json")
                         .read_text(encoding="utf-8"))
        with (BASE / "READONLY_API_1TO1_MAP_V0519.csv").open(
                newline="", encoding="utf-8") as f:
            csv_rows = list(csv.DictReader(f))
        self.assertEqual(len(csv_rows), len(doc["rows"]))
        for actual, expected in zip(csv_rows, doc["rows"]):
            self.assertEqual(actual["source_url"], expected["source_url"])
            self.assertEqual(actual["mapping_status"], expected["mapping_status"])


if __name__ == "__main__":
    unittest.main()
