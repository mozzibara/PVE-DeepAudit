"""v0.5.28 exhaustive *static* function inventory and projector boundary matrix.

Function/source inventory is not a runtime branch-coverage measurement.
Negative fixtures cover selected high-risk paths, not all branch outcomes.
"""
from __future__ import annotations

import ast
import hashlib
import hmac
import json
from pathlib import Path
import unittest

from pve_deepaudit.command import allowed
from pve_deepaudit.privacy_projection import (
    project_cluster_resources, project_network_metadata,
    project_storage_inventory, project_guest_snapshot_list,
    project_portable_report,
)

SOURCE = Path(__file__).resolve().parents[1] / "src" / "pve_deepaudit"
KEY = b"K" * 32
OTHER = b"Z" * 32


class ClosedCommandMatrix(unittest.TestCase):
    def test_mutating_commands_remain_denied(self):
        dangerous = (
            ("qm", "start", "101"),
            ("pct", "stop", "101"),
            ("pct", "destroy", "101"),
            ("pvesh", "create", "/nodes/pve/lxc", "--output-format", "json"),
            ("pvesh", "delete", "/nodes/pve/storage/local/content"),
            ("mdadm", "--assemble", "/dev/md0"),
            ("zpool", "scrub", "tank"),
            ("zfs", "set", "mountpoint=/tmp", "tank"),
            ("smartctl", "-t", "long", "/dev/sda"),
            ("smartctl", "-s", "on", "/dev/sda"),
            ("docker", "restart", "web"),
        )
        for command in dangerous:
            with self.subTest(command=command):
                self.assertFalse(allowed(command))

    def test_tightly_bounded_get_and_standby_are_still_allowlisted(self):
        self.assertTrue(allowed((
            "pvesh", "get", "/cluster/resources",
            "--type", "vm", "--output-format", "json")))
        self.assertTrue(allowed((
            "smartctl", "-j", "-a", "-n", "standby", "/dev/sda")))
        self.assertFalse(allowed((
            "pvesh", "get", "/nodes/pve/qemu/101/status/start",
            "--output-format", "json")))


class PrivacyProjectorMatrix(unittest.TestCase):
    def test_malformed_source_shapes_never_project_as_empty_success(self):
        cases = (
            (project_cluster_resources, ("{}", KEY)),
            (project_cluster_resources, ('[{"type":"qemu","vmid":true}]', KEY)),
            (project_cluster_resources, ('[{"type":"weird","vmid":101}]', KEY)),
            (project_network_metadata, ("{}", "ip-address")),
            (project_network_metadata, ('[null]', "ip-route")),
            (project_network_metadata, ("[]", "not-allowed")),
            (project_storage_inventory, ("{}", "node-storage", KEY)),
            (project_storage_inventory, ('[{"type":"dir"}]', "node-storage", KEY)),
            (project_storage_inventory, ("[]", "unapproved", KEY)),
            (project_guest_snapshot_list, ("{}", KEY)),
            (project_guest_snapshot_list, ('[{"description":"secret"}]', KEY)),
            (project_guest_snapshot_list, (json.dumps([{"name": "x"}] * 513), KEY)),
        )
        for fn, args in cases:
            with self.subTest(projector=fn.__name__, argument=str(args)[:70]):
                self.assertIsNone(fn(*args))

    def test_real_empty_and_explicit_zero_preserved_without_default_success(self):
        self.assertEqual(json.loads(project_network_metadata(
            "[]", "ip-address"))["items_observed"], 0)
        route = json.loads(project_network_metadata(
            '[{"dst":"default","gateway":"192.0.2.1"},{"dst":"198.51.100.0/24"}]',
            "ip-route"))
        self.assertEqual(route, {"items_observed": 2, "default_routes_observed": 1,
                         "scope": "bounded-network-structural-metadata-no-addresses-or-names"})
        self.assertIsNone(project_network_metadata('[null]', "ip-route"))
        self.assertEqual(json.loads(project_guest_snapshot_list(
            "[]", KEY)), [])
        data = '[{"storage":"local","type":"dir","active":0,"used":0,"total":100}]'
        projected = json.loads(project_storage_inventory(
            data, "node-storage", KEY))[0]
        self.assertEqual(projected["active"], 0)
        self.assertEqual(projected["used"], 0)
        missing = json.loads(project_storage_inventory(
            '[{"storage":"local","type":"dir"}]', "node-storage", KEY))[0]
        self.assertNotIn("active", missing)

    def test_one_run_stable_but_different_runs_unlinkable(self):
        resources = '[{"type":"qemu","vmid":101,"name":"opaque-guest"}]'
        a = project_cluster_resources(resources, KEY)
        b = project_cluster_resources(resources, KEY)
        c = project_cluster_resources(resources, OTHER)
        self.assertEqual(a, b)
        self.assertNotEqual(a, c)
        for key, projected in ((KEY, a), (KEY, b), (OTHER, c)):
            expected = hmac.new(key, b"guest-inventory-name\0opaque-guest",
                                hashlib.sha256).hexdigest()[:32]
            self.assertEqual(json.loads(projected), [{"type": "qemu", "vmid": 101,
                             "status": "unknown", "name_hmac": expected}])
            self.assertNotIn("opaque-guest", projected)
        s = '[{"storage":"opaque-store","type":"dir"}]'
        self.assertNotEqual(
            project_storage_inventory(s, "node-storage", KEY),
            project_storage_inventory(s, "node-storage", OTHER))
        snap = '[{"name":"opaque-snapshot"}]'
        self.assertNotEqual(
            project_guest_snapshot_list(snap, KEY),
            project_guest_snapshot_list(snap, OTHER))

    def test_derived_report_masks_newly_registered_raw_values(self):
        report = {
            "summary": {"guests": []},
            "metrics": {},
            "topology": {},
            "findings": [{
                "severity": "unknown", "rule_id": "TEST",
                "detail": "backend private-store network PRIVATE-ADDRESS-MARKER",
                "target": "private-store", "evidence_ids": ["1"],
            }],
        }
        out = project_portable_report(report, KEY, {
            "private-store": "storage-id-hmac:" + "a" * 32,
            "PRIVATE-ADDRESS-MARKER": "network-hmac:" + "b" * 32,
        })
        encoded = json.dumps(out)
        self.assertNotIn("private-store", encoded)
        self.assertNotIn("PRIVATE-ADDRESS-MARKER", encoded)


class CompleteFunctionShapeInventory(unittest.TestCase):
    def test_all_named_functions_in_high_risk_modules_are_enumerated(self):
        expected = {"command.py": 24, "privacy_projection.py": 25}
        for module, count in expected.items():
            with self.subTest(module=module):
                tree = ast.parse((SOURCE / module).read_text(encoding="utf-8"))
                fns = [node for node in ast.walk(tree)
                       if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))]
                self.assertEqual(len(fns), count)
                if module == "command.py":
                    # Reviewed v0.5.46 helpers: fixed local capture ceilings
                    # and exact null classification. Preserve the count gate.
                    self.assertTrue({"_capture_ceiling", "_source_null"}.issubset(
                        {x.name for x in fns}))
                    # v0.5.50 adds exactly the pre-exec failure classifier.
                    spawn = [node for node in tree.body if isinstance(node, ast.ClassDef)
                             and node.name == "CaptureNotStarted"]
                    self.assertEqual(len(spawn), 1)
                    self.assertEqual([node.name for node in spawn[0].body
                                      if isinstance(node, ast.FunctionDef)], ["__init__"])
                self.assertEqual(len(set((x.name, x.lineno) for x in fns)), count)
                self.assertTrue(all(x.end_lineno and x.end_lineno >= x.lineno
                                    for x in fns))
                self.assertGreater(sum(
                    isinstance(x, (ast.If, ast.BoolOp, ast.Try))
                    for x in ast.walk(tree)), 150 if module == "command.py" else 100)


if __name__ == "__main__":
    unittest.main()
