"""One-to-one allowlisted command/registered evidence projector coverage (v0.5.29).

All witness commands are matched and projected in isolation. No PVE, USB,
storage, VM, LXC or hardware command is executed.
"""
from __future__ import annotations

import re
import hashlib
import hmac
import unittest

from pve_deepaudit.command import (
    STATIC, GUEST_PROBES, PVE_PATHS, allowed,
    _bound_pve_probe_name, SafeRunner,
)
from pve_deepaudit.evidence_routes import (
    STATIC_ROUTES, PVE_FIXED_ROUTES, PVE_DYNAMIC_ROUTES,
    projection_route,
)


UPID = "UPID:pve:00000111:00000122:00000133:vzdump:101:root@pam:"

# Representative real paths for each symbolic allowed PVE_PATHS regex.
# Also includes PVE QEMU/LXC task and filesystem distinct GET patterns.
PVE_WITNESSES = (
    "/cluster/resources",
    "/nodes",
    "/cluster/backup",
    "/cluster/backup/job_a",
    "/cluster/backup/job_a/included_volumes",
    "/cluster/backup-info/not-backed-up",
    "/cluster/status",
    "/cluster/ha/status/current",
    "/cluster/ha/resources",
    "/cluster/ceph/status",
    "/nodes/pve/replication",
    "/cluster/firewall/options",
    "/cluster/firewall/rules",
    "/access/users",
    "/nodes/pve/certificates/info",
    "/access/tfa",
    "/cluster/sdn/vnets",
    "/cluster/sdn/zones",
    "/access/users/private_user@pam/token",
    "/access/permissions",
    "/storage",
    "/access/acl",
    "/nodes/pve/network",
    "/nodes/pve/firewall/options",
    "/nodes/pve/firewall/rules",
    "/nodes/pve/disks/list",
    "/nodes/pve/status",
    "/nodes/pve/storage",
    "/nodes/pve/storage/local/status",
    "/nodes/pve/tasks",
    f"/nodes/pve/tasks/{UPID}/status",
    f"/nodes/pve/tasks/{UPID}/log",
    "/nodes/pve/storage/local/content",
    "/nodes/pve/qemu/101/config",
    "/nodes/pve/qemu/101/pending",
    "/nodes/pve/qemu/101/status/current",
    "/nodes/pve/qemu/101/snapshot",
    "/nodes/pve/qemu/101/snapshot/snap_a/config",
    "/nodes/pve/lxc/101/snapshot",
    "/nodes/pve/lxc/101/snapshot/snap_b/config",
    "/nodes/pve/lxc/101/interfaces",
    "/nodes/pve/lxc/101/config",
    "/nodes/pve/lxc/101/pending",
    "/nodes/pve/lxc/101/status/current",
    "/nodes/pve/qemu/101/agent/get-osinfo",
    "/nodes/pve/qemu/101/agent/get-fsinfo",
    "/nodes/pve/qemu/101/agent/get-disks",
    "/nodes/pve/qemu/101/agent/get-diskstats",
    "/nodes/pve/qemu/101/agent/network-get-interfaces",
)


def witness_args(path: str) -> tuple[str, ...]:
    if path.endswith("/content"):
        suffix = ("--content", "images", "--output-format", "json")
    elif path.endswith("/rrddata"):
        suffix = ("--timeframe", "day", "--cf", "AVERAGE",
                  "--output-format", "json")
    else:
        suffix = ("--output-format", "json")
    return ("pvesh", "get", path, *suffix)


def witness_name(runner: SafeRunner, argv: tuple[str, ...]) -> str:
    from pve_deepaudit.official_backup_inclusion import job_token
    path = argv[2]
    result = _bound_pve_probe_name(argv)
    if result is not None:
        if result in ("backup-task-status-", "backup-task-log-"):
            return result + "0"
        return result
    if path.endswith("/included_volumes"):
        return "backup-included-" + job_token(runner._volume_join_key,
                                             path.split("/")[3])
    if re.fullmatch(r"/cluster/backup/[A-Za-z0-9_-]+", path):
        return "backup-job-detail-" + job_token(
            runner._volume_join_key, path.rsplit("/", 1)[1])
    if re.fullmatch(r"/nodes/pve/storage/[^/]+/status", path):
        storage = path.split("/")[4]
        return "storage-status-" + hmac.new(runner._volume_join_key,
                                          ("pve-storage-selector\0" + storage).encode("utf-8"),
                                          hashlib.sha256).hexdigest()[:24]
    if path.endswith("/content"):
        return "volume-content-images-" + path.split("/")[4]
    if path.endswith("/config") and "/snapshot/" in path:
        segments = path.split("/")
        kind, vmid, snap = segments[3], segments[4], segments[6]
        return f"{kind}-{vmid}-snapshot-config-" + hmac.new(
            runner._volume_join_key, ("pve-snapshot-name\0" + snap).encode("utf-8"),
            hashlib.sha256).hexdigest()[:24]
    raise AssertionError("Missing dynamic witness for " + path)


class ClosedRegistryMatrix(unittest.TestCase):
    def test_exactly_all_static_commands_have_unique_bound_route(self):
        self.assertEqual(STATIC, set(STATIC_ROUTES))
        self.assertEqual(len(STATIC), len(STATIC_ROUTES))
        names = [x[0] for x in STATIC_ROUTES.values()]
        self.assertEqual(len(names), len(set(names)))
        for argv, (name, route) in STATIC_ROUTES.items():
            with self.subTest(argv=argv):
                self.assertTrue(allowed(argv))
                self.assertEqual(projection_route(argv, name), route)
                with self.assertRaises(ValueError):
                    projection_route(argv, name + "-alias")

    def test_all_five_guest_readonly_commands_have_projector_route(self):
        self.assertEqual(len(GUEST_PROBES), 5)
        suffixes = {
            ("cat", "/etc/os-release"): "os",
            ("uname", "-a"): "uname",
            ("df", "-P"): "df",
            ("systemctl", "--failed", "--no-pager", "--plain"): "services",
            ("docker", "ps", "-a", "--format", "{{json .}}"): "docker",
        }
        self.assertEqual(set(suffixes), GUEST_PROBES)
        for args, suffix in suffixes.items():
            command = ("pct", "exec", "101", "--", *args)
            with self.subTest(args=args):
                self.assertTrue(allowed(command, guest_enabled=True))
                self.assertEqual(projection_route(
                    command, "lxc-101-" + suffix),
                    "docker" if suffix == "docker" else "opaque")

    def test_every_authorized_pve_get_path_pattern_has_witness_and_route(self):
        import tempfile
        from pathlib import Path
        from pve_deepaudit.evidence import EvidenceStore
        unmatched = [pattern for pattern in PVE_PATHS
                     if not any(re.fullmatch(pattern, path)
                                for path in PVE_WITNESSES)]
        self.assertEqual(unmatched, [])
        with tempfile.TemporaryDirectory() as tmp:
            runner = SafeRunner(EvidenceStore(Path(tmp)))
            for path in PVE_WITNESSES:
                with self.subTest(path=path):
                    argv = witness_args(path)
                    self.assertTrue(allowed(argv), path)
                    name = witness_name(runner, argv)
                    projector = projection_route(argv, name)
                    self.assertTrue(projector)
                    self.assertTrue(
                        name in PVE_FIXED_ROUTES or
                        sum(bool(re.fullmatch(p, name))
                            for p, _ in PVE_DYNAMIC_ROUTES) == 1)

    def test_pve_optional_route_families_outside_common_get_patterns(self):
        import tempfile
        from pathlib import Path
        from pve_deepaudit.evidence import EvidenceStore
        from pve_deepaudit.pool_membership_assurance import pool_hash
        from pve_deepaudit.storage_detail_preview import (
            volume_evidence_name, preview_evidence_name,
        )
        with tempfile.TemporaryDirectory() as tmp:
            runner = SafeRunner(EvidenceStore(Path(tmp)))
            cases = [
                (("pvesh", "get", "/pools", "--poolid", "PRIVATEPOOL",
                  "--output-format", "json"),
                 "pool-members-" + pool_hash(runner._volume_join_key, "PRIVATEPOOL"),
                 "pool-members"),
                (("pvesh", "get", "/nodes/pve/rrddata", "--timeframe", "day",
                  "--cf", "AVERAGE", "--output-format", "json"),
                 "node-rrd-day", "rrd"),
            ]
            for command, name, route in cases:
                self.assertTrue(allowed(command), command)
                self.assertEqual(projection_route(command, name), route)
            # Backend-specific GETs require independent opt-ins; this test
            # verifies their route registration, never the backend itself.
            vol = "local:backup/vzdump-qemu-101.vma.zst"
            argv = ("pvesh", "get",
                    "/nodes/pve/storage/local/content/backup/vzdump-qemu-101.vma.zst",
                    "--output-format", "json")
            self.assertFalse(allowed(argv))
            self.assertTrue(allowed(argv, volume_detail_enabled=True))
            self.assertEqual(projection_route(argv, volume_evidence_name(
                runner._volume_join_key, vol)), "volume-detail")
            preview = "local:qemu:101"
            pargv = ("pvesh", "get", "/nodes/pve/storage/local/prunebackups",
                     "--type", "qemu", "--vmid", "101", "--output-format", "json")
            self.assertFalse(allowed(pargv))
            self.assertTrue(allowed(pargv, prune_preview_enabled=True))
            self.assertEqual(projection_route(pargv, preview_evidence_name(
                runner._volume_join_key, preview)), "prune-preview")

    def test_all_static_routes_persist_only_bounded_evidence(self):
        from pathlib import Path
        import json
        import tempfile
        from unittest.mock import patch
        from pve_deepaudit.evidence import EvidenceStore
        secret = "PRIVATE-ALL-STATIC-SECRET-99"
        with tempfile.TemporaryDirectory() as tmp:
            store = EvidenceStore(Path(tmp))
            runner = SafeRunner(store)
            for argv, (name, route) in STATIC_ROUTES.items():
                with self.subTest(argv=argv):
                    if argv[0] == "tls-local":
                        with patch("pve_deepaudit.tls_probe.local_tls_fingerprint",
                                   return_value={"state": "observed",
                                                 "sha256": "a" * 64,
                                                 "unexpected": secret}):
                            record = runner.run("host", name, argv)
                    else:
                        with patch("pve_deepaudit.command.shutil.which",
                                   return_value="/usr/bin/mock"):
                            with patch("pve_deepaudit.command.bounded_capture",
                                       return_value=(secret, secret, 0,
                                                     False, False)):
                                record = runner.run("host", name, argv)
                    persisted = (store.path / record["path"]).read_text()
                    self.assertNotIn(secret, persisted)
                    if route == "opaque":
                        if record["status"] == "ok":
                            envelope = json.loads(json.loads(persisted)["stdout"])
                            self.assertFalse(envelope["interpreted"])
                            self.assertFalse(envelope["raw_evidence_persisted"])

    def test_all_pve_get_witnesses_preserve_no_raw_source_or_stderr(self):
        from pathlib import Path
        import tempfile
        from unittest.mock import patch
        from pve_deepaudit.evidence import EvidenceStore
        secret = "PRIVATE-ALL-PVE-SECRET-79"
        with tempfile.TemporaryDirectory() as tmp:
            store = EvidenceStore(Path(tmp))
            runner = SafeRunner(store)
            for path in PVE_WITNESSES:
                with self.subTest(path=path):
                    argv = witness_args(path)
                    name = witness_name(runner, argv)
                    with patch("pve_deepaudit.command.shutil.which",
                               return_value="/usr/bin/mock"):
                        with patch("pve_deepaudit.command.bounded_capture",
                                   return_value=(secret, secret, 0,
                                                 False, False)):
                            row = runner.run("guest", name, argv)
                    saved = (store.path / row["path"]).read_text()
                    self.assertNotIn(secret, saved)
                    self.assertNotIn("private_user@pam", saved)
                    self.assertNotIn(UPID, saved)
                    # No report claims can be justified from invalid API
                    # source syntax: projection must fail or remain opaque.
                    if projection_route(argv, name) == "opaque":
                        self.assertEqual(row["status"], "ok")
                    else:
                        self.assertNotEqual(row["status"], "ok")

    def test_device_probe_variants_cannot_alias_a_different_device(self):
        all_smart = (
            ("-j", "-a"),
            ("-j", "-a", "-n", "standby"),
            ("-j", "-a", "-d", "sat"),
            ("-j", "-a", "-n", "standby", "-d", "sat"),
        )
        for flags in all_smart:
            for dev in ("/dev/sda", "/dev/nvme0n1"):
                command = ("smartctl", *flags, dev)
                with self.subTest(command=command):
                    self.assertTrue(allowed(command))
                    self.assertEqual(projection_route(
                        command, ("smart-sat-" if "-d" in flags
                                  else "smart-") + dev[5:]), "smartctl")
        for command, name, route in (
            (("udevadm", "info", "--query=property",
              "--name=/dev/sda"), "udev-sda", "udev"),
            (("nvme", "smart-log", "/dev/nvme0n1"), "nvme-nvme0n1", "nvme-cli"),
            (("mdadm", "--detail", "/dev/md0"), "mdadm-md0", "opaque"),
        ):
            self.assertTrue(allowed(command))
            self.assertEqual(projection_route(command, name), route)
        with self.assertRaises(ValueError):
            projection_route(("mdadm", "--detail", "/dev/md0"),
                             "mdadm-md1")


if __name__ == "__main__":
    unittest.main()
