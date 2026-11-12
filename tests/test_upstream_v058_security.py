"""Feature UP51-privileged-mount and UP04-token-policy: read-only negative cases."""
import json
import unittest

from pve_deepaudit.lxc_mount_assurance import (
    inspect_lxc_config, lxc_mount_findings, lxc_mount_inventory
)
from pve_deepaudit.root_token_assurance import (
    ROOT_KEY, root_token_metrics, root_token_findings
)
from pve_deepaudit.health import guest_checks, security_checks


def guest(unpriv="0", **kwargs):
    return {
        "type": "lxc", "vmid": "101", "config_evidence": "0010",
        "config": {"unprivileged": unpriv, **kwargs}
    }


def record(eid, obj, status="ok"):
    return {"id": eid, "status": status, "truncated": False,
            "_stdout": json.dumps(obj)}


class LxcSecurityTests(unittest.TestCase):
    def test_privileged_bind_and_device_mounts_reported_without_path_leak(self):
        g = guest("0",
                  mp0="/mnt/PRIVATE-HOST-PATH,mp=/PRIVATE-GUEST-PATH,ro=0",
                  mp1="/dev/disk/by-id/PRIVATE-SERIAL,mp=/dev/nas,ro=1",
                  mp2="local-lvm:vm-101-disk-2,mp=/data")
        summary = inspect_lxc_config(g)
        # No lxc.idmap was supplied: mount syntax observed, ID mapping UNKNOWN.
        self.assertEqual(summary["status"], "partial")
        self.assertEqual([m["kind"] for m in summary["mounts"]],
                         ["bind", "device", "managed-volume"])
        self.assertEqual([m["readonly_configured"] for m in summary["mounts"]],
                         [False, True, None])
        found = lxc_mount_findings(g)
        codes = {f["rule_id"] for f in found}
        self.assertIn("LXC_PRIVILEGED_BIND_MOUNT", codes)
        self.assertIn("LXC_DEVICE_MOUNT_CONFIGURED", codes)
        self.assertIn("LXC_MOUNT_WRITE_CONFIGURED", codes)
        text = json.dumps({"summary": summary, "findings": found})
        for secret in ("PRIVATE-HOST-PATH", "PRIVATE-GUEST-PATH", "PRIVATE-SERIAL"):
            self.assertNotIn(secret, text)
        self.assertTrue(all(f["evidence_ids"] == ["0010"] for f in found))

    def test_unprivileged_bind_is_not_reported_as_privileged(self):
        g = guest("1", mp0="/mnt/private,mp=/data,ro=1")
        self.assertEqual(lxc_mount_findings(g), [])
        findings = guest_checks([g])
        self.assertNotIn("LXC_PRIVILEGED_BIND_MOUNT", {f["rule_id"] for f in findings})

    def test_absent_flag_is_not_claimed_confirmed_privilege(self):
        g = guest(mp0="/var/lib/private,mp=/private")
        del g["config"]["unprivileged"]
        info = inspect_lxc_config(g)
        self.assertEqual(info["mode"], "default-unprivileged-not-observed")
        self.assertEqual(info["status"], "partial")
        self.assertIn("LXC_BIND_PRIVILEGE_UNVERIFIED",
                      {f["rule_id"] for f in lxc_mount_findings(g)})

    def test_malformed_modes_malformed_mount_and_float_do_not_claim_safe(self):
        for value in ("broken", -1, 1.0, None):
            with self.subTest(mode=repr(value)):
                g = guest(value, mp0="/mnt/a,mp=/data,ro=3")
                obs = inspect_lxc_config(g)
                self.assertEqual(obs["status"], "partial")
                self.assertIn("LXC_MOUNT_TYPE_UNKNOWN",
                              {f["rule_id"] for f in lxc_mount_findings(g)})
                self.assertNotIn("LXC_PRIVILEGED_BIND_MOUNT",
                                 {f["rule_id"] for f in lxc_mount_findings(g)})

    def test_missing_config_is_unavailable_and_not_safe(self):
        g = guest()
        g["config"] = None
        self.assertEqual(inspect_lxc_config(g)["status"], "unavailable")
        self.assertEqual(lxc_mount_findings(g), [])
        self.assertIn("GUEST_CONFIG_UNKNOWN",
                      {f["rule_id"] for f in guest_checks([g])})

    def test_bounded_mount_inventory_truncation_is_partial(self):
        many_mounts = {f"mp{i}": f"/mnt/host{i},mp=/mnt/ct{i}"
                       for i in range(101)}
        summary = inspect_lxc_config(guest("1", **many_mounts))
        self.assertEqual(summary["status"], "partial")
        self.assertTrue(summary["mount_list_truncated"])
        self.assertEqual(len(summary["mounts"]), 100)
        guests = [guest("1") for _ in range(1025)]
        full = lxc_mount_inventory(guests)
        self.assertEqual(full["status"], "partial")
        self.assertTrue(full["truncated"])
        self.assertEqual(len(full["guests"]), 1024)

    def test_no_mount_probes_or_runtime_escape_claim(self):
        guests = [guest("0", mp0="/host/secrets,mp=/container/secrets"),
                  guest("1", mp0="local:vm-200-disk-0,mp=/data")]
        out = lxc_mount_inventory(guests)
        self.assertEqual(len(out["guests"]), 2)
        self.assertIn("no effective mounts", out["scope"])
        self.assertNotIn("/host/secrets", json.dumps(out))
        self.assertEqual(out["status"], "observed-config-only")


class RootTokenSecurityTests(unittest.TestCase):
    def test_root_token_hash_selector_and_safe_policy_warning(self):
        self.assertTrue(ROOT_KEY.startswith("token-metadata-"))
        self.assertNotIn("root@pam", ROOT_KEY)
        r = record("9", {"count": 3, "unrestricted": 1,
                         "no_expiry": 2, "uncertain": 0})
        observed = root_token_metrics({ROOT_KEY: r})
        self.assertEqual(observed["status"], "observed-visible-scope")
        self.assertFalse(observed["absence_proven"])
        codes = {x["rule_id"] for x in root_token_findings(observed)}
        self.assertEqual(codes, {"PVE_ROOT_TOKENS_VISIBLE",
                                 "PVE_ROOT_TOKEN_NOT_PRIVSEP",
                                 "PVE_ROOT_TOKEN_NONEXPIRING"})
        self.assertTrue(all(x["evidence_ids"] == ["9"]
                            for x in root_token_findings(observed)))
        self.assertNotIn("secret", json.dumps(observed))
        self.assertIn("PVE_ROOT_TOKEN_NOT_PRIVSEP",
                      {x["rule_id"] for x in security_checks({ROOT_KEY: r})})

    def test_zero_visible_tokens_never_certifies_global_absence(self):
        observed = root_token_metrics({ROOT_KEY: record("3", {
            "count": 0, "unrestricted": 0, "no_expiry": 0, "uncertain": 0})})
        self.assertEqual(observed["token_count"], 0)
        self.assertFalse(observed["absence_proven"])
        self.assertEqual(root_token_findings(observed), [])

    def test_missing_root_user_or_denied_scope_is_unknown(self):
        for records in ({}, {ROOT_KEY: record("2", {}, status="error")}, {
            ROOT_KEY: record("1", {"count": 1, "unrestricted": 2,
                                   "no_expiry": 0, "uncertain": 0})}):
            with self.subTest(records=list(records)):
                metric = root_token_metrics(records)
                self.assertEqual(metric["status"], "unknown")
                self.assertIn("PVE_ROOT_TOKEN_SCOPE_UNKNOWN",
                              {x["rule_id"] for x in root_token_findings(metric)})

    def test_malformed_types_and_ambiguous_fields_never_trust(self):
        for value in (True, "1", -1, 1001, 0.5, None):
            with self.subTest(field=value):
                metric = root_token_metrics({ROOT_KEY: record("1", {
                    "count": 1, "unrestricted": value,
                    "no_expiry": 0, "uncertain": 0})})
                self.assertEqual(metric["status"], "unknown")

    def test_present_unknown_flags_do_not_become_proven_safe(self):
        metric = root_token_metrics({ROOT_KEY: record("3", {
            "count": 1, "unrestricted": 0, "no_expiry": 0,
            "uncertain": 1})})
        self.assertIn("PVE_ROOT_TOKEN_METADATA_UNKNOWN",
                      {x["rule_id"] for x in root_token_findings(metric)})


if __name__ == "__main__":
    unittest.main()
