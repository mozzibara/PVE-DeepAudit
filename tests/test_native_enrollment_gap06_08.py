"""GAP-06–08: exact operator planning and one-shot update contract, no live PVE."""
import json
import sys
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ops/native"))


def fixture():
    return {
        "schema": "pve-deepaudit-native-update-observation-v1",
        "reviewed_commit": "b"*40, "kit_manifest": "c"*64,
        "installed": {"commit":"a"*40, "release_id":"v0.5.45-"+"a"*12,
                      "control_manifest":"d"*64, "release_manifest":"e"*64,
                      "control_signers":"f"*64, "release_signers":"0"*64},
        "preflight": {"schema":"pve-deepaudit-native-preflight-v1",
                      "mode":"READ_ONLY_NO_INSTALL","installation_authorized":False,
                      "automatic_deployment_enabled":False,"trust_verified":False,
                      "live_pve_acceptance_complete":False,"status":"OPERATOR_REVIEW_REQUIRED",
                      "checks":{"pve_marker_present":True,"fixed_binaries_present":True,
                                "python_supported":True,"root_observation":True,
                                "project_services_inactive":True,"audit_space_at_least_1gib":True,
                                "protected_install_parents":True,"pve_major":9,
                                "guest_inventory_counts":{"qemu":2,"lxc":1}}},
        "guests":[{"type":"qemu","vmid":"101","state":"running"},
                  {"type":"qemu","vmid":"102","state":"stopped"},
                  {"type":"lxc","vmid":"103","state":"running"}],
        "guest_transport":{"status":"CONFIGURED_UNVERIFIED","profile_sha256":"1"*64,"local_binding_sha256":"7"*64,
                           "bindings":[{"type":"qemu","vmid":"101",
                                        "address":"192.168.77.9","certificate_sha256":"2"*64}]},
        "pbs":{"status":"CONFIGURED_UNVERIFIED","profile_sha256":"3"*64,"local_binding_sha256":"8"*64,
               "scope_count":1,"namespace_children":False},
    }


class NativeUpdatePlanTests(unittest.TestCase):
    def test_gap06_safe_output_never_contains_targets_or_trust_pins(self):
        import native_enrollment as en
        ob = fixture()
        summary = en.safe_observation(ob)
        raw = json.dumps(summary)
        for secret in ("192.168.77.9",'"101"','"102"','"103"', "2"*64, "f"*64, "3"*64):
            self.assertNotIn(secret, raw)
        self.assertEqual(summary["discovered"],3)
        self.assertEqual(summary["registered"],1)
        self.assertEqual(summary["running_unregistered"],1)
        self.assertFalse(summary["live_guest_verified"])
        self.assertFalse(summary["live_pbs_verified"])

    def test_gap07_plan_binds_all_discovered_identities_and_requires_explicit_limit(self):
        import native_enrollment as en
        ob = fixture()
        with self.assertRaises(ValueError):
            en.make_plan(ob, allow_limited=False)
        plan = en.make_plan(ob, allow_limited=True)
        self.assertEqual(plan["guest_tls"], True)
        self.assertEqual(plan["pbs_enabled"],True)
        self.assertEqual(len(plan["targets"]),3)
        self.assertEqual({r["vmid"]:r["action"] for r in plan["targets"]},
                         {"101":"VERIFY_EXISTING","102":"NOT_RUNNING",
                          "103":"OPERATOR_ENROLL_OR_UNKNOWN"})
        changed=fixture()
        changed["guest_transport"]["bindings"][0]["certificate_sha256"]="4"*64
        self.assertNotEqual(en.plan_digest(plan),en.plan_digest(en.make_plan(changed,allow_limited=True)))
        for invalid in ("extra", "duplicate", "stale"):
            bad=fixture()
            if invalid=="extra":
                bad["guests"][0]["secret"]="PRIVATE"
            elif invalid=="duplicate":
                bad["guests"].append(bad["guests"][0])
            else:
                bad["guest_transport"]["bindings"][0]["vmid"]="999"
            with self.assertRaises(ValueError):
                en.make_plan(bad,allow_limited=True)

    def test_gap08_approval_scope_replay_and_drift(self):
        import native_enrollment as en
        ob=fixture()
        plan=en.make_plan(ob,allow_limited=True)
        digest=en.plan_digest(plan)
        changed=fixture()
        changed["pbs"]["profile_sha256"]="5"*64
        with self.assertRaises(ValueError):
            en.check_scope(plan,changed)
        en.check_scope(plan,ob)
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            confirm="UPDATE_AND_AUDIT:"+"a"*40+":"+"b"*40+":"+digest
            with self.assertRaises(ValueError):
                en.reserve_attempt(root,plan,"6"*64,"wrong")
            marker=en.reserve_attempt(root,plan,"6"*64,confirm)
            self.assertTrue(marker.is_file())
            self.assertEqual(json.loads(marker.read_bytes())["plan_sha256"],digest)
            with self.assertRaises((OSError,ValueError)):
                en.reserve_attempt(root,plan,"6"*64,confirm)
            changed_plan=en.make_plan(changed,allow_limited=True)
            with self.assertRaises((OSError,ValueError)):
                en.reserve_attempt(root,changed_plan,"6"*64,
                    "UPDATE_AND_AUDIT:"+"a"*40+":"+"b"*40+":"+en.plan_digest(changed_plan))
            audit=en.consume_audit(root,plan,"6"*64)
            self.assertTrue(audit.is_file())
            with self.assertRaises((OSError,ValueError)):
                en.consume_audit(root,plan,"6"*64)
