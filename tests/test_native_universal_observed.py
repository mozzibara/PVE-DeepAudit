"""UVE-04/05/10/11: bind existing Native observations without claiming live trust."""
import copy
import json
from pathlib import Path
import unittest

from test_native_enrollment_gap06_08 import fixture
from test_native_universal_lifecycle import profile, binding, state, inventory, guest, intent


def scenario(configured=True):
    import native_universal as u
    ob = fixture()
    checks = ob["preflight"]["checks"]
    checks.update({f"directory_{i}": "PASS" for i in range(6)})
    checks.update({f"trust_metadata_{i}": "PASS" for i in range(3)})
    checks["pbs_storage_count"] = 1 if configured else 0
    p = profile(Path("/tmp/fixture-observed"))
    p["source"]["manifest_sha256"] = ob["kit_manifest"]
    g = {**binding(commit="a"*40), **ob["guest_transport"]["bindings"][0]}
    prior = state([g], commit="a"*40)
    rows = [guest(g)]
    for row in ob["guests"][1:]:
        rows.append({**row, "incarnation": None, "address": None,
                     "os_id": None, "python_supported": None, "systemd_present": None})
    raw = None
    if configured:
        doc = {"schema": "pve-deepaudit-native-pbs-v2",
               "url": "https://pbs.example.test:8007",
               "snapshot_targets": ["backup"], "namespace_children": False}
        raw = json.dumps(doc, indent=2).encode() + b"\n"
        prior["pbs_profile_sha256"] = u.pbs_digest(doc)
        ob["pbs"]["profile_sha256"] = u.kit.sha(raw)
    else:
        ob["pbs"] = {"status": "MISSING", "profile_sha256": None,
                     "local_binding_sha256": None, "scope_count": 0, "namespace_children": False}
    inv = inventory(*rows, pbs_count=checks["pbs_storage_count"])
    plan = u.make_plan(p, prior, inv, intent(), issued=1000, expires=1300)
    return plan, ob, raw


class NativeObservationBindingTests(unittest.TestCase):
    def test_reconcile_exact_native_projection_and_raw_pbs(self):
        import native_universal as u
        plan, ob, raw = scenario()
        receipt = u.reconcile_observation(plan, ob, pbs_raw=raw, now=1100)
        self.assertEqual(receipt["status"], "NATIVE_OBSERVATION_RECONCILED_REVIEW_ONLY")
        self.assertEqual(receipt["plan_sha256"], u.plan_digest(plan))
        self.assertEqual(receipt["observation_sha256"], u.kit.sha(u.kit.canonical(ob)))
        self.assertFalse(receipt["signature_verified"])
        self.assertFalse(receipt["live_guest_verified"])
        self.assertFalse(receipt["live_pbs_verified"])
        self.assertFalse(receipt["provisioning_authorized"])
        self.assertNotIn("192.168.77.9", json.dumps(receipt))
        self.assertNotIn("pbs.example.test", json.dumps(receipt))

    def test_observation_drift_and_expiry(self):
        import native_universal as u
        plan, ob, raw = scenario()
        receipt = u.reconcile_observation(plan, ob, pbs_raw=raw, now=1100)
        self.assertEqual(u.recheck_observation(receipt, plan, ob, pbs_raw=raw, now=1101), receipt)
        for change in ("source", "installed", "inventory", "binding", "metadata", "pbs_count", "blocked", "unknown_count"):
            changed = copy.deepcopy(ob)
            if change == "source":
                changed["kit_manifest"] = "a"*64
            elif change == "installed":
                changed["installed"]["commit"] = "d"*40
                changed["installed"]["release_id"] = "v0.5.45-"+"d"*12
            elif change == "inventory":
                changed["guests"][0]["state"] = "stopped"
            elif change == "binding":
                changed["guest_transport"]["bindings"][0]["certificate_sha256"] = "a"*64
            elif change == "metadata":
                changed["guest_transport"]["local_binding_sha256"] = "a"*64
            elif change == "pbs_count":
                changed["preflight"]["checks"]["pbs_storage_count"] = 0
            elif change == "blocked":
                changed["preflight"]["checks"]["directory_0"] = "BLOCKED"
            else:
                del changed["preflight"]["checks"]["pbs_storage_count"]
            with self.subTest(change=change), self.assertRaises(ValueError):
                u.recheck_observation(receipt, plan, changed, pbs_raw=raw, now=1101)
        with self.assertRaises(ValueError):
            u.recheck_observation(receipt, plan, ob, pbs_raw=raw, now=1301)

    def test_pbs_raw_identity_and_schema_not_just_canonical_digest(self):
        import native_universal as u
        plan, ob, raw = scenario()
        for bad in (None, u.kit.canonical(json.loads(raw)),
                    raw.replace(b'"backup"', b'"other"')):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                u.reconcile_observation(plan, ob, pbs_raw=bad, now=1100)
        changed = copy.deepcopy(ob)
        changed["pbs"]["scope_count"] = 2
        with self.assertRaises(ValueError):
            u.reconcile_observation(plan, changed, pbs_raw=raw, now=1100)

    def test_missing_pbs_and_replayed_or_forged_receipt(self):
        import native_universal as u
        plan, ob, raw = scenario(False)
        receipt = u.reconcile_observation(plan, ob, pbs_raw=raw, now=1100)
        self.assertFalse(receipt["live_pbs_verified"])
        with self.assertRaises(ValueError):
            u.reconcile_observation(plan, ob, pbs_raw=b"{}", now=1100)
        with self.assertRaises(ValueError):
            u.recheck_observation({**receipt, "signature_verified": True}, plan, ob, now=1101)
        with self.assertRaises(ValueError):
            u.recheck_observation(receipt, plan, ob, now=1099)

    def test_duplicate_cross_type_vmid_is_not_authoritative(self):
        import native_universal as u
        plan, ob, raw = scenario()
        ob["guests"][2]["vmid"] = ob["guests"][0]["vmid"]
        with self.assertRaises(ValueError):
            u.reconcile_observation(plan, ob, pbs_raw=raw, now=1100)


if __name__ == "__main__":
    unittest.main()
