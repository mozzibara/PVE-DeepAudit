"""RED: bounded recovery, migration review and stale guest reconciliation."""
import copy
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"ops/native"))
from test_native_universal_observed import scenario
from test_native_universal_lifecycle import state, binding

class TransitionTests(unittest.TestCase):
    def test_stale_binding_only_explicit_revoke(self):
        import native_universal as u
        import native_enrollment as en
        plan,ob,raw=scenario()
        old=plan["prior"]["bindings"][0]
        ob["guests"]=ob["guests"][1:]
        ob["preflight"]["checks"]["guest_inventory_counts"]["qemu"]-=1
        inv=copy.deepcopy(plan["inventory"])
        inv["guests"]=inv["guests"][1:]
        want=copy.deepcopy(plan["intent"])
        want["actions"]=[{"action":"REVOKE","type":old["type"],"vmid":old["vmid"],"next":None}]
        p=u.make_plan(plan["profile"],plan["prior"],inv,want,issued=1000,expires=1300)
        with self.assertRaises(ValueError):en.validate_observation(ob)
        result=u.reconcile_observation(p,ob,now=1100,pbs_raw=raw)
        self.assertEqual(result["stale_bindings"],1)
        self.assertFalse(result["independent_freshness_verified"])
        self.assertEqual(p["candidate_state"]["bindings"],[])

    def test_migration_preserves_credential_lineage(self):
        import native_transition as t
        old=state([binding()])
        new=t.migration_state(old,"c"*40)
        self.assertEqual(new["generation"],old["generation"]+1)
        self.assertEqual(new["installation_id"],old["installation_id"])
        self.assertEqual(new["bindings"][0]["credential_id"],old["bindings"][0]["credential_id"])
        self.assertEqual(new["bindings"][0]["collector_commit"],"c"*40)
        self.assertEqual(new["active_commit"],"c"*40)
        with self.assertRaises(ValueError):t.migration_state(old,old["active_commit"])

    def test_recovery_has_separate_namespace(self):
        import native_transition as t
        import native_authority as a
        import native_activation as b
        self.assertNotIn(t.RECOVERY_NAMESPACE,(a.NAMESPACE,b.NAMESPACE))
        self.assertNotEqual(t.MIGRATION_NAMESPACE,t.RECOVERY_NAMESPACE)

    def test_safe_transfer_requires_exact_independent_pins(self):
        import native_transfer as t
        with self.assertRaises(ValueError):t.transfer(Path("/missing"),Path("/other"),"a"*40,"bad","b"*40)

if __name__=="__main__":unittest.main()
