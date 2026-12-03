"""RED for independently signed policy authority and local provisioning checks."""
import copy
import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"ops/native"))
from test_native_universal_lifecycle import profile, binding, state, inventory, guest, intent, action

class SignedAuthorityTests(unittest.TestCase):
    def plan(self, old=None, rows=None, want=None):
        import native_universal as u
        g=binding()
        return u.make_plan(profile(Path("/tmp/authority")),old or state(),rows or inventory(guest(g)),
                           want or intent(action("ADD",g,g)),issued=1000,expires=1300)

    def test_approval_binds_prior_scope_and_readiness(self):
        import native_authority as a
        p=self.plan()
        prior=a.snapshot(p["prior"],None)
        e=a.evidence_for_review(p,1100,[{"type":"lxc","vmid":"101","binding_sha256":
              a.d.digest(p["candidate_state"]["bindings"][0]),"package_sha256":"a"*64,
              "local_preparation_sha256":"b"*64}],None)
        approval=a.approval_document(p,prior,e,"c"*64,"d"*64,now=1101)
        self.assertEqual(approval["generation"],1)
        self.assertEqual(approval["prior_snapshot_sha256"],a.d.digest(prior))
        self.assertEqual(approval["evidence_sha256"],a.d.digest(e))
        for bad in ({**e,"observed_at":900},{**e,"guest_readiness":[]},
                    {**e,"inventory":inventory(guest(binding(),status="stopped"))}):
            with self.assertRaises(ValueError):
                a.approval_document(p,prior,bad,"c"*64,"d"*64,now=1101)
        with self.assertRaises(ValueError):
            a.approval_document(p,prior,e,"c"*64,"d"*64,now=1301)

    def test_pbs_keep_replace_revoke_exact_snapshot(self):
        import native_authority as a
        import native_universal as u
        pb={"schema":"pve-deepaudit-native-pbs-v2","url":"https://pbs.example.test:8007",
            "snapshot_targets":["backup"],"namespace_children":False}
        old={**state(),"pbs_profile_sha256":u.pbs_digest(pb)}
        prior=a.snapshot(old,pb)
        p=self.plan(old,inventory(pbs_count=1),intent())
        self.assertEqual(a.candidate_snapshot(p,prior)["pbs_profile"],pb)
        p=self.plan(old,inventory(pbs_count=1),intent(pbs_action="REVOKE"))
        self.assertIsNone(a.candidate_snapshot(p,prior)["pbs_profile"])
        with self.assertRaises(ValueError):a.snapshot(old,None)
        with self.assertRaises(ValueError):a.snapshot(old,{**pb,"snapshot_targets":["wrong"]})

    def test_local_guest_expected_binding_is_exact(self):
        import native_provisioning as n
        p=self.plan()
        row=p["candidate_state"]["bindings"][0]
        self.assertEqual(n.selected_binding(p,"lxc","101"),row)
        for ident in (("qemu","101"),("lxc","999")):
            with self.assertRaises(ValueError):n.selected_binding(p,*ident)
        with self.assertRaises(ValueError):n.selected_binding(self.plan(want=intent()),"lxc","101")

    def test_keyed_credential_identity_is_stable_and_domain_separated(self):
        import native_provisioning as n
        index=b"I"*32
        key=b"K"*32
        self.assertEqual(n.credential_id(index,key),n.credential_id(index,key))
        self.assertNotEqual(n.credential_id(index,key),n.credential_id(index,b"L"*32))
        self.assertNotEqual(n.credential_id(index,key),n.credential_id(b"J"*32,key))
        with self.assertRaises(ValueError):n.credential_id(index,index)

    def test_pbs_preparation_requires_explicit_candidate(self):
        import native_provisioning as n
        pb={"schema":"pve-deepaudit-native-pbs-v2","url":"https://pbs.example.test:8007",
            "snapshot_targets":["backup"],"namespace_children":False}
        p=self.plan(rows=inventory(pbs_count=1),want=intent(pbs_action="REGISTER",pbs_profile=pb))
        self.assertEqual(n.selected_pbs(p),pb)
        with self.assertRaises(ValueError):n.selected_pbs(self.plan())
        with self.assertRaises(ValueError):n.selected_pbs(self.plan(rows=inventory(pbs_count=0),
            want=intent(pbs_action="REGISTER",pbs_profile=pb)))

if __name__=="__main__":unittest.main()
