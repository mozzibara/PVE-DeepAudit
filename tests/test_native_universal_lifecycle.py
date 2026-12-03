"""UVE offline control-plane contracts. No production PVE, keys, SSH or mutation."""
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"ops/native"))
from test_native_enrollment_gap06_08 import fixture as old_observation

A="a"*40
B="b"*40
P="pve-deepaudit-universal-"
def profile(root):
    return {"schema":P+"profile-v1","kit":str(root/"kit"),
            "checkout":str(root/"checkout"),"workspace":str(root/"work"),
            "source":{"commit":B,"tree":"c"*40,"manifest_sha256":"d"*64},
            "ssh":{"target":"operator@pve.example.test","port":22},
            "signing":{"control_key":str(root/"keys/c"),
                       "release_key":str(root/"keys/r"),
                       "control_signers":str(root/"keys/c.pub"),
                       "release_signers":str(root/"keys/r.pub")}}

def binding(vmid="101",*,incarnation="1"*64,pin="2"*64,key_id="3"*64,
            address="10.2.0.5",commit=B):
    return {"type":"lxc","vmid":vmid,"incarnation":incarnation,
            "address":address,"certificate_sha256":pin,"credential_id":key_id,
            "collector_commit":commit,"collection_policy_sha256":None,
            "user":"deepaudit"}

def state(bindings=(),*,commit=B):
    return {"schema":P+"state-v1","installation_id":"9"*64,"generation":0,
            "active_commit":commit,"bindings":list(bindings),
            "retired_certificates":[],"retired_credentials":[],"pbs_profile_sha256":None}

def inventory(*rows,pbs_count=0):
    return {"schema":P+"inventory-v1","installation_id":"9"*64,
            "guests":list(rows),"pbs_storage_count":pbs_count}

def guest(b,*,status="running",python=True):
    return {"type":b["type"],"vmid":b["vmid"],"state":status,
            "incarnation":b["incarnation"],"address":b["address"],
            "os_id":"debian","python_supported":python,"systemd_present":True}

def intent(*actions,pbs_action="KEEP",pbs_profile=None):
    return {"schema":P+"intent-v1","actions":list(actions),
            "pbs_action":pbs_action,"pbs_profile":pbs_profile,
            "host_certificate_sha256":"e"*64}

def action(name,b,new=None):
    return {"action":name,"type":b["type"],"vmid":b["vmid"],"next":new}

def plan(root,prior,inv,want):
    import native_universal as u
    return u.make_plan(profile(root),prior,inv,want,issued=1000,expires=1300)

class UniversalOfflineTests(unittest.TestCase):
    def test_profile_no_private_defaults_or_injection(self):
        import native_universal as u
        root=Path("/tmp/fixture-universal")
        p=profile(root)
        self.assertEqual(u.validate_profile(p),p)
        for bad in ({**p,"ssh":{"target":"-oProxyCommand=x","port":22}},
                    {**p,"ssh":{"target":"root@pve","port":True}},
                    {**p,"workspace":p["kit"]+"/output"},
                    {**p,"signing":{**p["signing"],"release_key":p["signing"]["control_key"]}},
                    {**p,"password":"secret"}):
            with self.assertRaises(ValueError):u.validate_profile(bad)

    def test_install_mode_absent_partial_and_reported(self):
        import native_universal as u
        ob=old_observation()
        pre=copy.deepcopy(ob["preflight"])
        pre["checks"].update({f"directory_{i}":"MISSING" for i in range(6)})
        pre["checks"].update({f"trust_metadata_{i}":"MISSING" for i in range(3)})
        self.assertEqual(u.install_mode(pre)["mode"],"ABSENT")
        pre["checks"]["directory_0"]="PASS"
        self.assertEqual(u.install_mode(pre)["mode"],"PARTIAL_OR_BLOCKED")
        for k in list(pre["checks"]):
            if k.startswith(("directory_","trust_metadata_")):pre["checks"][k]="PASS"
        self.assertEqual(u.install_mode(pre)["mode"],"PARTIAL_OR_BLOCKED")
        ob["preflight"]=pre
        self.assertEqual(u.install_mode(pre,ob)["mode"],"INSTALLED_OBSERVATION_REPORTED")
        self.assertFalse(u.install_mode(pre,ob)["installation_authorized"])

    def test_same_version_add_and_no_auto_enroll(self):
        import native_universal as u
        root=Path("/tmp/fixture-universal")
        g=binding()
        p=plan(root,state(),inventory(guest(g)),intent(action("ADD",g,g)))
        self.assertEqual(p["candidate_state"]["bindings"],[g])
        self.assertEqual(p["candidate_state"]["generation"],1)
        self.assertFalse(p["provisioning_authorized"])
        none=plan(root,state(),inventory(guest(g)),intent())
        self.assertEqual(none["candidate_state"]["bindings"],[])
        self.assertEqual(none["coverage"]["unregistered"],1)
        self.assertNotIn(g["address"],json.dumps(u.safe_plan(p)))

    def test_unsupported_and_stopped_targets_refused(self):
        root=Path("/tmp/fixture-universal")
        g=binding()
        for row in (guest(g,status="stopped"),guest(g,python=False),
                    {**guest(g),"os_id":"windows"}):
            with self.assertRaises(ValueError):
                plan(root,state(),inventory(row),intent(action("ADD",g,g)))

    def test_deleted_reused_and_rotated_targets(self):
        root=Path("/tmp/fixture-universal")
        g=binding()
        with self.assertRaises(ValueError):plan(root,state([g]),inventory(),intent())
        p=plan(root,state([g]),inventory(),intent(action("REVOKE",g)))
        self.assertEqual(p["candidate_state"]["bindings"],[])
        self.assertIn(g["certificate_sha256"],p["candidate_state"]["retired_certificates"])
        new=binding(incarnation="4"*64,pin="5"*64,key_id="6"*64,address="172.20.0.9")
        with self.assertRaises(ValueError):plan(root,state([g]),inventory(guest(new)),intent())
        replaced=plan(root,state([g]),inventory(guest(new)),intent(action("REPLACE",g,new)))
        self.assertIn(g["credential_id"],replaced["candidate_state"]["retired_credentials"])
        with self.assertRaises(ValueError):
            plan(root,state([g]),inventory(guest(new)),intent(action("REPLACE",g,{**new,"credential_id":g["credential_id"]})))
        rotated={**g,"certificate_sha256":"7"*64,"credential_id":"8"*64,"address":"192.168.0.9"}
        self.assertEqual(plan(root,state([g]),inventory(guest(rotated)),intent(action("ROTATE",g,rotated)))["candidate_state"]["bindings"],[rotated])

    def test_duplicate_and_retired_identity_rejection(self):
        root=Path("/tmp/fixture-universal")
        g=binding()
        h=binding("102",incarnation="4"*64,pin="5"*64,key_id="6"*64",address="10.2.0.6")
        for attr in ("address","certificate_sha256","credential_id","incarnation"):
            bad={**h,attr:g[attr]}
            with self.assertRaises(ValueError):
                plan(root,state([g]),inventory(guest(g),guest(bad)),intent(action("ADD",bad,bad)))
        prior=state()
        prior["retired_credentials"]=[g["credential_id"]]
        with self.assertRaises(ValueError):plan(root,prior,inventory(guest(g)),intent(action("ADD",g,g)))

    def test_upgrade_preserves_version_gate(self):
        root=Path("/tmp/fixture-universal")
        g=binding(commit=A)
        p=plan(root,state([g],commit=A),inventory(guest(g)),intent())
        self.assertEqual(p["coverage"]["mixed_version"],1)
        new={**g,"collector_commit":B}
        p=plan(root,state([g],commit=A),inventory(guest(g)),intent(action("UPGRADE",g,new)))
        self.assertEqual(p["coverage"]["mixed_version"],0)
        self.assertEqual(p["candidate_state"]["active_commit"],A)

    def test_pbs_scope_validation_and_change_digest(self):
        import native_universal as u
        root=Path("/tmp/fixture-universal")
        pbs={"schema":"pve-deepaudit-native-pbs-v2","url":"https://pbs.example.test:8007",
             "snapshot_targets":["backup"],"namespace_children":False}
        p=plan(root,state(),inventory(pbs_count=1),intent(pbs_action="REGISTER",pbs_profile=pbs))
        self.assertEqual(p["candidate_state"]["pbs_profile_sha256"],u.kit.sha(u.kit.canonical(pbs)))
        self.assertFalse(p["live_pbs_verified"])
        for bad in ({**pbs,"url":"http://pbs.example.test"}, {**pbs,"namespace_children":True},
                    {**pbs,"snapshot_targets":["backup","backup"]},{**pbs,"token":"secret"}):
            with self.assertRaises(ValueError):
                plan(root,state(),inventory(pbs_count=1),intent(pbs_action="REGISTER",pbs_profile=bad))

    def test_immutable_attempt_receipt_and_fresh_scope(self):
        import native_universal as u
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);root.chmod(0o700)
            g=binding()
            inv=inventory(guest(g))
            p=plan(root,state(),inv,intent(action("ADD",g,g)))
            digest=u.plan_digest(p)
            phrase="RECORD-REVIEW:"+digest
            with self.assertRaises(ValueError):
                u.record_attempt(root,p,state(),inventory(guest(g,status="stopped")),phrase,now=1100)
            with self.assertRaises(ValueError):
                u.record_attempt(root,p,state(),inv,phrase,now=1400)
            record=u.record_attempt(root,p,state(),inv,phrase,now=1100)
            self.assertFalse(record["provisioning_authorized"])
            with self.assertRaises((OSError,ValueError)):
                u.record_attempt(root,p,state(),inv,phrase,now=1101)
            receipt=u.record_outcome(root,p,"FAILED",None,"RECORD-OUTCOME:"+digest,now=1102)
            self.assertFalse(receipt["live_verified"])
            with self.assertRaises((OSError,ValueError)):
                u.record_outcome(root,p,"MANUAL_EVIDENCE_RECORDED","a"*64,"RECORD-OUTCOME:"+digest,now=1103)

    def test_rebuild_new_installation_rejects_old_credentials(self):
        import native_universal as u
        root=Path("/tmp/fixture-universal")
        g=binding()
        old=state([g])
        fresh=u.rebuild_state(old,"8"*64,B)
        self.assertEqual(fresh["bindings"],[])
        self.assertIn(g["credential_id"],fresh["retired_credentials"])
        self.assertNotEqual(fresh["installation_id"],old["installation_id"])
        inv={**inventory(guest(g)),"installation_id":"8"*64}
        with self.assertRaises(ValueError):
            plan(root,fresh,inv,intent(action("ADD",g,g)))

    def test_review_only_template_materialization(self):
        import native_universal as u
        root=Path("/tmp/fixture-universal")
        g=binding()
        p=plan(root,state(),inventory(guest(g)),intent(action("ADD",g,g)))
        files=u.render_guest_review(p,g["type"],g["vmid"],"e"*64)
        self.assertEqual(files["guest.json"]["host_certificate_sha256"],"e"*64)
        with self.assertRaises(ValueError):u.render_guest_review(p,g["type"],g["vmid"],"f"*64)
        self.assertEqual(files["host-binding.json"]["certificate_sha256"],g["certificate_sha256"])
        self.assertNotIn("guest.key",files)
        self.assertFalse(files["review.json"]["installation_authorized"])
