"""UVE deployment preparation contracts; fixtures only, never production."""
import copy
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from test_native_universal_lifecycle import profile, binding, state, inventory, guest, intent, action
from test_native_enrollment_gap06_08 import fixture as observation


class DeploymentPreparationTests(unittest.TestCase):
    def test_host_route_first_existing_partial(self):
        import native_universal as u
        import native_deployment as d
        ob=observation()
        p=profile(Path("/tmp/fixture-deploy"))
        p["source"]["manifest_sha256"]=ob["kit_manifest"]
        pre=copy.deepcopy(ob["preflight"])
        pre["checks"].update({f"directory_{i}":"MISSING" for i in range(6)})
        pre["checks"].update({f"trust_metadata_{i}":"MISSING" for i in range(3)})
        self.assertEqual(d.host_route(p,pre)["gate"],"FIRST_INSTALL_PREPARE")
        pre["checks"]["directory_0"]="PASS"
        self.assertEqual(d.host_route(p,pre)["gate"],"BLOCKED")
        for key in list(pre["checks"]):
            if key.startswith(("directory_","trust_metadata_")):pre["checks"][key]="PASS"
        ob["preflight"]=pre
        self.assertEqual(d.host_route(p,pre,ob)["gate"],"UPDATE_REVIEW")
        ob["kit_manifest"]="f"*64
        with self.assertRaises(ValueError):d.host_route(p,pre,ob)

    def test_policy_projection_exact_no_credentials(self):
        import native_universal as u
        import native_deployment as d
        p=profile(Path("/tmp/fixture-deploy"))
        g=binding()
        pb={"schema":"pve-deepaudit-native-pbs-v2","url":"https://pbs.example.test:8007",
            "snapshot_targets":["backup"],"namespace_children":False}
        plan=u.make_plan(p,state(),inventory(guest(g),pbs_count=1),
            intent(action("ADD",g,g),pbs_action="REGISTER",pbs_profile=pb),issued=1000,expires=1300)
        docs=d.policy_documents(plan)
        self.assertEqual(docs["host.json"],{"schema":"pve-deepaudit-host-tls-v1","guests":[
            {k:g[k] for k in ("type","vmid","address","certificate_sha256")}]})
        self.assertEqual(docs["pbs-profile.json"],pb)
        self.assertNotIn(g["credential_id"],json.dumps(docs))
        tampered=copy.deepcopy(plan)
        tampered["candidate_state"]["bindings"]=[]
        with self.assertRaises(ValueError):d.policy_documents(tampered)

    def test_guest_package_requires_selected_target_and_exact_signed_source(self):
        import native_universal as u
        import native_deployment as d
        p=profile(Path("/tmp/fixture-deploy"))
        g=binding()
        plan=u.make_plan(p,state(),inventory(guest(g)),intent(action("ADD",g,g)),issued=1000,expires=1300)
        good={"signature_valid":True,"commit":p["source"]["commit"],"manifest_sha256":"c"*64}
        self.assertEqual(d.guest_package_binding(plan,"lxc","101",good,"d"*64,now=1100)["status"],
                         "SIGNED_GUEST_PACKAGE_REVIEW_ONLY")
        for kind,vmid,verified,now in (("qemu","101",good,1100),("lxc","999",good,1100),
                ("lxc","101",{**good,"commit":"a"*40},1100),
                ("lxc","101",{**good,"signature_valid":False},1100),
                ("lxc","101",good,1301)):
            with self.assertRaises(ValueError):
                d.guest_package_binding(plan,kind,vmid,verified,"d"*64,now=now)

    def test_transaction_binds_current_and_inventory_and_approval(self):
        import native_universal as u
        import native_deployment as d
        p=profile(Path("/tmp/fixture-deploy"))
        g=binding()
        prior=state()
        inv=inventory(guest(g))
        plan=u.make_plan(p,prior,inv,intent(action("ADD",g,g)),issued=1000,expires=1300)
        approved=d.transaction_intent(plan)
        digest=u.kit.sha(u.kit.canonical(approved))
        self.assertEqual(d.validate_transaction(plan,prior,inv,digest,now=1100),approved)
        for old,scope,approval,now in (({**prior,"generation":1},inv,digest,1100),
              (prior,inventory(guest(g,status="stopped")),digest,1100),
              (prior,inv,"f"*64,1100),(prior,inv,digest,1301)):
            with self.assertRaises(ValueError):d.validate_transaction(plan,old,scope,approval,now=now)

    def test_first_install_policy_scope_and_collection_policy(self):
        import native_universal as u
        import native_deployment as d
        p=profile(Path("/tmp/fixture-deploy"))
        g=binding()
        raw=u.kit.canonical({"schema":"pve-deepaudit-guest-collection-policy-v1",
                             "python_roots":["/srv/app"],"docker_inventory":False})
        g["collection_policy_sha256"]=u.kit.sha(raw)
        plan=u.make_plan(p,state(),inventory(guest(g)),intent(action("ADD",g,g)),issued=1000,expires=1300)
        pre=copy.deepcopy(observation()["preflight"])
        pre["checks"].update({f"directory_{i}":"MISSING" for i in range(6)})
        pre["checks"].update({f"trust_metadata_{i}":"MISSING" for i in range(3)})
        pre["checks"].update(guest_inventory_counts={"qemu":0,"lxc":1},pbs_storage_count=0)
        result=d.policy_preparation_intent(plan,pre,now=1100)
        self.assertFalse(result["live_scope_verified"])
        self.assertEqual(d.collection_policy_bytes(plan,"lxc","101",raw),{"collection.json":raw})
        for bad in (None,b"{}",raw+b" "):
            with self.assertRaises(ValueError):d.collection_policy_bytes(plan,"lxc","101",bad)
        pre["checks"]["pbs_storage_count"]=None
        with self.assertRaises(ValueError):d.policy_preparation_intent(plan,pre,now=1100)

    def test_fixture_transaction_no_unprotected_or_production_root(self):
        import native_deployment as d
        with tempfile.TemporaryDirectory() as td:
            folder=Path(td)
            with self.assertRaises(ValueError):d.fixture_root(folder)
        with patch.object(d.os,"geteuid",return_value=1000):
            with self.assertRaises(ValueError):d.fixture_root(Path("/run/pve-deepaudit-universal-fixture-test"))

if __name__=="__main__":
    unittest.main()
