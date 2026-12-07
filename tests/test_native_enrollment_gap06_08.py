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


    def test_exact_enrollment_proposal_does_not_grant_execution(self):
        import native_enrollment as en
        ob=fixture()
        existing={**ob["guest_transport"]["bindings"][0],"collection_policy_sha256":"9"*64}
        new={"type":"lxc","vmid":"103","address":"192.168.77.10",
             "certificate_sha256":"a"*64,"collection_policy_sha256":"b"*64}
        intent={"schema":"pve-deepaudit-native-enrollment-intent-v1",
                "guests":[existing,new],"pbs_profile_sha256":ob["pbs"]["profile_sha256"]}
        proposal=en.enrollment_proposal(ob,intent)
        digest=en.proposal_digest(proposal)
        self.assertEqual({r["vmid"]:r["action"] for r in proposal["targets"]},
                         {"101":"REUSE_EXISTING","103":"MANUAL_ENROLL"})
        with self.assertRaises(ValueError):
            en.review_proposal(proposal,"wrong")
        result=en.review_proposal(proposal,"PROVISION:"+"b"*40+":"+digest)
        self.assertFalse(result["provisioning_authorized"])
        for replacement in ([new], [{**existing,"address":"192.168.77.99"},new],
                            [existing,{**new,"vmid":"999"}],
                            [existing,{**new,"certificate_sha256":existing["certificate_sha256"]}]):
            with self.assertRaises(ValueError):
                en.enrollment_proposal(ob,{**intent,"guests":replacement})

    def test_changed_credential_metadata_and_new_active_release_are_distinct(self):
        import native_enrollment as en
        ob=fixture()
        plan=en.make_plan(ob,allow_limited=True)
        after=fixture()
        after["installed"].update(commit="b"*40,release_id="v0.5.46-"+"b"*12,
                                  control_manifest="4"*64,release_manifest="5"*64)
        en.check_scope(plan,after,after=True)
        after["guest_transport"]["local_binding_sha256"]="0"*64
        with self.assertRaises(ValueError):
            en.check_scope(plan,after,after=True)
        after=fixture()
        after["installed"]["release_signers"]="a"*64
        with self.assertRaises(ValueError):
            en.check_scope(plan,after)

    def test_plan_cli_creates_only_private_and_safe_metadata(self):
        import native_enrollment as en
        import contextlib
        import io
        import stat
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            source=root/"observation.json"
            source.write_text(json.dumps(fixture()))
            output=root/"plan"
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(en.main(["plan","--observation",str(source),
                    "--output",str(output),"--allow-limited"]),0)
                self.assertEqual(en.main(["plan","--observation",str(source),
                    "--output",str(output),"--allow-limited"]),2)
            self.assertEqual(set(p.name for p in output.iterdir()),
                {"enrollment-plan.private.json","enrollment-preflight.safe.json","preflight.json"})
            self.assertEqual(stat.S_IMODE(output.stat().st_mode),0o700)
            self.assertTrue(all(stat.S_IMODE(p.stat().st_mode)==0o600 for p in output.iterdir()))
            self.assertNotIn("192.168.77.9",(output/"enrollment-preflight.safe.json").read_text())


    def test_reserve_and_audit_cli_denies_drift_then_consumes_before_execution(self):
        import contextlib
        import io
        from types import SimpleNamespace
        import native_enrollment as en
        ob=fixture()
        plan=en.make_plan(ob,allow_limited=True)
        digest=en.plan_digest(plan)
        approval={"release_id":"v0.5.46-"+"b"*12,
                  "control_manifest_sha256":"4"*64,"release_manifest_sha256":"5"*64}
        after=fixture()
        after["installed"].update(commit="b"*40,release_id=approval["release_id"],
                                  control_manifest="4"*64,release_manifest="5"*64)
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            audit=root/"audits"
            audit.mkdir()
            path=root/"plan.json"
            path.write_bytes(en.kit.canonical(plan))
            rm=SimpleNamespace(native_audit_root=lambda:audit,_protected_parent=lambda _:None,
                               _version_tuple=lambda x:tuple(map(int,x[1:].split("-")[0].split("."))))
            args=["--kit",tmp,"--commit","b"*40,"--manifest-sha256","c"*64,
                  "--plan",str(path),"--plan-sha256",digest,"--bundles",tmp,
                  "--bundle-approval-sha256","6"*64]
            reserve=["reserve-update",*args,"--confirm","UPDATE_AND_AUDIT:"+"a"*40+":"+"b"*40+":"+digest]
            execute=["audit-update",*args,"--confirm","AUDIT:"+"b"*40+":"+digest]
            with patch.object(en.os,"geteuid",return_value=0),patch.object(
                    en.os,"getegid",return_value=0),patch.object(
                    en,"protected_workspace"),patch.object(en.op,"protected_input"),patch.object(
                    en.op,"checked_kit",return_value=rm),patch.object(
                    en,"verify_update_bundles",return_value=approval),patch.object(
                    en,"observe",return_value=ob) as observe,patch.object(
                    en.op,"accept",side_effect=RuntimeError("fixture failure")) as accept,contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(en.main(reserve),0)
                self.assertEqual(en.main(reserve),2)
                self.assertEqual(en.main(execute),2)
                accept.assert_not_called()
                observe.return_value=after
                self.assertEqual(en.main(execute),2)
                accept.assert_called_once_with(rm,"b"*40,True,execution_mode="DIRECT_ADMIN")
                self.assertTrue((root/("integration-update-"+"b"*40+".audit-consumed")).is_file())
                self.assertEqual(en.main(execute),2)
                accept.assert_called_once()


    def test_guest_preflight_nonroot_absence_and_no_false_live_claim(self):
        import native_enrollment as en
        from pve_deepaudit import predeploy_integration as bridge
        with patch.object(en.os,"geteuid",return_value=0):
            with self.assertRaises(ValueError):
                en.observe_guest()
        with patch.object(en.os,"geteuid",return_value=65534),patch.object(
                en.os.path,"lexists",return_value=False),patch.object(
                bridge,"_guest_collection_policy",return_value=([],False)),patch.object(
                bridge,"_private_transport_file") as read:
            report=en.observe_guest()
            read.assert_not_called()
            self.assertEqual(report["transport_status"],"MISSING")
            self.assertEqual(report["collection_policy_status"],"MISSING")
            self.assertFalse(report["live_identity_verified"])
            self.assertFalse(report["live_proxy_verified"])
            self.assertFalse(report["provisioning_authorized"])
