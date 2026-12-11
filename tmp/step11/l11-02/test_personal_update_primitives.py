"""Independent disposable-root fixture; requires prior independently verified REVIEW_ONLY Kit.
No real PVE, cgroup, installed path, keys, signing, network or service calls.
"""
import argparse
from contextlib import nullcontext
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

spec=importlib.util.spec_from_file_location('sequence',Path(__file__).with_name('test_personal_update.py'))
t=importlib.util.module_from_spec(spec);spec.loader.exec_module(t)
w=t.w
KIT=None


def fixture(a):
    return {'schema':'pve-deepaudit-native-update-observation-v1','reviewed_commit':a.commit,'kit_manifest':a.manifest,
        'installed':{'commit':a.old,'release_id':a.old_id,'control_manifest':a.old_manifest,
            'release_manifest':a.old_manifest,'control_signers':'5'*64,'release_signers':'6'*64},
        'preflight':{'schema':'pve-deepaudit-native-preflight-v1','mode':'READ_ONLY_NO_INSTALL','installation_authorized':False,
            'automatic_deployment_enabled':False,'trust_verified':False,'live_pve_acceptance_complete':False,
            'status':'OPERATOR_REVIEW_REQUIRED','checks':{**{k:True for k in ('pve_marker_present','fixed_binaries_present',
            'python_supported','root_observation','project_services_inactive','audit_space_at_least_1gib','protected_install_parents')},
            'pve_major':9,'guest_inventory_counts':{'qemu':0,'lxc':0}}},'guests':[],
        'guest_transport':{'status':'MISSING','profile_sha256':None,'local_binding_sha256':None,'bindings':[]},
        'pbs':{'status':'MISSING','profile_sha256':None,'local_binding_sha256':None,'scope_count':0,'namespace_children':False}}


class PrimitiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory(prefix='pve-step11-offline-test-',dir='/root')
        cls.root=Path(cls.temp.name)
        kit=cls.root/'kit';shutil.copytree(KIT,kit)
        m=kit/'native-manifest.json';raw=m.read_bytes();doc=json.loads(raw)
        # Deliberately test only the read-only verifier, not wrapper main or live apply.
        assert doc['commit']==w.PRODUCT and hashlib.sha256(raw).hexdigest()=='0b67329630d46abce1b450159a90c52ff3dfab59e5c4e11806a42052d07255be'
        cls.rm,cls.en,cls.op=w.verify_kit(SimpleNamespace(kit=kit,commit=doc['commit'],tree=doc['tree'],manifest=hashlib.sha256(raw).hexdigest()))
    @classmethod
    def tearDownClass(cls): cls.temp.cleanup()
    def test_real_ledger_and_wrapper_readback(self):
        with tempfile.TemporaryDirectory(dir=self.root) as p:
            folder=Path(p);a=t.args(folder);plan=self.en.make_plan(fixture(a),allow_limited=True,personal_local=True)
            a.plan_sha=self.en.plan_digest(plan);a.confirm='UPDATE_AND_AUDIT:'+a.old+':'+a.commit+':'+a.plan_sha
            b=w.Backend.__new__(w.Backend);b.a=a;b.en=self.en;b.plan=plan;b.rm=SimpleNamespace(native_audit_root=lambda:folder/'audits')
            self.en.reserve_attempt(folder,plan,a.bundle_sha,a.confirm);b.ledger(False)
            with self.assertRaises(FileExistsError):self.en.reserve_attempt(folder,plan,a.bundle_sha,a.confirm)
            self.en.consume_audit(folder,plan,a.bundle_sha);b.ledger(True)
            with self.assertRaises(FileExistsError):self.en.consume_audit(folder,plan,a.bundle_sha)
            with self.assertRaises(ValueError):b.ledger(False)
    def test_atomic_repin_disposable_file_only(self):
        with tempfile.TemporaryDirectory(dir=self.root) as p:
            folder=Path(p);a=t.args(folder);pin=folder/'approved';pin.write_text(a.old+'\n');pin.chmod(0o600)
            b=w.Backend.__new__(w.Backend);b.a=a;b.pair=Mock();b.rm=SimpleNamespace(BASE=folder,CONTROL_APPROVAL=pin,
                _operator_lock=lambda _:nullcontext(),_control_anchor=lambda:(None,pin.read_text().strip()),native_services_inactive=lambda:True)
            b.repin();self.assertEqual(pin.read_text(),a.commit+'\n');self.assertEqual(pin.stat().st_mode&0o777,0o600)
            self.assertFalse((folder/('approved.step11-'+a.commit)).exists())
            with self.assertRaises(ValueError):b.repin()
    def test_transition_commands_and_retention_gate(self):
        b=w.Backend.__new__(w.Backend);b.a=t.args('/fixture');b.a.bundles=Path('/fixture/bundles');b.new_id='v0.5.52-'+b.a.commit[:12]
        b.pair=Mock();b.retention=Mock();b.ctl=Mock(side_effect=[{'release_id':b.new_id,'staged':True,'active_changed':False},
            {'ready':True,'from':b.a.old_id,'to':b.new_id,'action':'activate'},
            {'status':'CONTROL_SELECTED','previous_retained':True,'service_restarted':False},
            {'previous':b.a.old_id,'active':b.new_id,'service_restarted':False}])
        b.stage();b.control();b.switch();b.retention.assert_called_once()
        calls=[c.args for c in b.ctl.call_args_list];self.assertEqual([c[0] for c in calls],['release-stage','release-plan','native-control-transition','native-switch'])
        self.assertIn('CONTROL:replace:'+b.a.old+':'+b.a.commit,calls[2]);self.assertIn('SWITCH:'+b.new_id,calls[3])
        b.ctl=Mock(return_value={'status':'CONTROL_SELECTED','previous_retained':False,'service_restarted':False})
        with self.assertRaises(ValueError):b.control()
    def test_exact_kit_import_and_plan(self):
        self.assertEqual(self.rm.PERSONAL_OPERATOR_TIMEOUT,2220)
        a=t.args('/fixture');plan=self.en.make_plan(fixture(a),allow_limited=True,personal_local=True)
        self.assertEqual(plan['audit_profile'],'personal-local-v2');self.assertFalse(plan['guest_tls']);self.assertFalse(plan['pbs_enabled'])
        self.assertEqual(len(self.en.plan_digest(plan)),64)


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--kit',type=Path,required=True);a=p.parse_args();KIT=a.kit
    unittest.main(argv=[__file__],verbosity=2)
