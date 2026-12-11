"""Disposable offline tests only; do not invoke the real host transition."""
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import Mock, patch
import subprocess

spec = importlib.util.spec_from_file_location('wrapper',Path(__file__).with_name('pve-step11-personal-update.py'))
w = importlib.util.module_from_spec(spec)
spec.loader.exec_module(w)
PHASES=('baseline','reserve','cgroup','stage','repin','control','switch','active','audit','cleanup')


def args(work):
    a=SimpleNamespace(work=Path(work),old='a'*40,old_id='v0.5.51-'+'a'*12,old_manifest='1'*64,
        commit='b'*40,tree='c'*40,manifest='2'*64,plan_sha='3'*64,bundle_sha='4'*64)
    a.confirm='UPDATE_AND_AUDIT:'+a.old+':'+a.commit+':'+a.plan_sha
    a.control_confirm='CONTROL-PIN:'+a.old+':'+a.commit+':'+a.plan_sha
    a.audit_confirm='PERSONAL-AUDIT:'+a.commit+':'+a.plan_sha
    a.merged_review='MERGED-REVIEW:'+a.commit+':'+a.tree+':'+a.manifest
    return a


def fake(rc=0, fail=None, exc=None):
    events=[]
    b=SimpleNamespace()
    def action(name):
        events.append(name)
        if name==fail: raise exc or ValueError('synthetic failure')
        if name=='audit': return rc, {'exit_code':rc}
        if name=='cgroup': return {'parent_created':True}
    for phase in PHASES:
        setattr(b,phase,lambda phase=phase:action(phase))
    return b,events


class Tests(unittest.TestCase):
    def run_case(self,rc=0,fail=None,exc=None):
        with tempfile.TemporaryDirectory() as tmp:
            a=args(tmp); b,events=fake(rc,fail,exc)
            result=w.run(a,b)
            receipt=json.loads((a.work/'L11-02-result.json').read_text())
            self.assertFalse(receipt['automatic_retry']); self.assertFalse(receipt['rollback_performed'])
            self.assertFalse(receipt['full_inventory_verified'])
            for phase in receipt['completed']:
                self.assertTrue((a.work/(phase+'.done.json')).is_file())
            return result,receipt,events
    def test_bounded_success(self):
        rc,r,e=self.run_case();self.assertEqual(rc,0);self.assertEqual(e,list(PHASES));self.assertEqual(r['phase'],'COMPLETE')
    def test_partial_not_full(self):
        rc,r,e=self.run_case(1);self.assertEqual(rc,1);self.assertEqual(e,list(PHASES));self.assertFalse(r['full_inventory_verified'])
    def test_each_phase_failure_stops(self):
        for i,phase in enumerate(PHASES):
            with self.subTest(phase=phase):
                rc,r,e=self.run_case(fail=phase);self.assertEqual(rc,2);self.assertEqual(e,list(PHASES[:i+1]));self.assertEqual(r['completed'],list(PHASES[:i]));self.assertTrue(r['operator_reconciliation_required'])
    def test_each_phase_interrupt_stops(self):
        for i,phase in enumerate(PHASES):
            with self.subTest(phase=phase):
                rc,r,e=self.run_case(fail=phase,exc=KeyboardInterrupt());self.assertEqual(rc,130);self.assertEqual(e,list(PHASES[:i+1]));self.assertTrue(r['operator_reconciliation_required'])
    def test_child_timeout_stops(self):
        rc,r,e=self.run_case(fail='audit',exc=subprocess.TimeoutExpired('fixture',1));self.assertEqual(rc,2);self.assertEqual(e,list(PHASES[:-1]));self.assertIsNone(r['audit'])
    def test_audit_failure_codes_never_cleanup_or_retry(self):
        for status in (2,3,4,130):
            with self.subTest(status=status):
                rc,r,e=self.run_case(status);self.assertEqual(rc,status);self.assertEqual(e,list(PHASES[:-1]));self.assertEqual(r['audit']['exit_code'],status);self.assertTrue(r['operator_reconciliation_required'])
    def test_existing_receipt_stops_before_actions(self):
        with tempfile.TemporaryDirectory() as tmp:
            a=args(tmp);b,e=fake();w.publish(a.work/'baseline.started.json',{'old':True});rc=w.run(a,b);self.assertEqual(rc,2);self.assertEqual(e,[])
    def test_pins(self):
        a=args('/fake');w.pins(a)
        for name in ('confirm','control_confirm','audit_confirm','merged_review','manifest','old_id','old_manifest','tree'):
            b=args('/fake');setattr(b,name,'wrong')
            with self.subTest(name=name),self.assertRaises(ValueError):w.pins(b)
        a.commit=w.PRODUCT
        with self.assertRaises(ValueError):w.pins(a)
    def test_invoke_uses_fixed_environment_and_exit_codes(self):
        with patch.object(w.subprocess,'run',return_value=SimpleNamespace(returncode=1,stdout=b'{"exit_code":1}')) as r:
            self.assertEqual(w.invoke('/fixture/tool.py',['audit-update'],codes=(0,1)),(1,{'exit_code':1}));self.assertEqual(r.call_args.args[0],[w.PYTHON,'-I','-B','/fixture/tool.py','audit-update']);self.assertFalse(r.call_args.kwargs['shell']);self.assertEqual(r.call_args.kwargs['env'],w.ENV)
        with patch.object(w.subprocess,'run',return_value=SimpleNamespace(returncode=0,stdout=b'{"x":1,"x":2}')):
            with self.assertRaises(ValueError):w.invoke('/fixture/tool.py',[])
    def test_reserve_and_audit_are_exact_existing_commands(self):
        b=w.Backend.__new__(w.Backend);b.a=args('/fake');b.args=['--plan','private-plan'];b.entry=Path('/fixture/native_enrollment.py');b.ledger=Mock();b.active=Mock()
        with patch.object(w,'invoke',return_value=(0,{'status':'RESERVED_NOT_APPLIED','commit':b.a.commit})) as run:
            b.reserve();self.assertEqual(run.call_args.args[1],['reserve-update',*b.args,'--confirm',b.a.confirm]);b.ledger.assert_called_once_with(False)
        with patch.object(w,'invoke',return_value=(2,{'status':'BLOCKED_OPERATOR_REVIEW_REQUIRED'})) as run:
            with self.assertRaises(KeyError):b.audit()
            self.assertEqual(run.call_args.args[1],['audit-update',*b.args,'--execution-mode','DIRECT_ADMIN','--confirm',b.a.audit_confirm]);self.assertEqual(run.call_args.kwargs['timeout'],2400)


if __name__=='__main__':unittest.main(verbosity=2)
