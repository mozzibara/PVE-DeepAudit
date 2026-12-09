"""Bounded STEP 02 residual oracles. No real PVE, cgroup control or network."""
import copy
import errno
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

from pve_deepaudit import local_audit as a
import test_local_audit as fixture
import test_local_safe_consistency as safe_fixture


@unittest.skipUnless(sys.platform.startswith('linux'), 'Linux private FD contract')
class LocalResidualContractTests(unittest.TestCase):
    run_fixture = fixture.LocalAuditTests.run_fixture
    segmented = fixture.LocalAuditTests.segmented
    guest_fixture = fixture.LocalAuditTests.guest_fixture

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.output = self.base / 'out'
        self.output.mkdir(mode=0o700)

    def test_capture_deadline_rechecked_after_preparation(self):
        # Simulate a long fsync, not a sleeping or blocking real kernel device.
        for segment in (None, 4096):
            for qga in (False, True):
                with self.subTest(segment=segment, qga=qga):
                    d = Path(tempfile.mkdtemp(dir=self.base)); fd = a._private_dir(d)
                    now = [100.0]
                    real_sync = os.fsync
                    def sync(handle):
                        real_sync(handle)
                        now[0] = 102.0
                    argv = (*a.RESOURCE_WRAPPER, '/usr/sbin/qm', 'guest', 'exec', '101') if qga else (sys.executable, '-I', '-B', '-c', 'pass')
                    try:
                        with patch.object(a.time, 'monotonic', side_effect=lambda: now[0]), \
                             patch.object(a.os, 'fsync', side_effect=sync), \
                             patch.object(a.subprocess, 'Popen', side_effect=PermissionError('fixture only')) as spawn:
                            result = a._capture(fd, 'kernel', argv, timeout=10 if qga else 1, cap=4096,
                                                reserve=0, segment_bytes=segment)
                        spawn.assert_not_called()
                        self.assertEqual(result['state'], 'DEADLINE_NOT_STARTED')
                        self.assertIsNone(result['returncode'])
                        self.assertIs(result['execution_uncertain'], False)
                        self.assertEqual(sum(s['bytes']+s['discarded_bytes'] for s in result['streams'].values()), 0)
                    finally: os.close(fd)

    def test_prepared_deadline_result_cannot_claim_bytes(self):
        raw = self.run_fixture(('kernel',), {'kernel': "print('private')"})
        result = raw / 'kernel.result.json'; summary = raw / 'summary.json'
        doc = json.loads(result.read_bytes())
        doc.update(state='DEADLINE_NOT_STARTED', returncode=None)
        result.write_text(json.dumps(doc))
        info = json.loads(summary.read_bytes())
        info.update(outcomes=[['kernel','DEADLINE_NOT_STARTED']], complete=False)
        summary.write_text(json.dumps(info))
        with self.assertRaises(a.LocalAuditError): a.verify_local(raw)

    def test_raw_json_encodings_and_nonfinite_range_are_not_observed(self):
        # json.loads(bytes) otherwise silently accepts UTF-16/32; float overflow
        # otherwise becomes inf and later allow_nan=False serialization fails.
        for payload in (b'{"lscpu":[{"data":1e400}]}', '{"lscpu":[]}'.encode('utf-16'), '{"lscpu":[]}'.encode('utf-32')):
            with self.subTest(payload=payload[:16]):
                raw = self.run_fixture(('cpu',), {'cpu': 'import os; os.write(1,'+repr(payload)+')'})
                row, = a.analyze_local(raw)['operations']
                self.assertEqual(row['normalization_state'], 'PARSE_FAILED')
                self.assertIsNone(row['top_level_records_observed'])
                self.assertTrue(a.verify_local(raw)['integrity_verified'])
        for raw in (b'[{"x":1e400}]', b'[{"x":-1e400}]'):
            with self.assertRaises(ValueError): a._array_count([raw])

    def test_page_and_technical_json_consistent_on_malformed_input(self):
        window={'node':'fixture','since':1700000000,'until':1700000000+90*86400}
        page=[{'upid':'UPID:fixture:00000001:00000002:6553F101:vzdump:101:fixture@pam:','node':'fixture','type':'vzdump','starttime':1700000001}]
        for payload in (json.dumps(page).encode('utf-16'), json.dumps(page).encode('utf-32'),
                        json.dumps(page).replace('"upid":','"unbounded":1e400,"upid":').encode()):
            with self.subTest(payload=payload[:16]):
                pages={key:b'[]' for key in a.PAGE_IDS}; pages[a.PAGE_IDS[0]]=payload
                report=a._assess_pages(pages,window)
                self.assertEqual(report['status'],'PARTIAL'); self.assertIsNone(report['page_counts_observed'][0])
                self.assertFalse(report['snapshot_complete'])
        for payload in (b'{"blockdevices":[{"name":"sda","type":"disk","size":1e400}]}',
                        '{"blockdevices":[{"name":"sda","type":"disk","size":4096}]}'.encode('utf-16')):
            with self.subTest(block=payload[:16]):
                raw=self.run_fixture(('block-devices',),{'block-devices':'import os; os.write(1,'+repr(payload)+')'})
                before={p.name:p.read_bytes() for p in raw.iterdir()}
                detail=a._host_technical(raw,a.verify_local(raw))
                self.assertEqual(detail['storage_topology']['status'],'unavailable')
                self.assertEqual(detail['disk_metrics'],[])
                self.assertFalse(detail['health_complete'])
                self.assertEqual({p.name:p.read_bytes() for p in raw.iterdir()},before)

    def test_invalid_guest_source_encoding_denies_new_plan(self):
        payload=json.dumps([{'vmid':101,'type':'lxc','node':'fixture','status':'running'}])
        for raw in (payload.encode('utf-16'), payload.encode('utf-32'), payload.replace('"vmid":','"opaque":1e400,"vmid":').encode()):
            with self.subTest(raw=raw[:16]):
                host=self.run_fixture(('pve-guests',),{'pve-guests':'import os; os.write(1,'+repr(raw)+')'})
                self.assertTrue(a.verify_local(host)['integrity_verified'])
                with self.assertRaises(ValueError): a._guest_source_plan(host,'fixture',fixture=True)

    def test_json_split_and_exact_row_cap_matrix(self):
        text='[{"label":"한글\\u2603","nested":[{"x":1.25}]},{"x":-2}]'.encode()
        for i in range(len(text)+1):
            with self.subTest(cut=i): self.assertEqual(a._array_count([text[:i],text[i:]]),2)
        row=b'{"x":"'+b'a'*24+b'"}'
        with patch.object(a,'ROW_PARSE_CAP',len(row)):
            self.assertEqual(a._array_count([b'['+row+b']']),1)
            with self.assertRaises(a._RowParseLimit): a._array_count([b'['+row.replace(b'a'*24,b'a'*25)+b']'])
        for bad in (b'[{}]x',b'[{},]',b'[{"x":1,"x":2}]',b'["x"]',b'[{}',b'[]\xff'):
            for i in range(len(bad)+1):
                with self.subTest(raw=bad,cut=i), self.assertRaises(ValueError): a._array_count([bad[:i],bad[i:]])

    def test_actual_missing_mount_gate_and_uncertain_cleanup(self):
        read=Path.read_text
        def no_mount(path,*args,**kwargs):
            return '1 0 0:1 / / rw - tmpfs none rw\n' if path==Path('/proc/self/mountinfo') else read(path,*args,**kwargs)
        with patch.object(Path,'read_text',new=no_mount), patch.object(a.os,'open') as opened:
            with self.assertRaisesRegex(a.LocalAuditError,'Unified cgroup v2 mount required'):
                with a._cgroup_session(): self.fail('missing mount entered')
            opened.assert_not_called()
        boundary,proc=Mock(),Mock()
        boundary.kill.return_value=False
        with self.assertRaisesRegex(a.LocalAuditError,'did not terminate'): a._stop_contained(proc,boundary)
        proc.wait.assert_not_called()
        boundary.kill.return_value=True
        import subprocess
        proc.wait.side_effect=subprocess.TimeoutExpired('fixture',2)
        self.assertIsNone(a._stop_contained(proc,boundary))

    def test_invalid_preflight_does_not_enter_session(self):
        is_dir=Path.is_dir
        def fixture_root(path): return True if path==Path('/etc/pve') else is_dir(path)
        cases=[(a.run_local, (self.base,), {'operations':['kernel','kernel']}),
               (a.run_local, (self.base,), {'operations':['unknown']}),
               (a.run_segmented_local,(self.base,),{'timeout':True}),
               (a.run_segmented_local,(self.base,),{'segment_bytes':4095}),
               (a.run_segmented_local,(self.base,),{'total_bytes':0}),
               (a.run_local_with_guests,(self.base,),{'qga_package_pages':1}),
               (a.run_local_with_guests,(self.base,),{'whole_timeout':1}),
               (a.run_guest_local,(self.base,self.base),{'reserve':-1})]
        with patch.object(a.os,'geteuid',return_value=0), patch.object(Path,'is_dir',new=fixture_root), \
             patch.object(a,'_local_execution_session') as session, patch.object(a.subprocess,'Popen') as spawn:
            for fn,args,kwargs in cases:
                with self.subTest(fn=fn.__name__,kwargs=kwargs), self.assertRaises(a.LocalAuditError): fn(*args,**kwargs)
            session.assert_not_called(); spawn.assert_not_called()
        self.assertEqual(list(self.base.iterdir()),[self.output])

    def test_private_permissions_and_no_live_offline_consumers(self):
        host,guest,_=self.guest_fixture()
        with patch.object(a.subprocess,'Popen',side_effect=AssertionError('offline spawn prohibited')) as spawn, \
             patch.object(a.socket,'socket',side_effect=AssertionError('offline socket prohibited')) as net:
            a.analyze_local(host); a.analyze_guest_local(guest); a.analyze_local_combined(host,guest)
            a.compare_local_runs(host,host); self.assertTrue(a.verify_guest_origin(guest,host))
            docs=[(a.write_local_report(host,self.output),lambda p:a.verify_local_report(p,host)),
                  (a.write_local_report(guest,self.output),lambda p:a.verify_local_guest_report(p,guest)),
                  (a.write_local_combined_report(host,guest,self.output),lambda p:a.verify_local_combined_report(p,host,guest)),
                  (a.write_local_comparison(host,host,self.output),lambda p:a.verify_local_comparison(p,host,host)),
                  (a.write_local_safe_bundle(host,self.output),a.verify_local_safe_bundle),
                  (a.write_local_safe_bundle(guest,self.output),a.verify_local_safe_bundle),
                  (a.write_local_combined_safe(host,guest,self.output),a.verify_local_combined_safe)]
            for d,verify in docs+[(host,a.verify_local),(guest,a.verify_local)]:
                with self.subTest(directory=d.name):
                    verify(d)
                    self.assertEqual(d.stat().st_mode&0o777,0o700)
                    d.chmod(0o755)
                    try:
                        with self.assertRaises(a.LocalAuditError): verify(d)
                    finally: d.chmod(0o700)
                    for p in d.iterdir():
                        self.assertEqual(p.stat().st_mode&0o777,0o600)
                    p=next(d.iterdir()); p.chmod(0o644)
                    try:
                        with self.assertRaises(a.LocalAuditError): verify(d)
                    finally: p.chmod(0o600)
                    verify(d)
            spawn.assert_not_called(); net.assert_not_called()

    def test_safe_value_domains_at_every_leaf(self):
        f=safe_fixture.LocalSafeConsistencyTests(); f.setUp()
        # Use literal independently constructed positive controls, not an
        # expected document generated by the validator under test.
        a._combined_safe_validate(f.index,f.host,f.guest)
        def leaves(value,path=()):
            if type(value) is dict:
                for k,v in value.items(): yield from leaves(v,(*path,k))
            elif type(value) is list:
                for i,v in enumerate(value): yield from leaves(v,(*path,i))
            else: yield path,value
        cases=0
        for which,source in enumerate((f.index,f.host,f.guest)):
            for path,value in leaves(source):
                # Shape-valid pseudonyms/allowed enum and counts are NOT
                # independent authentication. Test only inadmissible values.
                invalid=({'private':'opaque-한글'},['private'], 'opaque-private-한글')
                if type(value) is bool: invalid+=(0,1,None,0.0)
                elif type(value) is int: invalid+=(True,-1,10001,1.5)
                else: invalid+=(False,None,123)
                for replacement in invalid:
                    with self.subTest(document=which,path=path,replacement=replacement):
                        docs=copy.deepcopy([f.index,f.host,f.guest]); target=docs[which]
                        for key in path[:-1]: target=target[key]
                        target[path[-1]]=replacement
                        with self.assertRaises(a.LocalAuditError): a._combined_safe_validate(*docs)
                        cases+=1
        self.assertGreater(cases,200)
        print('R28_TYPED_LEAF_CASES',cases,flush=True)

    def test_prepared_deadline_empty_streams_seal_without_execution(self):
        real_capture=a._capture
        for segment in (None,4096):
            with self.subTest(segment=segment):
                def capture(*args,**kwargs):
                    now=[100.0]; sync=os.fsync
                    def delayed(fd):
                        sync(fd); now[0]=1000.0
                    with patch.object(a.time,'monotonic',side_effect=lambda:now[0]), \
                         patch.object(a.os,'fsync',side_effect=delayed):
                        return real_capture(*args,**kwargs)
                with patch.object(a,'_capture',side_effect=capture), patch.object(a.subprocess,'Popen') as spawn:
                    raw=self.run_fixture(('kernel',),segment_bytes=segment,per_command_bytes=8192,total_bytes=16384)
                    spawn.assert_not_called()
                verdict=a.verify_local(raw)
                self.assertTrue(verdict['integrity_verified']); self.assertFalse(verdict['complete'])
                self.assertEqual(verdict['outcomes'],[['kernel','DEADLINE_NOT_STARTED']])
                self.assertEqual(verdict['raw_bytes_sealed'],0)
                self.assertEqual(verdict['discarded_bytes_observed'],0)

    def test_headroom_decrease_preserves_only_observed_prefix(self):
        reserve=17; metadata_reserve=reserve+6*a.META_CAP
        with patch.object(a,'_free',side_effect=[metadata_reserve+x for x in (100,10,10,3,0)]):
            raw=self.segmented(('kernel','cpu'),{'kernel':"import os; os.write(1,b'abcdefgh')",'cpu':"raise AssertionError('must not run')"},reserve=reserve)
        verdict=a.verify_local(raw)
        self.assertTrue(verdict['integrity_verified']); self.assertFalse(verdict['complete'])
        self.assertEqual(verdict['allocations']['kernel']['allocated_bytes'],5)
        self.assertEqual(verdict['raw_bytes_sealed'],3); self.assertEqual(verdict['discarded_bytes_observed'],5)
        self.assertEqual(verdict['outcomes'],[['kernel','STORAGE_LIMIT'],['cpu','NOT_ATTEMPTED']])
        self.assertEqual(verdict['stop_reason'],'STORAGE_RESERVE')
        self.assertEqual((raw/'kernel.stdout.part-0000.bin').read_bytes(),b'abc')

    def test_safe_private_unicode_and_numeric_noninterference(self):
        # Reuse the separately retained I15 independent marker oracle.
        outputs=[]; secret=b'fixture fixed independently 32+ bytes'
        for marker,num in [('가상-α-비공개',987654321012345),('合成-β-机密',123456789098765)]:
            resources=[{'vmid':101,'type':'lxc','node':'fixture','status':'running','name':marker,'notes':marker,
                        'unexpected_private_number':num,'extra':{'secret':marker,'numeric_secret':num}},
                       {'vmid':102,'type':'qemu','node':'fixture','status':'stopped'}]
            h,g,_=self.guest_fixture(resources=resources)
            host=a._host_safe_document(h,a.verify_local(h),secret); guest=a._guest_safe_document(g,a.verify_local(g),secret)
            for d in (host,guest):
                encoded=json.dumps(d,ensure_ascii=False)
                self.assertNotIn(marker,encoded); self.assertNotIn(str(num),encoded); d.pop('run_ref')
            outputs.append((host,guest))
        self.assertEqual(outputs[0],outputs[1])

    def test_combined_guest_reference_scope_is_per_export(self):
        host,guest,_=self.guest_fixture(); refs=[]
        for _ in range(2):
            out=a.write_local_combined_safe(host,guest,self.output)
            self.assertTrue(a.verify_local_combined_safe(out)['structure_verified'])
            h=json.loads((out/'host-safe.json').read_bytes()); g=json.loads((out/'guest-safe.json').read_bytes())
            hset={r['guest_ref'] for r in h['guest_inventory']['rows']}; gset={r['guest_ref'] for r in g['guests']}
            self.assertEqual(len(hset),2); self.assertEqual(hset,gset); refs.append((hset,h['run_ref'],g['run_ref']))
        self.assertTrue(refs[0][0].isdisjoint(refs[1][0])); self.assertNotEqual(refs[0][1],refs[1][1]); self.assertNotEqual(refs[0][2],refs[1][2])

    def test_same_selector_changed_config_is_not_incarnation(self):
        _,left,_=self.guest_fixture()
        _,right,_=self.guest_fixture(alter=lambda op,v: {'digest':'b'*40} if op.endswith('-config') else v)
        result=a.compare_local_runs(left,right)
        self.assertFalse(result['identity_verified']); self.assertFalse(result['full_inventory_verified'])
        self.assertEqual(result['counts'],[]); self.assertIn('not proof of identity',result['warning'])
        self.assertNotIn('resolved',result); self.assertNotIn('improved',result)

    def test_count_delta_is_not_physical_inventory_change(self):
        first=[{'vmid':101,'type':'lxc','node':'fixture','status':'running'}]
        second=[*first,{'vmid':102,'type':'qemu','node':'fixture','status':'stopped'}]
        left=self.run_fixture(('pve-guests',),{'pve-guests':'print('+repr(json.dumps(first))+')'})
        right=self.run_fixture(('pve-guests',),{'pve-guests':'print('+repr(json.dumps(second))+')'})
        result=a.compare_local_runs(left,right)
        self.assertFalse(result['identity_verified']); self.assertFalse(result['full_inventory_verified'])
        self.assertEqual(result['counts'],[{'operation':'pve-guests','previous_observed':1,'current_observed':2,'observed_count_delta':1}])
        self.assertIn('not proof of identity',result['warning']); self.assertNotIn('resolved',result); self.assertNotIn('improved',result)
