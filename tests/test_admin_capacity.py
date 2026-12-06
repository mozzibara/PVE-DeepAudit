"""OFF-02/03: exact signed capacity, fair slices and independently verified receipt."""
import copy
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch
from pve_deepaudit import admin_readonly_runtime as r
from pve_deepaudit import technical_reports as tr
from pve_deepaudit import policy_generation as pg
from pve_deepaudit.evidence import EvidenceStore


def inventory(n=2):
    return [{'type':'lxc' if i<max(1,n-2) else 'qemu','vmid':str(100+i),'status':'running'} for i in range(n)]


def approval(rows):
    now=int(time.time())
    return r.build_admin_approval(rows,commit='a'*40,control_manifest='b'*64,release_manifest='c'*64,
        prior_plan_sha256='d'*64,approval_id='e'*32,issued=now-1,expires=now+900,
        old_commit='1'*40,bundle_approval_sha256='2'*64)


class Clock:
    now=100.0
    def __call__(self):return self.now


def collect(rows, fault=None, clock=None):
    doc=approval(rows)
    calls=[]
    resources=[{'node':'fixture','type':x['type'],'vmid':x['vmid'],'status':x['status']} for x in rows]
    def capture(argv,timeout,cap):
        argv=tuple(argv);calls.append((argv,timeout,cap))
        if fault:
            value=fault(argv,timeout,cap)
            if value is not None:return value
        if argv==r._NODES:raw=json.dumps([{'node':'fixture','status':'online'}])
        elif argv==r._RESOURCES:raw=json.dumps(resources)
        elif argv[0]=='/usr/bin/pvesh':raw=json.dumps({'digest':'a'*40} if argv[2].endswith('/config') else {'status':'running','pid':12,'uptime':100})
        elif argv[:3]==('/usr/sbin/qm','guest','cmd'):
            if argv[-1]=='info':raw=json.dumps({'supported_commands':[{'name':x,'enabled':True} for x in ('guest-exec','guest-exec-status','guest-get-vcpus')]})
            elif argv[-1]=='get-vcpus':raw='[{"logical-id":0,"online":true}]'
            else:raise AssertionError(argv)
        else:
            body=argv[4:] if argv[0]=='/usr/sbin/pct' else argv[9:]
            outputs={r._FIXED[r.Operation.KERNEL]:'Linux 6.1 x86_64',r._FIXED[r.Operation.OS]:'ID=debian\nVERSION_ID=13',
                r._FIXED[r.Operation.DEB]:'procps\t1.0-1\tamd64\tii \t\niproute2\t1.0-1\tamd64\tii \t\ncoreutils\t1.0-1\tamd64\tii \t\n',
                r._FIXED[r.Operation.PROCESS_NAMES]:'sshd\n',r._FIXED[r.Operation.INTERFACES]:'[{"ifindex":1}]',
                r._FIXED[r.Operation.LISTENERS]:'',r._FIXED[r.Operation.MOUNTINFO]:'12 11 8:1 / /private-fixture rw - ext4 /dev/private rw'}
            raw=outputs.get(body,'')
            if argv[0]=='/usr/sbin/qm':raw=json.dumps({'exited':1,'exitcode':0,'out-truncated':0,'out-data':raw})
        return raw,'',0,False,False
    def read(b):
        return r.project_authoritative_inventory(b.json(r._NODES),b.json(r._RESOURCES),local_node='fixture'),'fixture'
    with patch('pve_deepaudit.command.bounded_capture',side_effect=capture),patch.object(r.time,'monotonic',clock or Clock()):
        result=r._collect_claimed_linux(doc,rows,secret=b'x'*32,read_inventory=read)
    return doc,result,calls


class CapacityTests(unittest.TestCase):
    def test_signed_dynamic_nine_running_and_conditional_catalog(self):
        rows=inventory(9);doc=approval(rows);p=doc['capacity']
        self.assertEqual(p['max_calls'],4+7*32+2*20)
        self.assertEqual(p['max_seconds'],360)
        self.assertEqual({v['seconds'] for v in p['targets'].values()},{36})
        self.assertEqual(doc['max_calls'],p['max_calls'])
        self.assertEqual(doc['max_seconds'],p['max_seconds'])
        self.assertIn('pbs-verify',p['targets']['lxc:100']['operations'])
        self.assertNotIn('pbs-verify',p['targets']['qemu:107']['operations'])
        self.assertNotIn('ha-core',p['targets']['qemu:107']['operations'])
        self.assertEqual(r.validate_admin_capacity(p,p['targets']),p)
        self.assertEqual(pg.digest(r.admin_registry()),doc['registry_sha256'])
        kwargs=dict(commit=doc['commit'],control_manifest=doc['control_manifest'],release_manifest=doc['release_manifest'],prior_plan_sha256=doc['prior_plan_sha256'],now=int(time.time()))
        self.assertEqual(r.validate_admin_approval(doc,rows,**kwargs),doc)
        for edit in ('max_calls','max_seconds','rules','targets'):
            bad=copy.deepcopy(doc)
            if edit in ('max_calls','max_seconds'):bad['capacity'][edit]+=1
            elif edit=='rules':bad['capacity']['rules']['linux_core'].pop()
            else:bad['capacity']['targets']['lxc:100']['seconds']+=1
            with self.assertRaises(ValueError):r.validate_admin_approval(bad,rows,**kwargs)

    def test_empty_stopped_and_infeasible(self):
        p=approval([])['capacity'];self.assertEqual(p['max_calls'],4)
        rows=inventory(2);rows[0]['status']='stopped';rows[1]['lock']='backup'
        p=approval(rows)['capacity'];self.assertEqual(p['max_calls'],4)
        self.assertTrue(all(v['seconds']==0 and v['operations']==[] for v in p['targets'].values()))
        with self.assertRaises(ValueError):approval(inventory(14))
        with self.assertRaises(ValueError):approval([rows[0],rows[0]])

    def test_nine_targets_exceed_legacy_calls_with_exact_final_reserve(self):
        doc,result,calls=collect(inventory(9))
        self.assertEqual(result['schema'],'pve-deepaudit-admin-observation-v3')
        self.assertGreater(result['calls'],96)
        self.assertEqual(result['calls'],len(calls))
        self.assertEqual(result['inventory_calls'],4)
        self.assertEqual(result['completion'],'COMPLETED_BOUNDED_ROUTES')
        self.assertEqual([x[0] for x in calls[-2:]],[r._NODES,r._RESOURCES])
        self.assertTrue(all(row['execution']['guard_verified'] and not row['execution']['missing'] for row in result['rows']))
        self.assertTrue(all(0<timeout<=8 and cap<=120000 for _,timeout,cap in calls))
        self.assertTrue(any(cap==16384 for _,_,cap in calls))

    def test_local_time_exhaustion_preserves_later_guest(self):
        rows=inventory(3);clock=Clock();clock.now=100
        def fault(argv,timeout,cap):
            if argv[:3]==('/usr/sbin/pct','exec','100') or (argv[0]=='/usr/bin/pvesh' and '/lxc/100/' in argv[2]):
                clock.now+=min(timeout,4)
        doc,result,calls=collect(rows,fault,clock)
        first=result['rows'][0]
        self.assertTrue(first['execution']['budget_exhausted'])
        self.assertTrue(first['execution']['guard_verified'])
        self.assertTrue(first['execution']['missing'])
        self.assertTrue(all(row['attempted'] for row in result['rows'][1:]))
        self.assertFalse(result['collection_stopped'])
        self.assertEqual(result['completion'],'PARTIAL')
        self.assertEqual(result['inventory_calls'],4)
        self.assertEqual([c[0] for c in calls[-2:]],[r._NODES,r._RESOURCES])

    def test_budget_rejects_cross_target_and_reserves_post_guard(self):
        routes=r._snapshot(inventory(2));p=approval(inventory(2))['capacity'];clock=Clock()
        with patch.object(r.time,'monotonic',clock),patch('pve_deepaudit.command.bounded_capture',return_value=('[]','',0,False,False)) as c:
            b=r._AdminBudget(capacity=p);b.begin_target(routes[0]);key=b.target
            with self.assertRaises(ValueError):b.capture(('/usr/sbin/qm','guest','cmd','999','info'))
            b.target_counts[key]=p['targets'][key]['calls']-2
            self.assertEqual(b.capture(r.fixed_lxc_argv(routes[0],r.Operation.KERNEL),guest=True),(None,'unavailable'))
            self.assertFalse(b.stopped);c.assert_not_called()
            b.post_guard=True
            self.assertEqual(b.capture(r._target_path('fixture',routes[0],'config')),('[]','observed'))
            self.assertEqual(b.capture(r._target_path('fixture',routes[0],'status/current')),('[]','observed'))
            self.assertEqual(b.target_counts[key],p['targets'][key]['calls'])
            b.begin_target(routes[1]);self.assertEqual(b.target_counts[b.target],0)

    def test_late_post_guard_cannot_certify_target(self):
        rows=inventory(2);clock=Clock();clock.now=100
        seen=0
        def fault(argv,timeout,cap):
            nonlocal seen
            if argv[0]=='/usr/bin/pvesh' and '/lxc/100/status/current' in argv[2]:
                seen+=1
                if seen==2:clock.now+=48
        _,result,calls=collect(rows,fault,clock)
        self.assertTrue(result['rows'][0]['execution']['budget_exhausted'])
        self.assertFalse(result['rows'][0]['execution']['guard_verified'])
        self.assertEqual(result['rows'][0]['observations'],{})
        self.assertTrue(result['rows'][1]['attempted'])
        self.assertEqual(result['completion'],'PARTIAL')

    def test_expiry_outer_deadline_and_uncertain_execution(self):
        rows=inventory(2);doc=approval(rows)
        with patch.object(r.time,'monotonic',Clock()),patch('pve_deepaudit.command.bounded_capture') as c:
            with self.assertRaises(ValueError):r._collect_claimed_linux(doc,rows,secret=b'x'*32,outer_deadline=101)
            c.assert_not_called()
            b=r._AdminBudget(expires=0,capacity=doc['capacity']);self.assertEqual(b.capture(r._NODES),(None,'unavailable'));c.assert_not_called()
        def fault(argv,timeout,cap):
            if argv[:3]==('/usr/sbin/pct','exec','100'):return '','',-9,False,True
        _,result,calls=collect(rows,fault)
        self.assertTrue(result['execution_uncertain']);self.assertEqual(result['completion'],'STOPPED')
        self.assertFalse(result['rows'][1]['attempted']);self.assertEqual(result['inventory_calls'],4)

    def test_missing_expected_and_tampered_execution(self):
        doc,result,_=collect(inventory(2));row=copy.deepcopy(result['rows'][0]);allocation=doc['capacity']['targets']['lxc:100']
        self.assertEqual(r.admin_accounted_outcome(row,allocation),'bounded-complete')
        row['operations'].pop('linux-interfaces');row['observations']['linux_metadata'].pop('linux-interfaces')
        with self.assertRaises(ValueError):r.admin_accounted_outcome(row,allocation)
        row['execution']=r.admin_execution_detail(row,[],row['execution']['calls']-1,True)
        self.assertIn('linux-interfaces',row['execution']['missing'])
        self.assertEqual(r.admin_accounted_outcome(row,allocation),'incomplete')
        row['execution']['missing']=[]
        with self.assertRaises(ValueError):r.admin_accounted_outcome(row,allocation)
        q=copy.deepcopy(result['rows'][1]);alloc=doc['capacity']['targets']['qemu:101']
        q['operations'].pop('qga-get-vcpus');q['observations']['qga_metadata'].pop('get-vcpus')
        q['execution']=r.admin_execution_detail(q,q['execution']['capabilities'],q['execution']['calls']-1,True)
        self.assertEqual(q['execution']['missing'],['qga-get-vcpus'])
        self.assertEqual(r.admin_accounted_outcome(q,alloc),'incomplete')

    def test_private_receipt_and_capacity_totals(self):
        doc,result,_=collect(inventory(2));run='native-'+'a'*32;result.update(run_id=run,approval_sha256=pg.digest(doc))
        with tempfile.TemporaryDirectory() as tmp:
            store=EvidenceStore(Path(tmp),native_run_id=run)
            bundle=tr._PrivateBundle({'schema':tr.SCHEMA,'guests':{},'services':{}})
            for row in result['rows']:
                key=row['type']+':'+row['vmid'];eid=store.record('guests','fixture',[],'ok','','',0,0,4096)['id']
                bundle['guests'][key]={'guest':key,'type':row['type'],'state':row['state'],'evidence_ids':[eid]}
            before=len(store.records);bad=copy.deepcopy(result);bad['calls']+=1
            with self.assertRaises(ValueError):tr.attach_admin_observation(copy.deepcopy(bundle),bad,run_id=run,store=store)
            self.assertEqual(len(store.records),before)
            receipt=tr.attach_admin_observation(bundle,result,run_id=run,store=store)
            self.assertEqual(receipt['schema'],'pve-deepaudit-admin-observation-receipt-v3')
            self.assertEqual(receipt['capacity'],doc['capacity'])
            self.assertEqual(receipt['calls'],4+sum(x['target_calls'] for x in receipt['rows'].values()))
            self.assertNotIn('private-fixture',json.dumps(bundle))
            bad=copy.deepcopy(receipt);bad['rows']['lxc:100']['target_calls']+=1
            with self.assertRaises(ValueError):tr._validate_admin_observation_receipt(bad,run,bundle['guests'])
            bad=copy.deepcopy(receipt);bad['capacity']['targets']['lxc:100']['calls']+=1
            with self.assertRaises(ValueError):tr._validate_admin_observation_receipt(bad,run,bundle['guests'])
            coverage=tr.admin_observation_coverage(receipt)
            self.assertNotIn('capacity',coverage);self.assertNotIn('lxc:100',json.dumps(coverage))
            self.assertEqual(coverage['unverified_count'],0)
            # Independent private component verification must reject a changed
            # required list even if the caller recomputes its detail digest.
            folder=store.path/'technical'
            for path in (folder,folder/'guests',folder/'services',store.path/'metadata'):
                path.mkdir(mode=0o700)
            def write(path,value):
                path.write_text(json.dumps(value),encoding='utf-8');path.chmod(0o600)
            for path in (folder/'system.md',folder/'host.md',folder/'host.json',store.path/'metadata/guest-import.json'):
                write(path,{})
            for key,detail in bundle['guests'].items():
                write(folder/'guests'/(key.replace(':','-')+'.json'),detail)
                write(folder/'guests'/(key.replace(':','-')+'.md'),{})
            write(folder/'system.json',bundle)
            self.assertEqual(len(tr.technical_digest(store.path)),64)
            bad=copy.deepcopy(bundle);key='lxc:100'
            detail=bad['guests'][key]['admin_observation'];detail['execution']['required'].remove('linux-interfaces')
            bad['admin_observation']['rows'][key]['detail_sha256']=pg.digest(detail)
            write(folder/'system.json',bad);write(folder/'guests/lxc-100.json',bad['guests'][key])
            with self.assertRaises(ValueError):tr.technical_digest(store.path)


    def test_advertised_osinfo_malformed_is_not_observed(self):
        for raw in ('not json','[]','{}','{"id":true}','{"id":"debian","id":"haos"}','{"id":"debian"}'):
            with self.subTest(raw=raw):
                def fault(argv,timeout,cap):
                    if argv[:3]==('/usr/sbin/qm','guest','cmd'):
                        if argv[-1]=='info':
                            return json.dumps({'supported_commands':[{'name':x,'enabled':True} for x in ('guest-exec','guest-exec-status','guest-get-osinfo','guest-get-vcpus')]}),'',0,False,False
                        if argv[-1]=='get-osinfo':return raw,'',0,False,False
                _,result,_=collect(inventory(2),fault)
                valid=raw=='{"id":"debian"}'
                self.assertEqual(result['rows'][1]['operations']['qga-osinfo'],'observed' if valid else 'unknown')
                self.assertEqual(result['completion'],'COMPLETED_BOUNDED_ROUTES' if valid else 'PARTIAL')
                self.assertFalse(result['execution_uncertain'])

    def test_approval_expiry_bounds_command_start_timeout(self):
        p=approval(inventory(2))['capacity']
        with patch.object(r.time,'monotonic',Clock()),patch.object(r.time,'time',return_value=100.25),patch('pve_deepaudit.command.bounded_capture',return_value=('[]','',0,False,False)) as c:
            b=r._AdminBudget(expires=103,capacity=p)
            self.assertEqual(b.capture(r._NODES),('[]','observed'))
            self.assertEqual(c.call_args.args[1],2)
            c.reset_mock()
            b=r._AdminBudget(expires=101,capacity=p)
            self.assertEqual(b.capture(r._NODES),(None,'unavailable'))
            c.assert_not_called()

    def test_package_manager_cannot_shrink_platform_required_operations(self):
        doc,result,_=collect(inventory(2))
        row=copy.deepcopy(result['rows'][0]);allocation=doc['capacity']['targets']['lxc:100']
        row['observations']['packages']=r.project_os_packages('apk','busybox-1.36-r0','observed')
        row['observations']['python_system']=r.project_system_python_packages(row['observations']['packages'])
        row['observations'].pop('systemd');row['observations'].pop('linux_metadata')
        row['operations']={op:'observed' for op in ('linux-kernel','linux-os','linux-apk')}
        row['execution']=r.admin_execution_detail(row,[],7,True)
        self.assertIn('linux-deb',row['execution']['missing'])
        self.assertIn('linux-service-units',row['execution']['missing'])
        self.assertEqual(r.admin_accounted_outcome(row,allocation),'incomplete')


    def test_wrapper_reap_timeout_stops_and_retains_observation(self):
        from subprocess import TimeoutExpired
        def fault(argv,timeout,cap):
            if argv[:3]==('/usr/sbin/pct','exec','100'):
                raise TimeoutExpired(argv,timeout)
        _,result,_=collect(inventory(2),fault)
        self.assertEqual(result['completion'],'STOPPED')
        self.assertTrue(result['execution_uncertain'])
        self.assertFalse(result['rows'][1]['attempted'])
        self.assertEqual(result['inventory_calls'],4)

    def test_absolute_outer_deadline_is_not_shifted_by_budget_construction(self):
        rows=inventory(2);doc=approval(rows);outer=100+doc['max_seconds']
        def read(b):
            self.assertLessEqual(b.deadline,outer)
            raise ValueError('synthetic inventory stop')
        with patch.object(r.time,'monotonic',side_effect=[100,101]):
            with self.assertRaisesRegex(ValueError,'synthetic inventory stop'):
                r._collect_claimed_linux(doc,rows,secret=b'x'*32,read_inventory=read,outer_deadline=outer)

    def test_v3_private_component_cannot_be_duplicated_under_other_target(self):
        from pathlib import Path
        import tempfile
        from pve_deepaudit import technical_reports as tr, policy_generation as pg
        from pve_deepaudit.evidence import EvidenceStore
        doc,result,_=collect(inventory(2));run='native-'+'a'*32;result.update(run_id=run,approval_sha256=pg.digest(doc))
        with tempfile.TemporaryDirectory() as tmp:
            store=EvidenceStore(Path(tmp),native_run_id=run)
            bundle=tr._PrivateBundle({'schema':tr.SCHEMA,'guests':{},'services':{}})
            for row in result['rows']:
                key=row['type']+':'+row['vmid'];eid=store.record('guests','fixture',[],'ok','','',0,0,4096)['id']
                bundle['guests'][key]={'guest':key,'type':row['type'],'state':row['state'],'evidence_ids':[eid]}
            tr.attach_admin_observation(bundle,result,run_id=run,store=store)
            folder=store.path/'technical'
            for path in (folder,folder/'guests',folder/'services',store.path/'metadata'):
                path.mkdir(mode=0o700)
            def write(path,value):
                path.write_text(json.dumps(value),encoding='utf-8');path.chmod(0o600)
            for path in (folder/'system.md',folder/'host.md',folder/'host.json',store.path/'metadata/guest-import.json'):
                write(path,{})
            for key,detail in bundle['guests'].items():
                write(folder/'guests'/(key.replace(':','-')+'.json'),detail)
                write(folder/'guests'/(key.replace(':','-')+'.md'),{})
            write(folder/'system.json',bundle)
            self.assertEqual(len(tr.technical_digest(store.path)),64)
            write(folder/'guests/qemu-101.json',bundle['guests']['lxc:100'])
            with self.assertRaises(ValueError):tr.technical_digest(store.path)


    def test_v3_os_identity_conflict_and_projection(self):
        for identity,expected in [('debian','COMPLETED_BOUNDED_ROUTES'),('alpine','PARTIAL'),('private-fixture','PARTIAL')]:
            with self.subTest(identity=identity):
                def fault(argv,timeout,cap):
                    if argv[:3]==('/usr/sbin/qm','guest','cmd'):
                        if argv[-1]=='info':
                            return json.dumps({'supported_commands':[{'name':x,'enabled':True} for x in ('guest-exec','guest-exec-status','guest-get-osinfo','guest-get-vcpus')]}),'',0,False,False
                        if argv[-1]=='get-osinfo':return json.dumps({'id':identity,'pretty-name':'PRIVATE'}),'',0,False,False
                doc,result,_=collect(inventory(2),fault)
                q=result['rows'][1];self.assertEqual(result['completion'],expected)
                self.assertEqual(q['execution']['qga_os_identity'],identity if identity!='private-fixture' else 'other')
                self.assertNotIn('PRIVATE',json.dumps(result))
                self.assertNotIn('private-fixture',json.dumps(q['execution']))
                if identity=='debian':
                    q['execution']['qga_os_identity']=None
                    with self.assertRaises(ValueError):r.admin_accounted_outcome(q,doc['capacity']['targets']['qemu:101'])

    def test_v3_complete_projection_cannot_contradict_source_status(self):
        doc,result,_=collect(inventory(2));alloc=doc['capacity']['targets']['lxc:100']
        for field,key,value in [('platform','kernel_release',None),('packages','malformed',1),('systemd','runtime_status','unavailable'),('systemd','malformed',1)]:
            with self.subTest(field=field,key=key):
                row=copy.deepcopy(result['rows'][0]);row['observations'][field][key]=value
                self.assertEqual(r.admin_accounted_outcome(row,alloc),'incomplete')

    def test_v3_invalid_header_and_inventory_refs_rejected_before_persistence(self):
        doc,result,_=collect(inventory(2));run='native-'+'a'*32;result.update(run_id=run,approval_sha256=pg.digest(doc))
        with tempfile.TemporaryDirectory() as tmp:
            store=EvidenceStore(Path(tmp),native_run_id=run)
            bundle=tr._PrivateBundle({'schema':tr.SCHEMA,'guests':{},'services':{}})
            for row in result['rows']:
                key=row['type']+':'+row['vmid'];eid=store.record('guests','fixture',[],'ok','','',0,0,4096)['id']
                bundle['guests'][key]={'guest':key,'type':row['type'],'state':row['state'],'evidence_ids':[eid]}
            before=len(store.records)
            for field,value in [('commit','bad'),('approval_sha256','bad'),('observed_at','bad'),('restore_verified',True)]:
                with self.subTest(field=field):
                    bad=copy.deepcopy(result);bad[field]=value
                    with self.assertRaises(ValueError):tr.attach_admin_observation(copy.deepcopy(bundle),bad,run_id=run,store=store)
                    self.assertEqual(len(store.records),before)
            bad=copy.deepcopy(bundle);bad['guests']['lxc:100']['evidence_ids']=['9999']
            with self.assertRaises(ValueError):tr.attach_admin_observation(bad,result,run_id=run,store=store)
            self.assertEqual(len(store.records),before)
            self.assertNotIn('admin_observation',bad['guests']['lxc:100'])
            receipt=tr.attach_admin_observation(bundle,result,run_id=run,store=store)
            self.assertEqual(receipt['completion'],'COMPLETED_BOUNDED_ROUTES')


    def test_v3_capability_shrink_cannot_rewrite_protected_receipt(self):
        doc,result,_=collect(inventory(2));run='native-'+'a'*32;result.update(run_id=run,approval_sha256=pg.digest(doc))
        with tempfile.TemporaryDirectory() as tmp:
            store=EvidenceStore(Path(tmp),native_run_id=run)
            bundle=tr._PrivateBundle({'schema':tr.SCHEMA,'guests':{},'services':{}})
            for row in result['rows']:
                key=row['type']+':'+row['vmid'];eid=store.record('guests','fixture',[],'ok','','',0,0,4096)['id']
                bundle['guests'][key]={'guest':key,'type':row['type'],'state':row['state'],'evidence_ids':[eid]}
            tr.attach_admin_observation(bundle,result,run_id=run,store=store)
            folder=store.path/'technical'
            for path in (folder,folder/'guests',folder/'services',store.path/'metadata'):
                path.mkdir(mode=0o700)
            def write(path,value):
                path.write_text(json.dumps(value),encoding='utf-8');path.chmod(0o600)
            for path in (folder/'system.md',folder/'host.md',folder/'host.json',store.path/'metadata/guest-import.json'):
                write(path,{})
            for key,detail in bundle['guests'].items():
                write(folder/'guests'/(key.replace(':','-')+'.json'),detail)
                write(folder/'guests'/(key.replace(':','-')+'.md'),{})
            write(folder/'system.json',bundle)
            self.assertEqual(len(tr.technical_digest(store.path)),64)
            key='qemu:101';guest=bundle['guests'][key];detail=guest['admin_observation']
            detail['operations'].pop('qga-get-vcpus');detail['observations'].pop('qga_metadata')
            caps=[x for x in detail['execution']['capabilities'] if x!='guest-get-vcpus']
            detail['execution']=r.admin_execution_detail(detail,caps,detail['execution']['calls']-1,True)
            receipt=bundle['admin_observation'];row=receipt['rows'][key]
            row['target_calls']-=1;receipt['calls']-=1;row['detail_sha256']=pg.digest(detail)
            self.assertEqual(r.admin_accounted_outcome({**detail,'type':'qemu','state':'running'},receipt['capacity']['targets'][key]),'bounded-complete')
            write(folder/'system.json',bundle);write(folder/'guests/qemu-101.json',guest)
            with self.assertRaisesRegex(ValueError,'Administrative receipt evidence differs'):
                tr.technical_digest(store.path)


if __name__=='__main__':unittest.main()
