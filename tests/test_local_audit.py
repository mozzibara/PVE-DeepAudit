"""Offline fixture tests only; never execute PVE commands."""
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch

from pve_deepaudit import local_audit as a


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux fd/pipe contract")
class LocalAuditTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)

    def run_fixture(self, operations=("kernel",), programs=None, **limits):
        programs = programs or {"kernel": "import os; os.write(1,b'fixture')"}
        def resolver(op, fd=None):
            if op in (*a.PERSONAL_HEALTH_IDS,*a.PERSONAL_USB_IDS):
                a._personal_health_vectors(fd,op,limits["segment_bytes"])
            if op in a.TASK_DETAIL_IDS:
                a._task_detail_argv(fd, op, limits["page_window"], limits["segment_bytes"])
            program = programs[op]
            if isinstance(program, Exception):
                raise program
            return (sys.executable, "-I", "-B", "-c", program)
        return a._run(self.base, operations, resolver, **{
            **dict(timeout=4, whole_timeout=20, per_command_bytes=8*1024*1024,
                   total_bytes=16*1024*1024, reserve=0), **limits})

    def test_task_detail_local_bound_status_log_and_replay(self):
        until=1780000000
        window={'node':'fixture','since':until-90*86400,'until':until}
        def row(i):
            stamp=until-i
            return {'upid':f'UPID:fixture:{i:08X}:00000002:{stamp:08X}:vzdump:101:PRIVATE-USER@pam:',
                    'node':'fixture','type':'vzdump','starttime':stamp,'pid':i,'pstart':2}
        one,two,three=map(row,(1,2,3))
        ops=(*a.REGISTRY,*a.HOST_DOMAIN_REGISTRY,*a.HOST_EXTRA_REGISTRY,*a.HOST_INVENTORY_REGISTRY,
             *a.HOST_CONTROL_REGISTRY,*a.HOST_IDENTITY_REGISTRY,*a.PAGE_IDS,*a.TASK_DETAIL_IDS,*a.ADAPTIVE_PAGE_IDS[5:])
        self.assertEqual(len(ops),82)
        self.assertEqual(a._validate_plan(ops,v2=True),ops)
        with self.assertRaises(a.LocalAuditError):a._validate_plan(ops[:-1],v2=True)
        programs={op:'print("[]")' for op in ops}
        def program(value):return 'print('+repr(json.dumps(value))+')'
        programs[a.PAGE_IDS[0]]=program([one,two,three])
        programs['backup-detail-0-pre']=program({**one,'status':'running'})
        programs['backup-detail-0-log']=program([{'n':1,'t':'INFO: Finished Backup of VM 101 (PRIVATE-PATH)'},{'n':2,'t':'PRIVATE-TOKEN'},{'n':3,'t':'ERROR: Backup of CT 102 failed: PRIVATE-ERROR'}])
        programs['backup-detail-0-post']=program({**one,'status':'stopped','exitstatus':'OK'})
        programs['backup-detail-1-pre']=program({**one,'status':'stopped','exitstatus':'OK'})
        programs['backup-detail-2-pre']=program({**three,'status':'running'})
        programs['backup-detail-2-log']=program([{'n':1,'t':'INFO: Finished Backup of VM 101'}])
        programs['backup-detail-2-post']=program({**two,'status':'stopped','exitstatus':'OK'})
        expected_details={'backup-detail-0-pre','backup-detail-0-log','backup-detail-0-post','backup-detail-1-pre',
                          'backup-detail-2-pre','backup-detail-2-log','backup-detail-2-post'}
        calls={}
        def resolve(op,fd=None):
            if op in a.TASK_DETAIL_IDS:
                return (*a.RESOURCE_WRAPPER,*a._task_detail_argv(fd,op,window,4096))
            return a._fixed_host_vectors(op,v2=True,window=window)[0]
        capture=a._capture
        def fixture_capture(fd,op,argv,**kwargs):
            if op in a.TASK_DETAIL_IDS:self.assertIn(op,expected_details)
            self.assertNotIn(op,a.ADAPTIVE_PAGE_IDS[5:])
            calls[op]=argv
            return capture(fd,op,(sys.executable,'-I','-B','-c',programs[op]),**kwargs)
        with patch.object(a,'_capture',side_effect=fixture_capture):
            raw=a._run(self.base,ops,resolve,timeout=4,whole_timeout=180,per_command_bytes=65536,total_bytes=16*1024*1024,
                       reserve=0,segment_bytes=4096,page_window=window,execution_mode='LOCAL_HOST',host_argv_contract=True)
        self.assertEqual(set(calls)&set(a.TASK_DETAIL_IDS),expected_details)
        self.assertEqual(calls['backup-detail-0-log'][len(a.RESOURCE_WRAPPER):],('/usr/bin/pvesh','get',f'/nodes/fixture/tasks/{one["upid"]}/log','--start','0','--limit','3000','--output-format','json'))
        verdict=a.verify_local(raw)
        self.assertTrue(verdict['integrity_verified'])
        self.assertEqual(verdict['stop_reason'],a.PAGE_WINDOW_END)
        detail=a.analyze_local(raw)['host_control_detail']
        self.assertEqual(detail['backup_task_detail']['selected_count'],3)
        rows=detail['observations']['control']['backup_task_details']
        self.assertEqual(rows[0]['task_outcome'],'OK');self.assertTrue(rows[0]['task_binding_verified'])
        self.assertEqual(rows[0]['log'],{'lines_observed':3,'finished_markers':1,'failed_markers':1,'log_limit_reached':False,'log_complete_verified':False})
        self.assertFalse(rows[1]['task_binding_verified']);self.assertIsNone(rows[1]['log'])
        self.assertEqual(rows[1]['operations'][1]['capture_state'],'ACCESS_UNAVAILABLE')
        self.assertFalse(rows[2]['task_binding_verified']);self.assertIsNone(rows[2]['log'])
        self.assertEqual(rows[3]['selection_state'],'NO_SAMPLE_CANDIDATE')
        self.assertFalse(detail['backup_task_detail']['artifact_verified'])
        self.assertFalse(detail['backup_task_detail']['restore_verified'])
        out=self.base/'out';out.mkdir(mode=0o700)
        with patch.object(a.subprocess,'Popen',side_effect=AssertionError('offline only')):
            report=a.write_local_report(raw,out)
            self.assertTrue(a.verify_local_report(report,raw)['projection_verified'])
            safe=a.write_local_safe_bundle(raw,out)
            self.assertTrue(a.verify_local_safe_bundle(safe))
        for file in (*report.iterdir(),*safe.iterdir()):self.assertNotIn('PRIVATE-',file.read_text())
        self.assertNotIn('backup_task_details',(safe/'safe-coverage.json').read_text())
        self.assertEqual(a.verify_local(raw),verdict)
        metadata=raw/'backup-detail-0-log.result.json'; original=metadata.read_bytes()
        altered=json.loads(original);altered['argv_sha256']=a._argv_digest((*a.RESOURCE_WRAPPER,'/usr/bin/pvesh','get',f'/nodes/fixture/tasks/{two["upid"]}/log','--start','0','--limit','3000','--output-format','json'))
        metadata.write_text(json.dumps(altered))
        with self.assertRaisesRegex(a.LocalAuditError,'Task detail argv contradicts'):a.verify_local(raw)
        metadata.write_bytes(original)
        self.assertEqual(a.verify_local(raw),verdict)

    def test_task_detail_selection_guards_and_log_negative_controls(self):
        until=1780000000;window={'node':'fixture','since':until-90*86400,'until':until}
        row={'upid':f'UPID:fixture:00000001:00000002:{until-1:08X}:vzdump:101:PRIVATE-USER@pam:',
             'node':'fixture','type':'vzdump','starttime':until-1}
        def saved(pages):
            return lambda fd,op,size: ('SUCCESS',json.dumps(pages[a.PAGE_IDS.index(op)]).encode())
        for pages in ([[row],[row],[],[],[]],[[row, row],[],[],[],[]],[[{**row,'pid':2}],[],[],[],[]]):
            with patch.object(a,'_guest_saved',side_effect=saved(pages)):
                self.assertIsNone(a._task_detail_candidates(None,window,4096))
                with self.assertRaises(PermissionError):a._task_detail_argv(None,a.TASK_DETAIL_IDS[0],window,4096)
        with patch.object(a,'_guest_saved',return_value=('NOT_ATTEMPTED',None)):
            self.assertIsNone(a._task_detail_candidates(None,window,4096))
        with patch.object(a,'_guest_saved',side_effect=saved([[row],[],[],[],[]])):
            self.assertEqual(a._task_detail_candidates(None,window,4096)[0][:3],(row['upid'],a.PAGE_IDS[0],0))
        for rows in ([{'n':2,'t':'x'}],[{'n':True,'t':'x'}],[{'n':1,'t':'x'},{'n':3,'t':'x'}],[{'n':1,'t':1}],[{'n':1,'t':'x'*65537}]):
            with patch.object(a,'_guest_saved',return_value=('SUCCESS',json.dumps(rows).encode())):
                self.assertEqual(a._task_detail_log(None,'ignored',4096),('PARSE_FAILED',None))
        with patch.object(a,'_guest_saved',return_value=('SUCCESS',b'[{"n":1,"t":"prefix Finished Backup of VM 101"}]')):
            self.assertEqual(a._task_detail_log(None,'ignored',4096)[1]['finished_markers'],0)

    def test_task_detail_profile_resolver_and_node_preflight(self):
        def inspect_plan(base,operations,resolver,**kwargs):
            self.assertEqual(len(operations),82)
            self.assertEqual(operations[43:67],a.TASK_DETAIL_IDS)
            with self.assertRaises(PermissionError):resolver(a.TASK_DETAIL_IDS[0])
            with patch.object(a,'_local_node',return_value='other'):
                with self.assertRaises(PermissionError):resolver(a.TASK_DETAIL_IDS[0],123)
            expected=('/usr/bin/pvesh','get','/nodes/fixture/tasks/UPID:fixture:00000001:00000002:6A18AFFF:vzdump:101:root@pam:/status','--output-format','json')
            with patch.object(a,'_task_detail_argv',return_value=expected) as binding:
                self.assertEqual(resolver(a.TASK_DETAIL_IDS[0],123),(*a.RESOURCE_WRAPPER,*expected))
                self.assertEqual(binding.call_args.args[0],123)
            return self.base
        with patch.object(a.os,'geteuid',return_value=0),patch.object(a.Path,'is_dir',return_value=True), \
                patch.object(a,'_trusted_vector',side_effect=lambda argv:argv),patch.object(a,'_local_node',return_value='fixture'), \
                patch.object(a,'_run',side_effect=inspect_plan):
            self.assertEqual(a.run_segmented_local.__wrapped__(self.base,host_domains=True,adaptive_backup_pages=True,backup_task_details=True),self.base)
        with self.assertRaises(a.LocalAuditError):a.run_segmented_local.__wrapped__(self.base,backup_task_details=True)

    def test_maximum_available_preview_combined_raw_and_explicit_safe(self):
        root = self.base
        raw, report, safe = (root / name for name in ("raw", "reports", "safe"))
        for path in (raw, report, safe):
            path.mkdir(mode=0o700)
        self.base = raw
        resources = [{"vmid":101,"type":"qemu","node":"fixture","status":"running"},
                     {"vmid":102,"type":"lxc","node":"fixture","status":"running"},
                     {"vmid":103,"type":"qemu","node":"fixture","status":"stopped"}]
        def alter(op, payload):
            if op == "g000-capabilities":
                return {"supported_commands":[{"name":name,"enabled":True} for name in
                    ("guest-get-osinfo","guest-network-get-interfaces","guest-get-fsinfo","guest-get-vcpus",
                     "guest-exec","guest-exec-status")]}
            if op == "g000-package-page-3-read":
                return {**payload, "out-data": "procps\t1\tamd64\tii \t\n"}
            if op == "g001-packages-read":
                return "procps\t1\tamd64\tii \t\n"
            return payload
        schedule = {"profile":a.GUEST_DYNAMIC_PROFILE,"timeout":10,"whole_timeout":1800,"total_bytes":16*1024*1024}
        host, guest, calls = self.guest_fixture(resources, alter=alter, metadata=True, partition=True,
            qga_metadata=True, schedule=schedule, maximum_host=True, guest_runtime_paths=True)
        self.assertIn("g000-qga-get-osinfo-read", calls)
        self.assertIn("g001-packages-read", calls)
        self.assertIn("g000-process-executables-read", calls)
        self.assertIn("g001-process-executables-read", calls)
        rows = a.analyze_guest_local(guest)["guests"]
        for row in rows[:2]:
            self.assertEqual(row["operations"]["process-executables"], "OBSERVED")
            self.assertEqual(row["observations"]["runtime_executables"]["qualified_paths"], 2)
        self.assertEqual(rows[2]["state"], "GUEST_STOPPED")
        self.assertNotIn("g002-process-executables-read", calls)
        before = a.verify_local(host), a.verify_local(guest)
        self.assertEqual(len(before[0]["outcomes"]),83)
        self.assertEqual(before[0]["stop_reason"],a.PAGE_WINDOW_END)
        self.assertEqual(dict(before[0]["outcomes"])["backup-task-page-19"],"NOT_ATTEMPTED")
        outcome = {"host_run":str(host),"guest_run":str(guest),"state":"PARTIAL"}
        with patch.object(a,"run_local_with_guests",return_value=outcome) as collect, \
             patch.object(a.subprocess,"Popen",side_effect=AssertionError("offline only")):
            result = a.run_maximum_available_preview(raw, report)
            self.assertEqual(collect.call_count,1)
            for flag in ("host_domains","adaptive_backup_pages","guest_metadata","fair_guest_schedule","qga_package_pages","qga_metadata","backup_task_details","dynamic_guest_schedule","host_runtime_paths","guest_runtime_paths"):
                self.assertIs(collect.call_args.kwargs[flag],True)
            self.assertEqual(result["safe_export_state"],"NOT_REQUESTED")
            self.assertIsNone(result["safe_bundle"])
            self.assertEqual(list(safe.iterdir()),[])
            self.assertTrue(a.verify_local_combined_report(result["private_report"],host,guest)["integrity_verified"])
            for key in ("full_inventory_verified","step10_complete","default_profile_promoted"):
                self.assertIs(result[key],False)
            result = a.run_maximum_available_preview(raw, report, safe_output=safe)
            self.assertEqual(result["safe_export_state"],"VERIFIED_LOCAL")
            self.assertTrue(a.verify_local_combined_safe(result["safe_bundle"])["structure_verified"])
            self.assertNotIn("PRIVATE-", "".join(f.read_text() for f in Path(result["safe_bundle"]).iterdir()))
        self.assertEqual((a.verify_local(host),a.verify_local(guest)),before)

    def test_maximum_available_preview_preflight_partial_and_wrong_profile(self):
        root=self.base
        raw,report=(root/name for name in ("raw","report"))
        raw.mkdir(mode=0o700);report.mkdir(mode=0o700)
        with patch.object(a,"run_local_with_guests",side_effect=AssertionError("no collection")) as collect:
            with self.assertRaises(a.LocalAuditError):a.run_maximum_available_preview(raw,raw)
            with self.assertRaises(OSError):a.run_maximum_available_preview(raw,root/"missing")
            collect.assert_not_called()
        self.base=raw
        old=self.segmented()
        with patch.object(a,"run_local_with_guests",return_value={"host_run":str(old),"guest_run":None,"state":"HOST_INVENTORY_UNAVAILABLE"}):
            with self.assertRaisesRegex(a.LocalAuditError,"Preview host profile mismatch"):
                a.run_maximum_available_preview(raw,report)
        self.assertEqual(list(report.iterdir()),[])
        ops=(*a.REGISTRY,*a.HOST_DOMAIN_REGISTRY,*a.HOST_EXTRA_REGISTRY,*a.HOST_INVENTORY_REGISTRY,
             *a.HOST_CONTROL_REGISTRY,*a.HOST_IDENTITY_REGISTRY,*a.HOST_RUNTIME_REGISTRY,*a.PAGE_IDS,*a.TASK_DETAIL_IDS,*a.ADAPTIVE_PAGE_IDS[5:])
        programs={op:'print("[]")' for op in ops}
        programs['pve-guests']=FileNotFoundError()
        host=self.run_fixture(ops,programs,segment_bytes=4096,per_command_bytes=65536,
            page_window={"node":"fixture","since":1780000000-90*86400,"until":1780000000},whole_timeout=90)
        with patch.object(a,"run_local_with_guests",return_value={"host_run":str(host),"guest_run":None,"state":"HOST_INVENTORY_UNAVAILABLE"}), \
             patch.object(a.subprocess,"Popen",side_effect=AssertionError("offline only")):
            result=a.run_maximum_available_preview(raw,report)
            self.assertIsNone(result["guest_run"]);self.assertFalse(result["full_inventory_verified"])
            self.assertTrue(a.verify_local_report(result["private_report"],host)["projection_verified"])

    def test_preview_deadline_exhaustion_preserves_raw_and_resets_context(self):
        root = self.base
        raw, out = root/'raw', root/'out'
        raw.mkdir(mode=0o700); out.mkdir(mode=0o700)
        self.base = raw
        run = self.segmented()
        before = a.verify_local(run)
        now = [100.0]
        def collect(*args, **kwargs):
            self.assertEqual(a._DEADLINE.get(), 102.0)
            now[0] = 102.0
            return {'host_run':str(run),'guest_run':None,'state':'PARTIAL'}
        with patch.object(a.time,'monotonic',side_effect=lambda:now[0]), \
             patch.object(a,'run_local_with_guests',side_effect=collect), \
             patch.object(a,'write_local_report',side_effect=AssertionError('expired report forbidden')):
            with self.assertRaisesRegex(a.LocalAuditError,'Derived report deadline exhausted'):
                a.run_maximum_available_preview(raw,out,whole_timeout=2)
        self.assertEqual(list(out.iterdir()),[])
        self.assertEqual(a._DEADLINE.get(),float('inf'))
        self.assertEqual(a._DERIVED_DEADLINE.get(),float('inf'))
        self.assertEqual(a.verify_local(run),before)
        self.assertTrue(a.verify_local_report(a.write_local_report(run,out),run)['projection_verified'])

    def test_derived_deadline_stops_publication_and_retains_pending_guard(self):
        now = [1.0]
        token = a._DERIVED_DEADLINE.set(2.0)
        def documents():
            yield 'one.json', {'value':1}
            now[0] = 2.0
            yield 'two.json', {'value':2}
        try:
            with patch.object(a.time,'monotonic',side_effect=lambda:now[0]):
                with self.assertRaisesRegex(a.LocalAuditError,'Derived report deadline exhausted'):
                    a._write_local_documents(self.base,'report',documents())
        finally:
            a._DERIVED_DEADLINE.reset(token)
        pending, = self.base.iterdir()
        self.assertTrue(pending.name.startswith('pending-report-'))
        self.assertEqual({x.name for x in pending.iterdir()},{'publication.pending','one.json'})

    def test_maximum_available_preview_cli_is_explicit_and_nonaccepting(self):
        from contextlib import redirect_stdout,redirect_stderr
        from io import StringIO
        from pve_deepaudit.cli import main
        args=["local-audit","--output",str(self.base)]
        with patch.object(a,"run_maximum_available_preview",return_value={"step10_complete":False}) as collect, \
             redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()):
            self.assertEqual(main([*args,"--maximum-available-preview"]),2)
            self.assertEqual(main([*args,"--report-output",str(self.base)]),2)
            self.assertEqual(main([*args,"--maximum-available-preview","--report-output",str(self.base),"--host-domains"]),2)
            collect.assert_not_called()
            self.assertEqual(main([*args,"--maximum-available-preview","--report-output",str(self.base)]),1)
            self.assertEqual(json.loads(out.getvalue()),{"step10_complete":False})
            self.assertEqual(collect.call_count,1)
        with patch.object(a,"run_segmented_local",return_value=self.base) as legacy, \
             patch.object(a,"verify_local",return_value={"complete":True}),redirect_stdout(StringIO()):
            self.assertEqual(main(args),0)
            self.assertNotIn("host_domains",legacy.call_args.kwargs)

    def test_declared_references_qualified_no_paths(self):
        config = {"scsi0":"file=store-one:vm-101-disk-0,size=10G", "ide2":"none,media=cdrom",
                  "unused0":"store-two:vm-101-disk-1", "virtio0":"store-one:../PRIVATE-PATH",
                  "sata0":"/dev/PRIVATE-DEVICE", "net0":"virtio=PRIVATE-MAC,bridge=vmbr0",
                  "net1":"virtio=PRIVATE-MAC,bridge=vmbr0,bridge=vmbr1", "net2":"virtio=PRIVATE-MAC",
                  "description":"PRIVATE-NOTE", "rootfs":"ignore:foo"}
        refs = a._guest_declared_references(config, "qemu")
        rows = {r["slot"]:r for r in refs["rows"]}
        self.assertEqual(set(rows), {"scsi0","ide2","unused0","virtio0","sata0","net0","net1","net2"})
        self.assertEqual({k:(r["state"],r["reference"]) for k,r in rows.items()}, {
            "scsi0":("DECLARED_REFERENCE","store-one"),"ide2":("NO_STORAGE_SELECTOR",None),
            "unused0":("DECLARED_REFERENCE","store-two"),"virtio0":("UNQUALIFIED_SELECTOR",None),
            "sata0":("NON_STORAGE_PATH",None),"net0":("DECLARED_REFERENCE","vmbr0"),
            "net1":("UNQUALIFIED_SELECTOR",None),"net2":("NO_BRIDGE_SELECTOR",None)})
        self.assertTrue(rows["unused0"]["unused_slot"])
        self.assertNotIn("PRIVATE-",json.dumps(refs))
        self.assertEqual(a._guest_declared_references({"rootfs":"volume=local:subvol-101-disk-0"},"lxc")["rows"][0]["reference"],"local")
        self.assertEqual(a._guest_declared_references({f"net{i}":"bridge=vmbr0" for i in range(129)},"lxc"),{"state":"DEFERRED_SIZE_LIMIT","rows":None})

    def test_lxc_mount_relation_independent_oracle(self):
        host = ('1 2 0:1 / / rw - ext4 PRIVATE-ROOT rw\n'
                '3 1 8:1 /sub /PRIVATE-BIND rw - ext4 PRIVATE-DEVICE rw\n')
        guest = ('4 2 8:2 / / rw - ext4 PRIVATE-GUEST rw\n'
                 '5 4 8:1 /sub /mnt/PRIVATE-TARGET rw - ext4 PRIVATE-DEVICE rw\n')
        config = {'rootfs':'local:subvol-101-disk-0','mp0':'/PRIVATE-BIND,mp=/mnt/PRIVATE-TARGET',
                  'mp1':'/PRIVATE-BIND/sub,mp=/mnt/PRIVATE-TARGET/sub',
                  'mp2':'/PRIVATE-BIND,mp=/mnt/PRIVATE-TARGET,mp=/other',
                  'mp3':'local:subvol-101-disk-1,mp=/other'}
        result = a._lxc_mount_relations(config, host, guest)
        rows = {r['slot']:r for r in result['rows']}
        self.assertEqual({k:v['state'] for k,v in rows.items()}, {
            'rootfs':'GUEST_MOUNT_TARGET_ONLY','mp0':'BIND_MOUNT_OBSERVATIONS_AGREE',
            'mp1':'BIND_RELATION_UNQUALIFIED','mp2':'UNQUALIFIED_SELECTOR','mp3':'GUEST_MOUNT_TARGET_ONLY'})
        self.assertTrue(rows['mp0']['same_reported_mount_identity'])
        duplicate = a._lxc_mount_relations({**config, 'mp3':'local:subvol-101-disk-1,mp=/mnt/PRIVATE-TARGET'}, host, guest)
        self.assertEqual(duplicate['rows'][0]['state'],'AMBIGUOUS_CONFIGURED_TARGET')
        self.assertIsNone(duplicate['rows'][0]['same_reported_mount_identity'])
        self.assertEqual(rows['rootfs']['guest_mount_state'],'EXACT_MOUNT_OBSERVED')
        self.assertFalse(result['effective_attachment_verified'])
        self.assertNotIn('PRIVATE-',json.dumps(result))
        def bind(h,g):return a._lxc_mount_relations(config,h,g)['rows'][0]
        self.assertEqual(bind(host,guest.replace('8:1 /sub','8:3 /sub'))['state'],'BIND_MOUNT_OBSERVATIONS_DIFFER')
        self.assertEqual(bind(host,guest.replace('/sub /mnt','/different /mnt'))['state'],'BIND_MOUNT_OBSERVATIONS_DIFFER')
        self.assertEqual(bind(host,guest + '6 4 8:1 /sub /mnt/PRIVATE-TARGET rw - ext4 PRIVATE-DEVICE rw\n')['guest_mount_state'],'AMBIGUOUS_MOUNT_HIERARCHY')
        for malformed in (None,'',guest+guest,guest.replace('/mnt/PRIVATE-TARGET',r'/mnt/PRIVATE\040TARGET')):
            self.assertEqual(bind(host,malformed)['guest_mount_state'],'SOURCE_UNAVAILABLE')

    def test_lv_instance_relation_independent_oracle(self):
        boot = '11111111-1111-1111-1111-111111111111'
        row = {'type':'lvm','name':'PRIVATE--VG-vm--101--disk--1','kname':'dm-2','maj:min':'253:7','disk-seq':42,'tran':None}
        def snapshot(*rows):return {'blockdevices':list(rows)}
        def state(left, right, number='253:7', after_boot=boot):
            return a._lv_mount_identity(row['name'],number,(boot,snapshot(*left),snapshot(*right),after_boot))
        self.assertEqual(state([row],[row]),'PRIOR_HOST_LV_DEV_T_AGREES')
        self.assertEqual(state([row],[row],number='253:8'),'GUEST_DEV_T_DIFFERS')
        self.assertEqual(state([row],[{**row,'disk-seq':43}]),'HOST_LV_INSTANCE_CHANGED')
        self.assertEqual(state([row],[{**row,'name':'other'}]),'HOST_LV_NOT_OBSERVED_IN_BOTH')
        self.assertEqual(state([row],[row],after_boot='22222222-2222-2222-2222-222222222222'),'HOST_BOOT_CHANGED')
        for malformed in ({**row,'disk-seq':True},{**row,'kname':'sda'},{**row,'maj:min':'0253:7'},{**row,'children':[]}):
            self.assertEqual(state([row],[malformed]),'HOST_LV_SNAPSHOT_UNQUALIFIED')
        self.assertEqual(state([row],[row,{**row,'name':'other','kname':'dm-3'}]),'HOST_LV_SNAPSHOT_UNQUALIFIED')
        self.assertEqual(state([row],[row,{**row,'type':'disk'}]),'HOST_LV_SNAPSHOT_UNQUALIFIED')
        self.assertEqual(a._lv_mount_identity(row['name'],'253:7',None),'HOST_INSTANCE_SOURCE_UNAVAILABLE')

    def test_process_service_identity_independent_oracle(self):
        # 49 fields after state: field 22 is 19th; comm includes ')' and whitespace.
        fields=['0']*49;fields[18]='913'
        text='731 (PRIVATE ) worker) S '+' '.join(fields)+'\n'
        boot='11111111-1111-1111-1111-111111111111'
        p={'boot':boot,'pidns':20,'cgroupns':30,'stat':text,'exe_dev':2049,'exe_ino':190,'cgroup':'/system.slice/docker.service'}
        u={'unit':'docker.service','invocation':'a'*32,'main_pid':731,'control_group':p['cgroup'],'active':'active','boot':boot,'pidns':20,'cgroupns':30}
        def relation(before=p,after=p,first=u,last=u):
            r=a._service_instance_relation(before,after,first,last,'docker.service')
            self.assertFalse(r['live_service_binding_verified']);self.assertFalse(r['application_binding_verified'])
            self.assertNotIn('PRIVATE',json.dumps(r));self.assertNotIn('731',json.dumps(r));self.assertNotIn(boot,json.dumps(r))
            return r['state']
        self.assertEqual(a._process_stat_identity(text),(731,913))
        self.assertEqual(relation(),'REPORTED_MAIN_PROCESS_INSTANCE_AGREES')
        for patch_value in ({'stat':text.replace('913','914')},{'exe_ino':191},{'pidns':21},{'cgroupns':31},{'cgroup':'/other'},{'boot':'22222222-2222-2222-2222-222222222222'}):
            self.assertEqual(relation(after={**p,**patch_value}),'PROCESS_INSTANCE_CHANGED')
        self.assertEqual(relation(last={**u,'invocation':'b'*32}),'SERVICE_INSTANCE_CHANGED')
        for changes in ({'main_pid':732},{'control_group':p['cgroup']+'-other'},{'pidns':21},{'cgroupns':31}):
            changed={**u,**changes}
            self.assertEqual(relation(first=changed,last=changed),'PROCESS_SERVICE_RELATION_DIFFERS')
        for malformed in ({'stat':text.replace(') S ',') Z ')},{'stat':text.rstrip()},{'exe_ino':True},{'cgroup':'/system.slice/../docker.service'}):
            self.assertEqual(relation(after={**p,**malformed}),'SOURCE_UNQUALIFIED')
        self.assertEqual(relation(last={**u,'invocation':'0'*32}),'SOURCE_UNQUALIFIED')

    def test_qemu_fd_identity_independent_oracle(self):
        fields=['0']*49;fields[18]='913'
        p={'boot':'11111111-1111-1111-1111-111111111111','pidns':20,'cgroupns':30,
           'stat':'731 (PRIVATE-qemu) S '+' '.join(fields)+'\n','exe_dev':2049,'exe_ino':190,'cgroup':'/qemu.slice/101.scope'}
        g=('a'*40,731,90);h=('a'*40,731,91)
        for kind,key,other in (('block',(253,7,42),(253,7,43)),('file',(41,2049,190),(41,2049,191)),('tap',(40,9),(41,9))):
            fd=(12,kind,key)
            def check(after=p,last=h,expected=key,first_fd=fd,last_fd=fd):
                r=a._qemu_fd_instance_relation(p,after,g,last,731,kind,expected,first_fd,last_fd)
                self.assertFalse(r['effective_attachment_verified']);self.assertFalse(r['provenance_verified'])
                self.assertNotIn('PRIVATE',json.dumps(r));return r['state']
            self.assertEqual(check(),'REPORTED_FD_OBJECT_AGREES')
            self.assertEqual(check(expected=other),'FD_OBJECT_DIFFERS')
            self.assertEqual(check(last_fd=(12,kind,other)),'FD_OBJECT_CHANGED')
            self.assertEqual(check(last_fd=(13,kind,key)),'FD_OBJECT_CHANGED')
            self.assertEqual(check(after={**p,'exe_ino':191}),'PROCESS_INSTANCE_CHANGED')
            self.assertEqual(check(last=('b'*40,731,91)),'TARGET_GUARD_DIFFERS')
            self.assertEqual(check(last=('a'*40,731,89)),'TARGET_GUARD_DIFFERS')
            self.assertEqual(check(last=('a'*40,732,91)),'TARGET_GUARD_DIFFERS')
            self.assertEqual(check(last_fd=(True,kind,key)),'SOURCE_UNQUALIFIED')

    def test_r32_systemd_reachable_literal_and_drift_oracle(self):
        console='systemd-ask-password-console.service';wall='systemd-ask-password-wall.service'
        def alter(op,payload):
            return {'g000-service-files-read':f'{console} static\n{wall} static\n',
                    'g000-service-units-read':f'{console} loaded inactive dead\n{wall} loaded failed failed\n',
                    'g000-timer-files-read':'example.timer enabled\n',
                    'g000-timer-units-read':'example.timer loaded active waiting\n'}.get(op,payload)
        _,guest,_=self.guest_fixture(alter=alter)
        expected={'status':'observed','malformed':0,'unit_files_status':'observed','runtime_status':'observed',
                  'timer_files_status':'observed','timer_runtime_status':'observed',
                  'installed':[{'unit':console,'state':'static'},{'unit':wall,'state':'static'}],
                  'timers':[{'unit':'example.timer','state':'enabled'}],
                  'runtime':[{'unit':console,'load':'loaded','active':'inactive','sub':'dead'},
                             {'unit':wall,'load':'loaded','active':'failed','sub':'failed'}],
                  'timer_runtime':[{'unit':'example.timer','load':'loaded','active':'active','sub':'waiting'}],
                  'failed':[wall]}
        with patch.object(a.subprocess,'Popen',side_effect=AssertionError('sealed replay only')):
            report=a.analyze_guest_local(guest)
            self.assertEqual(report['guests'][0]['observations']['systemd'],expected)
            from pve_deepaudit.technical_reports import _admin_linux_detail
            self.assertEqual(_admin_linux_detail({'systemd':expected}),{'systemd':expected})
        def drift(op,payload):
            if op=='g000-service-units-post-status':return {**payload,'pid':901}
            return alter(op,payload)
        _,changed,calls=self.guest_fixture(alter=drift)
        row=a.analyze_guest_local(changed)['guests'][0]
        self.assertEqual(row['state'],'TARGET_CHANGED');self.assertEqual(row['observations'],{})
        self.assertNotIn('g000-timer-files-read',calls)

    def test_process_stat_actual_self_child_fixture(self):
        import subprocess
        program="import os; print(os.getpid()); print(open('/proc/self/stat',encoding='utf-8').read(),end='')"
        result=subprocess.run((sys.executable,'-I','-B','-c',program),capture_output=True,check=True,timeout=10,text=True)
        pid_text,_,raw=result.stdout.partition('\n')
        # Independent oracle uses rpartition and Linux stat field indexing.
        suffix=raw.rpartition(') ')[2].split()
        self.assertEqual(a._process_stat_identity(raw),(int(pid_text),int(suffix[19])))
        self.assertGreater(int(suffix[19]),0)

    def test_wp03_prior_zfs_mount_dev_t_oracle(self):
        dataset='PRIVATE-POOL/subvol-101-disk-0'
        config={'rootfs':'z:subvol-101-disk-0'}
        stores=[{'storage':'z','type':'zfspool','pool':'PRIVATE-POOL','content':'rootdir'}]
        guest=f'4 2 0:12 / / rw - zfs {dataset} rw\n'
        root='1 2 8:1 / / rw - ext4 PRIVATE-ROOT rw\n'
        mount=f'3 1 0:12 / /PRIVATE-DATASET rw - zfs {dataset} rw\n'
        def state(host):
            relation=a._lxc_mount_relations(config,host,guest,stores=stores,vmid='101',node='fixture')['rows'][0]['named_volume_observation']
            self.assertFalse(relation['guest_time_bracketed']);self.assertFalse(relation['backend_membership_verified'])
            self.assertNotIn('PRIVATE',json.dumps(relation))
            return relation['prior_host_zfs_relation']
        self.assertEqual(state(root+mount),'PRIOR_HOST_ZFS_DEV_T_AGREES')
        self.assertEqual(state(root+mount.replace('0:12','0:13')),'GUEST_ZFS_DEV_T_DIFFERS')
        self.assertEqual(state(root),'HOST_DATASET_NOT_OBSERVED')
        self.assertEqual(state(None),'HOST_MOUNT_SOURCE_UNAVAILABLE')
        self.assertEqual(state(root+mount+mount.replace('3 1','5 1').replace('/PRIVATE-DATASET','/PRIVATE-OTHER')),'HOST_DATASET_MOUNT_AMBIGUOUS')
        self.assertEqual(state(root+mount.replace(' / /PRIVATE',' /sub /PRIVATE')),'HOST_DATASET_MOUNT_UNQUALIFIED')
        self.assertEqual(state(root+mount+'6 1 8:2 / /PRIVATE-DATASET rw - ext4 PRIVATE-OTHER rw\n'),'HOST_DATASET_MOUNT_UNQUALIFIED')

    def test_wp04_wp05_raw_source_identity_oracles(self):
        boot='11111111-1111-1111-1111-111111111111'
        fields=['0']*49;fields[18]='913'
        raw={'boot_text':boot+'\n','stat_text':'731 (PRIVATE ) worker) S '+' '.join(fields)+'\n',
             'pid_link':'pid:[20]','cgroup_link':'cgroup:[30]','mount_link':'mnt:[40]','net_link':'net:[50]',
             'exe_stat':(2049,190,stat.S_IFREG|0o755),'cgroup_text':'0::/system.slice/docker.service\n'}
        fd={'fd':12,'fdinfo':'pos:\t0\nflags:\t0100000\nmnt_id:\t51\nino:\t91\n','stat':(2049,91,stat.S_IFREG|0o600)}
        expected=(40,51,2049,91); g=('a'*40,731,90); h=('a'*40,731,91)
        show='Id=docker.service\nInvocationID='+'a'*32+'\nMainPID=731\nControlGroup=/system.slice/docker.service\nActiveState=active\n'
        manager={'boot':boot,'pidns':20,'cgroupns':30}
        def disk(after=raw,last=fd,object_key=expected):
            result=a._qemu_file_source_relation(raw,after,g,h,731,object_key,fd,last)
            self.assertFalse(result['effective_attachment_verified']);self.assertFalse(result['provenance_verified'])
            self.assertNotIn('PRIVATE',json.dumps(result));return result['state']
        def service(after=raw,last=show,context=manager):
            result=a._service_source_relation(raw,after,show,last,manager,context,'docker.service')
            self.assertFalse(result['live_service_binding_verified']);self.assertFalse(result['application_binding_verified'])
            self.assertNotIn('PRIVATE',json.dumps(result));return result['state']
        self.assertEqual(disk(),'REPORTED_FD_OBJECT_AGREES')
        self.assertEqual(disk(after={**raw,'mount_link':'mnt:[41]'}),'PROCESS_NAMESPACE_CHANGED')
        self.assertEqual(disk(last={**fd,'fdinfo':fd['fdinfo'].replace('51','52')}),'FD_MOUNT_CHANGED')
        self.assertEqual(disk(object_key=(40,52,2049,91)),'FD_MOUNT_DIFFERS')
        self.assertEqual(disk(object_key=(41,51,2049,91)),'FD_OBJECT_DIFFERS')
        for changed in ({**fd,'fdinfo':fd['fdinfo']+'ino: 91\n'}, {**fd,'fdinfo':fd['fdinfo'].replace('91','92')},
                        {**fd,'stat':(2049,91,stat.S_IFBLK)}, {**fd,'fd':True}):
            self.assertEqual(disk(last=changed),'SOURCE_UNQUALIFIED')
        self.assertEqual(service(),'REPORTED_MAIN_PROCESS_INSTANCE_AGREES')
        self.assertEqual(service(after={**raw,'net_link':'net:[51]'}),'PROCESS_NAMESPACE_CHANGED')
        self.assertEqual(service(last=show.replace('a'*32,'b'*32)),'SERVICE_INSTANCE_CHANGED')
        self.assertEqual(service(context={**manager,'pidns':21}),'SERVICE_INSTANCE_CHANGED')
        for malformed in (show+'MainPID=731\n',show.replace('MainPID=731','MainPID=0731'),show+'ExecStart=PRIVATE\n'):
            self.assertEqual(service(last=malformed),'SOURCE_UNQUALIFIED')
        for changes in ({'cgroup_text':'0::/\n'},{'cgroup_text':raw['cgroup_text']+'1:cpu:/other\n'},
                        {'pid_link':'mnt:[20]'},{'exe_stat':(2049,190,stat.S_IFDIR)},{'boot_text':boot}):
            self.assertEqual(disk(after={**raw,**changes}),'SOURCE_UNQUALIFIED')
            self.assertEqual(service(after={**raw,**changes}),'SOURCE_UNQUALIFIED')

    def test_wp04_actual_inherited_regular_fd_source_fixture(self):
        # Only a disposable child and this test's own file; no user process or service.
        import subprocess
        with tempfile.TemporaryFile(dir=self.base) as file:
            fd=file.fileno(); st=os.fstat(fd)
            program=("import json,os,sys; fd=int(sys.argv[1]); s=os.fstat(fd); "
                     "print(json.dumps({'fd':fd,'stat':[s.st_dev,s.st_ino,s.st_mode],"
                     "'fdinfo':open('/proc/self/fdinfo/'+str(fd),encoding='ascii').read(),"
                     "'mnt':os.readlink('/proc/self/ns/mnt')}))")
            result=subprocess.run((sys.executable,'-I','-B','-c',program,str(fd)),pass_fds=(fd,),capture_output=True,check=True,timeout=10,text=True)
            row=json.loads(result.stdout); row['stat']=tuple(row['stat']); ns=a._identity_namespace(row.pop('mnt'),'mnt')
            # Independently compare parent's inherited FD and namespace, no same-parser oracle.
            ns_expected=int(os.readlink('/proc/self/ns/mnt').split('[')[1].rstrip(']'))
            with open('/proc/self/fdinfo/'+str(fd),encoding='ascii') as f:
                mount_expected=int(next(x.split(':',1)[1] for x in f if x.startswith('mnt_id:')))
            self.assertEqual(ns,ns_expected)
            self.assertEqual(a._regular_fd_source(row,ns),((fd,'file',(ns_expected,st.st_dev,st.st_ino)),mount_expected))
            self.assertIsNone(a._regular_fd_source({**row,'stat':(st.st_dev,st.st_ino+1,st.st_mode)},ns))

    def test_r32_qga_known_failure_and_exact_runtime_route_oracle(self):
        resources=[{'vmid':124,'type':'qemu','node':'fixture','status':'running'},
                   {'vmid':125,'type':'lxc','node':'fixture','status':'running'}]
        def alter(op,payload):
            if op=='g000-packages-read':return {**payload,'exitcode':1,'out-data':'PRIVATE-FAILED'}
            return payload
        host,guest,calls=self.guest_fixture(resources,alter)
        expected=('/usr/sbin/qm','guest','exec','124','--synchronous','1','--timeout','8','--','/usr/bin/uname','-srm')
        self.assertEqual(calls['g000-kernel-read'],expected)
        from pve_deepaudit.admin_readonly_runtime import _registered_admin_argv
        self.assertFalse(_registered_admin_argv((*expected[:-2],'/bin/sh','-c','id')))
        self.assertFalse(_registered_admin_argv((*expected[:3],'124;sh',*expected[4:])))
        self.assertIn('g000-service-files-read',calls);self.assertIn('g001-kernel-read',calls)
        with patch.object(a.subprocess,'Popen',side_effect=AssertionError('sealed replay only')):
            rows=a.analyze_local(guest)['guests']
        self.assertEqual(rows[0]['operations']['packages'],'COMMAND_FAILED')
        self.assertEqual(rows[1]['operations']['kernel'],'OBSERVED')
        self.assertTrue(a.verify_guest_origin(guest,host))
        self.assertNotIn('PRIVATE-FAILED',json.dumps(rows))

    def test_lxc_named_volume_labels_independent_oracle(self):
        zfs = {'storage':'z','type':'zfspool','pool':'PRIVATE-POOL/PRIVATE-DATA','content':'rootdir','nodes':'fixture'}
        lvm = {'storage':'l','type':'lvmthin','vgname':'PRIVATE-VG','thinpool':'PRIVATE-THIN','content':'ct-vol'}
        config = {'rootfs':'z:subvol-101-disk-0','mp0':'l:vm-101-disk-1,mp=/mnt/PRIVATE-TARGET'}
        guest = ('4 2 0:12 / / rw - zfs PRIVATE-POOL/PRIVATE-DATA/subvol-101-disk-0 rw\n'
                 '5 4 253:7 / /mnt/PRIVATE-TARGET rw - ext4 /dev/mapper/PRIVATE--VG-vm--101--disk--1 rw\n')
        def rows(stores=(zfs,lvm), text=guest, conf=config):
            value = a._lxc_mount_relations(conf,None,text,stores=list(stores),vmid='101',node='fixture')
            self.assertNotIn('PRIVATE-',json.dumps(value));self.assertFalse(value['effective_attachment_verified'])
            return {r['slot']:r for r in value['rows']}
        def observation(slot, **kwargs):
            value=rows(**kwargs)[slot]['named_volume_observation']
            self.assertFalse(value['physical_backing_verified']);self.assertFalse(value['backend_membership_verified'])
            self.assertFalse(value['effective_attachment_verified'])
            return value
        for slot in ('rootfs','mp0'):
            self.assertEqual(observation(slot)['state'],'REPORTED_VOLUME_SOURCE_AGREES')
            self.assertIs(observation(slot)['reported_source_agrees'],True)
        self.assertEqual(observation('rootfs',text=guest.replace('subvol-101','subvol-102'))['state'],'REPORTED_VOLUME_SOURCE_DIFFERS')
        self.assertEqual(observation('rootfs',conf={**config,'rootfs':'z:subvol-102-disk-0'})['state'],'UNQUALIFIED_VOLUME_SELECTOR')
        self.assertEqual(observation('rootfs',stores=({**zfs,'nodes':'other'},lvm))['state'],'STORAGE_DECLARATION_UNQUALIFIED')
        self.assertEqual(observation('mp0',stores=(zfs,{**lvm,'disable':1}))['state'],'STORAGE_DECLARATION_UNQUALIFIED')
        self.assertEqual(observation('mp0',stores=(zfs,{**lvm,'type':'pbs'}))['state'],'BACKEND_RELATION_NOT_REVIEWED')
        self.assertEqual(observation('mp0',text=guest.replace('253:7 / /mnt','253:7 /sub /mnt'))['state'],'MOUNT_SHAPE_UNQUALIFIED')
        self.assertEqual(observation('mp0',text=guest+guest.splitlines()[1].replace('5 4','6 4')+'\n')['state'],'GUARDED_MOUNT_SOURCE_UNAVAILABLE')
        self.assertEqual(observation('mp0',stores=(zfs,lvm,lvm))['state'],'STORAGE_CONFIG_UNAVAILABLE')
        ambiguous=rows(conf={**config,'mp1':config['mp0']})
        self.assertNotIn('named_volume_observation',ambiguous['mp0'])
        self.assertNotIn('named_volume_observation',ambiguous['mp1'])

    def test_lxc_network_relation_independent_oracle(self):
        host = [{'ifindex':2,'ifname':'vmbr0','linkinfo':{'info_kind':'bridge'}},
                {'ifindex':3,'ifname':'veth101i0','link_index':8,'master':'vmbr0','linkinfo':{'info_kind':'veth'}}]
        guest = [{'ifindex':8,'ifname':'PRIVATE-GUEST-IF','link_index':3}]
        config = {'net0':'name=PRIVATE-GUEST-IF,bridge=vmbr0,hwaddr=PRIVATE-MAC'}
        def one(h=host,g=guest,c=config):
            result = a._lxc_network_relations(c,h,json.dumps(g),'101')
            self.assertFalse(result['effective_attachment_verified']);self.assertFalse(result['reachability_verified'])
            self.assertNotIn('PRIVATE-',json.dumps(result))
            return result['rows'][0]
        self.assertEqual(one(),{'slot':'net0','state':'DIRECT_VETH_BRIDGE_OBSERVATIONS_AGREE',
                         'reciprocal_peer_indexes_observed':True,'direct_bridge_master_observed':True})
        self.assertEqual(one(g=[{**guest[0],'link_index':4}])['state'],'PEER_INDEX_MISMATCH')
        self.assertEqual(one(h=[host[0],{**host[1],'master':'fwbr101i0'}])['state'],'OTHER_MASTER_OBSERVED')
        self.assertEqual(one(h=[host[0],{**host[1],'link_index':True}])['state'],'PEER_IDENTITY_UNQUALIFIED')
        self.assertEqual(one(h=[host[0],host[0]])['state'],'LINK_SOURCE_UNAVAILABLE')
        self.assertEqual(one(g=[])['state'],'EXPECTED_LINK_NOT_OBSERVED')
        self.assertEqual(one(c={'net0':config['net0'],'net1':config['net0']})['state'],'AMBIGUOUS_CONFIGURED_INTERFACE')
        self.assertEqual(one(c={'net0':config['net0']+',bridge=vmbr1'})['state'],'UNQUALIFIED_SELECTOR')

    def test_declared_attachment_correlation_sealed_combined_and_safe(self):
        resources = [{"vmid":101,"type":"lxc","node":"fixture","status":"running"},
                     {"vmid":102,"type":"qemu","node":"fixture","status":"stopped"},
                     {"vmid":103,"type":"qemu","node":"fixture","status":"running"}]
        def alter(op,payload):
            if op == "g000-packages-read":
                return "coreutils\t1\tamd64\tii \t\niproute2\t1\tamd64\tii \t\n"
            if op == "g000-interfaces-read":
                return [{"ifindex":8,"ifname":"eth0","link_index":3}]
            if op == "g000-mountinfo-read":
                return "4 2 8:2 / / rw - ext4 PRIVATE-GUEST rw\n5 4 8:1 /sub /mnt/private rw - ext4 PRIVATE-DEVICE rw\n6 4 0:12 / /mnt/zfs rw - zfs PRIVATE-POOL/subvol-101-disk-1 rw\n7 4 253:7 / /mnt/lv rw - ext4 /dev/mapper/PRIVATE--VG-vm--101--disk--2 rw\n"
            if op.endswith("-config") and op.startswith("g000-"):
                return {**payload,"rootfs":"local:subvol-101-disk-0", "mp0":"/PRIVATE-BIND,mp=/mnt/private", "mp1":"z:subvol-101-disk-1,mp=/mnt/zfs", "mp2":"l:vm-101-disk-2,mp=/mnt/lv", "net0":"name=eth0,bridge=vmbr0,hwaddr=PRIVATE-MAC"}
            if op == "e000-config":
                return {**payload,"scsi0":"backup-store:vm-102-disk-0", "net0":"virtio=PRIVATE-MAC,bridge=missing-bridge", "unused0":"unknown-store:vm-102-disk-1"}
            if op == "g001-kernel-post-config":
                return {**payload,"digest":"b"*40,"scsi0":"local:vm-103-disk-0"}
            return payload
        programs = {"pve-storage-config":"print("+repr(json.dumps([{"storage":"local","type":"dir","content":"rootdir","disable":0},{"storage":"backup-store","type":"pbs","content":"backup","disable":1},{"storage":"z","type":"zfspool","pool":"PRIVATE-POOL","content":"rootdir"},{"storage":"l","type":"lvmthin","vgname":"PRIVATE-VG","thinpool":"PRIVATE-THIN","content":"rootdir"}]))+")",
                    "host-mountinfo":"print("+repr("1 2 0:1 / / rw - ext4 PRIVATE-ROOT rw\n3 1 8:1 /sub /PRIVATE-BIND rw - ext4 PRIVATE-DEVICE rw\n8 1 0:12 / /PRIVATE-ZFS rw - zfs PRIVATE-POOL/subvol-101-disk-1 rw\n")+",end='')",
                    "ip-links":"print("+repr(json.dumps([{"ifindex":2,"ifname":"vmbr0","linkinfo":{"info_kind":"bridge"}},{"ifindex":3,"ifname":"veth101i0","link_index":8,"master":"vmbr0","linkinfo":{"info_kind":"veth"}}]))+")"}
        lv = {'type':'lvm','name':'PRIVATE--VG-vm--101--disk--2','kname':'dm-2','maj:min':'253:7','disk-seq':42,'tran':None}
        for phase in ('before','after'):
            programs['device-boot-'+phase] = "print('11111111-1111-1111-1111-111111111111')"
            programs['device-instance-'+phase] = "print("+repr(json.dumps({'blockdevices':[lv]}))+")"
        host,guest,_ = self.guest_fixture(resources,alter,metadata=True,host_programs=programs,control_host=True,identity_host=True)
        before=(a.verify_local(host),a.verify_local(guest))
        out=self.base/'out';out.mkdir(mode=0o700)
        with patch.object(a.subprocess,'Popen',side_effect=AssertionError('offline only')):
            combined=a.analyze_local_combined(host,guest)
            detail=combined['host_technical']['declared_attachment_correlation']
            self.assertTrue(detail['storage_config_observed']);self.assertTrue(detail['link_inventory_observed'])
            self.assertFalse(detail['effective_attachment_verified']);self.assertFalse(detail['reachability_verified'])
            rows={r['vmid']:r for r in detail['rows']}
            refs={r['slot']:r for r in rows['101']['references']}
            mounts = rows['101']['lxc_mount_observation']
            self.assertEqual({r['slot']:r['state'] for r in mounts['rows']},
                             {'mp0':'BIND_MOUNT_OBSERVATIONS_AGREE','mp1':'GUEST_MOUNT_TARGET_ONLY','mp2':'GUEST_MOUNT_TARGET_ONLY','rootfs':'GUEST_MOUNT_TARGET_ONLY'})
            named = {r['slot']:r for r in mounts['rows']}['mp1']['named_volume_observation']
            self.assertEqual(named['state'],'REPORTED_VOLUME_SOURCE_AGREES')
            self.assertFalse(named['backend_membership_verified']);self.assertFalse(named['physical_backing_verified'])
            self.assertEqual(named['prior_host_zfs_relation'],'PRIOR_HOST_ZFS_DEV_T_AGREES')
            self.assertFalse(named['guest_time_bracketed'])
            self.assertIn('pve-storage-config',mounts['evidence_operations'])
            lv_relation = {r['slot']:r for r in mounts['rows']}['mp2']['named_volume_observation']
            self.assertEqual(lv_relation['prior_host_lv_relation'],'PRIOR_HOST_LV_DEV_T_AGREES')
            self.assertFalse(lv_relation['guest_time_bracketed']);self.assertFalse(lv_relation['backend_membership_verified'])
            self.assertIn('device-instance-before',mounts['evidence_operations'])
            self.assertIn('device-instance-after',mounts['evidence_operations'])
            self.assertFalse(mounts['effective_attachment_verified'])
            network = rows['101']['lxc_network_observation']
            self.assertEqual(network['rows'], [{'slot':'net0','state':'DIRECT_VETH_BRIDGE_OBSERVATIONS_AGREE',
                'reciprocal_peer_indexes_observed':True,'direct_bridge_master_observed':True}])
            self.assertFalse(network['reachability_verified']);self.assertFalse(network['effective_attachment_verified'])
            self.assertNotIn('veth101i0',json.dumps(network));self.assertNotIn('eth0',json.dumps(network))
            self.assertNotIn('PRIVATE-',json.dumps(mounts));self.assertNotIn('/mnt/private',json.dumps(mounts))
            self.assertTrue(refs['rootfs']['local_reference_observed']);self.assertEqual(refs['rootfs']['storage_plugin'],'dir')
            self.assertTrue(refs['net0']['bridge_kind_observed']);self.assertIsNone(refs['mp0']['local_reference_observed'])
            refs={r['slot']:r for r in rows['102']['references']}
            self.assertEqual(refs['scsi0']['storage_plugin'],'pbs');self.assertTrue(refs['scsi0']['storage_disabled_declared'])
            self.assertFalse(refs['net0']['local_reference_observed']);self.assertFalse(refs['unused0']['local_reference_observed'])
            self.assertEqual(rows['103']['configuration_state'],'TARGET_CHANGED');self.assertIsNone(rows['103']['references'])
            unavailable=a._declared_attachment_correlation({},combined['guest'],[{"ifindex":2,"ifname":"vmbr0"},{"ifindex":2,"ifname":"other"}])
            self.assertFalse(unavailable['link_inventory_observed']);self.assertFalse(unavailable['storage_config_observed'])
            self.assertTrue(all(r['local_reference_observed'] is None for row in unavailable['rows'] for r in row['references'] or []))
            report=a.write_local_combined_report(host,guest,out)
            self.assertTrue(a.verify_local_combined_report(report,host,guest)['integrity_verified'])
            self.assertTrue((report/'guest-declared-attachments-index.json').is_file())
            safe=a.write_local_combined_safe(host,guest,out)
            self.assertTrue(a.verify_local_combined_safe(safe)['structure_verified'])
            for file in report.iterdir():
                self.assertNotIn('PRIVATE-BIND',file.read_text());self.assertNotIn('PRIVATE-MAC',file.read_text());self.assertNotIn('PRIVATE-POOL',file.read_text());self.assertNotIn('PRIVATE-VG',file.read_text())
            for file in safe.iterdir():
                for marker in ('backup-store','vmbr0','declared_references','declared_attachment_correlation','PRIVATE-'):
                    self.assertNotIn(marker,file.read_text())
            (report/'guest-declared-attachments-index.json').write_text('{}')
            with self.assertRaises(a.LocalAuditError):a.verify_local_combined_report(report,host,guest)
        self.assertEqual((a.verify_local(host),a.verify_local(guest)),before)

    def test_adaptive_backup_page_policy_negative_controls(self):
        from pve_deepaudit.command import allowed
        until=1796688000
        window={'node':'fixture','since':until-90*86400,'until':until}
        ops=a.ADAPTIVE_PAGE_IDS
        def row(i,stamp):
            return {'upid':f'UPID:fixture:{i:08X}:00000002:{stamp:08X}:vzdump:101:PRIVATE-USER@pam:',
                    'node':'fixture','type':'vzdump','starttime':stamp}
        one=row(1,until-1); two=row(2,until-2)
        def qualify(*pages):return a._adaptive_window_end(((op,json.dumps(rows).encode()) for op,rows in zip(ops,pages)),window)
        self.assertTrue(qualify([one],[]))
        self.assertTrue(qualify([],[]))
        self.assertFalse(qualify([one]))
        self.assertFalse(qualify([one],[two],[]))
        self.assertFalse(qualify([one,one],[]))
        self.assertFalse(qualify([two,one],[]))
        self.assertFalse(a._adaptive_window_end([(ops[0],b'[]'),(ops[2],b'[]')],window))
        self.assertFalse(a._adaptive_window_end([(ops[0],b'not-json'),(ops[1],b'[]')],window))
        full=[row(i+1,until-i-1) for i in range(200)]
        self.assertFalse(qualify(full,[]))
        self.assertTrue(qualify(full,[row(201,until-201)],[]))
        argv=a._page_argv(ops[-1],window)
        self.assertEqual(argv,('/usr/bin/pvesh','get','/nodes/fixture/tasks','--typefilter','vzdump','--source','all','--limit','200','--start','3800','--since',str(until-90*86400),'--until',str(until),'--output-format','json'))
        self.assertFalse(allowed(('pvesh',*argv[1:])))  # Legacy remains at 5 pages.
        with self.assertRaises(PermissionError):a._page_argv('backup-task-page-20',window)
        with self.assertRaises(a.LocalAuditError):a._page_argv(ops[-1],{**window,'node':'../other'})

    def test_adaptive_backup_page_sealed_stop_and_report_replay(self):
        old=(*a.REGISTRY,*a.HOST_DOMAIN_REGISTRY,*a.HOST_EXTRA_REGISTRY,*a.HOST_INVENTORY_REGISTRY,*a.HOST_CONTROL_REGISTRY,*a.HOST_IDENTITY_REGISTRY,*a.PAGE_IDS)
        ops=(*old[:-5],*a.ADAPTIVE_PAGE_IDS)
        self.assertEqual(a._validate_plan(old,v2=True),old)
        self.assertEqual(a._validate_plan(ops,v2=True),ops)
        with self.assertRaises(a.LocalAuditError):a._validate_plan(ops[:-1],v2=True)
        with self.assertRaises(a.LocalAuditError):a._validate_plan((*a.REGISTRY,*a.ADAPTIVE_PAGE_IDS),v2=True)
        window={'node':'fixture','since':1780000000-90*86400,'until':1780000000}
        programs={op:'print("[]")' for op in ops}
        for op in a.ADAPTIVE_PAGE_IDS[2:]:
            programs[op]=AssertionError('must not launch after terminal proof')
        raw=self.run_fixture(ops,programs,segment_bytes=4096,per_command_bytes=65536,page_window=window,whole_timeout=120)
        verdict=a.verify_local(raw)
        self.assertTrue(verdict['integrity_verified'])
        self.assertFalse(verdict['complete'])
        self.assertEqual(verdict['stop_reason'],'PAGE_WINDOW_END_OBSERVED')
        self.assertEqual(dict(verdict['outcomes'])[a.ADAPTIVE_PAGE_IDS[2]],'NOT_ATTEMPTED')
        self.assertFalse((raw/(a.ADAPTIVE_PAGE_IDS[2]+'.start.json')).exists())
        detail=a.analyze_local(raw)['host_control_detail']['backup_task_index']
        self.assertEqual(detail['coverage'],'WINDOW_END_OBSERVED_NOT_SNAPSHOT')
        coverage=detail['page_coverage']
        self.assertEqual((coverage['planned_pages'],coverage['started_pages'],coverage['qualified_pages'],coverage['planned_row_capacity']),(20,2,2,4000))
        self.assertEqual(coverage['pages'][2]['observation_state'],'WINDOW_END_DEFERRED')
        self.assertTrue(coverage['additional_matching_tasks_unknown'])
        self.assertFalse(coverage['snapshot_complete'])
        out=self.base/'out';out.mkdir(mode=0o700)
        with patch.object(a.subprocess,'Popen',side_effect=AssertionError('offline only')):
            report=a.write_local_report(raw,out)
            self.assertTrue(a.verify_local_report(report,raw)['projection_verified'])
            safe=a.write_local_safe_bundle(raw,out)
            self.assertTrue(a.verify_local_safe_bundle(safe))
        self.assertNotIn('WINDOW_END_DEFERRED',(safe/'safe-coverage.json').read_text())
        self.assertEqual(a.verify_local(raw),verdict)
        # Forge a summary consistent with fewer started operations but with no
        # terminal proof. The verifier must reject even though Raw hashes match.
        op=a.ADAPTIVE_PAGE_IDS[1]
        summary=raw/'summary.json';doc=json.loads(summary.read_text())
        doc['outcomes'].pop();doc['raw_bytes']-=verdict['sealed_evidence'][op]['stdout']['bytes']
        for file in raw.glob(op+'.*'):file.unlink()
        summary.write_text(json.dumps(doc))
        with self.assertRaises(a.LocalAuditError):a.verify_local(raw)

    def test_adaptive_backup_resolver_extended_offset_and_node_guard(self):
        def inspect_plan(base, operations, resolver, **options):
            self.assertEqual(len(operations),58)
            self.assertEqual(tuple(operations[-20:]),a.ADAPTIVE_PAGE_IDS)
            argv=resolver('backup-task-page-19')
            self.assertEqual(argv[:len(a.RESOURCE_WRAPPER)],a.RESOURCE_WRAPPER)
            self.assertEqual(argv[argv.index('--start')+1],'3800')
            with patch.object(a,'_local_node',return_value='other'):
                with self.assertRaises(PermissionError):resolver('backup-task-page-19')
            return self.base
        with patch.object(a.os,'geteuid',return_value=0),patch.object(a.Path,'is_dir',return_value=True), \
                patch.object(a,'_trusted_vector',side_effect=lambda argv:argv),patch.object(a,'_local_node',return_value='fixture'), \
                patch.object(a,'_run',side_effect=inspect_plan):
            self.assertEqual(a.run_segmented_local.__wrapped__(self.base,host_domains=True,adaptive_backup_pages=True),self.base)
        with self.assertRaises(a.LocalAuditError):a.run_segmented_local.__wrapped__(self.base,adaptive_backup_pages=True)

    def test_qemu_network_relation_independent_oracle(self):
        config = {'net0':'virtio=02:11:22:33:44:55,bridge=vmbr0'}
        host = [{'ifindex':2,'ifname':'vmbr0','linkinfo':{'info_kind':'bridge'}},
                {'ifindex':3,'ifname':'tap101i0','master':'vmbr0','linkinfo':{'info_kind':'tun','info_data':{'type':'tap'}}}]
        guest = [{'name':'PRIVATE-NIC','hardware-address':'02:11:22:33:44:55'}]
        def observe(c=config,h=host,g=guest):
            return a._qemu_network_relations(c,h,json.dumps(g),'101')['rows'][0]
        self.assertEqual(observe(), {'slot':'net0','state':'REPORTED_MAC_AND_DIRECT_TAP_BRIDGE_AGREE',
            'unique_reported_guest_mac_observed':True,'direct_tap_bridge_master_observed':True})
        self.assertEqual(observe(g=[])['state'],'REPORTED_MAC_NOT_OBSERVED')
        self.assertEqual(observe(g=guest+[{'name':'other','hardware-address':'02:11:22:33:44:55'}])['state'],'AMBIGUOUS_REPORTED_MAC')
        self.assertEqual(observe(g=guest+guest)['state'],'LINK_SOURCE_UNAVAILABLE')
        self.assertEqual(observe(h=host+host)['state'],'LINK_SOURCE_UNAVAILABLE')
        self.assertEqual(observe(h=[host[0],{**host[1],'master':'other'}])['state'],'OTHER_MASTER_OBSERVED')
        self.assertEqual(observe(h=[host[0],{**host[1],'linkinfo':{'info_kind':'tun','info_data':{'type':'tun'}}}])['state'],'TAP_BRIDGE_RELATION_UNQUALIFIED')
        self.assertEqual(observe(c={'net0':config['net0']+',firewall=1'})['state'],'FIREWALL_CHAIN_UNAVAILABLE')
        self.assertEqual(observe(c={'net0':config['net0']+',tag=10'})['state'],'UNQUALIFIED_SELECTOR')
        self.assertEqual(observe(c={**config,'net1':config['net0']})['state'],'AMBIGUOUS_CONFIGURED_MAC')
        result=a._qemu_network_relations(config,host,json.dumps(guest),'101')
        self.assertFalse(result['effective_attachment_verified']);self.assertFalse(result['reachability_verified'])
        for marker in ('PRIVATE-NIC','02:11:22:33:44:55','tap101i0','vmbr0'):
            self.assertNotIn(marker,json.dumps(result))

    def test_wp01_wp05_relation_oracles(self):
        for family,transport,expected in [('USB_BRIDGE','usb','USB_MEDIA_AND_BRIDGE_UNVERIFIED'),('NVME_HEALTH','nvme','NVME_CONTROLLER_AND_POWER_UNVERIFIED'),('ATA_SCSI_SMART','sata','SAT_TRANSPORT_AND_POWER_UNVERIFIED'),('ATA_SCSI_SMART','sas','TRANSPORT_ROUTE_UNREVIEWED')]:
            c={'candidate_family':family,'transport':transport}
            self.assertEqual(a._health_route_disposition(c,'INSTANCE_MATCHED'),expected)
            self.assertEqual(a._health_route_disposition(c,'IDENTITY_CHANGED'),'INSTANCE_UNQUALIFIED')
        p='/PRIVATE/vzdump-qemu-101-2026_12_10-00_00_00.vma'
        self.assertEqual(a._backup_archive_label_relation([p],[(p,1)])['state'],'REPORTED_LABEL_MATCH')
        self.assertEqual(a._backup_archive_label_relation([p],[(p,0)])['state'],'NO_MATCH_OBSERVED')
        self.assertEqual(a._backup_archive_label_relation([p,p],[(p,1)])['state'],'AMBIGUOUS_LABELS')
        self.assertEqual(a._backup_archive_label_relation([p],[(p,1),(p,2)])['state'],'AMBIGUOUS_LABELS')
        self.assertEqual(a._backup_archive_label_relation(None,[(p,1)])['state'],'SOURCE_UNAVAILABLE')
        configs={'scsi0':'private:101/vm-101-disk-0.qcow2','scsi1':'private:vm-102-disk-0','virtio0':'private:102/vm-101-disk-1.raw','unused0':'private:vm-103-disk-1','unused1':'private:vm-103-disk-1','ide0':'none,media=cdrom'}
        v=a._qemu_volume_label_owners(configs,'101')
        self.assertEqual({r['slot']:r['state'] for r in v['rows']},{'scsi0':'OWNER_LABEL_AGREES','scsi1':'OTHER_OWNER_LABEL','virtio0':'CONTRADICTORY_OWNER_LABELS','unused0':'AMBIGUOUS_DECLARED_SELECTOR','unused1':'AMBIGUOUS_DECLARED_SELECTOR','ide0':'UNQUALIFIED_SELECTOR'})
        self.assertFalse(v['backend_membership_verified']);self.assertNotIn('private',json.dumps(v))
        e=a._process_executable_observation('1 /usr/bin/dockerd\n2 /usr/bin/podman\n')
        svc={'runtime_status':'observed','status':'observed','malformed':0,'runtime':[{'unit':'docker.service','load':'loaded','active':'active'},{'unit':'containerd.service','load':'loaded','active':'inactive'}]}
        r=a._runtime_service_label_observation(e,svc)
        self.assertEqual([(x['runtime_label'],x['reported_executable_count'],x['active_unit_label_observed']) for x in r['rows']],[('docker',1,True),('containerd',0,False),('podman',1,False)])
        self.assertFalse(r['service_process_binding_verified']);self.assertFalse(r['application_binding_verified'])
        self.assertEqual(a._runtime_service_label_observation(e,{**svc,'malformed':1})['state'],'SOURCE_UNAVAILABLE')

    def test_firewall_bridge_chain_independent_oracle(self):
        host=[{'ifindex':2,'ifname':'vmbr0','linkinfo':{'info_kind':'bridge'}},
              {'ifindex':3,'ifname':'tap101i0','master':'fwbr101i0','linkinfo':{'info_kind':'tun','info_data':{'type':'tap'}}},
              {'ifindex':4,'ifname':'fwbr101i0','linkinfo':{'info_kind':'bridge'}},
              {'ifindex':5,'ifname':'fwln101i0','master':'fwbr101i0','link_index':6,'linkinfo':{'info_kind':'veth'}},
              {'ifindex':6,'ifname':'fwpr101p0','master':'vmbr0','link_index':5,'linkinfo':{'info_kind':'veth'}}]
        q={'net0':'virtio=02:11:22:33:44:55,bridge=vmbr0,firewall=1'}
        g=json.dumps([{'name':'PRIVATE-NIC','hardware-address':'02:11:22:33:44:55'}])
        def state(h):return a._qemu_network_relations(q,h,g,'101')['rows'][0]['state']
        self.assertEqual(state(host),'REPORTED_FIREWALL_CHAIN_AGREES')
        self.assertEqual(state(host[:-1]),'FIREWALL_CHAIN_UNAVAILABLE')
        self.assertEqual(state(host[:-1]+[{**host[-1],'link_index':4}]),'FIREWALL_PEER_INDEX_UNQUALIFIED')
        self.assertEqual(state(host[:-1]+[{**host[-1],'master':'elsewhere'}]),'FIREWALL_MASTER_RELATION_DIFFERS')
        self.assertEqual(state(host[:-1]+[{**host[-1],'linkinfo':{'info_kind':'bridge'}}]),'FIREWALL_CHAIN_UNQUALIFIED')
        h=[host[0],{**host[1],'ifname':'veth101i0','link_index':8,'linkinfo':{'info_kind':'veth'}},*host[2:]]
        l=a._lxc_network_relations({'net0':'name=eth0,bridge=vmbr0,firewall=1'},h,json.dumps([{'ifname':'eth0','ifindex':8,'link_index':3}]),'101')
        self.assertEqual(l['rows'][0]['state'],'REPORTED_FIREWALL_CHAIN_AGREES')
        self.assertFalse(l['reachability_verified']);self.assertNotIn('fwbr101i0',json.dumps(l))

    def test_qemu_network_relation_sealed_combined_and_safe(self):
        resources=[{'vmid':101,'type':'qemu','node':'fixture','status':'running'}]
        def alter(op,payload):
            if op.endswith('-config'):
                return {'digest':'a'*40,'net0':'virtio=02:11:22:33:44:55,bridge=vmbr0,firewall=1','scsi0':'private:101/vm-101-disk-0.qcow2'}
            if op.endswith('-capabilities'):
                return {'supported_commands':[{'name':name,'enabled':True} for name in ('guest-get-osinfo','guest-network-get-interfaces')]}
            if op.endswith('qga-network-get-interfaces-read'):
                return [{'name':'PRIVATE-NIC','hardware-address':'02:11:22:33:44:55'}]
            return payload
        links=[{'ifindex':2,'ifname':'vmbr0','linkinfo':{'info_kind':'bridge'}},
               {'ifindex':3,'ifname':'tap101i0','master':'fwbr101i0','linkinfo':{'info_kind':'tun','info_data':{'type':'tap'}}},
               {'ifindex':4,'ifname':'fwbr101i0','linkinfo':{'info_kind':'bridge'}},
               {'ifindex':5,'ifname':'fwln101i0','master':'fwbr101i0','link_index':6,'linkinfo':{'info_kind':'veth'}},
               {'ifindex':6,'ifname':'fwpr101p0','master':'vmbr0','link_index':5,'linkinfo':{'info_kind':'veth'}}]
        host,guest,_=self.guest_fixture(resources,alter,metadata=True,qga_metadata=True,control_host=True,
                                       host_programs={'ip-links':'print('+repr(json.dumps(links))+')'})
        before=(a.verify_local(host),a.verify_local(guest))
        out=self.base/'out';out.mkdir(mode=0o700)
        with patch.object(a.subprocess,'Popen',side_effect=AssertionError('offline only')):
            combined=a.analyze_local_combined(host,guest)
            relation=combined['host_technical']['declared_attachment_correlation']['rows'][0]['qemu_network_observation']
            self.assertEqual(relation['rows'][0]['state'],'REPORTED_FIREWALL_CHAIN_AGREES')
            self.assertFalse(relation['effective_attachment_verified'])
            volume=combined['guest']['guests'][0]['pve_configuration']['detail']['volume_owner_labels']
            self.assertEqual(volume['rows'][0]['state'],'OWNER_LABEL_AGREES');self.assertFalse(volume['backend_membership_verified'])
            report=a.write_local_combined_report(host,guest,out)
            self.assertTrue(a.verify_local_combined_report(report,host,guest)['integrity_verified'])
            safe=a.write_local_combined_safe(host,guest,out)
            self.assertTrue(a.verify_local_combined_safe(safe)['structure_verified'])
        for f in [*report.iterdir(),*safe.iterdir()]:
            for marker in ('PRIVATE-NIC','02:11:22:33:44:55','tap101i0','fwbr101i0','vm-101-disk-0.qcow2'):
                self.assertNotIn(marker,f.read_text())
        self.assertEqual((a.verify_local(host),a.verify_local(guest)),before)

    def test_qga_direct_metadata_without_guest_exec_and_safe(self):
        resources=[{'vmid':101,'type':'qemu','node':'fixture','status':'running'},
                   {'vmid':102,'type':'lxc','node':'fixture','status':'running'}]
        def alter(op,payload):
            if op=='g000-capabilities':
                return {'supported_commands':[{'name':name,'enabled':True} for name in
                    ('guest-get-osinfo','guest-network-get-interfaces','guest-get-fsinfo','guest-get-vcpus')]}
            return payload
        host,guest,calls=self.guest_fixture(resources,alter=alter,metadata=True,qga_metadata=True)
        verdict=a.verify_local(guest)
        self.assertTrue(a.verify_guest_origin(guest,host))
        self.assertEqual(verdict['guest_plan']['qga_metadata_profile'],'qga-native-metadata-v1')
        self.assertEqual([argv[-1] for op,argv in calls.items() if argv[:3]==('/usr/sbin/qm','guest','cmd')],
                         ['info','get-osinfo','network-get-interfaces','get-fsinfo','get-vcpus'])
        self.assertFalse(any(argv[:3]==('/usr/sbin/qm','guest','exec') for argv in calls.values()))
        self.assertIn('g001-packages-read',calls)
        self.assertLess(list(calls).index('g000-qga-get-osinfo-pre-status'),list(calls).index('g000-capabilities'))
        self.assertLess(list(calls).index('g000-qga-get-osinfo-post-status'),list(calls).index('g000-qga-network-get-interfaces-pre-config'))
        detail=a.analyze_guest_local(guest)['guests'][0]
        self.assertEqual(detail['state'],'PARTIAL')
        self.assertEqual(detail['operations']['kernel'],'UNSUPPORTED')
        self.assertEqual(detail['pve_configuration']['state'],'OBSERVED')
        self.assertEqual(detail['observations']['qga_metadata'],{
            'qga-get-osinfo':{'status':'observed','reported_os_id':'mswindows'},
            'qga-network-get-interfaces':{'status':'observed','items_observed':1},
            'qga-get-fsinfo':{'status':'observed','items_observed':1},
            'qga-get-vcpus':{'status':'observed','items_observed':2,'online_observed':1}})
        self.assertFalse(detail['bounded_stage_complete'])
        out=self.base/'out';out.mkdir(mode=0o700)
        with patch.object(a.subprocess,'Popen',side_effect=AssertionError('offline only')):
            report=a.write_local_combined_report(host,guest,out)
            self.assertTrue(a.verify_local_combined_report(report,host,guest)['integrity_verified'])
            safe=a.write_local_combined_safe(host,guest,out)
            self.assertTrue(a.verify_local_combined_safe(safe)['structure_verified'])
        for file in [*report.iterdir(),*safe.iterdir()]:
            self.assertNotIn('PRIVATE-OS',file.read_text())
            self.assertNotIn('PRIVATE-INTERFACE',file.read_text())
            self.assertNotIn('PRIVATE-MOUNT',file.read_text())
        data=json.loads((safe/'guest-safe.json').read_text())
        self.assertEqual(data['schema'],'pve-deepaudit-local-guest-safe-v3')
        self.assertFalse(data['guests'][0]['platform_observed'])
        self.assertNotIn('mswindows',json.dumps(data))
        self.assertEqual(a.verify_local(guest),verdict)
        manifest=guest/'manifest.json';doc=json.loads(manifest.read_text());del doc['guest_plan']['qga_metadata_profile'];manifest.write_text(json.dumps(doc))
        with self.assertRaises(a.LocalAuditError):a.verify_local(guest)

    def test_qga_direct_metadata_missing_capability_and_target_drift(self):
        resources=[{'vmid':101,'type':'qemu','node':'fixture','status':'running'},
                   {'vmid':102,'type':'lxc','node':'fixture','status':'running'}]
        def alter(op,payload):
            if op=='g000-capabilities':
                return {'supported_commands':[{'name':'guest-get-fsinfo','enabled':True},
                                              {'name':'guest-get-vcpus','enabled':True}]}
            if op=='g000-qga-get-fsinfo-post-config':
                return {'digest':'b'*40}
            return payload
        host,guest,calls=self.guest_fixture(resources,alter=alter,metadata=True,qga_metadata=True)
        self.assertTrue(a.verify_guest_origin(guest,host))
        self.assertNotIn('g000-qga-get-osinfo-read',calls)
        self.assertNotIn('g000-qga-network-get-interfaces-read',calls)
        self.assertIn('g000-qga-get-fsinfo-read',calls)
        self.assertNotIn('g000-qga-get-vcpus-read',calls)
        self.assertIn('g001-packages-read',calls)
        detail=a.analyze_guest_local(guest)['guests'][0]
        self.assertEqual(detail['state'],'TARGET_CHANGED')
        self.assertEqual(detail['observations'],{})
        self.assertEqual(detail['operations']['qga-get-fsinfo'],'TARGET_CHANGED')
        self.assertEqual(detail['operations']['qga-get-osinfo'],'UNSUPPORTED')
        self.assertEqual(a._qga_direct_projection('qga-get-vcpus','[{"logical-id":1,"online":true},{"logical-id":1,"online":false}]'),{'status':'unknown','items_observed':None,'online_observed':None})
        self.assertEqual(a._qga_direct_projection('qga-get-osinfo','{"id":"a","id":"b"}'),{'status':'unknown','reported_os_id':None})
        self.assertEqual(a._qga_direct_projection('qga-get-osinfo','{"id":"private-unknown"}'),{'status':'observed','reported_os_id':'other'})

    def test_kernel_identity_snapshot_negative_controls(self):
        disk = {'name':'sda','kname':'sda','type':'disk','maj:min':'8:0','disk-seq':42,'tran':'sata'}
        snap = lambda *rows: {'blockdevices':list(rows)}
        self.assertEqual(a._kernel_disk_snapshot(snap(disk)), {'sda':('8:0',42,'sata')})
        for change in ({'disk-seq':True},{'disk-seq':None},{'disk-seq':0},{'disk-seq':2**64},
                       {'maj:min':'8:00'},{'maj:min':'8:1048576'},{'maj:min':'0:0'},
                       {'kname':'sdb'},{'name':'../sda'},{'children':[]},{'tran':['sata']}):
            with self.subTest(change=change):
                self.assertIsNone(a._kernel_disk_snapshot(snap({**disk,**change})))
        for other in ({**disk},{**disk,'name':'sdb','kname':'sdb','disk-seq':43},
                      {**disk,'name':'sdb','kname':'sdb','maj:min':'8:16'}):
            self.assertIsNone(a._kernel_disk_snapshot(snap(disk,other)))
        self.assertEqual(a._kernel_disk_snapshot(snap()),{})
        root = '/:  Bus 01.Port 1: Dev 1, Class=root_hub, Driver=xhci_hcd/8p, 480M'
        child = '    |__ Port 2: Dev 2, If 0, Class=Mass Storage, Driver=uas, 480M'
        other = '    |__ Port 3: Dev 3, If 0, Class=Human Interface Device, Driver=usbhid, 1.5M'
        result = a._usb_tree_observation('\n'.join((root,child,other)))
        self.assertEqual((result['root_hub_rows'],result['interface_rows'],result['uas_interface_rows']),(1,2,1))
        self.assertFalse(result['disk_attachment_verified'])
        for text in ('',child,root+'\nunrecognized'):
            self.assertIsNone(a._usb_tree_observation(text))

    def test_host_kernel_identity_profile_sealed_raw_and_private_report(self):
        old=(*a.REGISTRY,*a.HOST_DOMAIN_REGISTRY,*a.HOST_EXTRA_REGISTRY,*a.HOST_INVENTORY_REGISTRY,*a.HOST_CONTROL_REGISTRY,*a.PAGE_IDS)
        ops=(*old[:-5],*a.HOST_IDENTITY_REGISTRY,*a.PAGE_IDS)
        self.assertEqual(a._validate_plan(old,v2=True),old)
        self.assertEqual(a._validate_plan(ops,v2=True),ops)
        with self.assertRaises(a.LocalAuditError): a._validate_plan((*old,*a.HOST_IDENTITY_REGISTRY),v2=True)
        old_digest=a._registry_digest(True,host_domains=True,host_extra=True,host_inventory=True,host_control=True)
        self.assertNotEqual(old_digest,a._registry_digest(True,host_domains=True,host_extra=True,host_inventory=True,host_control=True,host_identity=True))
        disks=[{'name':name,'type':'disk','tran':'sata','serial':'PRIVATE-'+name} for name in ('sda','sdb','sdc')]
        def row(name,minor,seq): return {'name':name,'kname':name,'type':'disk','maj:min':f'8:{minor}','disk-seq':seq,'tran':'sata'}
        before=[row('sda',0,10),row('sdb',16,11),row('sdc',32,12)]
        after=[row('sda',0,10),row('sdb',16,99)]
        boot='12345678-1234-4321-9876-123456789abc'
        payload={'host-block-transport':json.dumps({'blockdevices':disks}),
                 'device-boot-before':boot,'device-boot-after':boot,
                 'device-instance-before':json.dumps({'blockdevices':before}),
                 'device-instance-after':json.dumps({'blockdevices':after}),
                 'usb-tree':'/:  Bus 02.Port 1: Dev 1, Class=root_hub, Driver=xhci_hcd/4p, 5000M\n    |__ Port 1: Dev 2, If 0, Class=Mass Storage, Driver=uas, 5000M',
                 'pve-guests':'[]','block-devices':'{"blockdevices":[]}','cpu':'{"lscpu":[]}','interfaces':'[]'}
        programs={op:'print('+repr(payload.get(op,'[]'))+')' for op in ops}
        window={'node':'fixture','since':1780000000-90*86400,'until':1780000000}
        raw=self.run_fixture(ops,programs,segment_bytes=4096,per_command_bytes=65536,page_window=window,whole_timeout=120)
        verdict=a.verify_local(raw)
        detail=a.analyze_local(raw)['host_control_detail']
        self.assertTrue(detail['kernel_identity']['boot_observation_matches'])
        self.assertEqual(detail['kernel_identity']['usb']['uas_interface_rows'],1)
        rows=detail['observations']['control']['kernel_identity_rows']
        self.assertEqual([r['state'] for r in rows],['INSTANCE_MATCHED','IDENTITY_CHANGED','IDENTITY_CHANGED'])
        self.assertEqual([r['health_route_disposition'] for r in rows],['SAT_TRANSPORT_AND_POWER_UNVERIFIED','INSTANCE_UNQUALIFIED','INSTANCE_UNQUALIFIED'])
        self.assertFalse(any(r['execution_bound'] or r['media_identity_verified'] or r['execution_authorized'] for r in rows))
        out=self.base/'out';out.mkdir(mode=0o700)
        with patch.object(a.subprocess,'Popen',side_effect=AssertionError('offline only')):
            report=a.write_local_report(raw,out)
            self.assertTrue(a.verify_local_report(report,raw)['projection_verified'])
            self.assertTrue((report/'host-control-control-kernel_identity_rows-index.json').is_file())
            safe=a.write_local_safe_bundle(raw,out)
            self.assertTrue(a.verify_local_safe_bundle(safe))
        for doc in [*report.iterdir(),*safe.iterdir()]:
            self.assertNotIn(boot,doc.read_text())
        text=(safe/'safe-coverage.json').read_text()
        for marker in ('kernel_identity','INSTANCE_MATCHED','PRIVATE-sda','sdb','uas_interface_rows'):
            self.assertNotIn(marker,text)
        self.assertEqual(a.verify_local(raw),verdict)
        manifest=raw/'manifest.json';doc=json.loads(manifest.read_text());doc['registry_sha256']=old_digest;manifest.write_text(json.dumps(doc))
        with self.assertRaises(a.LocalAuditError):a.verify_local(raw)
        # Unsupported util-linux or a missing boot observation must not produce a match.
        programs['device-instance-before']=FileNotFoundError()
        programs['device-boot-after']='print("ffffffff-ffff-4fff-8fff-ffffffffffff")'
        raw=self.run_fixture(ops,programs,segment_bytes=4096,per_command_bytes=65536,page_window=window,whole_timeout=120)
        detail=a.analyze_local(raw)['host_control_detail']
        self.assertFalse(detail['kernel_identity']['boot_observation_matches'])
        self.assertEqual(detail['kernel_identity']['source_states']['device-instance-before'],'TOOL_MISSING')
        self.assertTrue(all(r['state']=='IDENTITY_CHANGED' for r in detail['observations']['control']['kernel_identity_rows']))

    def test_fair_guest_admission_independent_order_and_bound(self):
        def plan(rows, seconds=3600, total=1024*1024*1024, timeout=30):
            return {'node':'fixture','inventory':rows,'origin_run':'run-'+'a'*32,
                    'origin_inventory_sha256':'a'*64,'metadata_profile':a.GUEST_METADATA_PROFILE,
                    'schedule':{'profile':'budget-probe-round-v1','timeout':timeout,
                                'whole_timeout':seconds,'total_bytes':total}}
        def target(i, kind='lxc', status='running', lock=None):
            return {'vmid':str(i),'type':kind,'status':status,'lock':lock}
        small = plan([target(101),target(102),target(103,'qemu'),target(104,'qemu'),target(105,status='stopped')],seconds=600)
        selected, reasons = a._fair_guest_admission(small,a._guest_routes(small))
        self.assertEqual([x['vmid'] for x in selected],['101','102'])
        self.assertEqual(reasons,{'101':'ADMITTED','103':'TIME_ADMISSION_BUDGET','102':'ADMITTED','104':'TIME_ADMISSION_BUDGET'})
        mixed = plan(small['inventory'],seconds=1000)
        self.assertEqual([x['vmid'] for x in a._guest_selected(mixed)],['101','103','102'])
        ops = a._guest_operations(mixed)
        self.assertEqual(ops[:4],('guest-nodes','guest-resources','e000-config','e001-config'))
        self.assertEqual(ops[4:9],tuple('g000-kernel-'+p for p in a.GUEST_PHASES))
        self.assertEqual(ops[9:15],('g001-kernel-pre-config','g001-kernel-pre-status','g001-capabilities','g001-kernel-read','g001-kernel-post-config','g001-kernel-post-status'))
        self.assertLess(ops.index('g002-kernel-post-status'),ops.index('g000-os-pre-config'))
        self.assertEqual(len(ops),len(set(ops)))
        big = plan([target(i) for i in range(100,356)])
        self.assertEqual(len(a._guest_selected(big)),11)
        self.assertEqual(len(a._guest_operations(big)),852)
        self.assertLess(len(a._metadata_bytes({'guest_plan':big,'operations':a._guest_operations(big)})),a.META_CAP)
        self.assertEqual(len(a._guest_external_targets(big)),245)
        tiny = plan([target(101,'qemu'),target(102)],seconds=1000,total=4096,timeout=8)
        self.assertEqual(a._fair_guest_admission(tiny,a._guest_routes(tiny))[1],{'101':'QGA_TIMEOUT_FLOOR','102':'RAW_ADMISSION_BUDGET'})
        self.assertEqual(a._guest_operations(tiny),('guest-nodes','guest-resources','e000-config','e001-config'))
        with self.assertRaises(a.LocalAuditError):
            a._guest_operations({**small,'schedule':{**small['schedule'],'total_bytes':True}})
        with self.assertRaises(a.LocalAuditError):
            a._guest_schedule_binding(small,30,601,small['schedule']['total_bytes'])

    def test_dynamic_guest_reentry_actual_raw_and_offline_report(self):
        resources = [{"vmid": i, "type": "lxc", "node": "fixture", "status": "running"}
                     for i in (101, 102)]
        schedule = {"profile": "budget-reentry-v2", "timeout": 10, "whole_timeout": 140,
                    "total_bytes": 16*1024*1024}
        host, guest, calls = self.guest_fixture(resources, metadata=True, schedule=schedule,
            real_ops=("g001-kernel-pre-config", "g001-kernel-read"))
        verdict = a.verify_local(guest)
        self.assertTrue(verdict["integrity_verified"])
        self.assertTrue(a.verify_guest_origin(guest, host))
        plan = verdict["guest_plan"]
        initial, reserve = a._guest_candidate_groups(plan)
        self.assertEqual([t["vmid"] for t in initial], ["101"])
        self.assertEqual([t["vmid"] for t in reserve], ["102"])
        self.assertEqual(a._guest_allocation_boundaries(plan, a._guest_operations(plan)), (58,))
        self.assertIn("g001-kernel-read", calls)
        self.assertLess(list(calls).index("g000-timer-units-post-status"), list(calls).index("g001-kernel-pre-config"))
        out = self.base / "out"; out.mkdir(mode=0o700)
        with patch.object(a.subprocess, "Popen", side_effect=AssertionError("offline only")):
            detail = a.analyze_guest_local(guest)
            self.assertEqual([r["budget_admission_reason"] for r in detail["guests"]], ["ADMITTED", "READMITTED"])
            self.assertEqual(detail["schedule_coverage"]["admitted"], 2)
            self.assertEqual(detail["guests"][1]["operations"]["packages"], "OBSERVED")
            report = a.write_local_report(guest, out)
            self.assertTrue(a.verify_local_guest_report(report, guest)["integrity_verified"])
            safe = a.write_local_safe_bundle(guest, out)
            self.assertTrue(a.verify_local_safe_bundle(safe))
            self.assertNotIn("READMITTED", "".join(f.read_text() for f in safe.iterdir()))
        self.assertEqual(a.verify_local(guest), verdict)

    def test_dynamic_guest_reentry_denial_and_forged_execution(self):
        resources = [{"vmid": 101, "type": "lxc", "node": "fixture", "status": "running"}]
        schedule = {"profile": "budget-reentry-v2", "timeout": 10, "whole_timeout": 600,
                    "total_bytes": 350000}
        host, guest, calls = self.guest_fixture(resources, metadata=True, schedule=schedule, total=350000)
        verdict = a.verify_local(guest)
        self.assertTrue(verdict["integrity_verified"])
        self.assertEqual(list(calls), ["guest-nodes", "guest-resources", "e000-config"])
        self.assertEqual(a.analyze_guest_local(guest)["guests"][0]["budget_admission_reason"], "REENTRY_RAW_OR_STORAGE_BUDGET")
        self.assertEqual(a.analyze_guest_local(guest)["schedule_coverage"]["admitted"], 0)
        result = guest / "g000-kernel-pre-config.result.json"
        original = result.read_bytes(); doc = json.loads(original)
        doc["state"] = "TOOL_MISSING"; result.write_text(json.dumps(doc))
        with self.assertRaisesRegex(a.LocalAuditError, "dynamic guest budget admission"):
            a.verify_local(guest)
        result.write_bytes(original)
        self.assertEqual(a.verify_local(guest), verdict)
        short = {**schedule, "whole_timeout": 60, "total_bytes": 16*1024*1024}
        _, guest, calls = self.guest_fixture(resources, metadata=True, schedule=short)
        self.assertNotIn("g000-kernel-pre-config", calls)
        self.assertEqual(a.analyze_guest_local(guest)["guests"][0]["budget_admission_reason"], "REENTRY_TIME_BUDGET")

    def test_fair_guest_actual_rounds_and_private_coverage(self):
        resources = [{'vmid':101,'type':'lxc','node':'fixture','status':'running'},
                     {'vmid':102,'type':'qemu','node':'fixture','status':'running'},
                     {'vmid':103,'type':'qemu','node':'fixture','status':'stopped'},
                     {'vmid':104,'type':'lxc','node':'fixture','status':'running'}]
        schedule = {'profile':'budget-probe-round-v1','timeout':10,'whole_timeout':600,'total_bytes':16*1024*1024}
        host, guest, calls = self.guest_fixture(resources,metadata=True,schedule=schedule,local_mode=False)
        verdict = a.verify_local(guest)
        self.assertTrue(verdict['integrity_verified'])
        self.assertTrue(a.verify_guest_origin(guest,host))
        self.assertEqual(verdict['guest_plan']['schedule'],schedule)
        self.assertEqual([t['vmid'] for t in a._guest_selected(verdict['guest_plan'])],['101','104'])
        self.assertEqual(calls['e000-config'][2],'/nodes/fixture/qemu/102/config')
        self.assertLess(list(calls).index('g001-kernel-post-status'),list(calls).index('g000-os-pre-config'))
        out = self.base/'out';out.mkdir(mode=0o700)
        with patch.object(a.subprocess,'Popen',side_effect=AssertionError('offline only')):
            detail = a.analyze_guest_local(guest)
            coverage = detail['schedule_coverage']
            self.assertEqual((coverage['discovered'],coverage['eligible'],coverage['admitted'],coverage['deferred_by_admission']),(4,3,2,1))
            self.assertEqual([row['budget_admission_reason'] for row in detail['guests']],['ADMITTED','TIME_ADMISSION_BUDGET','GUEST_STOPPED','ADMITTED'])
            self.assertFalse(detail['full_inventory_verified'])
            self.assertEqual(detail['guests'][1]['state'],'DEFERRED_TARGET_LIMIT')
            self.assertEqual(detail['guests'][1]['pve_configuration']['state'],'OBSERVED')
            report = a.write_local_report(guest,out)
            self.assertTrue(a.verify_local_guest_report(report,guest)['integrity_verified'])
            safe = a.write_local_safe_bundle(guest,out)
            self.assertTrue(a.verify_local_safe_bundle(safe))
            for f in safe.iterdir():
                self.assertNotIn('budget_admission_reason',f.read_text())
                self.assertNotIn('schedule_coverage',f.read_text())
        self.assertEqual(a.verify_local(guest),verdict)
        manifest=guest/'manifest.json';doc=json.loads(manifest.read_text());doc['guest_plan']['schedule']['whole_timeout']=601;manifest.write_text(json.dumps(doc))
        with self.assertRaises(a.LocalAuditError):a.verify_local(guest)

    def test_fair_guest_mixed_qga_guard_and_target_isolation(self):
        resources = [{'vmid':101,'type':'lxc','node':'fixture','status':'running'},
                     {'vmid':102,'type':'qemu','node':'fixture','status':'running'}]
        schedule = {'profile':'budget-probe-round-v1','timeout':10,'whole_timeout':600,'total_bytes':16*1024*1024}
        def changed(op,payload):
            if op == 'g001-kernel-post-config':
                return {'digest':'b'*40}
            return payload
        host, guest, calls = self.guest_fixture(resources,metadata=True,schedule=schedule,alter=changed,local_mode=False)
        self.assertTrue(a.verify_guest_origin(guest,host))
        self.assertEqual(calls['g001-capabilities'],('/usr/sbin/qm','guest','cmd','102','info'))
        self.assertLess(list(calls).index('g000-kernel-post-status'),list(calls).index('g001-kernel-pre-config'))
        self.assertLess(list(calls).index('g001-kernel-post-status'),list(calls).index('g000-os-pre-config'))
        self.assertNotIn('g001-os-read',calls)
        self.assertIn('g000-packages-read',calls)
        detail=a.analyze_guest_local(guest)
        self.assertEqual(detail['guests'][1]['state'],'TARGET_CHANGED')
        self.assertEqual(detail['guests'][0]['operations']['packages'],'OBSERVED')
        self.assertFalse(detail['bounded_stage_complete'])

    def test_device_candidate_inventory_and_no_execution_authority(self):
        rows = [{'name':'sda','type':'disk','tran':'sata','serial':'PRIVATE-A'},
                {'name':'sdb','type':'disk','tran':'usb','serial':'PRIVATE-B'},
                {'name':'nvme0n1','type':'disk','tran':'nvme','wwn':'0x1234567890abcdef'},
                {'name':'sdc','type':'disk','tran':'usb','serial':'private-a'},
                {'name':'sdd','type':'disk','tran':'usb'},
                {'name':'mmcblk0','type':'disk','serial':'PRIVATE-C'},
                {'name':'sda1','type':'part'}]
        result=a._device_probe_candidates({'blockdevices':rows})
        self.assertEqual([r['state'] for r in result],['AMBIGUOUS_REPORTED_IDENTITY','IDENTITY_GUARD_REQUIRED',
            'IDENTITY_GUARD_REQUIRED','AMBIGUOUS_REPORTED_IDENTITY','REPORTED_IDENTITY_UNAVAILABLE','UNSUPPORTED_DEVICE_ROUTE'])
        self.assertEqual([r['candidate_family'] for r in result],['ATA_SCSI_SMART','USB_BRIDGE','NVME_HEALTH','USB_BRIDGE','USB_BRIDGE',None])
        self.assertFalse(any(r['execution_authorized'] or r['physical_identity_verified'] for r in result))
        self.assertNotIn('PRIVATE-',json.dumps(result))
        self.assertIsNone(a._device_probe_candidates({'blockdevices':[{'name':'../sda','type':'disk'}]}))
        self.assertIsNone(a._device_probe_candidates(None))
        self.assertEqual(a._device_probe_candidates({'blockdevices':[]}),[])
        duplicate=a._device_probe_candidates({'blockdevices':[rows[0],rows[0]]})
        self.assertTrue(all(r['state']=='AMBIGUOUS_REPORTED_IDENTITY' for r in duplicate))

    def test_backup_page_coverage_explicit_missing_and_bounded(self):
        window={'node':'fixture','since':1780000000-90*86400,'until':1780000000}
        pages={a.PAGE_IDS[0]:b'[]',a.PAGE_IDS[1]:b'not-json'}
        states=['SUCCESS','SUCCESS','SUCCESS','TOOL_MISSING','NOT_ATTEMPTED']
        verdict={'page_window':window,'outcomes':list(zip(a.PAGE_IDS,states)),
                 'allocations':{op:{} for op in a.PAGE_IDS[:4]},'stop_reason':'RUN_TIMEOUT'}
        ledger=a._backup_page_coverage(pages,verdict)
        self.assertEqual((ledger['planned_pages'],ledger['started_pages'],ledger['qualified_pages'],ledger['planned_row_capacity']),(5,4,1,1000))
        self.assertEqual([r['observation_state'] for r in ledger['pages']],['VALIDATED_INDEX_ROWS','PARSE_FAILED','DEFERRED_SIZE_LIMIT','TOOL_MISSING','NOT_ATTEMPTED'])
        self.assertEqual([r['qualified_rows'] for r in ledger['pages']],[0,None,None,None,None])
        self.assertTrue(ledger['additional_matching_tasks_unknown'])
        self.assertFalse(ledger['snapshot_complete'])

    def test_host_domain_profile_reuses_readers_and_private_diagnostics(self):
        from pve_deepaudit.command import allowed
        expected = {
            'pressure-cpu': ('/usr/bin/cat', '/proc/pressure/cpu'),
            'pressure-memory': ('/usr/bin/cat', '/proc/pressure/memory'),
            'pressure-io': ('/usr/bin/cat', '/proc/pressure/io'),
            'mdstat': ('/usr/bin/cat', '/proc/mdstat'),
            'cluster-status': ('/usr/bin/pvesh', 'get', '/cluster/status', '--output-format', 'json'),
            'ip-route': ('/usr/sbin/ip', '-j', 'route'),
            'ip-links': ('/usr/sbin/ip', '-j', '-d', 'link', 'show'),
        }
        self.assertEqual(dict(a.HOST_DOMAIN_REGISTRY), expected)
        for op, argv in expected.items():
            self.assertTrue(allowed((Path(argv[0]).name, *argv[1:])))
            self.assertIn((*a.RESOURCE_WRAPPER, *argv), a._fixed_host_vectors(op, v2=True, window=None))
        ops = (*a.REGISTRY, *expected, *a.PAGE_IDS)
        for bad in (('pressure-cpu',), (*ops[:-1], 'kernel'), (*ops, 'ip-route')):
            with self.assertRaises(a.LocalAuditError):
                a._validate_plan(bad, v2=True)
        with self.assertRaises(a.LocalAuditError):
            a._validate_plan(ops)
        self.assertNotEqual(a._registry_digest(True), a._registry_digest(True, host_domains=True))
        payload = {'cpu': '{"lscpu":[]}', 'block-devices': '{"blockdevices":[]}',
                   'interfaces': '[]', 'pve-guests': '[]',
                   'pressure-cpu': 'some avg10=55.25 avg60=10.00 avg300=1.00 total=123\n',
                   'pressure-memory': 'some avg10=1 avg10=99 total=7\n',
                   'mdstat': 'Personalities : [raid1]\nmd0 : inactive sda1[0]\nunused devices: <none>\n',
                   'cluster-status': '[{"type":"cluster","quorate":0,"nodes":2,"name":"PRIVATE-CANARY"}]',
                   'ip-route': '[{"dst":"default","gateway":"192.0.2.123"},{"dst":"198.51.100.0/24"}]',
                   'ip-links': '[{"ifname":"PRIVATE-CANARY","address":"00:11:22:33:44:55"}]'}
        programs = {op: 'print(' + repr(payload.get(op, '[]')) + ')' for op in ops}
        programs['pressure-io'] = FileNotFoundError()
        now = 1780000000
        raw = self.run_fixture(ops, programs, segment_bytes=4096,
                               page_window={'node': 'fixture', 'since': now-90*86400, 'until': now},
                               per_command_bytes=65536, whole_timeout=90)
        verdict = a.verify_local(raw)
        self.assertTrue(verdict['integrity_verified'])
        self.assertFalse(verdict['complete'])
        detail = a.analyze_local(raw)['host_domain_detail']
        self.assertEqual(detail['pressure'][0]['avg10'], {'some': 55.25})
        self.assertEqual(detail['pressure'][1]['status'], 'unknown')
        self.assertEqual(detail['source_states']['pressure-memory'], 'PARSE_FAILED')
        self.assertEqual(detail['source_states']['pressure-io'], 'TOOL_MISSING')
        self.assertEqual(detail['cluster']['quorate'], False)
        self.assertEqual(detail['cluster']['members'], 2)
        self.assertEqual(detail['mdraid']['arrays'][0]['device'], '/dev/md0')
        self.assertEqual(detail['network_structural']['ip-route']['default_routes_observed'], 1)
        self.assertEqual(detail['network_structural']['ip-links']['items_observed'], 1)
        self.assertEqual({x['rule_id'] for x in detail['findings']},
                         {'PSI_PRESSURE_HIGH', 'PSI_UNAVAILABLE', 'PVE_CLUSTER_QUORUM_LOST', 'MD_ARRAY_INACTIVE'})
        self.assertFalse(detail['full_inventory_verified'])
        self.assertNotIn('PRIVATE-CANARY', json.dumps(detail))
        out = self.base / 'reports'; out.mkdir(mode=0o700)
        report = a.write_local_report(raw, out)
        self.assertTrue(a.verify_local_report(report, raw))
        safe = a.write_local_safe_bundle(raw, out)
        self.assertTrue(a.verify_local_safe_bundle(safe))
        self.assertNotIn('PRIVATE-CANARY', (safe/'safe-coverage.json').read_text())
        self.assertNotIn('host_domain_detail', (safe/'safe-coverage.json').read_text())
        self.assertEqual(a.verify_local(raw), verdict)
        manifest = raw/'manifest.json'
        doc = json.loads(manifest.read_text()); doc['registry_sha256'] = a._registry_digest(True)
        manifest.write_text(json.dumps(doc))
        with self.assertRaises(a.LocalAuditError):
            a.verify_local(raw)

    def test_host_domain_raid_rejects_inconsistent_member_counts(self):
        ops = (*a.REGISTRY, *a.HOST_DOMAIN_REGISTRY, *a.PAGE_IDS)
        payload = {'cpu': '{"lscpu":[]}', 'block-devices': '{"blockdevices":[]}',
                   'interfaces': '[]', 'pve-guests': '[]',
                   'mdstat': 'md0 : active raid1 sda1[0] sdb1[1]\n'
                             '  1000 blocks [2/2] [U_]\n'
                             'md1 : active raid1 sdc1[0] sdd1[1]\n'
                             '  1000 blocks [2/1] [U_]\n'}
        programs = {op: 'print(' + repr(payload.get(op, '[]')) + ')' for op in ops}
        raw = self.run_fixture(ops, programs, segment_bytes=4096,
                               page_window={'node': 'fixture', 'since': 1780000000-90*86400,
                                            'until': 1780000000}, per_command_bytes=65536, whole_timeout=90)
        detail = a.analyze_local(raw)['host_domain_detail']
        self.assertEqual(detail['mdraid']['status'], 'partial')
        self.assertEqual(detail['source_states']['mdstat'], 'PARTIAL')
        first, second = detail['mdraid']['arrays']
        self.assertEqual(first['device'], '/dev/md0')
        for key in ('required', 'in_sync', 'degraded', 'member_bitmap'):
            self.assertIsNone(first[key])
        self.assertEqual(second['degraded'], 1)
        self.assertEqual(second['evidence_id'], 'mdstat')
        self.assertTrue(a.verify_local(raw)['integrity_verified'])

    def test_extended_host_domain_profile_and_legacy_digest(self):
        from pve_deepaudit.command import allowed
        expected = {
            'host-memory': ('/usr/bin/free', '-b'),
            'host-netdev': ('/usr/bin/cat', '/proc/net/dev'),
            'bridge-vlan-runtime': ('/usr/sbin/bridge', '-j', 'vlan', 'show'),
            'kernel-warnings': ('/usr/bin/journalctl', '-k', '--no-pager', '-p', 'warning', '-n', '200'),
        }
        self.assertEqual(dict(a.HOST_EXTRA_REGISTRY), expected)
        old = (*a.REGISTRY, *a.HOST_DOMAIN_REGISTRY, *a.PAGE_IDS)
        ops = (*a.REGISTRY, *a.HOST_DOMAIN_REGISTRY, *expected, *a.PAGE_IDS)
        for op, argv in expected.items():
            self.assertTrue(allowed((Path(argv[0]).name, *argv[1:])))
            self.assertIn((*a.RESOURCE_WRAPPER, *argv), a._fixed_host_vectors(op, v2=True, window=None))
        for invalid in ((*old, *expected), (*a.REGISTRY, *expected, *a.PAGE_IDS), (*ops, 'host-memory')):
            with self.assertRaises(a.LocalAuditError):
                a._validate_plan(invalid, v2=True)
        self.assertEqual(a._validate_plan(old, v2=True), old)
        self.assertEqual(a._validate_plan(ops, v2=True), ops)
        self.assertEqual(a._registry_digest(False), 'f09b734bda9e38bb4c44b3e2151cdecf61f6f977b8d36cb5c21320444fee8940')
        self.assertEqual(a._registry_digest(True), '374806b9bfef7dd8a3773e3aab42bfbb3a614cd996e0e1cd27e65f54d85a6bf1')
        self.assertEqual(a._registry_digest(True, host_domains=True), 'fdbc8917563f7abf8203be4f94a3f320adee1e8b82aebf1556004c3d609127af')
        self.assertNotEqual(a._registry_digest(True, host_domains=True),
                            a._registry_digest(True, host_domains=True, host_extra=True))
        payload = {'cpu': '{"lscpu":[]}', 'block-devices': '{"blockdevices":[]}',
                   'interfaces': '[]', 'pve-guests': '[]',
                   'host-memory': 'total used free shared buff/cache available\n'
                                  'Mem: 1000 300 200 100 500 600\nSwap: 100 25 75\n',
                   'host-netdev': 'Inter-| Receive | Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n'
                                  ' PRIVATE-CANARY: 100 1 2 0 0 0 0 0 200 3 4 0 0 0 0 0\n',
                   'bridge-vlan-runtime': '[{"ifname":"PRIVATE-CANARY","vlans":[{"vlan":10,"vlanEnd":12}]}]',
                   'kernel-warnings': 'fixture PRIVATE-CANARY Buffer I/O error on device\n'
                                      'fixture reset SuperSpeed USB device\n'}
        programs = {op: 'import sys; sys.stdout.write(' + repr(payload.get(op, '[]')) + ')' for op in ops}
        raw = self.run_fixture(ops, programs, segment_bytes=4096,
                               page_window={'node': 'fixture', 'since': 1780000000-90*86400,
                                            'until': 1780000000}, per_command_bytes=65536, whole_timeout=90)
        verdict = a.verify_local(raw)
        self.assertTrue(verdict['integrity_verified'])
        detail = a.analyze_local(raw)['host_domain_detail']
        extra = detail['extended_observations']
        self.assertEqual(extra['memory']['memory_bytes']['available'], 600)
        self.assertEqual(extra['memory']['swap_bytes']['used'], 25)
        self.assertEqual(extra['memory']['evidence_id'], 'host-memory')
        self.assertEqual(extra['network_counters']['interfaces_observed'], 1)
        self.assertEqual(extra['network_counters']['rx_bytes_sum'], 100)
        self.assertEqual(extra['network_counters']['tx_errors_sum'], 4)
        self.assertFalse(extra['network_counters']['rate_verified'])
        self.assertEqual(extra['bridge_vlans']['interface_count'], 1)
        self.assertEqual(extra['bridge_vlans']['vlan_ranges_observed'], 1)
        self.assertFalse(extra['bridge_vlans']['packet_reachability_verified'])
        self.assertEqual({x['rule_id'] for x in detail['findings'] if 'kernel-warnings' in x['evidence_ids']},
                         {'KERNEL_IO_ERROR', 'USB_LINK_RESET'})
        self.assertNotIn('PRIVATE-CANARY', json.dumps(detail))
        out = self.base / 'reports'; out.mkdir(mode=0o700)
        self.assertTrue(a.verify_local_report(a.write_local_report(raw, out), raw))
        safe = a.write_local_safe_bundle(raw, out)
        self.assertTrue(a.verify_local_safe_bundle(safe))
        self.assertNotIn('PRIVATE-CANARY', (safe/'safe-coverage.json').read_text())
        self.assertNotIn('extended_observations', (safe/'safe-coverage.json').read_text())
        self.assertEqual(a.verify_local(raw), verdict)
        manifest = raw/'manifest.json'
        doc = json.loads(manifest.read_text()); doc['registry_sha256'] = a._registry_digest(True, host_domains=True)
        manifest.write_text(json.dumps(doc))
        with self.assertRaises(a.LocalAuditError):
            a.verify_local(raw)

    def _memory_backup_fixture_base(self):
        # Hosted Linux has /dev/shm; the fixed worker sandbox has a tmpfs /tmp.
        text = Path('/proc/self/mountinfo').read_text()
        for path in ('/dev/shm', '/tmp'):
            if not Path(path).is_dir():
                continue
            rows = [line.split(' - ', 1) for line in text.splitlines()]
            if any(len(row) == 2 and row[0].split()[4] == path and row[1].split()[0] == 'tmpfs' for row in rows):
                return path
        self.fail('No supported memory-backed fixture mount')

    def _backup_fixture_command(self, argv):
        # Product vector always requires the wrapper. The reviewed Worker
        # rootfs deliberately omits it; exercise real absence and then run
        # only this fixed synthetic child under the enclosing test sandbox.
        self.assertEqual(tuple(argv[:len(a.RESOURCE_WRAPPER)]), a.RESOURCE_WRAPPER)
        child = tuple(argv[len(a.RESOURCE_WRAPPER):])
        self.assertEqual(child[:4], ('/usr/bin/python3', '-I', '-B', '-c'))
        self.assertEqual(child[4], a.BACKUP_ARTIFACT_PROGRAM)
        if not Path('/usr/bin/prlimit').is_file():
            import subprocess
            with self.assertRaises(FileNotFoundError):
                subprocess.run(argv, capture_output=True, check=True, timeout=10)
            return child
        return argv

    def test_backup_artifact_sealed_metadata_actual_child_and_replay(self):
        with tempfile.TemporaryDirectory(dir=self._memory_backup_fixture_base()) as fixture:
            store = Path(fixture); dump = store / 'dump'; dump.mkdir()
            (dump / 'vzdump-qemu-101-2026_12_10-00_00_00.vma').write_bytes(b'PRIVATE-CONTENT')
            (dump / 'vzdump-lxc-102-2026_12_10-00_00_00.tar.gz').write_bytes(b'123')
            (dump / 'vzdump-qemu-103-2026_12_10-00_00_00.vma').symlink_to('/dev/null')
            (dump / 'vzdump-qemu-104-2026_12_10-00_00_00.tar').write_bytes(b'wrong-kind')
            stores = [{'storage':'local-memory','type':'dir','path':str(store),'content':'backup'}, {'storage':'remote','type':'pbs','content':'backup'}]
            text = Path('/proc/self/mountinfo').read_text(); until = 1780000000
            window = {'node':'fixture','since':until-90*86400,'until':until}
            targets = a._storage_artifact_targets(stores,text,window)
            self.assertEqual([r['selection_state'] for r in targets],['SELECTED','BACKEND_ROUTE_NOT_REVIEWED'])
            self.assertIsNone(a._storage_artifact_targets(stores,text,{**window,'node':None}))
            self.assertEqual(a._storage_artifact_targets(stores+[{'storage':'alias','type':'dir','path':str(store),'content':'backup'}],text,window)[0]['selection_state'],'AMBIGUOUS_CONFIGURED_PATH')
            ops = (*a.REGISTRY,*a.HOST_DOMAIN_REGISTRY,*a.HOST_EXTRA_REGISTRY,*a.HOST_INVENTORY_REGISTRY,*a.HOST_CONTROL_REGISTRY,*a.HOST_IDENTITY_REGISTRY,*a.BACKUP_ARTIFACT_IDS,*a.PAGE_IDS,*a.TASK_DETAIL_IDS,*a.ADAPTIVE_PAGE_IDS[5:])
            payload={'pve-storage-config':json.dumps(stores),'host-mountinfo':text}
            task={'upid':f'UPID:fixture:00000001:00000002:{until-1:08X}:vzdump:101:PRIVATE-USER@pam:',
                  'node':'fixture','type':'vzdump','starttime':until-1,'pid':1,'pstart':2}
            payload.update({a.PAGE_IDS[0]:json.dumps([task]),
                'backup-detail-0-pre':json.dumps({**task,'status':'running'}),
                'backup-detail-0-log':json.dumps([{'n':1,'t':f"INFO: creating vzdump archive '{dump}/vzdump-qemu-101-2026_12_10-00_00_00.vma'"}]),
                'backup-detail-0-post':json.dumps({**task,'status':'stopped','exitstatus':'OK'})})
            capture=a._capture; calls=[]
            def resolver(op,fd=None):
                if op in a.TASK_DETAIL_IDS:
                    return (*a.RESOURCE_WRAPPER,*a._task_detail_argv(fd,op,window,4096))
                if op in a.BACKUP_ARTIFACT_IDS:
                    return a._storage_artifact_vectors(fd,op,window,4096)[0]
                return a._fixed_host_vectors(op,v2=True,window=window)[0]
            def fixture_capture(fd,op,argv,**kwargs):
                if op in a.BACKUP_ARTIFACT_IDS:
                    calls.append(op); return capture(fd,op,self._backup_fixture_command(argv),**kwargs)
                return capture(fd,op,(sys.executable,'-I','-B','-c','import sys; sys.stdout.write('+repr(payload.get(op,'[]'))+')'),**kwargs)
            with patch.object(a,'_capture',side_effect=fixture_capture):
                raw=a._run(self.base,ops,resolver,timeout=10,whole_timeout=180,per_command_bytes=262144,total_bytes=16*1024*1024,reserve=0,segment_bytes=4096,page_window=window,execution_mode='LOCAL_HOST',host_argv_contract=True)
            self.assertEqual(calls,[a.BACKUP_ARTIFACT_IDS[0]], str(a.verify_local(raw)["outcomes"]))
            verdict=a.verify_local(raw); detail=a.analyze_local(raw)['host_control_detail']
            row=detail['observations']['control']['backup_artifact_stores'][0]['observation']
            self.assertEqual((row['state'],row['regular_archive_files_observed'],row['bytes_observed'],row['unqualified_matching_entries']),('PARTIAL',2,18,1))
            self.assertFalse(row['content_integrity_verified']);self.assertFalse(row['restore_verified'])
            relation=detail['observations']['control']['backup_archive_label_relations'][0]
            self.assertEqual(relation['state'],'REPORTED_LABEL_MATCH')
            self.assertEqual(relation['matching_nonempty_archive_labels'],1)
            self.assertFalse(relation['task_creation_verified'])
            self.assertNotIn('PRIVATE-CONTENT',json.dumps(detail));self.assertNotIn(str(store),json.dumps(detail))
            out=self.base/'out';out.mkdir(mode=0o700)
            with patch.object(a.subprocess,'Popen',side_effect=AssertionError('offline replay only')):
                self.assertTrue(a.verify_local_report(a.write_local_report(raw,out),raw)['projection_verified'])
                safe=a.write_local_safe_bundle(raw,out); self.assertTrue(a.verify_local_safe_bundle(safe))
            self.assertNotIn('backup_archive_label_relations',(safe/'safe-coverage.json').read_text())
            self.assertNotIn('local-memory',(safe/'safe-coverage.json').read_text()); self.assertEqual(a.verify_local(raw),verdict)
            self.assertEqual((dump/'vzdump-qemu-101-2026_12_10-00_00_00.vma').read_bytes(),b'PRIVATE-CONTENT')

    def test_nvme_bound_ioctl_primitive_offline(self):
        import ctypes, fcntl, struct
        from types import SimpleNamespace
        boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip(); f=self.base/'regular';f.write_bytes(b'not a device')
        fd=os.open(f,os.O_RDONLY);self.addCleanup(os.close,fd)
        with patch.object(fcntl,'ioctl',side_effect=AssertionError('regular file must never receive ioctl')):
            with self.assertRaises(PermissionError):a._read_bound_nvme_health(fd,(259,0),9,boot)
        calls=[]
        def ioctl(handle,request,buf,mutate):
            calls.append((handle,request))
            if request==0x80081280:
                struct.pack_into('=Q',buf,0,9);return 0
            self.assertEqual(request,0xc0484e41)
            self.assertEqual((len(buf),buf[0],struct.unpack_from('=I',buf,4)[0],struct.unpack_from('=I',buf,36)[0],struct.unpack_from('=I',buf,40)[0],struct.unpack_from('=I',buf,64)[0]),(72,2,0xffffffff,512,0x7f8002,5000))
            ctypes.memmove(struct.unpack_from('=Q',buf,24)[0],b'\x05'*512,512);return 0
        st=SimpleNamespace(st_mode=stat.S_IFBLK|0o400,st_rdev=os.makedev(259,0))
        with patch.object(a.os,'fstat',return_value=st),patch.object(fcntl,'ioctl',side_effect=ioctl):
            self.assertEqual(a._read_bound_nvme_health(fd,(259,0),9,boot),b'\x05'*512)
            self.assertEqual([c[1] for c in calls],[0x80081280,0xc0484e41,0x80081280]);self.assertEqual(len({c[0] for c in calls}),1);self.assertNotEqual(calls[0][0],fd)
            calls.clear()
            with self.assertRaises(PermissionError):a._read_bound_nvme_health(fd,(259,0),10,boot)
            self.assertEqual([c[1] for c in calls],[0x80081280]);calls.clear()
            with self.assertRaises(PermissionError):a._read_bound_nvme_health(fd,(259,1),9,boot)
            self.assertEqual(calls,[])

    def test_sat_bound_smart_fixed_read_and_guard_failures(self):
        import ctypes, fcntl, struct
        from types import SimpleNamespace
        boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        file=self.base/'regular';file.write_bytes(b'fixture');fd=os.open(file,os.O_RDONLY);self.addCleanup(os.close,fd)
        st=SimpleNamespace(st_mode=stat.S_IFBLK|0o400,st_rdev=os.makedev(8,0))
        calls=[]; scenario='ok'; data=bytes([1])+bytes(510)+bytes([255])
        def ioctl(handle,request,buf,mutate):
            calls.append((handle,request))
            if request==0x80081280:
                seq=8 if scenario=='post-change' and len(calls)==3 else 7
                struct.pack_into('=Q',buf,0,seq);return 0
            self.assertEqual(request,0x2285);self.assertEqual(len(buf),88)
            self.assertEqual(struct.unpack_from('=iiBBHI',buf,0),(83,-3,16,64,0,512))
            addr,cdb,sense,timeout=struct.unpack_from('=QQQI',buf,16)
            self.assertEqual(timeout,5000);self.assertEqual(ctypes.string_at(cdb,16),bytes.fromhex('85080e00d000010000004f00c200b000'))
            ctypes.memmove(addr,data if scenario!='bad-checksum' else b'\x01'*511+b'\x00',512)
            if scenario=='residual':struct.pack_into('=i',buf,72,1)
            return 0
        with patch.object(a.os,'fstat',return_value=st),patch.object(fcntl,'ioctl',side_effect=ioctl):
            self.assertEqual(a._read_bound_sat_smart(fd,(8,0),7,boot),data)
            self.assertEqual([r for _,r in calls],[0x80081280,0x2285,0x80081280]);self.assertEqual(len({h for h,_ in calls}),1)
            for scenario,exc in [('post-change',PermissionError),('bad-checksum',ValueError),('residual',OSError)]:
                calls.clear()
                with self.assertRaises(exc):a._read_bound_sat_smart(fd,(8,0),7,boot)
            calls.clear()
            with self.assertRaises(PermissionError):a._read_bound_sat_smart(fd,(8,0),7,'11111111-1111-1111-1111-111111111111')
            self.assertEqual(calls,[])
        rw=os.open(file,os.O_RDWR);self.addCleanup(os.close,rw)
        with patch.object(a.os,'fstat',return_value=st),patch.object(fcntl,'ioctl',side_effect=AssertionError('write handle denied')):
            with self.assertRaises(PermissionError):a._read_bound_sat_smart(rw,(8,0),7,boot)

    def test_backup_artifact_fixed_child_bounds_and_cli_admission(self):
        import subprocess
        from contextlib import redirect_stdout,redirect_stderr
        from io import StringIO
        from pve_deepaudit.cli import main
        window={'node':'fixture'}; text=Path('/proc/self/mountinfo').read_text()
        with tempfile.TemporaryDirectory(dir=self._memory_backup_fixture_base()) as path:
            root=Path(path); dump=root/'dump'; dump.mkdir()
            store={'storage':'mem','type':'dir','path':path,'content':'backup'}
            target=a._storage_artifact_targets([store],text,window)[0]
            self.assertEqual(target['selection_state'],'SELECTED')
            def run(row):
                payload=json.dumps([row['path'],row['mounts'],a.BACKUP_ARTIFACT_NAME,a.BACKUP_ARTIFACT_LIMIT])
                argv=(*a.RESOURCE_WRAPPER,'/usr/bin/python3','-I','-B','-c',a.BACKUP_ARTIFACT_PROGRAM,payload)
                result=subprocess.run(self._backup_fixture_command(argv),capture_output=True,check=True,timeout=10)
                return json.loads(result.stdout)
            for i in range(a.BACKUP_ARTIFACT_LIMIT+1): (dump/str(i)).touch()
            observed=run(target); self.assertEqual((observed['state'],observed['examined']),('LIMIT_REACHED',256))
            self.assertEqual(a._storage_artifact_observation(observed)['regular_archive_files_observed'],0)
            bad={**target,'mounts':{**target['mounts'],'/':['999999','0:0','/','tmpfs','wrong']}}
            self.assertEqual(run(bad)['state'],'MOUNT_OR_PATH_CHANGED')
            dump.rename(root/'old');dump.symlink_to(root/'old',target_is_directory=True)
            self.assertIn(run(target)['state'],('PATH_UNAVAILABLE','ACCESS_UNAVAILABLE','MOUNT_OR_PATH_CHANGED'))
            for update in ({'type':'nfs'},{'type':'pbs'},{'shared':1},{'disable':1},{'nodes':'elsewhere'},{'content-dirs':'backup=x'},{'path':'/etc'}):
                self.assertNotEqual(a._storage_artifact_targets([{**store,**update}],text,window)[0]['selection_state'],'SELECTED')
        args=['local-audit','--output',str(self.base)]
        with patch.object(a,'run_segmented_local',return_value=self.base) as collect, patch.object(a,'verify_local',return_value={'complete':True}),redirect_stdout(StringIO()),redirect_stderr(StringIO()):
            self.assertEqual(main([*args,'--backup-artifacts']),2);collect.assert_not_called()
            self.assertEqual(main([*args,'--maximum-available-preview','--report-output',str(self.base),'--backup-artifacts']),2);collect.assert_not_called()
            self.assertEqual(main([*args,'--host-domains','--backup-artifacts']),2);collect.assert_not_called()
            self.assertEqual(main([*args,'--host-domains','--include-guests','--backup-artifacts']),2);collect.assert_not_called()
            self.assertEqual(main(args),0);self.assertNotIn('host_backup_artifacts',collect.call_args.kwargs)

    def test_backup_artifact_live_entry_fenced_before_collection(self):
        with patch.object(a.os, 'geteuid', return_value=0), patch.object(a.Path, 'is_dir', return_value=True), patch.object(a, '_run', side_effect=AssertionError('no capture')), patch.object(a, '_trusted_argv', side_effect=AssertionError('no PVE call')):
            for runner in (a.run_segmented_local, a.run_local_with_guests):
                with self.assertRaisesRegex(a.LocalAuditError, 'power and backing safety unverified'):
                    runner(self.base, host_domains=True, host_backup_artifacts=True)
            with self.assertRaisesRegex(a.LocalAuditError, 'power and backing safety unverified'):
                a.run_segmented_local.__wrapped__(self.base, host_domains=True, host_backup_artifacts=True)

    def test_bound_health_payload_independent_normalization(self):
        nv = bytearray(512)
        nv[:6] = bytes([5, 0x2c, 1, 87, 10, 125])
        nv[32:48] = (2**100 + 23).to_bytes(16, 'little')
        nv[144:160] = (42).to_bytes(16, 'little')
        nv[160:176] = (7).to_bytes(16, 'little')
        n = a._normalize_bound_health_payload('NVME_HEALTH', bytes(nv))
        self.assertEqual((n['critical_warning_bits'], n['composite_temperature_kelvin'], n['available_spare_percent'], n['percentage_used']), (5, 300, 87, 125))
        self.assertEqual((n['reported_counters']['data_units_read'], n['reported_counters']['unsafe_shutdowns'], n['reported_counters']['media_errors']), (2**100+23, 42, 7))
        self.assertFalse(n['physical_identity_verified']); self.assertFalse(n['overall_health_verified'])
        for invalid in (bytes(511), bytes(512), bytes([0xff])*512, bytes([0x80])+bytes(nv[1:]), bytes(nv[:3])+bytes([101])+bytes(nv[4:])):
            self.assertIsNone(a._normalize_bound_health_payload('NVME_HEALTH', invalid))
        nv[1:3] = bytes(2)
        self.assertEqual(a._normalize_bound_health_payload('NVME_HEALTH', bytes(nv))['state'], 'PARTIAL')
        ata = bytearray(512); ata[:2] = bytes([1, 0]); ata[2:14] = bytes([5, 0x13, 0, 98, 97, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0])
        ata[-1] = (-sum(ata[:-1])) % 256
        n = a._normalize_bound_health_payload('ATA_SAT_SMART', bytes(ata))
        self.assertEqual(n['attributes'], [{'id':5,'reported_flags':19,'reported_current':98,'reported_worst':97}])
        self.assertFalse(n['threshold_status_verified']); self.assertFalse(n['vendor_raw_values_interpreted']); self.assertFalse(n['overall_health_verified'])
        self.assertNotIn('ABCDEF', json.dumps(n))
        self.assertIsNone(a._normalize_bound_health_payload('ATA_SAT_SMART', bytes(ata[:-1])+bytes([(ata[-1]+1)%256])))
        ata[14:26] = ata[2:14]; ata[-1] = (-sum(ata[:-1]))%256
        self.assertIsNone(a._normalize_bound_health_payload('ATA_SAT_SMART', bytes(ata)))
        self.assertIsNone(a._normalize_bound_health_payload('USB_BRIDGE', bytes(ata)))

    def test_personal_runtime_private_paths_and_default_entrypoint(self):
        from contextlib import redirect_stdout,redirect_stderr
        from io import StringIO
        from pve_deepaudit.cli import main
        result=a._personal_runtime_paths("1 /usr/bin/python3\n2 /usr/bin/python3\n3 /opt/app/runner\n",
            "1 2 8:1 / / rw - ext4 /dev/sda1 rw\n3 1 8:2 / /srv/data rw - ext4 /dev/sda2 rw\n")
        self.assertEqual(result["process_paths"],[{"path":"/opt/app/runner","reported_process_count":1},
                                                {"path":"/usr/bin/python3","reported_process_count":2}])
        self.assertEqual(result["data_mount_paths"][0]["mountpoint"],"/srv/data")
        self.assertFalse(result["application_ownership_verified"])
        self.assertEqual(a._personal_runtime_paths("1 /usr/bin/a\n1 /usr/bin/b\n",None)["process_paths"],[])
        with patch.object(a,"run_personal_local",return_value={"exit_code":1}) as call, \
                redirect_stdout(StringIO()),redirect_stderr(StringIO()):
            with self.assertRaises(SystemExit) as denied:
                main(["personal-audit","--output",str(self.base)])
            self.assertEqual(denied.exception.code,2)
            call.assert_not_called()
            self.assertEqual(main(["personal-audit","--output",str(self.base),"--report-output",str(self.base)]),1)
            self.assertNotIn("extended",call.call_args.kwargs)
            self.assertIs(call.call_args.kwargs["usb_smart"],False)
            self.assertIs(call.call_args.kwargs["mounted_backup_metadata"],False)

    def test_personal_cli_private_failure_boundary(self):
        from contextlib import redirect_stdout, redirect_stderr
        from io import StringIO
        from pve_deepaudit.cli import main
        args = ["personal-audit", "--output", str(self.base),
                "--report-output", str(self.base)]
        secret = "PRIVATE-PERSONAL-CLI-CANARY"
        for invalid in (args + ["--total-mib", secret],
                        args + [secret],
                        ["--" + secret] + args):
            with self.subTest(invalid=invalid), \
                    patch.object(a, "run_personal_local") as collect, \
                    redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
                with self.assertRaises(SystemExit) as denied:
                    main(invalid)
                self.assertEqual(denied.exception.code, 2)
                self.assertEqual(err.getvalue(), "ERROR: Invalid local audit arguments\n")
                self.assertNotIn(secret, out.getvalue())
                collect.assert_not_called()
        for exc, code, diagnostic in (
                (OSError(13, secret, secret), 3, "ERROR: Local audit I/O failed (EACCES)\n"),
                (ValueError(secret), 3, "ERROR: Local audit input or execution failed\n"),
                (RuntimeError(secret), 3, "ERROR: Local audit input or execution failed\n"),
                (KeyboardInterrupt(secret), 130, "ERROR: Local audit interrupted\n"),
                (a.LocalAuditError("Fixed diagnostic"), 3, "ERROR: Fixed diagnostic\n"),
                (a.PersonalAuditError("Invalid input", 2), 2, "ERROR: Invalid input\n"),
                (a.PersonalAuditError("Evidence verification failed", 4), 4, "ERROR: Evidence verification failed\n")):
            with self.subTest(error=type(exc).__name__), \
                    patch.object(a, "run_personal_local", side_effect=exc) as collect, \
                    redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
                self.assertEqual(main(args), code)
                self.assertEqual(err.getvalue(), diagnostic)
                self.assertNotIn(secret, out.getvalue())
                collect.assert_called_once()

    def test_r34_local_process_comm_count_only(self):
        from pve_deepaudit.admin_readonly_projection import project_admin_linux_metadata
        raw = "systemd\nkworker/0:1-events\n[worker/2:0]\nfixture name\n"
        self.assertEqual(project_admin_linux_metadata("linux-process-names", raw)["status"], "unknown")
        self.assertEqual(a._local_linux_metadata("linux-process-names", raw),
                         {"status": "observed", "items_observed": 4})
        for invalid in ("", "good\n\n", "a\x00b\n", "a\tb\n", "a\rb\n", "x"*129+"\n", "x\n"*1025):
            self.assertEqual(a._local_linux_metadata("linux-process-names", invalid),
                             {"status": "unknown", "items_observed": None})
        self.assertEqual(a._local_linux_metadata("linux-listeners", ""),
                         project_admin_linux_metadata("linux-listeners", ""))
        # Production-shaped synthetic counts, never private process labels.
        rows = (["systemd"]*375 + ["kworker/0:1"]*98 +
                ["fixture name"]*7 + ["fixture:1"]*2)
        self.assertEqual(a._local_linux_metadata("linux-process-names", "\n".join(rows)+"\n"),
                         {"status":"observed","items_observed":482})

    def test_r34_local_full_vlan_membership_bounded(self):
        from pve_deepaudit.bridge_vlan_runtime import project_bridge_vlans
        data = [{"ifname": "fixture"+str(i), "vlans": [{"vlan": v} for v in range(1,4095)]}
                for i in range(10)]
        text = json.dumps(data)
        self.assertGreater(len(text), 480000)
        self.assertIsNone(project_bridge_vlans(text))
        membership = a._local_bridge_membership(data)
        self.assertEqual(len(membership), 10)
        self.assertEqual(membership["fixture0"][0], (1,1))
        self.assertEqual(membership["fixture0"][-1], (4094,4094))
        coverage = {}
        detail, _ = a._host_extra_detail({"bridge-vlan-runtime":{"id":"bridge-vlan-runtime",
            "status":"ok","truncated":False,"_stdout":text}}, coverage)
        self.assertEqual(detail["bridge_vlans"]["interface_count"], 10)
        self.assertEqual(detail["bridge_vlans"]["vlan_ranges_observed"], 40940)
        self.assertEqual(coverage["bridge-vlan-runtime"], "VALIDATED_INPUT")
        self.assertFalse(detail["bridge_vlans"]["packet_reachability_verified"])
        self.assertNotIn("fixture0", json.dumps(detail))
        for bad in (True, 0, 4095, "12"):
            self.assertIsNone(a._local_bridge_membership([{"ifname":"fixture","vlans":[{"vlan":bad}]}]))
        self.assertIsNone(a._local_bridge_membership([{"ifname":"fixture","vlans":[{"vlan":2,"vlanEnd":1}]}]))
        self.assertIsNone(a._local_bridge_membership([{"ifname":"fixture","vlans":[{"vlan":1}]*4095}]))
        for malformed in ('[{"ifname":"fixture","vlans":[{"vlan":1,"vlan":2}]}]', 'not-json'):
            states = {}
            result, _ = a._host_extra_detail({"bridge-vlan-runtime":{"_stdout":malformed}}, states)
            self.assertIsNone(result["bridge_vlans"])
            self.assertEqual(states["bridge-vlan-runtime"], "PARSE_FAILED")
        # Exercise the sealed read and report path, not just the projector.
        ops = (*a.REGISTRY,*a.HOST_DOMAIN_REGISTRY,*a.HOST_EXTRA_REGISTRY,*a.PAGE_IDS)
        programs = {op:"print('[]')" for op in ops}
        programs["bridge-vlan-runtime"] = ("import json;print(json.dumps("
            "[{'ifname':'fixture'+str(i),'vlans':[{'vlan':v} for v in range(1,4095)]}"
            " for i in range(10)]))")
        raw = self.run_fixture(ops, programs, segment_bytes=4096, per_command_bytes=1048576,
                               page_window={"node":"fixture","since":1780000000-90*86400,
                                            "until":1780000000}, whole_timeout=90)
        verdict = a.verify_local(raw)
        self.assertTrue(verdict["integrity_verified"])
        self.assertGreater(verdict["sealed_evidence"]["bridge-vlan-runtime"]["stdout"]["bytes"],480000)
        host = a.analyze_local(raw)["host_domain_detail"]
        self.assertEqual(host["source_states"]["bridge-vlan-runtime"],"VALIDATED_INPUT")
        self.assertEqual(host["extended_observations"]["bridge_vlans"]["vlan_ranges_observed"],40940)
        out = self.base/"r34-vlan-report";out.mkdir(mode=0o700)
        self.assertTrue(a.verify_local_report(a.write_local_report(raw,out),raw)["projection_verified"])
        self.assertEqual(a.verify_local(raw),verdict)

    def test_r34_qga_optional_os_identity(self):
        probe = "qga-get-osinfo"
        self.assertEqual(a._qga_direct_projection(probe, '{"kernel-release":"fixture-private","name":"fixture"}'),
                         {"status":"partial","reported_os_id":None})
        self.assertEqual(a._qga_direct_projection(probe, '{}'), {"status":"unavailable","reported_os_id":None})
        for invalid in ('{"id":null}', '{"name":1}', '{"arbitrary":"x"}', '{"id":"a","id":"b"}', '[]'):
            self.assertEqual(a._qga_direct_projection(probe, invalid), {"status":"unknown","reported_os_id":None})
        self.assertEqual(a._qga_direct_projection(probe, '{"result":{"id":"debian"}}'),
                         {"status":"observed","reported_os_id":"debian"})

    def test_r34_local_systemd_preserves_valid_rows_on_projection_rejection(self):
        from pve_deepaudit.guest_readonly_collector import project_systemd_services
        from pve_deepaudit.technical_reports import _admin_linux_detail
        outputs = {
            "service": (("example.service enabled\ncredential@fixture.service enabled\n", "observed"),
                        ("example.service loaded failed failed\ncredential@fixture.service loaded failed failed\n", "observed")),
            "timer": (("example.timer enabled\n", "observed"), ("example.timer loaded active waiting\n", "observed")),
        }
        original = project_systemd_services(outputs)
        with self.assertRaises(ValueError):
            _admin_linux_detail({"systemd": original})
        qualified = a._qualify_local_systemd(project_systemd_services(outputs))
        published = _admin_linux_detail({"systemd": qualified})["systemd"]
        self.assertEqual(published["status"], "partial")
        self.assertEqual(published["malformed"], 2)
        self.assertEqual(published["unit_files_status"], "partial")
        self.assertEqual(published["runtime_status"], "partial")
        self.assertEqual(published["timer_files_status"], "observed")
        self.assertEqual(published["timer_runtime_status"], "observed")
        self.assertEqual(published["failed"], ["example.service"])
        self.assertEqual(published["installed"], [{"unit": "example.service", "state": "enabled"}])
        self.assertEqual(published["timers"], [{"unit": "example.timer", "state": "enabled"}])
        self.assertNotIn("credential", json.dumps(published))
        # Legacy validator stays strict. Duplicate identities remain ambiguous.
        duplicate = project_systemd_services(outputs)
        duplicate["installed"].append(duplicate["installed"][0].copy())
        result = _admin_linux_detail({"systemd": a._qualify_local_systemd(duplicate)})["systemd"]
        self.assertEqual(result["installed"], [])
        self.assertEqual(result["malformed"], 4)
        self.assertEqual(result["failed"], ["example.service"])

    def test_personal_standard_coverage_contract(self):
        import copy
        ops = ("kernel", "cpu", "block-devices", "interfaces", "pve-version", "pve-guests")
        host = {"integrity_verified":True, "stop_reason":a.PAGE_WINDOW_END,
                "operations":[{"operation":op,"collection_state":"SUCCESS",
                               "normalization_state":"OBSERVED"} for op in ops] + [
                    {"operation":a.PERSONAL_HEALTH_IDS[0],"collection_state":"ACCESS_UNAVAILABLE","normalization_state":"UNKNOWN"},
                    {"operation":a.ADAPTIVE_PAGE_IDS[-1],"collection_state":"NOT_ATTEMPTED","normalization_state":"UNKNOWN"}],
                "pagination":{"status":"WINDOW_END_OBSERVED_NOT_SNAPSHOT"},
                "host_domain_detail":{"source_states":{"mdstat":"VALIDATED_INPUT"}},
                "host_control_detail":{"source_states":{"pve-storage-config":"OBSERVED","host-block-transport":"OBSERVED"},
                                       "kernel_identity":{"source_states":{"device-boot-before":"OBSERVED"}},
                                       "backup_task_detail":{"selected_count":0},
                                       "observations":{"control":{"backup_task_details":[]}}},
                "host_inventory_detail":{"source_states":{"host-packages":"OBSERVED"},"personal_host":{
                    "source_states":{"pools":"OBSERVED"}, "device_inventory_qualified":True,
                    "observations":{"personal":{"device_health":[],
                                                "services":[{"state":"OBSERVED"}]}},
                    "runtime_path_summary":{"process_source_state":"OBSERVED","mount_source_state":"OBSERVED"}}}}
        guest = {"integrity_verified":True,"fresh_inventory_matched":True,"bounded_stage_complete":True,"guests":[]}
        self.assertEqual(a._personal_audit_outcome(host,guest)["exit_code"],0)
        self.assertEqual(a._personal_audit_outcome(host,None)["exit_code"],1)
        log = copy.deepcopy(host)
        log["operations"].append({"operation":"kernel-warnings","collection_state":"SUCCESS","normalization_state":"DEFERRED"})
        log["host_domain_detail"]["source_states"]["kernel-warnings"] = "TEXT_OBSERVED"
        self.assertEqual(a._personal_audit_outcome(log,guest)["exit_code"],0)
        bad = copy.deepcopy(log)
        bad["host_domain_detail"]["source_states"]["kernel-warnings"] = "UNKNOWN"
        self.assertIn("HOST_DOMAIN_PARTIAL", a._personal_audit_outcome(bad,guest)["coverage_reasons"])
        bad = copy.deepcopy(log)
        bad["operations"][-1]["collection_state"] = "ACCESS_UNAVAILABLE"
        self.assertEqual(a._personal_audit_outcome(bad,guest)["exit_code"],1)
        bad = copy.deepcopy(log)
        bad["host_domain_detail"]["source_states"]["mdstat"] = "TEXT_OBSERVED"
        self.assertIn("HOST_DOMAIN_PARTIAL", a._personal_audit_outcome(bad,guest)["coverage_reasons"])
        bad = copy.deepcopy(host);bad["integrity_verified"]=False
        self.assertEqual(a._personal_audit_outcome(bad,guest)["exit_code"],4)
        bad = copy.deepcopy(host);bad["operations"][1]["normalization_state"]="PARSE_FAILED"
        self.assertEqual(a._personal_audit_outcome(bad,guest)["exit_code"],3)
        bad = copy.deepcopy(host);bad["pagination"]["status"]="PARTIAL"
        self.assertEqual(a._personal_audit_outcome(bad,guest)["exit_code"],1)
        bad = copy.deepcopy(host);bad["host_inventory_detail"]["personal_host"]["observations"]["personal"]["device_health"]=[
            {"state":"SELECTED","observation":{"state":"STANDBY_REPORTED"}}]
        self.assertEqual(a._personal_audit_outcome(bad,guest)["exit_code"],0)
        bad["host_inventory_detail"]["personal_host"]["observations"]["personal"]["device_health"][0]["observation"]["state"]="TARGET_CHANGED"
        self.assertEqual(a._personal_audit_outcome(bad,guest)["exit_code"],1)
        self.assertEqual(a._personal_audit_outcome(host,{**guest,"integrity_verified":False})["exit_code"],4)
        self.assertEqual(a._personal_audit_outcome(host,{**guest,"fresh_inventory_matched":False})["exit_code"],1)

    def test_personal_standard_cli_status_and_preflight(self):
        from contextlib import redirect_stdout, redirect_stderr
        from io import StringIO
        from pve_deepaudit.cli import main
        args = ["personal-audit","--output",str(self.base),"--report-output",str(self.base)]
        for code in (0,1,3,4):
            with patch.object(a,"run_personal_local",return_value={"exit_code":code}) as collect, \
                    redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                self.assertEqual(main(args),code)
                self.assertEqual(collect.call_count,1)
        with patch.object(a,"run_local_with_guests",side_effect=AssertionError("no collection")) as collect, \
                redirect_stdout(StringIO()), redirect_stderr(StringIO()):
            self.assertEqual(main(args),2)
            self.assertEqual(main(args+["--total-mib","0"]),2)
            collect.assert_not_called()

    def test_personal_standard_sealed_combined_report(self):
        root = self.base
        raw, report = (root/name for name in ("raw","report"))
        raw.mkdir(mode=0o700);report.mkdir(mode=0o700)
        self.base = raw
        resources=[{"vmid":101,"type":"lxc","node":"fixture","status":"running"}]
        schedule={"profile":a.GUEST_DYNAMIC_PROFILE,"timeout":10,"whole_timeout":1800,"total_bytes":16*1024*1024}
        programs={op:"print("+repr(json.dumps(value))+")" for op,value in (
            ("cpu",{"lscpu":[]}),("block-devices",{"blockdevices":[]}),
            ("host-block-transport",{"blockdevices":[]}),("pve-storage-config",[]))}
        # Real segmented fixture evidence makes the old inline host document
        # exceed its cap deterministically, not just on slower runners.
        programs["kernel"]="print('fixture kernel ' * 4000)"
        host, guest, _ = self.guest_fixture(resources, metadata=True,partition=True,qga_metadata=True,
            schedule=schedule,maximum_host=True,guest_runtime_paths=True,personal_extended=True,host_programs=programs)
        before=a.verify_local(host),a.verify_local(guest)
        with patch.object(a,"run_local_with_guests",return_value={"host_run":str(host),"guest_run":str(guest),"state":"PARTIAL"}) as collect, \
                patch.object(a.subprocess,"Popen",side_effect=AssertionError("offline only")):
            result=a.run_personal_local(raw,report)
            self.assertEqual(collect.call_count,1)
            self.assertIs(collect.call_args.kwargs["personal_extended"],True)
            self.assertNotIn("usb_smart",collect.call_args.kwargs)
            self.assertNotIn("mounted_backup_metadata",collect.call_args.kwargs)
            self.assertEqual(result["profile"],"personal-local-v2")
            self.assertTrue(result["default_profile_promoted"])
            self.assertFalse(result["full_inventory_verified"])
            self.assertEqual(result["exit_code"],1)
            self.assertEqual(result["safe_export_state"],"NOT_REQUESTED")
            private=Path(result["private_report"])
            self.assertTrue(a.verify_local_combined_report(private,host,guest)["integrity_verified"])
            normalized=a.analyze_local(host)
            def replay_pages(directory, filename):
                doc=json.loads((directory/filename).read_text())
                self.assertNotIn("operations",doc)
                self.assertNotIn("allocations",doc)
                self.assertEqual(set(doc["coverage_indexes"]),{"operations","allocations"})
                recovered={}
                for key,ref in doc["coverage_indexes"].items():
                    index=json.loads((directory/ref["file"]).read_text())
                    rows=[]
                    for page in index["pages"]:
                        self.assertEqual(page["offset"],len(rows))
                        raw_page=(directory/page["file"]).read_bytes()
                        self.assertEqual(len(raw_page),page["bytes"])
                        self.assertEqual(a.hashlib.sha256(raw_page).hexdigest(),page["sha256"])
                        rows.extend(json.loads(raw_page)["rows"])
                    self.assertEqual(len(rows),ref["count"])
                    recovered[key]=rows
                self.assertEqual(recovered["operations"],normalized["operations"])
                self.assertEqual(recovered["allocations"],[
                    {"operation":op,**v} for op,v in sorted(normalized["allocations"].items())])
                self.assertTrue(all(p.stat().st_size<=a.META_CAP for p in directory.iterdir()))
            replay_pages(private,"host-report.json")
            standalone=a.write_local_report(host,report)
            replay_pages(standalone,"report.json")
            self.assertTrue(a.verify_local_report(standalone,host)["projection_verified"])
            page=private/"host-operations-0000.json"
            original=page.read_bytes()
            try:
                doc=json.loads(original)
                doc["rows"][0]["collection_state"]="NOT_ATTEMPTED"
                page.write_bytes(a._metadata_bytes(doc))
                with self.assertRaises(a.LocalAuditError):
                    a.verify_local_combined_report(private,host,guest)
            finally:
                page.write_bytes(original)
            self.assertTrue(a.verify_local_combined_report(private,host,guest)["integrity_verified"])
            with patch.object(a,"verify_local_combined_report",side_effect=a.LocalAuditError("tamper")):
                with self.assertRaises(a.PersonalAuditError) as denied:
                    a.run_personal_local(raw,report)
                self.assertEqual(denied.exception.exit_code,4)
        self.assertEqual((a.verify_local(host),a.verify_local(guest)),before)

    def test_personal_v2_pbs_guest_package_gate_and_replay(self):
        resources=[{"vmid":101,"type":"lxc","node":"fixture","status":"running"},
                   {"vmid":102,"type":"lxc","node":"fixture","status":"stopped"}]
        def alter(op,payload):
            if op.endswith("-packages-read"):
                return "proxmox-backup-server\t4.1.0-1\tamd64\tii \t\nprocps\t1\tamd64\tii \t\n"
            if op.endswith("-pbs-datastores-read"):
                return json.dumps([{"name":"teststore","path":"/srv/PRIVATE-DATA","comment":"PRIVATE-COMMENT"}])
            if op.endswith("-pbs-tasks-read"):
                return json.dumps([{"status":"OK"},{"status":"ERROR: failed"}])
            return payload
        host,guest,calls=self.guest_fixture(resources,alter,metadata=True,qga_metadata=True,guest_runtime_paths=True,
                                            maximum_host=True,personal_extended=True)
        self.assertEqual(calls["g000-pbs-datastores-read"],("/usr/sbin/pct","exec","101","--",*a.GUEST_APPLIANCE_REGISTRY["pbs-datastores"]))
        self.assertNotIn("g000-app-docker-unit-read",calls)
        self.assertNotIn("g001-pbs-datastores-read",calls)
        self.assertTrue(a.verify_guest_origin(guest,host))
        report=a.analyze_guest_local(guest)
        detail=report["guests"][0]["personal_appliance"]["pbs"]
        self.assertEqual(detail["datastores"]["visible_count"],1)
        self.assertEqual(detail["history"]["failure"],1)
        self.assertEqual(detail["datastore_paths"][0]["configured_path"],"/srv/PRIVATE-DATA")
        self.assertNotIn("PRIVATE-COMMENT",json.dumps(detail))
        out=self.base/"out";out.mkdir(mode=0o700)
        with patch.object(a.subprocess,"Popen",side_effect=AssertionError("offline only")):
            private=a.write_local_report(guest,out)
            self.assertTrue(a.verify_local_guest_report(private,guest)["integrity_verified"])
            safe=a.write_local_safe_bundle(guest,out)
            self.assertTrue(a.verify_local_safe_bundle(safe))
        doc=json.loads((safe/"safe-coverage.json").read_text())
        self.assertEqual(doc["schema"],a.GUEST_SAFE_SCHEMA_V5)
        self.assertNotIn("PRIVATE-DATA",json.dumps(doc))
        self.assertNotIn("personal_runtime_paths",json.dumps(doc))

    def test_personal_v2_kernel_backend_and_usb_admission(self):
        ops = (*a.REGISTRY,*a.HOST_DOMAIN_REGISTRY,*a.HOST_EXTRA_REGISTRY,*a.HOST_INVENTORY_REGISTRY,
               *a.HOST_CONTROL_REGISTRY,*a.HOST_IDENTITY_REGISTRY,*a.HOST_RUNTIME_REGISTRY,
               *a.HOST_PERSONAL_REGISTRY,*a.PERSONAL_HEALTH_IDS,*a.HOST_PERSONAL_EXTENDED_REGISTRY,*a.PERSONAL_USB_IDS,*a.PAGE_IDS)
        self.assertEqual(a._validate_plan(ops,v2=True),ops)
        self.assertNotEqual(a._registry_digest(True,host_personal=True),a._registry_digest(True,host_personal=True,personal_extended=True))
        compile(a.PERSONAL_USB_PROGRAM,"<fixed-usb>","exec")
        block={"blockdevices":[{"name":"sdb","type":"disk","tran":"usb","serial":"serial"}]}
        snap={"blockdevices":[{"name":"sdb","kname":"sdb","type":"disk","tran":"usb","maj:min":"8:16","disk-seq":3}]}
        boot="12345678-1234-1234-1234-123456789abc"
        self.assertNotIn("operation",a._personal_health_targets(block,snap,snap,boot,boot)[0])
        selected=a._personal_health_targets(block,snap,snap,boot,boot,usb=True)
        self.assertEqual(selected[0]["operation"],a.PERSONAL_USB_IDS[0])
        self.assertEqual(a._personal_health_targets(block,snap,None,boot,boot,usb=True)[0]["state"],"TARGET_UNQUALIFIED")
        data={"personal-zpool-status":"  pool: tank\n  tank ONLINE 0 0 0\n    /dev/sda ONLINE 0 0 2\n",
              "personal-zfs-list":"tank/data\t1G\t2G\t/tank/data\n",
              "personal-dm-info":"vg-thin|253|0|LVM-abc|L--w\n",
              "personal-dm-status":"vg-thin: 0 1024 thin-pool 1 9/10 20/100 - rw discard_passdown queue_if_no_space\n",
              "personal-dm-deps":"vg-thin: 1 dependencies : (8, 1)\n",
              "personal-nft-ruleset":json.dumps({"nftables":[{"table":{"family":"inet","name":"proxmox-firewall"}}]})}
        result=a._personal_extended_host_detail(data.get,{k:"SUCCESS" for k in data})
        self.assertEqual(result["rows"]["zfs_vdevs"][1]["checksum_errors"],2)
        self.assertEqual(result["rows"]["device_mapper_targets"][0]["metadata_blocks"],[9,10])
        self.assertEqual(result["rows"]["device_mapper_dependencies"][0]["reported_dependencies"],[[8,1]])
        self.assertEqual(result["rows"]["nft_ruleset_summary"][0]["proxmox_tables"],1)
        data["personal-dm-deps"]="vg-thin: 2 dependencies : (8, 1)\n"
        self.assertEqual(a._personal_extended_host_detail(data.get,{k:"SUCCESS" for k in data})["source_states"]["personal-dm-deps"],"PARSE_FAILED")

    def test_personal_sealed_host_routes_replay_private_and_safe(self):
        import base64
        ops = (*a.REGISTRY, *a.HOST_DOMAIN_REGISTRY, *a.HOST_EXTRA_REGISTRY,
               *a.HOST_INVENTORY_REGISTRY, *a.HOST_CONTROL_REGISTRY, *a.HOST_IDENTITY_REGISTRY,
               *a.HOST_RUNTIME_REGISTRY, *a.HOST_PERSONAL_REGISTRY, *a.PERSONAL_HEALTH_IDS,
               *a.PERSONAL_BACKUP_IDS, *a.PAGE_IDS)
        window = {"node":"fixture","since":1780000000-90*86400,"until":1780000000}
        disk = {"name":"sda","type":"disk","tran":"sata","serial":"PRIVATE-SERIAL","size":1000}
        snapshot = {"blockdevices":[{"name":"sda","kname":"sda","type":"disk","tran":"sata","maj:min":"8:0","disk-seq":1}]}
        boot = "12345678-1234-1234-1234-123456789abc"
        raw_smart = {"smartctl":{"exit_status":8},"device":{"protocol":"ATA"},"serial_number":"PRIVATE-SERIAL",
                     "smart_status":{"passed":False},"temperature":{"current":35}}
        payload = {"host-block-transport":json.dumps({"blockdevices":[disk]}),
                   "block-devices":json.dumps({"blockdevices":[disk]}),
                   "device-instance-before":json.dumps(snapshot),"device-instance-after":json.dumps(snapshot),
                   "device-boot-before":boot+"\n","device-boot-after":boot+"\n",
                   "pve-storage-config":json.dumps([{"storage":"local","type":"dir","path":"/var/lib/vz","content":"backup"}]),
                   "host-mountinfo":"1 2 8:1 / / rw - ext4 /dev/sda1 rw\n",
                   "personal-health-0":json.dumps({"state":"CAPTURED","returncode":8,
                       "raw_b64":base64.b64encode(json.dumps(raw_smart).encode()).decode()}),
                   "personal-backup-0":json.dumps({"state":"OBSERVED","examined":1,"unqualified":0,
                       "artifacts":[["vzdump-qemu-101-2026_12_11-01_00_00.vma.zst",2048,1]]}),
                   "personal-zpool-list":"tank\t1G\t512M\t512M\tDEGRADED\n",
                   "personal-nft-tables":json.dumps({"nftables":[{"table":{"family":"inet","name":"proxmox-firewall"}}]}),
                   "personal-unit-0":"Id=pveproxy.service\nLoadState=loaded\nActiveState=active\nMainPID=42\nControlGroup=/system.slice/pveproxy.service\nFragmentPath=/usr/lib/systemd/system/pveproxy.service\n",
                   "host-process-executables":"42 /usr/bin/perl\n","pve-guests":"[]","interfaces":"[]","cpu":"{\"lscpu\":[]}"}
        called = {}
        def resolve(op,fd=None):
            if op in a.PERSONAL_HEALTH_IDS:
                return a._personal_health_vectors(fd,op,4096)[0]
            if op in a.PERSONAL_BACKUP_IDS:
                return a._storage_artifact_vectors(fd,op,window,4096)[0]
            return a._fixed_host_vectors(op,v2=True,window=window)[0]
        capture = a._capture
        def fixture_capture(fd,op,argv,**kwargs):
            called[op] = argv
            return capture(fd,op,(sys.executable,"-I","-B","-c",
                          "import sys;sys.stdout.write("+repr(payload.get(op,"[]"))+")"),**kwargs)
        with patch.object(a,"_capture",side_effect=fixture_capture):
            raw = a._run(self.base,ops,resolve,timeout=4,whole_timeout=180,
                         per_command_bytes=65536,total_bytes=16*1024*1024,reserve=0,
                         segment_bytes=4096,page_window=window,execution_mode="LOCAL_HOST",host_argv_contract=True)
        self.assertEqual(set(called)&set(a.PERSONAL_HEALTH_IDS),{"personal-health-0"})
        self.assertEqual(set(called)&set(a.PERSONAL_BACKUP_IDS),{"personal-backup-0"})
        self.assertEqual(json.loads(called["personal-health-0"][-1]),["sda","8:0",1,boot,"sata"])
        before = a.verify_local(raw)
        self.assertTrue(before["integrity_verified"])
        out = self.base/"out"
        out.mkdir(mode=0o700)
        with patch.object(a.subprocess,"Popen",side_effect=AssertionError("offline only")):
            detail = a.analyze_local(raw)
            personal = detail["host_inventory_detail"]["personal_host"]
            rows = personal["observations"]["personal"]
            self.assertEqual(rows["device_health"][0]["metrics"]["smart_status"],"failed")
            self.assertEqual(rows["zfs_pools"][0]["health"],"DEGRADED")
            self.assertEqual(rows["services"][0]["reported_executable_path"],"/usr/bin/perl")
            self.assertEqual(personal["nft_table_summary"]["proxmox_tables"],1)
            self.assertEqual(detail["host_control_detail"]["observations"]["control"]["backup_artifact_stores"][0]["observation"]["regular_archive_files_observed"],1)
            private = a.write_local_report(raw,out)
            self.assertTrue(a.verify_local_report(private,raw)["projection_verified"])
            safe = a.write_local_safe_bundle(raw,out)
            self.assertTrue(a.verify_local_safe_bundle(safe))
        self.assertEqual(a.verify_local(raw),before)
        self.assertNotIn("PRIVATE-SERIAL",(safe/"safe-coverage.json").read_text())
        self.assertNotIn("reported_executable_path",(safe/"safe-coverage.json").read_text())
        self.assertTrue((private/"host-personal-device_health-index.json").is_file())
        metadata = raw/"personal-health-0.result.json"
        doc = json.loads(metadata.read_text())
        doc["argv_sha256"] = a._argv_digest(("wrong",))
        metadata.write_text(json.dumps(doc))
        with self.assertRaisesRegex(a.LocalAuditError,"Health argv contradicts"):
            a.verify_local(raw)

    def test_personal_candidate_cli_explicit_and_old_profile_unchanged(self):
        from contextlib import redirect_stdout,redirect_stderr
        from io import StringIO
        from pve_deepaudit.cli import main
        args = ["local-audit","--output",str(self.base)]
        with patch.object(a,"run_personal_local_candidate",return_value={"step10_complete":False}) as call, \
                redirect_stdout(StringIO()),redirect_stderr(StringIO()):
            self.assertEqual(main([*args,"--mounted-backup-metadata"]),2)
            self.assertEqual(main([*args,"--personal-local-candidate"]),2)
            self.assertEqual(main([*args,"--personal-local-candidate","--maximum-available-preview","--report-output",str(self.base)]),2)
            call.assert_not_called()
            self.assertEqual(main([*args,"--personal-local-candidate","--report-output",str(self.base)]),1)
            self.assertIs(call.call_args.kwargs["mounted_backup_metadata"],False)
            self.assertEqual(main([*args,"--personal-local-candidate","--report-output",str(self.base),"--mounted-backup-metadata"]),1)
            self.assertIs(call.call_args.kwargs["mounted_backup_metadata"],True)

    def test_personal_profile_plan_health_and_mount_policy(self):
        ops = (*a.REGISTRY, *a.HOST_DOMAIN_REGISTRY, *a.HOST_EXTRA_REGISTRY,
               *a.HOST_INVENTORY_REGISTRY, *a.HOST_CONTROL_REGISTRY, *a.HOST_IDENTITY_REGISTRY,
               *a.HOST_RUNTIME_REGISTRY, *a.HOST_PERSONAL_REGISTRY, *a.PERSONAL_HEALTH_IDS, *a.PAGE_IDS)
        self.assertEqual(a._validate_plan(ops, v2=True), ops)
        with self.assertRaises(a.LocalAuditError):
            a._validate_plan((*ops[:-5], *a.BACKUP_ARTIFACT_IDS, *a.PAGE_IDS), v2=True)
        with self.assertRaises(a.LocalAuditError):
            a._validate_plan(tuple(op for op in ops if op != a.PERSONAL_HEALTH_IDS[0]), v2=True)
        self.assertNotEqual(a._registry_digest(True,host_domains=True),
                            a._registry_digest(True,host_domains=True,host_personal=True))
        block = {"blockdevices":[{"name":"sda","type":"disk","tran":"sata","serial":"abc"},
                                {"name":"sdb","type":"disk","tran":"usb","serial":"def"},
                                {"name":"nvme0n1","type":"disk","tran":"nvme","serial":"ghi"}]}
        snapshot = {"blockdevices":[{"name":name,"kname":name,"type":"disk","tran":tran,"maj:min":dev,"disk-seq":seq}
                    for name,tran,dev,seq in (("sda","sata","8:0",1),("sdb","usb","8:16",2),("nvme0n1","nvme","259:0",3))]}
        boot = "12345678-1234-1234-1234-123456789abc"
        targets = a._personal_health_targets(block,snapshot,snapshot,boot,boot)
        self.assertEqual([row["state"] for row in targets],["SELECTED","TRANSPORT_NOT_REVIEWED","SELECTED"])
        self.assertEqual(targets[0]["selector"],["sda","8:0",1,boot,"sata"])
        self.assertNotIn("operation",a._personal_health_targets(block,snapshot,snapshot,boot,None)[0])
        changed = json.loads(json.dumps(snapshot))
        changed["blockdevices"][0]["disk-seq"] = 99
        self.assertEqual(a._personal_health_targets(block,snapshot,changed,boot,boot)[0]["state"],"TARGET_UNQUALIFIED")
        stores = [{"storage":"local","type":"dir","path":"/var/lib/vz","content":"backup"}]
        mount = "1 2 8:1 / / rw - ext4 /dev/sda1 rw\n"
        window = {"node":"fixture"}
        self.assertEqual(a._storage_artifact_targets(stores,mount,window)[0]["selection_state"],
                         "BACKING_OR_POWER_POLICY_UNVERIFIED")
        self.assertEqual(a._storage_artifact_targets(stores,mount,window,mounted_local=True)[0]["operation"],
                         a.PERSONAL_BACKUP_IDS[0])
        remote = "1 2 0:1 / / rw - nfs remote rw\n"
        self.assertNotIn("operation",a._storage_artifact_targets(stores,remote,window,mounted_local=True)[0])
        stale = [{**stores[0],"path":"/mnt/missing"}]
        self.assertEqual(a._storage_artifact_targets(stale,mount,window,mounted_local=True)[0]["selection_state"],
                         "REQUIRED_MOUNT_NOT_QUALIFIED")
        compile(a.PERSONAL_HEALTH_PROGRAM,"<fixed-health>","exec")

    def test_personal_health_legacy_metrics_and_service_observations(self):
        import base64
        disk = {"name":"sda","type":"disk","tran":"sata","serial":"abc","size":1000}
        raw = {"smartctl":{"exit_status":8},"device":{"protocol":"ATA"},"serial_number":"abc",
               "smart_status":{"passed":False},"temperature":{"current":30}}
        def envelope(obj,rc=8,state="CAPTURED"):
            return {"state":state,"returncode":rc,"raw_b64":base64.b64encode(json.dumps(obj).encode()).decode()}
        out = a._personal_health_result(envelope(raw),disk)
        self.assertEqual(out["state"],"OBSERVED")
        self.assertEqual(out["metrics"]["smart_status"],"failed")
        self.assertTrue(any(f["rule_id"] == "SMART_FAILED" for f in out["findings"]))
        self.assertFalse(out["no_wake_verified"])
        self.assertEqual(a._personal_health_result(envelope({**raw,"serial_number":"other"}),disk)["state"],"REPORTED_IDENTITY_DIFFERS")
        self.assertEqual(a._personal_health_result(envelope(raw,state="TARGET_CHANGED"),disk)["state"],"TARGET_CHANGED")
        standby = {"smartctl":{"exit_status":3,"messages":[{"string":"Device is in STANDBY mode"}]}}
        self.assertEqual(a._personal_health_result(envelope(standby,3),disk)["state"],"STANDBY_REPORTED")
        nvme = {**disk,"name":"nvme0n1","tran":"nvme"}
        obj = {**raw,"device":{"protocol":"NVMe"},"nvme_smart_health_information_log":{"media_errors":4,"percentage_used":5}}
        self.assertEqual(a._personal_health_result(envelope(obj),nvme)["metrics"]["nvme"]["media_errors"],4)
        show = "Id=pveproxy.service\nLoadState=loaded\nActiveState=active\nMainPID=42\nControlGroup=/system.slice/pveproxy.service\nFragmentPath=/usr/lib/systemd/system/pveproxy.service\n"
        row = a._personal_unit_observation(show,"pveproxy.service","42 /usr/bin/perl\n")
        self.assertEqual(row["reported_executable_path"],"/usr/bin/perl")
        self.assertFalse(row["process_binding_verified"])
        self.assertEqual(a._personal_unit_observation(show+"MainPID=43\n","pveproxy.service",None)["state"],"PARSE_FAILED")

    def test_uc_r2_passive_storage_backing_labels(self):
        stores = [
            {"storage": "z", "type": "zfspool", "pool": "tank/data"},
            {"storage": "l", "type": "lvmthin", "vgname": "vg-a", "thinpool": "thin"},
            {"storage": "other", "type": "lvm", "vgname": "missing"}]
        block = {"blockdevices": [{"name": "sda", "type": "disk", "children": [
            {"name": "vg--a-thin", "type": "lvm"}, {"name": "vg--a-vm--101--disk--0", "type": "lvm"},
            {"name": "vg--a--other-lv", "type": "lvm"}]}]}
        mounts = ("1 2 8:1 / / rw - ext4 /dev/sda1 rw\n"
                  "3 1 0:5 / /data rw - zfs tank/data/PRIVATE-DATASET rw\n"
                  "4 1 0:6 / /other rw - zfs tank/data2/test rw\n")
        rows = a._storage_backing_label_observation(stores, block, mounts)
        self.assertEqual([row["observed_label_count"] for row in rows], [1, 2, 0])
        self.assertTrue(rows[1]["thinpool_label_observed"])
        self.assertEqual(rows[2]["state"], "NO_MATCHING_LABEL_OBSERVED")
        self.assertFalse(any(row["backend_membership_verified"] for row in rows))
        self.assertNotIn("PRIVATE-DATASET", json.dumps(rows))
        missing = a._storage_backing_label_observation(stores, None, None)
        self.assertTrue(all(row["state"] == "PASSIVE_SOURCE_UNAVAILABLE" for row in missing))
        malformed = a._storage_backing_label_observation(
            [{"storage":"bad","type":"lvm","vgname":"../bad"}], block, mounts)
        self.assertEqual(malformed[0]["state"], "DECLARATION_UNQUALIFIED")

    def test_uc_r2_declared_vlan_prior_membership(self):
        links = [{"ifname":"vmbr0","ifindex":2,"linkinfo":{"info_kind":"bridge"}},
                 {"ifname":"tap101i0","ifindex":3,"master":"vmbr0",
                  "linkinfo":{"info_kind":"tun","info_data":{"type":"tap"}}},
                 {"ifname":"veth101i0","ifindex":4,"master":"vmbr0","linkinfo":{"info_kind":"veth"}}]
        vlans = [{"ifname":"tap101i0","vlans":[{"vlan":20,"vlanEnd":22}]},
                 {"ifname":"veth101i0","vlans":[{"vlan":21}]}]
        q = {"net0":"virtio=02:00:00:00:00:01,bridge=vmbr0,tag=21"}
        lxc = {"net0":"name=eth0,bridge=vmbr0,tag=21,type=veth"}
        for config, kind in ((q,"qemu"),(lxc,"lxc")):
            result = a._declared_vlan_observation(config, links, vlans, "101", kind)
            self.assertEqual(result["rows"][0]["state"], "DECLARED_TAG_MEMBERSHIP_OBSERVED")
            self.assertFalse(result["effective_attachment_verified"])
            self.assertFalse(result["reachability_verified"])
            bad = {"net0":config["net0"].replace("tag=21","tag=23")}
            self.assertEqual(a._declared_vlan_observation(bad,links,vlans,"101",kind)["rows"][0]["state"],
                             "DECLARED_TAG_NOT_IN_OBSERVED_RANGES")
        self.assertEqual(a._declared_vlan_observation(q,links,None,"101","qemu")["rows"][0]["state"],
                         "PASSIVE_SOURCE_UNAVAILABLE")
        self.assertEqual(a._declared_vlan_observation(q,links,[{"ifname":"tap101i0","vlans":[{"vlan":0}]}],
                         "101","qemu")["rows"][0]["state"], "PASSIVE_SOURCE_UNAVAILABLE")
        self.assertEqual(a._declared_vlan_observation(q,links,[],"101","qemu")["rows"][0]["state"],
                         "PORT_VLAN_NOT_OBSERVED")
        self.assertEqual(a._declared_vlan_observation(
            {"net0":q["net0"]+",trunks=30"},links,vlans,"101","qemu")["rows"][0]["state"],
            "TRUNK_RELATION_NOT_REVIEWED")
        self.assertEqual(a._declared_vlan_observation(q,[links[0],{**links[1],"master":"other"}],
                         vlans,"101","qemu")["rows"][0]["state"],"PORT_RELATION_UNQUALIFIED")

    def test_storage_mount_observation_independent_oracle(self):
        stores = [{'storage': 'local', 'type': 'dir', 'path': '/PRIVATE-DIR/sub'},
                  {'storage': 'exact', 'type': 'dir', 'path': '/PRIVATE-DIR'},
                  {'storage': 'nfs', 'type': 'nfs', 'path': '/PRIVATE-NFS'},
                  {'storage': 'cifs', 'type': 'cifs', 'path': '/PRIVATE-NFS'},
                  {'storage': 'missing', 'type': 'nfs', 'path': '/PRIVATE-NFS-other'},
                  {'storage': 'unsafe', 'type': 'dir', 'path': '/PRIVATE-DIR/../bad'},
                  {'storage': 'pbs', 'type': 'pbs', 'path': '/PRIVATE-NFS'}]
        text = ('1 2 0:1 / / rw - ext4 PRIVATE-ROOT rw\n'
                '3 1 8:1 / /PRIVATE-DIR rw - ext4 PRIVATE-DEVICE rw\n'
                '4 1 0:2 / /PRIVATE-NFS rw - nfs4 PRIVATE-REMOTE rw\n')
        detail = a._storage_mount_observations(stores, text)
        self.assertTrue(detail['mount_inventory_qualified'])
        self.assertEqual([r['state'] for r in detail['rows']], [
            'COVERING_MOUNT_OBSERVED', 'EXACT_MOUNT_OBSERVED', 'EXPECTED_FILESYSTEM_MOUNT_OBSERVED',
            'FILESYSTEM_FAMILY_MISMATCH', 'EXACT_MOUNT_NOT_OBSERVED', 'UNQUALIFIED_CONFIGURED_PATH',
            'UNSUPPORTED_BACKEND_ROUTE'])
        self.assertEqual([r['exact_mountpoint_observed'] for r in detail['rows']],
                         [False, True, True, True, False, None, None])
        self.assertTrue(all(not r['backend_access_verified'] and not r['artifact_verified'] and
                            not r['configured_path_exists_verified'] for r in detail['rows']))
        self.assertNotIn('PRIVATE-', json.dumps(detail))
        stacked = a._storage_mount_observations(stores, text + '5 1 0:3 / /PRIVATE-NFS rw - tmpfs hidden rw\n')
        self.assertEqual(stacked['rows'][2]['state'], 'AMBIGUOUS_MOUNT_HIERARCHY')
        self.assertEqual(stacked['rows'][0]['state'], 'COVERING_MOUNT_OBSERVED')
        for malformed in (None, '', 'bad', text + text, text.replace('/PRIVATE-DIR', r'/PRIVATE\040DIR'),
                          text.replace(' / / rw', ' / /other rw')):
            result = a._storage_mount_observations(stores, malformed)
            self.assertFalse(result['mount_inventory_qualified'])
            self.assertEqual(result['rows'][0]['state'], 'MOUNT_SOURCE_UNAVAILABLE')
        self.assertFalse(a._storage_mount_observations(None, text)['storage_inventory_qualified'])

    def test_host_control_profile_declared_storage_backup_and_transport(self):
        old = (*a.REGISTRY, *a.HOST_DOMAIN_REGISTRY, *a.HOST_EXTRA_REGISTRY, *a.HOST_INVENTORY_REGISTRY, *a.PAGE_IDS)
        ops = (*old[:-5], *a.HOST_CONTROL_REGISTRY, *a.PAGE_IDS)
        self.assertEqual(a._validate_plan(old,v2=True),old)
        self.assertEqual(a._validate_plan(ops,v2=True),ops)
        with self.assertRaises(a.LocalAuditError): a._validate_plan((*old,*a.HOST_CONTROL_REGISTRY),v2=True)
        prev = a._registry_digest(True,host_domains=True,host_extra=True,host_inventory=True)
        self.assertNotEqual(prev,a._registry_digest(True,host_domains=True,host_extra=True,host_inventory=True,host_control=True))
        window = {'node':'fixture','since':1780000000-90*86400,'until':1780000000}
        with self.assertRaises(PermissionError): a._control_argv('pve-node-status',{**window,'node':None})
        with self.assertRaises(a.LocalAuditError): a._control_argv('pve-node-status',{**window,'node':'../other'})
        node = {'cpuinfo':{'cpus':8},'uptime':200,'memory':{'total':100,'used':30},'swap':{'total':0,'used':0},'rootfs':{'total':1000,'used':500}}
        payload = {'host-platform':'Linux 6.8.0 x86_64','host-os-release':'ID=debian\nVERSION_ID="12"',
                   'host-block-transport':json.dumps({'blockdevices':[{'name':'sda','type':'disk','size':1000,'model':'fixture','serial':'PRIVATE-SERIAL','tran':'usb'}, {'name':'mmcblk0','type':'disk','size':1000}]}),
                   'pve-nodes':json.dumps([{'node':'fixture','status':'online','ip':'192.0.2.1'}]),
                   'pve-node-status':json.dumps(node), 'pve-storage-config':json.dumps([{'storage':'private-store','type':'pbs','content':'backup','disable':0,'password':'PRIVATE-SECRET'}, {'storage':'local-mount','type':'nfs','path':'/PRIVATE-MOUNT','content':'backup'}]),
                   'host-mountinfo':'1 2 0:1 / / rw - ext4 PRIVATE-ROOT rw\n3 1 0:2 / /PRIVATE-MOUNT rw - nfs4 PRIVATE-SOURCE rw\n',
                   'pve-backup-jobs':json.dumps([{'id':'backup-one','storage':'private-store','enabled':1,'all':1,'schedule':'daily'},{'id':'backup-two','storage':'absent'}]),
                   'pve-guests':'[]','cpu':'{"lscpu":[]}','block-devices':'{"blockdevices":[]}','interfaces':'[]'}
        programs = {op:'import sys; sys.stdout.write('+repr(payload.get(op,'[]'))+')' for op in ops}
        raw = self.run_fixture(ops,programs,segment_bytes=4096,per_command_bytes=65536,page_window=window,whole_timeout=120)
        verdict = a.verify_local(raw); detail = a.analyze_local(raw)['host_control_detail']
        self.assertEqual(detail['platform']['distribution_id'],'debian')
        self.assertEqual(detail['node_status']['logical_cpus'],8)
        control = detail['observations']['control']
        self.assertEqual(control['storage'][0]['plugin'],'pbs')
        self.assertEqual(control['storage_backing_labels'], [])
        self.assertEqual(detail['live_route_limits']['device_health'], 'NO_REVIEWED_POWER_SAFE_LIVE_ROUTE')
        self.assertEqual(detail['live_route_limits']['backup_artifacts'], 'NO_REVIEWED_LIVE_BACKING_OR_POWER_ROUTE')
        self.assertTrue(detail['storage_mount_observation']['mount_inventory_qualified'])
        self.assertEqual([r['state'] for r in control['storage_mount_rows']], ['UNSUPPORTED_BACKEND_ROUTE','EXPECTED_FILESYSTEM_MOUNT_OBSERVED'])
        self.assertNotIn('PRIVATE-MOUNT',json.dumps(detail)); self.assertNotIn('PRIVATE-SOURCE',json.dumps(detail))
        self.assertEqual([row['storage_config_reference_observed'] for row in control['backup_jobs']],[True,False])
        self.assertEqual(control['reported_disks'][0]['transport'],'usb')
        self.assertEqual([r['state'] for r in control['device_probe_candidates']], ['IDENTITY_GUARD_REQUIRED','UNSUPPORTED_DEVICE_ROUTE'])
        self.assertFalse(any(r['execution_authorized'] for r in control['device_probe_candidates']))
        self.assertEqual(control['reported_disks'][0]['smart_status'],'unknown')
        self.assertEqual(detail['unsupported_top_level_disk_rows'],1)
        self.assertEqual(detail['source_states']['host-block-transport'],'PARTIAL')
        self.assertFalse(detail['backup_restore_verified']); self.assertFalse(detail['storage_activation_verified'])
        self.assertFalse(detail['physical_identity_verified']); self.assertNotIn('PRIVATE-SECRET',json.dumps(detail))
        out = self.base/'out'; out.mkdir(mode=0o700)
        with patch.object(a.subprocess,'Popen',side_effect=AssertionError('offline only')):
            report = a.write_local_report(raw,out)
            self.assertTrue(a.verify_local_report(report,raw)['projection_verified'])
            safe = a.write_local_safe_bundle(raw,out)
            self.assertTrue(a.verify_local_safe_bundle(safe))
        text = (safe/'safe-coverage.json').read_text()
        for marker in ('private-store','backup-one','PRIVATE-SERIAL','192.0.2.1','host_control_detail','local-mount','storage_mount_rows','PRIVATE-MOUNT','PRIVATE-SOURCE'):
            self.assertNotIn(marker,text)
        self.assertEqual(a.verify_local(raw),verdict)
        manifest=raw/'manifest.json'; doc=json.loads(manifest.read_text()); doc['registry_sha256']=prev; manifest.write_text(json.dumps(doc))
        with self.assertRaises(a.LocalAuditError): a.verify_local(raw)

    def test_control_backup_outcomes_qualified_and_no_restore_claim(self):
        until = 1796688000
        window = {"node": "fixture", "since": until-90*86400, "until": until}
        def row(i, stamp, **status):
            return {"upid": f"UPID:fixture:{i:08X}:00000002:{stamp:08X}:vzdump:101:PRIVATE-USER@pam:",
                    "node": "fixture", "type": "vzdump", "starttime": stamp, **status}
        records = [row(1, until-1, status="OK", endtime=until),
                   row(2, until-2, status="WARNINGS: 2", endtime=until),
                   row(3, until-3, status="ERROR: PRIVATE-ERROR", endtime=until),
                   row(4, until-4, status="RUNNING"),
                   row(5, until-5, status="OK"),
                   row(6, until-6, status="OK", exitstatus="ERROR", endtime=until)]
        pages = {op: json.dumps(records if i == 0 else []).encode() for i, op in enumerate(a.PAGE_IDS)}
        summary, rows = a._local_backup_observations(pages, window)
        self.assertEqual(summary["outcomes"], {"OK": 1, "WARNINGS": 1, "FAILED": 1, "RUNNING": 1, "UNKNOWN": 2})
        self.assertEqual(summary["coverage"], "WINDOW_END_OBSERVED_NOT_SNAPSHOT")
        self.assertFalse(summary["restore_verified"])
        self.assertFalse(summary["guest_backup_verified"])
        self.assertEqual([r["row_index"] for r in rows], list(range(6)))
        self.assertNotIn("PRIVATE-", json.dumps([summary, rows]))
        mixed = {**pages, a.PAGE_IDS[1]: json.dumps([records[0]]).encode()}
        summary, rows = a._local_backup_observations(mixed, window)
        self.assertEqual(summary["coverage"], "PARTIAL")
        self.assertEqual(summary["duplicate_keys"], 1)
        self.assertEqual(summary["order_inversions_observed"], 1)
        self.assertEqual(summary["outcomes"]["OK"], 0)
        self.assertEqual(rows[0]["state"], "UNKNOWN")
        summary, rows = a._local_backup_observations({}, window)
        self.assertIsNone(summary["observed_distinct_task_keys"])
        self.assertIsNone(summary["outcomes"])
        self.assertEqual(rows, [])
        ops = (*a.REGISTRY, *a.HOST_DOMAIN_REGISTRY, *a.HOST_EXTRA_REGISTRY, *a.HOST_INVENTORY_REGISTRY, *a.HOST_CONTROL_REGISTRY, *a.PAGE_IDS)
        programs = {op: 'print("[]")' for op in ops}
        programs[a.PAGE_IDS[0]] = 'print(' + repr(json.dumps(records)) + ')'
        raw = self.run_fixture(ops, programs, segment_bytes=4096, per_command_bytes=65536, page_window=window, whole_timeout=120)
        before = a.verify_local(raw)
        detail = a.analyze_local(raw)["host_control_detail"]
        self.assertEqual(detail["backup_task_index"]["outcomes"], {"OK": 1, "WARNINGS": 1, "FAILED": 1, "RUNNING": 1, "UNKNOWN": 2})
        self.assertEqual(detail["backup_task_index"]["page_coverage"]["qualified_pages"], 5)
        out = self.base / 'reports'; out.mkdir(mode=0o700)
        with patch.object(a.subprocess, 'Popen', side_effect=AssertionError('offline only')):
            report = a.write_local_report(raw, out)
            self.assertTrue(a.verify_local_report(report, raw)['projection_verified'])
            self.assertTrue((report/'host-control-control-backup_tasks-index.json').is_file())
            safe = a.write_local_safe_bundle(raw, out)
            self.assertTrue(a.verify_local_safe_bundle(safe))
        for doc in [*report.iterdir(), *safe.iterdir()]:
            self.assertNotIn("PRIVATE-USER", doc.read_text())
            self.assertNotIn("PRIVATE-ERROR", doc.read_text())
        self.assertNotIn("backup_task_index", (safe/'safe-coverage.json').read_text())
        self.assertEqual(a.verify_local(raw), before)

    def test_host_control_duplicate_store_and_unavailable_metadata(self):
        self.assertIsNone(a._control_rows([{'storage':'same'},{'storage':'same'}],'storage',10))
        self.assertIsNone(a._control_rows([{'storage':'../bad'}],'storage',10))
        ops = (*a.REGISTRY,*a.HOST_DOMAIN_REGISTRY,*a.HOST_EXTRA_REGISTRY,*a.HOST_INVENTORY_REGISTRY,*a.HOST_CONTROL_REGISTRY,*a.PAGE_IDS)
        programs = {op:'print("[]")' for op in ops}
        programs.update({'pve-storage-config':'print(\'[ {"storage":"same"}, {"storage":"same"} ]\')','pve-node-status':PermissionError(),
                         'pve-backup-jobs':'print(\'[{"id":"backup-one","storage":"same"}]\')',
                         'host-os-release':'print("ID=debian")','host-platform':'print("Linux 6.8.0 x86_64")'})
        raw=self.run_fixture(ops,programs,segment_bytes=4096,per_command_bytes=65536,whole_timeout=120,
                             page_window={'node':'fixture','since':1780000000-90*86400,'until':1780000000})
        detail=a.analyze_local(raw)['host_control_detail']
        self.assertEqual(detail['source_states']['pve-storage-config'],'PARSE_FAILED')
        self.assertEqual(detail['source_states']['pve-node-status'],'ACCESS_UNAVAILABLE')
        self.assertIsNone(detail['observations']['control']['backup_jobs'][0]['storage_config_reference_observed'])
        self.assertEqual(detail['source_states']['host-platform'],'PARTIAL')
        self.assertEqual(detail['source_states']['host-block-transport'],'PARSE_FAILED')

    def test_host_runtime_paths_independent_oracle(self):
        text = " 1 /usr/bin/dockerd\n 2 /usr/local/bin/python3\n 3 /opt/PRIVATE-PATH/node\n 4 -\n 5 /tmp/deleted (deleted)\n 6 /usr/bin/../bin/node\n"
        row = a._process_executable_observation(text)
        self.assertEqual(row["state"], "PARTIAL")
        self.assertEqual((row["rows_observed"], row["qualified_paths"], row["unqualified_paths"]), (6,3,3))
        self.assertEqual(row["path_categories"], {"SYSTEM":1,"LOCAL":1,"OPT":1})
        self.assertEqual(row["runtime_basename_counts"], {"dockerd":1,"python3":1,"node":1})
        self.assertFalse(row["process_identity_verified"]); self.assertFalse(row["application_binding_verified"])
        self.assertNotIn("PRIVATE-PATH",json.dumps(row))
        for bad in (None, "", text.rstrip(), text+"1 /usr/bin/node\n", "0 /usr/bin/node\n", "bad\n"):
            self.assertEqual(a._process_executable_observation(bad)["state"],"PARSE_FAILED")
        self.assertEqual(a._process_executable_observation("2 /home/private/runner\n")["path_categories"],{"USER":1})

    def test_host_runtime_paths_fixed_plan_and_sealed_report(self):
        old=(*a.REGISTRY,*a.HOST_DOMAIN_REGISTRY,*a.HOST_EXTRA_REGISTRY,*a.HOST_INVENTORY_REGISTRY,*a.HOST_CONTROL_REGISTRY,*a.HOST_IDENTITY_REGISTRY,*a.PAGE_IDS)
        ops=(*old[:-5],*a.HOST_RUNTIME_REGISTRY,*a.PAGE_IDS)
        self.assertEqual(len(ops),44)
        self.assertEqual(a._validate_plan(ops,v2=True),ops)
        with self.assertRaises(a.LocalAuditError):a._validate_plan((*a.REGISTRY,*a.HOST_RUNTIME_REGISTRY),v2=True)
        digest=dict(host_domains=True,host_extra=True,host_inventory=True,host_control=True,host_identity=True)
        self.assertNotEqual(a._registry_digest(True,**digest),a._registry_digest(True,**digest,host_runtime=True))
        expected=("/usr/bin/ps","-ww","-e","-o","pid=","-o","exe=")
        self.assertEqual(a._fixed_host_vectors("host-process-executables",v2=True,window=None),((*a.RESOURCE_WRAPPER,*expected),))
        programs={op:'print("[]")' for op in ops}
        programs["host-process-executables"]='print("1 /opt/PRIVATE-PATH/node\\n2 /usr/bin/dockerd\\n3 -")'
        for op,value in {"host-service-files":"docker.service enabled", "host-service-units":"docker.service loaded active running PRIVATE-DESC", "host-timer-files":"", "host-timer-units":""}.items():
            programs[op]="print("+repr(value)+",end='')"
        raw=self.run_fixture(ops,programs,segment_bytes=4096,per_command_bytes=65536,
            page_window={"node":"fixture","since":1780000000-90*86400,"until":1780000000},whole_timeout=90)
        verdict=a.verify_local(raw)
        self.assertTrue(verdict["integrity_verified"])
        out=self.base/"out";out.mkdir(mode=0o700)
        with patch.object(a.subprocess,"Popen",side_effect=AssertionError("offline only")):
            detail=a.analyze_local(raw)["host_inventory_detail"]["namespace_metadata"]["host-process-executables"]
            self.assertEqual(detail["state"],"PARTIAL")
            self.assertEqual(detail["observation"]["runtime_basename_counts"],{"node":1,"dockerd":1})
            self.assertEqual(detail["service_label_observation"]["rows"],[{"runtime_label":"docker","reported_executable_count":1,"active_unit_label_observed":True,"both_labels_observed":True}])
            self.assertFalse(detail["service_label_observation"]["service_process_binding_verified"])
            report=a.write_local_report(raw,out)
            self.assertTrue(a.verify_local_report(report,raw)["projection_verified"])
            safe=a.write_local_safe_bundle(raw,out)
            self.assertTrue(a.verify_local_safe_bundle(safe))
        for file in (*report.iterdir(),*safe.iterdir()):self.assertNotIn("PRIVATE-PATH",file.read_text())
        self.assertEqual(a.verify_local(raw),verdict)

    def test_host_inventory_profile_private_pages_and_old_contract(self):
        old = (*a.REGISTRY, *a.HOST_DOMAIN_REGISTRY, *a.HOST_EXTRA_REGISTRY, *a.PAGE_IDS)
        ops = (*a.REGISTRY, *a.HOST_DOMAIN_REGISTRY, *a.HOST_EXTRA_REGISTRY, *a.HOST_INVENTORY_REGISTRY, *a.PAGE_IDS)
        self.assertEqual(a._validate_plan(old, v2=True), old)
        self.assertEqual(a._validate_plan(ops, v2=True), ops)
        for invalid in ((*old, *a.HOST_INVENTORY_REGISTRY), (*a.REGISTRY, *a.HOST_DOMAIN_REGISTRY, *a.HOST_INVENTORY_REGISTRY, *a.PAGE_IDS)):
            with self.assertRaises(a.LocalAuditError): a._validate_plan(invalid, v2=True)
        old_digest = a._registry_digest(True, host_domains=True, host_extra=True)
        self.assertNotEqual(old_digest, a._registry_digest(True, host_domains=True, host_extra=True, host_inventory=True))
        payload = {'cpu': '{"lscpu":[]}', 'block-devices': '{"blockdevices":[]}', 'interfaces': '[]', 'pve-guests': '[]',
                   'host-packages': ''.join(f'pkg{i}\t1.0\tamd64\tii \tlibc6\n' for i in range(1000)),
                   'host-service-files': 'private-inventory-canary.service enabled\n',
                   'host-service-units': 'private-inventory-canary.service loaded failed failed\n',
                   'host-timer-files': 'apt-daily.timer enabled\n',
                   'host-timer-units': 'apt-daily.timer loaded active waiting\n',
                   'host-process-names': 'systemd\nsshd\nsshd\n',
                   'host-listeners': '',
                   'host-mountinfo': '24 1 8:1 / /private-host-path rw - ext4 /dev/sda1 rw\n'}
        programs = {op: 'import sys; sys.stdout.write('+repr(payload.get(op, '[]'))+')' for op in ops}
        raw = self.run_fixture(ops, programs, segment_bytes=4096, per_command_bytes=65536,
                               page_window={'node':'fixture','since':1780000000-90*86400,'until':1780000000}, whole_timeout=120)
        before = a.verify_local(raw)
        self.assertTrue(before['integrity_verified'])
        report = a.analyze_local(raw); detail = report['host_inventory_detail']
        self.assertEqual(len(detail['observations']['packages']['packages']), 1000)
        self.assertEqual(detail['observations']['systemd']['failed'], ['private-inventory-canary.service'])
        self.assertEqual({k:v['items_observed'] for k,v in detail['namespace_metadata'].items()},
                         {'host-process-names':3, 'host-listeners':0, 'host-mountinfo':1})
        self.assertFalse(detail['full_inventory_verified'])
        self.assertFalse(detail['effective_permissions_verified'])
        out = self.base/'out'; out.mkdir(mode=0o700)
        with patch.object(a.subprocess,'Popen',side_effect=AssertionError('offline only')):
            result = a.write_local_report(raw,out)
            self.assertTrue(a.verify_local_report(result,raw)['projection_verified'])
            safe = a.write_local_safe_bundle(raw,out)
            self.assertTrue(a.verify_local_safe_bundle(safe))
        index = json.loads((result/'report.json').read_text())['host_inventory_detail']['observation_indexes']['packages']['packages']
        self.assertEqual(index['count'],1000)
        page_index = json.loads((result/index['file']).read_text())
        self.assertGreater(len(page_index['pages']),1)
        rows = []
        for page in page_index['pages']:
            rows.extend(json.loads((result/page['file']).read_text())['rows'])
        self.assertEqual(rows,detail['observations']['packages']['packages'])
        self.assertNotIn('private-inventory-canary', (safe/'safe-coverage.json').read_text())
        self.assertNotIn('host_inventory_detail', (safe/'safe-coverage.json').read_text())
        self.assertEqual(a.verify_local(raw),before)
        (result/page_index['pages'][0]['file']).write_text('{}')
        with self.assertRaises(a.LocalAuditError): a.verify_local_report(result,raw)
        manifest = raw/'manifest.json'; doc = json.loads(manifest.read_text()); doc['registry_sha256'] = old_digest
        manifest.write_text(json.dumps(doc))
        with self.assertRaises(a.LocalAuditError): a.verify_local(raw)

    def test_host_inventory_missing_and_malformed_keep_independent_observations(self):
        ops = (*a.REGISTRY, *a.HOST_DOMAIN_REGISTRY, *a.HOST_EXTRA_REGISTRY, *a.HOST_INVENTORY_REGISTRY, *a.PAGE_IDS)
        programs = {op: 'print("[]")' for op in ops}
        programs.update({'host-packages': 'print("",end="")', 'host-service-files': FileNotFoundError(),
                         'host-service-units': 'print("ssh.service loaded active running")',
                         'host-listeners': 'print("bad")', 'host-process-names': 'print("systemd")',
                         'host-mountinfo': 'print("24 1 8:1 / / rw - ext4 /dev/sda rw")'})
        raw = self.run_fixture(ops, programs, segment_bytes=4096, per_command_bytes=65536,
                               page_window={'node':'fixture','since':1780000000-90*86400,'until':1780000000}, whole_timeout=120)
        detail = a.analyze_local(raw)['host_inventory_detail']
        self.assertEqual(detail['source_states']['host-packages'],'PARTIAL')
        self.assertEqual(detail['source_states']['host-service-files'],'TOOL_MISSING')
        self.assertEqual(detail['source_states']['host-listeners'],'PARSE_FAILED')
        self.assertIsNone(detail['namespace_metadata']['host-listeners']['items_observed'])
        self.assertEqual(detail['namespace_metadata']['host-process-names']['items_observed'],1)
        self.assertEqual(detail['observations']['systemd']['runtime'][0]['unit'],'ssh.service')
        self.assertFalse(detail['full_inventory_verified'])

    def test_extended_host_semantic_negative_controls(self):
        for text in ('', 'total used free shared buff/cache available\nMem: 100 10 20 0 70 101\nSwap: 0 0 0',
                     'total used free shared buff/cache available\nMem: 100 10 20 0 70 90\nSwap: 10 8 8',
                     'total used free shared buff/cache available\nMem: 100 10 20 0 70 90\nSwap: 0 0 0\nSwap: 0 0 0'):
            with self.subTest(memory=text):
                self.assertIsNone(a._local_memory(text))
        head = 'Inter-| Receive | Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n'
        row = ' eth0: 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16\n'
        for text in ('', head, head+row+row, head+row.replace('16', '-1'), head+row.replace('16', str(2**64)), 'bad\n'+head+row):
            with self.subTest(counter=text):
                self.assertIsNone(a._local_network_counters({'host-netdev': {'id': 'host-netdev', 'status': 'ok', 'truncated': False, '_stdout': text}}))

    def test_local_mdraid_qualification_rejects_overwrite_and_missing_counts(self):
        from pve_deepaudit.mdraid_state import mdraid_metrics
        base = 'md0 : active raid1 sda1[0] sdb1[1]\n'
        for body in ('  100 blocks [2/2] [U_]\n', '  100 blocks [2/3] [UU]\n',
                     '  100 blocks [0/0] [U]\n', '  100 blocks [2/2] [UU]\n  100 blocks [2/2] [UU]\n',
                     '  100 blocks\n', '  100 blocks [128/128] [' + 'U'*129 + ']\n',
                     '  100 blocks [2/2] [UU]\n' + base + '  100 blocks [2/2] [UU]\n'):
            with self.subTest(body=body):
                raw = base + body
                parsed = mdraid_metrics({'mdstat': {'id': 'mdstat', 'status': 'ok', '_stdout': raw}})
                self.assertEqual(a._local_mdraid_qualify(parsed, raw)['status'], 'partial')
                self.assertTrue(all(row['degraded'] is None for row in parsed['arrays']))
        raw = base + '  100 blocks [2/2] [UU]\n'
        parsed = mdraid_metrics({'mdstat': {'id': 'mdstat', 'status': 'ok', '_stdout': raw}})
        self.assertEqual(a._local_mdraid_qualify(parsed, raw)['status'], 'observed')
        self.assertEqual(parsed['arrays'][0]['degraded'], 0)

    def test_extended_profile_actual_resolver_and_old_default(self):
        expected = {
            'host-memory': ('/usr/bin/free', '-b'),
            'host-netdev': ('/usr/bin/cat', '/proc/net/dev'),
            'bridge-vlan-runtime': ('/usr/sbin/bridge', '-j', 'vlan', 'show'),
            'kernel-warnings': ('/usr/bin/journalctl', '-k', '--no-pager', '-p', 'warning', '-n', '200'),
        }
        wrapper = ('/usr/bin/prlimit', '--as=1073741824:1073741824', '--nofile=256:256', '--core=0:0', '--cpu=300:300', '--')
        def inspect_plan(base, operations, resolver, **options):
            self.assertEqual(options['execution_mode'], 'LOCAL_HOST')
            self.assertIs(options['host_argv_contract'], True)
            self.assertEqual(len(operations), 43)
            inventory = {
                'host-packages': ('/usr/bin/dpkg-query', '-W', '-f=${binary:Package}\t${Version}\t${Architecture}\t${db:Status-Abbrev}\t${Depends}\n'),
                'host-service-files': ('/usr/bin/systemctl', 'list-unit-files', '--type=service', '--all', '--no-legend', '--no-pager', '--plain'),
                'host-service-units': ('/usr/bin/systemctl', 'list-units', '--type=service', '--all', '--no-legend', '--no-pager', '--plain'),
                'host-timer-files': ('/usr/bin/systemctl', 'list-unit-files', '--type=timer', '--all', '--no-legend', '--no-pager', '--plain'),
                'host-timer-units': ('/usr/bin/systemctl', 'list-units', '--type=timer', '--all', '--no-legend', '--no-pager', '--plain'),
                'host-process-names': ('/usr/bin/ps', '-e', '-o', 'comm='),
                'host-listeners': ('/usr/bin/ss', '-H', '-lntu'),
                'host-mountinfo': ('/usr/bin/cat', '/proc/self/mountinfo'),
            }
            self.assertEqual(dict(a.HOST_INVENTORY_REGISTRY), inventory)
            control = {
                'host-platform': ('/usr/bin/uname','-srm'),
                'host-os-release': ('/usr/bin/cat','/etc/os-release'),
                'host-block-transport': ('/usr/bin/lsblk','-b','-J','-o','NAME,TYPE,SIZE,MOUNTPOINT,FSTYPE,MODEL,TRAN,SERIAL,WWN,RM,RO,PKNAME'),
                'pve-nodes': ('/usr/bin/pvesh','get','/nodes','--output-format','json'),
                'pve-node-status': ('/usr/bin/pvesh','get','/nodes/fixture/status','--output-format','json'),
                'pve-storage-config': ('/usr/bin/pvesh','get','/storage','--output-format','json'),
                'pve-backup-jobs': ('/usr/bin/pvesh','get','/cluster/backup','--output-format','json'),
            }
            from pve_deepaudit.command import allowed
            self.assertEqual(set(a.HOST_CONTROL_REGISTRY), set(control))
            for op, argv in control.items():
                if op.startswith('pve-'):
                    self.assertTrue(allowed(('pvesh',*argv[1:])))
            instance = ('/usr/bin/lsblk', '--nodeps', '--json', '--output', 'NAME,KNAME,TYPE,MAJ:MIN,DISK-SEQ,TRAN')
            identity = {'device-boot-before': ('/usr/bin/cat','/proc/sys/kernel/random/boot_id'),
                        'device-instance-before': instance, 'usb-tree': ('/usr/bin/lsusb','-t'),
                        'device-instance-after': instance, 'device-boot-after': ('/usr/bin/cat','/proc/sys/kernel/random/boot_id')}
            self.assertEqual(dict(a.HOST_IDENTITY_REGISTRY), identity)
            self.assertTrue(allowed(('lsusb','-t')))
            for op, argv in {**expected, **inventory, **control, **identity}.items():
                self.assertEqual(resolver(op), (*wrapper, *argv))
            for op in operations:
                self.assertIsInstance(resolver(op), tuple)
            with patch.object(a, '_trusted_vector', side_effect=lambda argv: ('/unexpected/free', *argv[1:]) if argv[0] == '/usr/bin/free' else argv):
                with self.assertRaises(PermissionError):
                    resolver('host-memory')
            with patch.object(a, '_local_node', return_value='other'):
                with self.assertRaises(PermissionError):
                    resolver('backup-task-page-0')
                with self.assertRaises(PermissionError):
                    resolver('pve-node-status')
            return self.base / 'synthetic'
        # Bypass only root/pve preflight, executable resolution and actual capture.
        with patch.object(a.os, 'geteuid', return_value=0), patch.object(a.Path, 'is_dir', return_value=True), \
                patch.object(a, '_trusted_vector', side_effect=lambda argv: argv), patch.object(a, '_local_node', return_value='fixture'), \
                patch.object(a, '_run', side_effect=inspect_plan):
            self.assertEqual(a.run_segmented_local.__wrapped__(self.base, host_domains=True), self.base / 'synthetic')
        with patch.object(a.os, 'geteuid', return_value=0), patch.object(a.Path, 'is_dir', return_value=True), \
                patch.object(a, '_trusted_vector', side_effect=lambda argv: argv), patch.object(a, '_local_node', return_value='fixture'), \
                patch.object(a, '_run', return_value=self.base) as run:
            a.run_segmented_local.__wrapped__(self.base)
            self.assertEqual(len(run.call_args.args[1]), 12)
            self.assertTrue(all(op not in run.call_args.args[1] for op in expected))

    def test_large_binary_stdout_and_stderr(self):
        path = self.run_fixture(programs={"kernel": "import os; os.write(1,b'\\xff'*300000); os.write(2,b'x'*200000)"})
        self.assertEqual((path/"kernel.stdout.bin").read_bytes(), b"\xff"*300000)
        self.assertEqual((path/"kernel.stderr.bin").read_bytes(), b"x"*200000)
        self.assertEqual(a.verify_local(path)["raw_bytes_sealed"], 500000)
        self.assertTrue(a.verify_local(path)["complete"])
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o700)
        for file in path.iterdir():
            self.assertEqual(stat.S_IMODE(file.stat().st_mode), 0o600)

    def test_nonzero_and_missing_do_not_block_independent_success(self):
        path = self.run_fixture(("kernel", "cpu", "interfaces"), {
            "kernel": "import sys; print('partial'); sys.exit(7)",
            "cpu": FileNotFoundError(), "interfaces": "print('later')"})
        v = a.verify_local(path)
        self.assertEqual(v["outcomes"], [["kernel", "COMMAND_FAILED"], ["cpu", "TOOL_MISSING"], ["interfaces", "SUCCESS"]])
        self.assertTrue(v["integrity_verified"])
        self.assertFalse(v["complete"])
        self.assertEqual((path/"kernel.stdout.bin").read_bytes(), b"partial\n")

    def test_output_cap_retains_prefix_and_continues_completed_route(self):
        path = self.run_fixture(("kernel", "cpu"), {"kernel": "import os; os.write(1,b'z'*300000)", "cpu": "print('no')"}, per_command_bytes=10000)
        v = a.verify_local(path)
        self.assertEqual(v["outcomes"], [["kernel", "OUTPUT_TRUNCATED"], ["cpu", "SUCCESS"]])
        self.assertEqual(v["discarded_bytes_observed"], 290000)
        self.assertEqual(v["stop_reason"], "PLAN_EXHAUSTED")
        self.assertEqual((path/"kernel.stdout.bin").read_bytes(), b"z"*10000)
        self.assertTrue(v["integrity_verified"])
        self.assertFalse(v["complete"])

    def test_exact_limit_not_truncated(self):
        path = self.run_fixture(programs={"kernel": "import os; os.write(1,b'a'*4096)"}, per_command_bytes=4096)
        self.assertTrue(a.verify_local(path)["complete"])

    def test_timeout_preserves_output(self):
        path = self.run_fixture(("kernel", "cpu"), {"kernel": "import os,time; os.write(1,b'first'); time.sleep(10)", "cpu": "print('no')"}, timeout=1)
        self.assertEqual((path/"kernel.stdout.bin").read_bytes(), b"first")
        self.assertEqual(a.verify_local(path)["outcomes"], [["kernel", "TIMEOUT"], ["cpu", "NOT_ATTEMPTED"]])

    def test_total_cap_and_unattempted(self):
        path = self.run_fixture(("kernel", "cpu"), {"kernel": "import os; os.write(1,b'x'*64)", "cpu": "print('no')"}, total_bytes=64)
        self.assertEqual(a.verify_local(path)["outcomes"], [["kernel", "SUCCESS"], ["cpu", "NOT_ATTEMPTED"]])
        self.assertEqual(a.verify_local(path)["stop_reason"], "TOTAL_RAW_LIMIT")

    def test_interrupted_result_persistence_preserves_raw(self):
        original = a._publish
        def interrupted(fd, name, obj):
            if name == "kernel.result.json":
                raise OSError("synthetic disk error")
            return original(fd, name, obj)
        with patch.object(a, "_publish", side_effect=interrupted):
            with self.assertRaises(OSError):
                self.run_fixture()
        path, = self.base.iterdir()
        self.assertEqual((path/"kernel.stdout.bin").read_bytes(), b"fixture")
        v = a.verify_local(path)
        self.assertFalse(v["integrity_verified"])
        self.assertFalse(v["complete"])
        self.assertEqual(v["outcomes"], [["kernel", "INTERRUPTED_UNSEALED"]])
        self.assertEqual(v["raw_bytes_unsealed"], len(b"fixture"))

    def test_tampering_detected(self):
        path = self.run_fixture()
        (path/"kernel.stdout.bin").write_bytes(b"changed")
        with self.assertRaises(a.LocalAuditError):
            a.verify_local(path)

    def test_metadata_summary_contradiction(self):
        path = self.run_fixture()
        (path/"summary.json").write_text(json.dumps({"outcomes": [], "raw_bytes": 0, "complete": True}))
        with self.assertRaises(a.LocalAuditError):
            a.verify_local(path)

    def test_linked_raw_rejected(self):
        path = self.run_fixture()
        target = path/"kernel.stdout.bin"
        target.unlink()
        target.symlink_to(path/"kernel.stderr.bin")
        with self.assertRaises((a.LocalAuditError, OSError)):
            a.verify_local(path)

    def test_linked_output_directory_rejected(self):
        real = self.base/"real"
        real.mkdir(mode=0o700)
        alias = self.base/"alias"
        alias.symlink_to(real, target_is_directory=True)
        self.base = alias
        with self.assertRaises((a.LocalAuditError, OSError)):
            self.run_fixture()
        self.assertEqual(list(real.iterdir()), [])

    def test_public_directory_rejected(self):
        self.base.chmod(0o755)
        with self.assertRaises(a.LocalAuditError):
            self.run_fixture()
        self.assertEqual(list(self.base.iterdir()), [])

    def test_unknown_and_duplicate_operations_rejected_before_writes(self):
        for ops in (("unknown",), ("kernel", "kernel"), ("/bin/sh",), ()):
            with self.subTest(ops=ops), self.assertRaises(a.LocalAuditError):
                self.run_fixture(ops)
        self.assertEqual(list(self.base.iterdir()), [])

    def test_reserve_failure_prevents_launch(self):
        with patch.object(a, "_free", return_value=0):
            with self.assertRaises(a.LocalAuditError):
                self.run_fixture()
        self.assertEqual(list(self.base.iterdir()), [])

    def test_midstream_storage_limit(self):
        with patch.object(a, "_free", side_effect=[10**9, 10**9, a.META_CAP * 4 + 2]):
            path = self.run_fixture()
        self.assertEqual((path/"kernel.stdout.bin").read_bytes(), b"fi")
        self.assertEqual(a.verify_local(path)["outcomes"], [["kernel", "STORAGE_LIMIT"]])
        self.assertEqual(a.verify_local(path)["discarded_bytes_observed"], 5)

    def test_cap_then_timeout_stops_uncertain_and_keeps_observed_drop_count(self):
        path = self.run_fixture(("kernel", "cpu"), {"kernel": "import os,time; os.write(1,b'x'*8192); time.sleep(10)", "cpu": "print('no')"}, timeout=1, per_command_bytes=1024)
        v = a.verify_local(path)
        self.assertEqual(v["outcomes"], [["kernel", "TIMEOUT"], ["cpu", "NOT_ATTEMPTED"]])
        self.assertEqual(v["discarded_bytes_observed"], 7168)
        self.assertEqual(v["stop_reason"], "UNCERTAIN_EXECUTION")

    def test_signal_exit_remains_uncertain(self):
        path = self.run_fixture(("kernel", "cpu"), {"kernel": "import os,signal; os.kill(os.getpid(),signal.SIGTERM)", "cpu": "print('no')"})
        v = a.verify_local(path)
        self.assertEqual(v["outcomes"], [["kernel", "SIGNALLED"], ["cpu", "NOT_ATTEMPTED"]])
        self.assertEqual(v["stop_reason"], "UNCERTAIN_EXECUTION")

    def test_source_and_registry_provenance_observed_not_authentication(self):
        path = self.run_fixture()
        v = a.verify_local(path)
        self.assertEqual(v["execution_mode"], "SYNTHETIC_FIXTURE")
        self.assertTrue(v["source_matches_current"])
        self.assertEqual(v["source_observed_sha256"], a._source_digest())
        manifest = json.loads((path/"manifest.json").read_text())
        manifest["registry_sha256"] = "0"*64
        (path/"manifest.json").write_text(json.dumps(manifest))
        with self.assertRaises(a.LocalAuditError):
            a.verify_local(path)

    def test_discarded_count_cannot_contradict_success(self):
        path = self.run_fixture()
        result = path/"kernel.result.json"
        doc = json.loads(result.read_text())
        doc["streams"]["stdout"]["discarded_bytes"] = 1
        result.write_text(json.dumps(doc))
        with self.assertRaises(a.LocalAuditError):
            a.verify_local(path)

    def test_sticky_ancestor_same_owner_allowed_but_writable_nonsticky_denied(self):
        from types import SimpleNamespace
        info = SimpleNamespace(st_uid=65534, st_mode=stat.S_IFDIR | 0o1777)
        with patch.object(a.os, "geteuid", return_value=65534), patch.object(a.os, "fstat", return_value=info):
            a._check_dir(1, private=False)
            with self.assertRaises(a.LocalAuditError):
                a._check_dir(1, private=True)
            info.st_mode = stat.S_IFDIR | 0o777
            with self.assertRaises(a.LocalAuditError):
                a._check_dir(1, private=False)
            info.st_mode = stat.S_IFDIR | 0o1777
            info.st_uid = 1234
            with self.assertRaises(a.LocalAuditError):
                a._check_dir(1, private=False)

    def test_deadline_expired_during_resolution_does_not_launch(self):
        import time
        def resolver(op):
            time.sleep(1.05)
            return (sys.executable, "-I", "-B", "-c", "print('must not execute')")
        with patch.object(a, "_capture") as capture:
            path = a._run(self.base, ("kernel", "cpu"), resolver, timeout=4,
                          whole_timeout=1, per_command_bytes=1024, total_bytes=2048, reserve=0)
            capture.assert_not_called()
        v = a.verify_local(path)
        self.assertEqual(v["outcomes"], [["kernel", "DEADLINE_NOT_STARTED"], ["cpu", "NOT_ATTEMPTED"]])
        self.assertEqual(v["stop_reason"], "RUN_TIMEOUT")

    def test_enospc_after_partial_raw_write_preserves_unsealed_prefix(self):
        import errno
        original = os.write
        def failing_write(fd, data):
            if os.readlink(f"/proc/self/fd/{fd}").endswith("kernel.stdout.bin"):
                original(fd, data[:3])
                raise OSError(errno.ENOSPC, "fixture disk full")
            return original(fd, data)
        with patch.object(a.os, "write", side_effect=failing_write):
            with self.assertRaises(OSError):
                self.run_fixture()
        path, = self.base.iterdir()
        self.assertEqual((path/"kernel.stdout.bin").read_bytes(), b"fix")
        v = a.verify_local(path)
        self.assertFalse(v["integrity_verified"])
        self.assertEqual(v["raw_bytes_unsealed"], 3)

    def test_root_boundary_denies_nonroot(self):
        with patch.object(a.os, "geteuid", return_value=1000), patch.object(a, "_run") as runner:
            with self.assertRaises(a.LocalAuditError):
                a.run_local(self.base)
            runner.assert_not_called()

    def test_duplicate_metadata_key_rejected(self):
        path = self.run_fixture()
        (path/"summary.json").write_text('{"complete":false,"complete":true}')
        with self.assertRaises(a.LocalAuditError):
            a.verify_local(path)

    def test_hardlink_rejected(self):
        path = self.run_fixture()
        os.link(path/"kernel.stdout.bin", self.base/"external-link")
        with self.assertRaises(a.LocalAuditError):
            a.verify_local(path)

    def test_raw_is_not_returned_by_verifier(self):
        path = self.run_fixture(programs={"kernel": "print('fixture-private-value')"})
        self.assertNotIn("fixture-private-value", json.dumps(a.verify_local(path)))


    def test_group_remaining_after_leader_exit_stops_route(self):
        with patch.object(a, "_group_empty", create=True, return_value=False):
            path = self.run_fixture(("kernel", "cpu"), {"kernel": "print('done')", "cpu": "print('no')"})
        v = a.verify_local(path)
        self.assertEqual(v["outcomes"], [["kernel", "PROCESS_GROUP_UNCERTAIN"], ["cpu", "NOT_ATTEMPTED"]])
        self.assertEqual(v["stop_reason"], "UNCERTAIN_EXECUTION")
        self.assertTrue(v["integrity_verified"])
        self.assertFalse(v["complete"])

    def test_group_probe_never_sends_terminating_signal(self):
        with patch.object(a.os, "killpg", side_effect=ProcessLookupError) as probe:
            self.assertTrue(a._group_empty(123))
            probe.assert_called_once_with(123, 0)
        with patch.object(a.os, "killpg", side_effect=PermissionError):
            self.assertFalse(a._group_empty(123))
        with patch.object(a.os, "killpg", return_value=None):
            self.assertFalse(a._group_empty(123))

    def test_concurrent_same_output_base_denied_before_creation(self):
        import fcntl
        fd = a._private_dir(self.base)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(a.LocalAuditError):
                self.run_fixture()
            self.assertEqual(list(self.base.iterdir()), [])
        finally:
            os.close(fd)
        self.assertTrue(a.verify_local(self.run_fixture())["complete"])

    def test_interrupted_manifest_creation_is_unsealed_not_complete(self):
        original = a._publish
        def interrupted(fd, name, obj):
            if name == "manifest.json":
                pending = a._new_file(fd, "manifest.json.pending")
                try:
                    os.write(pending, b"{partial")
                finally:
                    os.close(pending)
                raise OSError("fixture manifest interruption")
            return original(fd, name, obj)
        with patch.object(a, "_publish", side_effect=interrupted):
            with self.assertRaises(OSError):
                self.run_fixture()
        path, = self.base.iterdir()
        v = a.verify_local(path)
        self.assertEqual(v["stop_reason"], "MANIFEST_UNCOMMITTED")
        self.assertFalse(v["integrity_verified"])
        self.assertFalse(v["complete"])
        self.assertEqual(v["outcomes"], [])
        self.assertEqual((path/"manifest.json.pending").read_bytes(), b"{partial")
        (path/"unexpected.bin").touch(mode=0o600)
        with self.assertRaises(a.LocalAuditError):
            a.verify_local(path)

    def test_interrupted_summary_retains_sealed_evidence_for_analysis(self):
        original = a._publish
        def interrupted(fd, name, obj):
            if name == "summary.json":
                raise OSError("fixture summary interruption")
            return original(fd, name, obj)
        with patch.object(a, "_publish", side_effect=interrupted):
            with self.assertRaises(OSError):
                self.run_fixture(("cpu",), {"cpu": "print('{\"lscpu\":[{\"field\":\"Architecture:\",\"data\":\"fixture\"}]}')"})
        path, = self.base.iterdir()
        report = a.analyze_local(path)
        self.assertFalse(report["integrity_verified"])
        self.assertFalse(report["complete"])
        self.assertEqual(report["operations"][0]["normalization_state"], "OBSERVED")
        self.assertEqual(report["operations"][0]["top_level_records_observed"], 1)
        self.assertEqual(report["operations"][0]["evidence"]["stdout"]["sha256"], a.verify_local(path)["sealed_evidence"]["cpu"]["stdout"]["sha256"])

    def test_offline_report_preserves_unknown_and_parsing_failure(self):
        path = self.run_fixture(("cpu", "interfaces", "pve-guests", "kernel"), {
            "cpu": "print('{\"lscpu\":[]}')",
            "interfaces": "print('[{\"ifname\":\"fixture-private\"}]')",
            "pve-guests": "print('[{\"vmid\":1,\"vmid\":2}]')",
            "kernel": FileNotFoundError()})
        with patch.object(a.subprocess, "Popen", side_effect=AssertionError("offline must not launch")):
            report = a.analyze_local(path)
            self.assertEqual(report, a.analyze_local(path))
        rows = {row["operation"]: row for row in report["operations"]}
        self.assertEqual(rows["cpu"]["top_level_records_observed"], 0)
        self.assertEqual(rows["interfaces"]["top_level_records_observed"], 1)
        self.assertEqual(rows["pve-guests"]["normalization_state"], "PARSE_FAILED")
        self.assertIsNone(rows["pve-guests"]["top_level_records_observed"])
        self.assertEqual(rows["kernel"]["normalization_state"], "UNKNOWN")
        self.assertIsNone(rows["kernel"]["top_level_records_observed"])
        self.assertNotIn("fixture-private", json.dumps(report))

    def test_offline_report_path_separation_and_raw_immutability(self):
        path = self.run_fixture(("cpu",), {"cpu": "print('{\"lscpu\":[]}')"})
        before = {p.name: p.read_bytes() for p in path.iterdir()}
        with self.assertRaises(a.LocalAuditError):
            a.write_local_report(path, path)
        output = self.base/"reports"
        output.mkdir(mode=0o700)
        result = a.write_local_report(path, output)
        self.assertEqual(result.parent, output)
        self.assertEqual(json.loads((result/"report.json").read_text()), a.analyze_local(path))
        self.assertEqual(stat.S_IMODE(result.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((result/"report.json").stat().st_mode), 0o600)
        self.assertEqual({p.name: p.read_bytes() for p in path.iterdir()}, before)

    def test_short_write_loop_and_fsync_failure_do_not_false_seal(self):
        original_write = os.write
        def short_write(fd, data):
            return original_write(fd, data[:2])
        with patch.object(a.os, "write", side_effect=short_write):
            self.assertTrue(a.verify_local(self.run_fixture())["complete"])
        path_before = set(self.base.iterdir())
        original_sync = os.fsync
        def fail_raw_sync(fd):
            if os.readlink(f"/proc/self/fd/{fd}").endswith("kernel.stdout.bin"):
                raise OSError("fixture fsync failure")
            return original_sync(fd)
        with patch.object(a.os, "fsync", side_effect=fail_raw_sync):
            with self.assertRaises(OSError):
                self.run_fixture()
        path, = set(self.base.iterdir()) - path_before
        self.assertEqual((path/"kernel.stdout.bin").read_bytes(), b"fixture")
        self.assertFalse(a.verify_local(path)["integrity_verified"])

    def test_duplicate_run_id_does_not_overwrite(self):
        import uuid
        fixed = uuid.UUID(int=123)
        with patch.object(a.uuid, "uuid4", return_value=fixed):
            path = self.run_fixture()
            before = {p.name: p.read_bytes() for p in path.iterdir()}
            with self.assertRaises(FileExistsError):
                self.run_fixture()
        self.assertEqual({p.name: p.read_bytes() for p in path.iterdir()}, before)

    def test_offline_cli_never_launches_collection(self):
        from contextlib import redirect_stdout
        from io import StringIO
        from pve_deepaudit.cli import main
        path = self.run_fixture()
        output = self.base/"reports"
        output.mkdir(mode=0o700)
        with patch.object(a.subprocess, "Popen", side_effect=AssertionError("offline must not launch")), redirect_stdout(StringIO()) as stream:
            self.assertEqual(main(["local-verify", str(path)]), 0)
            self.assertTrue(json.loads(stream.getvalue())["integrity_verified"])
            self.assertEqual(main(["local-report", str(path), "--output", str(output)]), 0)
        self.assertEqual(len(list(output.iterdir())), 1)

    def segmented(self, operations=("kernel",), programs=None, **limits):
        return self.run_fixture(operations, programs, **{
            **dict(segment_bytes=4096, per_command_bytes=1024*1024,
                   total_bytes=2*1024*1024), **limits})

    def test_v2_split_binary_both_streams_and_empty_stream(self):
        path = self.segmented(("kernel", "cpu"), {
            "kernel": "import os; os.write(1,b'\\xff'*10001); os.write(2,b'z'*8193)",
            "cpu": "pass"})
        v = a.verify_local(path)
        self.assertEqual(v["schema"], a.SCHEMA_V2)
        self.assertTrue(v["complete"])
        self.assertEqual(v["raw_bytes_sealed"], 18194)
        stdout = v["sealed_evidence"]["kernel"]["stdout"]
        self.assertEqual([p["offset"] for p in stdout["parts"]], [0,4096,8192])
        self.assertEqual([p["bytes"] for p in stdout["parts"]], [4096,4096,1809])
        self.assertEqual(b"".join(p.read_bytes() for p in sorted(path.glob("kernel.stdout.part-*.bin"))), b"\xff"*10001)
        self.assertEqual(v["sealed_evidence"]["cpu"]["stdout"]["parts"], [])
        self.assertFalse(list(path.glob("*.stdout.bin")))
        for file in path.iterdir():
            self.assertEqual(stat.S_IMODE(file.stat().st_mode), 0o600)

    def test_v2_fair_budget_rollover_and_truncation(self):
        path = self.segmented(("kernel", "cpu", "interfaces"), {
            "kernel": "import os; os.write(1,b'x')", "cpu": "import os; os.write(1,b'y'*90)",
            "interfaces": "import os; os.write(1,b'z'*49)"}, per_command_bytes=100, total_bytes=100)
        v = a.verify_local(path)
        self.assertEqual([v["allocations"][op]["allocated_bytes"] for op in ("kernel","cpu","interfaces")], [33,49,50])
        self.assertEqual(v["outcomes"], [["kernel","SUCCESS"],["cpu","OUTPUT_TRUNCATED"],["interfaces","SUCCESS"]])
        self.assertEqual(v["raw_bytes_sealed"], 99)
        self.assertEqual(v["discarded_bytes_observed"], 41)
        self.assertTrue(v["integrity_verified"])
        self.assertFalse(v["complete"])
        for row in v["allocations"].values():
            self.assertGreater(row["allocated_ns"], 0)
            self.assertLessEqual(row["allocated_ns"], 4*10**9)

    def test_v2_dynamic_free_space_cap_and_small_total(self):
        with patch.object(a, "_free", return_value=a.META_CAP*6 + 100):
            path = self.segmented(("kernel","cpu"), {"kernel":"print('x')","cpu":"print('y')"}, total_bytes=200)
        v = a.verify_local(path)
        self.assertEqual(v["allocations"]["kernel"]["allocated_bytes"], 50)
        self.assertEqual(v["allocations"]["cpu"]["allocated_bytes"], 100)
        path = self.segmented(("kernel","cpu"), {"kernel":"print('x')","cpu":"print('y')"}, total_bytes=1)
        v = a.verify_local(path)
        self.assertEqual(v["stop_reason"], "TOTAL_RAW_LIMIT")
        self.assertEqual(v["raw_bytes_sealed"], 0)
        self.assertTrue(v["integrity_verified"])
        self.assertFalse(v["complete"])

    def test_v2_manifest_segment_policy_and_legacy_compatibility(self):
        for size in (1, 8192*1024*1024, True):
            with self.assertRaises(a.LocalAuditError):
                self.segmented(segment_bytes=size)
        with self.assertRaises(a.LocalAuditError):
            self.segmented(per_command_bytes=2*1024*1024)
        self.assertEqual(list(self.base.iterdir()), [])
        self.assertEqual(a.verify_local(self.run_fixture())["schema"], a.SCHEMA)
        a._limits(30,900,1024**3,8*1024**3,0,v2=True)
        with self.assertRaises(a.LocalAuditError):
            a._limits(30,900,1024**3,8*1024**3,0)

    def test_v2_tamper_missing_duplicate_offset_hash_and_extra(self):
        mutations = ("missing", "content", "index", "offset", "order", "logical", "extra", "allocation", "time")
        for kind in mutations:
            with self.subTest(kind=kind):
                path = self.segmented(programs={"kernel":"import os; os.write(1,b'x'*9000)"})
                part = path/"kernel.stdout.part-0001.bin"
                result = path/"kernel.result.json"
                doc = json.loads(result.read_text()); info = doc["streams"]["stdout"]
                if kind == "missing": part.unlink()
                elif kind == "content": part.write_bytes(b'y'*4096)
                elif kind == "extra": (path/"kernel.stdout.part-0003.bin").touch(mode=0o600)
                elif kind in ("allocation","time"):
                    start = path/"kernel.start.json"; meta = json.loads(start.read_text())
                    meta["allocated_bytes" if kind == "allocation" else "allocated_ns"] += 1
                    start.write_text(json.dumps(meta))
                else:
                    if kind == "index": info["parts"][1]["index"] = 0
                    elif kind == "offset": info["parts"][1]["offset"] += 1
                    elif kind == "order": info["parts"].reverse()
                    elif kind == "logical": info["sha256"] = "0"*64
                    result.write_text(json.dumps(doc))
                with self.assertRaises((a.LocalAuditError,OSError)):
                    a.verify_local(path)

    def test_v2_unsealed_enospc_midsecond_segment(self):
        import errno
        original = os.write
        def fail_second(fd,data):
            if os.readlink(f"/proc/self/fd/{fd}").endswith("kernel.stdout.part-0001.bin"):
                original(fd,data[:7]); raise OSError(errno.ENOSPC,"fixture")
            return original(fd,data)
        with patch.object(a.os,"write",side_effect=fail_second):
            with self.assertRaises(OSError):
                self.segmented(programs={"kernel":"import os; os.write(1,b'x'*9000)"})
        path, = self.base.iterdir()
        v = a.verify_local(path)
        self.assertFalse(v["integrity_verified"])
        self.assertEqual(v["raw_bytes_unsealed"],4103)
        self.assertEqual(v["outcomes"],[["kernel","INTERRUPTED_UNSEALED"]])
        self.assertEqual((path/"kernel.stdout.part-0001.bin").read_bytes(),b'x'*7)
        (path/"kernel.stdout.part-0000.bin").unlink()
        with self.assertRaises(a.LocalAuditError): a.verify_local(path)

    def test_v2_fsync_failure_and_short_writes(self):
        original = os.write
        with patch.object(a.os,"write",side_effect=lambda fd,data:original(fd,data[:17])):
            self.assertTrue(a.verify_local(self.segmented())["complete"])
        before = set(self.base.iterdir())
        sync = os.fsync
        def fail(fd):
            if os.readlink(f"/proc/self/fd/{fd}").endswith("kernel.stdout.part-0000.bin"):
                raise OSError("fixture fsync")
            return sync(fd)
        with patch.object(a.os,"fsync",side_effect=fail):
            with self.assertRaises(OSError): self.segmented()
        path, = set(self.base.iterdir())-before
        self.assertFalse(a.verify_local(path)["integrity_verified"])
        self.assertEqual(a.verify_local(path)["raw_bytes_unsealed"],7)

    def test_v2_report_reads_verified_segments_not_new_commands(self):
        path = self.segmented(("interfaces",),{"interfaces":"print('[{\\\"ifname\\\":\\\"'+'x'*10000+'\\\"}]')"})
        with patch.object(a.subprocess,"Popen",side_effect=AssertionError("offline")):
            report = a.analyze_local(path)
            self.assertEqual(report,a.analyze_local(path))
        self.assertEqual(report["operations"][0]["top_level_records_observed"],1)
        self.assertEqual(report["operations"][0]["normalization_state"],"OBSERVED")
        self.assertNotIn("x"*100,json.dumps(report))

    def test_v2_pinned_page_registry_and_window(self):
        from pve_deepaudit.command import allowed
        until=1796688000; window={"node":"fixture-node","since":until-90*86400,"until":until}
        for index,op in enumerate(a.PAGE_IDS):
            argv=a._page_argv(op,window)
            self.assertTrue(allowed(("pvesh",*argv[1:])))
            self.assertEqual(argv[argv.index("--start")+1],str(index*200))
            self.assertEqual(argv[argv.index("--until")+1],str(until))
        for bad in ("../remote","x/y","--remote",""):
            with self.assertRaises(a.LocalAuditError): a._page_argv(a.PAGE_IDS[0],{**window,"node":bad})
        with self.assertRaises(PermissionError): a._page_argv(a.PAGE_IDS[0],{**window,"node":None})
        with self.assertRaises(a.LocalAuditError): self.segmented((a.PAGE_IDS[0],),page_window=window)
        with self.assertRaises(a.LocalAuditError): self.segmented(a.PAGE_IDS,page_window=None)

    def test_v2_page_run_preserves_all_pages_and_does_not_claim_snapshot(self):
        until=1796688000; window={"node":"fixture-node","since":until-90*86400,"until":until}
        task={"upid":f"UPID:fixture-node:00000001:00000002:{until:08X}:vzdump:101:fixture-private-user@pam:","node":window["node"],"type":"vzdump","starttime":until}
        programs={op:"print("+repr(json.dumps([task] if i==0 else []))+")" for i,op in enumerate(a.PAGE_IDS)}
        path=self.segmented(a.PAGE_IDS,programs,page_window=window)
        v=a.verify_local(path); self.assertTrue(v["complete"])
        self.assertEqual(v["page_window"],window)
        report=a.analyze_local(path)
        self.assertEqual(report["pagination"],{"status":"WINDOW_END_OBSERVED_NOT_SNAPSHOT","page_counts_observed":[1,0,0,0,0],"snapshot_complete":False})
        self.assertNotIn("fixture-private-user@pam",json.dumps(report))
        self.assertEqual(len(list(path.glob("backup-task-page-*.result.json"))),5)

    def test_v2_page_duplicate_gap_wrong_node_and_full_limit(self):
        until=1796688000; window={"node":"fixture","since":until-90*86400,"until":until}
        def rows(offset,count):
            return json.dumps([{"upid":f"UPID:fixture:{i:08X}:00000002:{until:08X}:vzdump:101:fixture@pam:","node":"fixture","type":"vzdump","starttime":until} for i in range(offset,offset+count)]).encode()
        pages={op:rows(i*200,200) for i,op in enumerate(a.PAGE_IDS)}
        self.assertEqual(a._assess_pages(pages,window)["status"],"PAGE_LIMIT_REACHED")
        for bad in (rows(0,200),b"[]",b"not-json",rows(200,201),rows(200,200).replace(b'fixture',b'other')):
            self.assertEqual(a._assess_pages({**pages,a.PAGE_IDS[1]:bad},window)["status"],"PARTIAL")
        del pages[a.PAGE_IDS[2]]
        self.assertIsNone(a._assess_pages(pages,window)["page_counts_observed"][2])
        self.assertFalse(a._assess_pages(pages,window)["snapshot_complete"])

    def test_local_upid_qualification_rejects_contradictions_and_aliases(self):
        # Independent fixed upstream-format vectors; no product parser builds expectations.
        window = {"node": "fixture", "since": 1700000000, "until": 1700000000 + 90*86400}
        row = {"upid": "UPID:fixture:000000AB:10000000A:6553F101:vzdump:101:private-user@pam:",
               "node": "fixture", "type": "vzdump", "starttime": 1700000001}
        def assess(rows):
            pages = {op: b"[]" for op in a.PAGE_IDS}
            pages[a.PAGE_IDS[0]] = json.dumps(rows).encode()
            return a._assess_pages(pages, window)
        for upid in (row["upid"], row["upid"].replace("10000000A", "0000000A")):
            result = assess([{**row, "upid": upid}])
            self.assertEqual(result, {"status": "WINDOW_END_OBSERVED_NOT_SNAPSHOT",
                                      "page_counts_observed": [1, 0, 0, 0, 0], "snapshot_complete": False})
        for upid in ("opaque", row["upid"].replace("10000000A", "010000000A"),
                     row["upid"].replace("UPID:fixture:", "UPID:other:"),
                     row["upid"].replace(":vzdump:", ":qmstart:"),
                     row["upid"].replace("6553F101", "6553F102"),
                     row["upid"].replace("private-user", "private/user"), row["upid"][:-1]):
            with self.subTest(upid=upid):
                result = assess([{**row, "upid": upid}])
                self.assertEqual(result["status"], "PARTIAL")
                self.assertIsNone(result["page_counts_observed"][0])
                self.assertFalse(result["snapshot_complete"])
        alias = {**row, "upid": row["upid"].replace("000000AB", "000000ab").replace("10000000A", "10000000a")}
        self.assertEqual(assess([row, alias])["status"], "PARTIAL")
        # Same pstart value with a different accepted width must not evade detection.
        narrow = {**row, "upid": row["upid"].replace("10000000A", "0000000A")}
        wide = {**row, "upid": row["upid"].replace("10000000A", "00000000a")}
        self.assertEqual(assess([narrow, wide])["status"], "PARTIAL")

    def test_local_upid_technical_counts_reject_conflicting_evidence(self):
        until = 1796688000
        window = {"node": "fixture", "since": until-90*86400, "until": until}
        row = {"upid": f"UPID:fixture:000000AB:10000000A:{until:08X}:vzdump:101:private-user@pam:",
               "node": "fixture", "type": "vzdump", "starttime": until}
        for records, expected in (([row], 1), ([{**row, "upid": row["upid"].replace(":vzdump:", ":qmstart:")}], None),
                                  ([row, {**row, "upid": row["upid"].replace("000000AB", "000000ab")}], None)):
            with self.subTest(expected=expected):
                programs = {op: "print("+repr(json.dumps(records if i == 0 else []))+")" for i, op in enumerate(a.PAGE_IDS)}
                raw = self.segmented(a.PAGE_IDS, programs, page_window=window)
                before = {p.name: p.read_bytes() for p in raw.iterdir()}
                technical = a._host_technical(raw, a.verify_local(raw))
                self.assertEqual(technical["backup_page_validation"][0]["validated_records"], expected)
                self.assertNotIn("private-user@pam", json.dumps(technical))
                self.assertEqual({p.name: p.read_bytes() for p in raw.iterdir()}, before)

    def test_local_upid_reported_process_identity_types_and_values(self):
        # Fixed independent vectors include the official nine-digit pstart form.
        window = {"node": "fixture", "since": 1700000000, "until": 1700000000 + 90*86400}
        row = {"upid": "UPID:fixture:000000AB:10000000A:6553F101:vzdump:101:private-user@pam:",
               "node": "fixture", "type": "vzdump", "starttime": 1700000001}
        for fields in ({}, {"pid": 171}, {"pstart": 4294967306}, {"pid": 171, "pstart": 4294967306}):
            with self.subTest(valid=fields):
                pages = {op: json.dumps([{**row, **fields}] if i == 0 else []).encode()
                         for i, op in enumerate(a.PAGE_IDS)}
                self.assertEqual(a._assess_pages(pages, window),
                                 {"status": "WINDOW_END_OBSERVED_NOT_SNAPSHOT", "page_counts_observed": [1, 0, 0, 0, 0], "snapshot_complete": False})
        for field, expected in (("pid", 171), ("pstart", 4294967306)):
            for invalid in (expected + 1, -1, True, False, str(expected), float(expected), None, [], {}):
                with self.subTest(field=field, invalid=invalid):
                    pages = {op: json.dumps([{**row, field: invalid}] if i == 0 else []).encode()
                             for i, op in enumerate(a.PAGE_IDS)}
                    self.assertEqual(a._assess_pages(pages, window),
                                     {"status": "PARTIAL", "page_counts_observed": [None, 0, 0, 0, 0], "snapshot_complete": False})

    def test_local_upid_reported_process_identity_raw_and_technical(self):
        until = 1796688000
        window = {"node": "fixture", "since": until-90*86400, "until": until}
        row = {"upid": f"UPID:fixture:000000AB:10000000A:{until:08X}:vzdump:101:private-user@pam:",
               "node": "fixture", "type": "vzdump", "starttime": until}
        for fields, expected in (({}, 1), ({"pid": 171, "pstart": 4294967306}, 1),
                                 ({"pid": 172}, None), ({"pstart": 4294967307}, None),
                                 ({"pid": 171.0}, None), ({"pstart": None}, None)):
            with self.subTest(fields=fields):
                programs = {op: "print("+repr(json.dumps([{**row, **fields}] if i == 0 else []))+")"
                            for i, op in enumerate(a.PAGE_IDS)}
                raw = self.segmented(a.PAGE_IDS, programs, page_window=window)
                before = {p.name: p.read_bytes() for p in raw.iterdir()}
                verdict = a.verify_local(raw)
                self.assertTrue(verdict["integrity_verified"])
                self.assertTrue(verdict["complete"])  # capture complete != qualified observation
                assessment = a.analyze_local(raw)["pagination"]
                self.assertEqual(assessment["page_counts_observed"], [expected, 0, 0, 0, 0])
                self.assertEqual(assessment["status"], "PARTIAL" if expected is None else "WINDOW_END_OBSERVED_NOT_SNAPSHOT")
                self.assertFalse(assessment["snapshot_complete"])
                technical = a._host_technical(raw, verdict)
                self.assertEqual(technical["backup_page_validation"][0]["validated_records"], expected)
                self.assertNotIn("private-user@pam", json.dumps(technical))
                self.assertEqual({p.name: p.read_bytes() for p in raw.iterdir()}, before)

    def test_local_upid_casefold_duplicate_keys_are_not_validated(self):
        until = 1796688000
        window = {"node": "fixture", "since": until-90*86400, "until": until}
        row = {"upid": f"UPID:fixture:000000AB:10000000A:{until:08X}:vzdump:101:private-user@pam:",
               "node": "fixture", "type": "vzdump", "starttime": until, "status": "OK"}
        for records, expected in (([row], 1), ([{**row, "Status": "RUNNING"}], None),
                                  ([{**row, "metadata": {"Label": "private-a", "label": "private-b"}}], None)):
            with self.subTest(expected=expected, nested="metadata" in records[0]):
                pages = {op: json.dumps(records if i == 0 else []).encode() for i, op in enumerate(a.PAGE_IDS)}
                assessment = a._assess_pages(pages, window)
                self.assertEqual(assessment["status"], "WINDOW_END_OBSERVED_NOT_SNAPSHOT" if expected else "PARTIAL")
                self.assertEqual(assessment["page_counts_observed"][0], expected)
                self.assertFalse(assessment["snapshot_complete"])
                programs = {op: "print("+repr(page.decode())+")" for op, page in pages.items()}
                raw = self.segmented(a.PAGE_IDS, programs, page_window=window)
                before = {p.name: p.read_bytes() for p in raw.iterdir()}
                technical = a._host_technical(raw, a.verify_local(raw))
                self.assertEqual(technical["backup_page_validation"][0]["validated_records"], expected)
                self.assertNotIn("private-user@pam", json.dumps(technical))
                self.assertNotIn("private-a", json.dumps(technical))
                self.assertEqual({p.name: p.read_bytes() for p in raw.iterdir()}, before)

    def test_v2_local_node_link_consensus_and_drift_no_execution(self):
        with patch.object(a.socket,"gethostname",return_value="fixture.example"), patch.object(a.os,"readlink",return_value="nodes/fixture"):
            self.assertEqual(a._local_node(),"fixture")
        with patch.object(a.socket,"gethostname",return_value="fixture.example"), patch.object(a.os,"readlink",return_value="nodes/other"):
            self.assertIsNone(a._local_node())
        with patch.object(a.os,"geteuid",return_value=1000),patch.object(a,"_run") as runner:
            with self.assertRaises(a.LocalAuditError): a.run_segmented_local(self.base)
            runner.assert_not_called()

    def test_v2_safe_export_allowlist_and_no_raw_fingerprints(self):
        path=self.segmented(programs={"kernel":"print('fixture-secret-token=DO-NOT-SHARE')"})
        before={p.name:p.read_bytes() for p in path.iterdir()}; output=self.base/"safe";output.mkdir(mode=0o700)
        with patch.object(a.subprocess,"Popen",side_effect=AssertionError("offline")):
            bundle=a.write_local_safe_bundle(path,output)
        doc=a.verify_local_safe_bundle(bundle); text=json.dumps(doc)
        self.assertFalse(doc["raw_included"])
        self.assertEqual(doc["operations"],[{"operation":"kernel","state":"SUCCESS"}])
        for private in ("fixture-secret",path.name,str(path),a.verify_local(path)["source_observed_sha256"],a.verify_local(path)["sealed_evidence"]["kernel"]["stdout"]["sha256"]):
            self.assertNotIn(private,text)
        self.assertRegex(doc["run_ref"],r"^[0-9a-f]{32}$")
        self.assertEqual({p.name:p.read_bytes() for p in path.iterdir()},before)
        self.assertEqual(stat.S_IMODE(bundle.stat().st_mode),0o700)
        self.assertEqual(stat.S_IMODE((bundle/"safe-coverage.json").stat().st_mode),0o600)
        doc["operations"][0]["raw"]="secret";(bundle/"safe-coverage.json").write_text(json.dumps(doc))
        with self.assertRaises(a.LocalAuditError): a.verify_local_safe_bundle(bundle)

    def test_v2_safe_export_denies_unsealed_tampered_and_path_conflict(self):
        path=self.segmented(); output=self.base/"safe";output.mkdir(mode=0o700)
        with self.assertRaises(a.LocalAuditError): a.write_local_safe_bundle(path,path)
        (path/"summary.json").unlink()
        with self.assertRaises(a.LocalAuditError): a.write_local_safe_bundle(path,output)
        self.assertEqual(list(output.iterdir()),[])
        other=self.segmented();(other/"kernel.stdout.part-0000.bin").write_bytes(b"tampered")
        with self.assertRaises(a.LocalAuditError): a.write_local_safe_bundle(other,output)
        self.assertEqual(list(output.iterdir()),[])

    def test_v2_safe_export_failure_preserves_raw(self):
        path=self.segmented(); before={p.name:p.read_bytes() for p in path.iterdir()}
        output=self.base/"safe";output.mkdir(mode=0o700)
        with patch.object(a,"_publish",side_effect=OSError("fixture disk")):
            with self.assertRaises(OSError):a.write_local_safe_bundle(path,output)
        self.assertEqual({p.name:p.read_bytes() for p in path.iterdir()},before)
        failed,=output.iterdir()
        with self.assertRaises(a.LocalAuditError):a.verify_local_safe_bundle(failed)

    def test_v2_qga_host_and_guest_truncation_are_distinct(self):
        base={"exited":True,"exitcode":0,"out-data":"fixture","err-data":"","out-truncated":False,"err-truncated":False}
        def state(**changes):return a.qga_transport_state(json.dumps({**base,**changes}).encode())
        self.assertEqual(state(),"SUCCESS")
        self.assertEqual(state(**{"out-truncated":True}),"GUEST_OUTPUT_TRUNCATED")
        self.assertEqual(state(**{"err-truncated":True}),"GUEST_OUTPUT_TRUNCATED")
        self.assertEqual(state(exitcode=3),"COMMAND_FAILED")
        self.assertEqual(state(exited=False),"UNKNOWN")
        self.assertEqual(state(signal=9),"UNKNOWN")
        self.assertEqual(state(**{"out-truncated":None}),"UNKNOWN")
        self.assertEqual(a.qga_transport_state(b'{"exited":true,"exited":false}'),"UNKNOWN")
        self.assertEqual(a.qga_transport_state(json.dumps(base).encode('utf-16')),"UNKNOWN")

    def test_v2_guest_candidate_reuses_reviewed_registry_without_execution(self):
        from pve_deepaudit.admin_readonly_runtime import Operation
        nodes=[{"node":"fixture","status":"online"}]
        resources=[{"node":"fixture","type":"lxc","vmid":101,"status":"running"},{"node":"fixture","type":"qemu","vmid":102,"status":"running"},{"node":"fixture","type":"lxc","vmid":103,"status":"stopped"}]
        with patch.object(a.subprocess,"Popen",side_effect=AssertionError("candidate only")):
            candidate=a.guest_route_candidate(nodes,resources,"fixture","101",Operation.KERNEL)
            self.assertEqual(candidate["state"],"CANDIDATE_ONLY")
            self.assertEqual(candidate["argv"],("/usr/sbin/pct","exec","101","--","/usr/bin/uname","-srm"))
            self.assertEqual(a.guest_route_candidate(nodes,resources,"fixture","102",Operation.KERNEL)["state"],"UNSUPPORTED")
            self.assertEqual(a.guest_route_candidate(nodes,resources,"fixture","102",Operation.KERNEL,frozenset({"guest-exec","guest-exec-status"}))["state"],"CANDIDATE_ONLY")
            self.assertEqual(a.guest_route_candidate(nodes,resources,"fixture","103",Operation.KERNEL)["state"],"GUEST_STOPPED")
            self.assertIsNone(a.guest_route_candidate(nodes,resources,"fixture","101","/bin/sh")["argv"])
            with self.assertRaises(ValueError):a.guest_route_candidate(nodes,resources+resources,"fixture","101",Operation.KERNEL)

    def test_v2_resource_wrapper_real_synthetic_child(self):
        def resolver(op):
            return a._resource_argv((sys.executable,"-I","-B","-c","import resource,json; print(json.dumps([resource.getrlimit(x) for x in (resource.RLIMIT_AS,resource.RLIMIT_NOFILE,resource.RLIMIT_CORE,resource.RLIMIT_CPU)]))"))
        limits=dict(timeout=5,whole_timeout=10,per_command_bytes=8192,total_bytes=8192,reserve=0,segment_bytes=4096)
        def assert_unavailable():
            with patch.object(a.subprocess,"Popen",side_effect=AssertionError("missing wrapper must never execute")):
                path=a._run(self.base,("kernel",),resolver,**limits)
            verdict=a.verify_local(path)
            self.assertTrue(verdict["integrity_verified"])
            self.assertFalse(verdict["complete"])
            self.assertEqual(verdict["outcomes"],[["kernel","TOOL_MISSING"]])
            self.assertEqual(verdict["raw_bytes_sealed"],0)
        # Exercise fail-closed behavior on every runner; reviewed Worker rootfs
        # deliberately lacks prlimit, so exercise actual absence there as well.
        with patch.object(a,"_trusted_vector",side_effect=FileNotFoundError("fixture missing wrapper")):
            assert_unavailable()
        if not Path('/usr/bin/prlimit').is_file():
            assert_unavailable()
            return
        path=a._run(self.base,("kernel",),resolver,timeout=5,whole_timeout=10,per_command_bytes=8192,total_bytes=8192,reserve=0,segment_bytes=4096)
        self.assertTrue(a.verify_local(path)["complete"])
        self.assertEqual(json.loads((path/"kernel.stdout.part-0000.bin").read_bytes()),[[1073741824,1073741824],[256,256],[0,0],[300,300]])

    def test_v2_stop_does_not_signal_reaped_leader(self):
        from types import SimpleNamespace
        with patch.object(a.os,"killpg") as kill,patch.object(a.os,"waitid",side_effect=ChildProcessError):
            self.assertEqual(a._stop(SimpleNamespace(pid=123,returncode=0)),0)
            self.assertIsNone(a._stop(SimpleNamespace(pid=123,returncode=None)))
            kill.assert_not_called()

    def test_v2_cli_safe_and_collection_root_gate(self):
        from contextlib import redirect_stdout,redirect_stderr
        from io import StringIO
        from pve_deepaudit.cli import main
        path=self.segmented();output=self.base/"safe";output.mkdir(mode=0o700)
        with patch.object(a.subprocess,"Popen",side_effect=AssertionError("offline")),redirect_stdout(StringIO()),redirect_stderr(StringIO()):
            self.assertEqual(main(["local-safe-bundle",str(path),"--output",str(output)]),0)
            bundle,=output.iterdir();self.assertEqual(main(["local-safe-verify",str(bundle)]),0)
            with patch.object(a.os,"geteuid",return_value=1000):
                self.assertEqual(main(["local-audit","--output",str(output)]),2)

    def test_v2_incremental_json_array_utf8_and_malformed(self):
        raw='[ {"x":"한국어"}, {"nested":[1,2]} ] '.encode()
        self.assertEqual(a._array_count(raw[i:i+1] for i in range(len(raw))),2)
        self.assertEqual(a._array_count([b' [',b' ] ']),0)
        for raw in (b'[{"x":1},]',b'[{"x":1}{"y":2}]',b'[{"x":1,"x":2}]',b'[{"x":NaN}]',b'[{"x":1}] {}',b'[{"x":1}',b'[1]',b'[]\xff'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):a._array_count([raw])
        with self.assertRaises(a._RowParseLimit):a._array_count([b'[{"x":"'+b'x'*(a.ROW_PARSE_CAP+1)+b'"}]'])

    def test_v2_large_json_array_analysis_beyond_old_parse_cap(self):
        program="import json; print(json.dumps([{'label':'x'*1024} for _ in range(4500)]))"
        path=self.segmented(("interfaces",),{"interfaces":program},segment_bytes=1024*1024,
                            per_command_bytes=8*1024*1024,total_bytes=8*1024*1024,timeout=30,whole_timeout=60)
        self.assertGreater(a.verify_local(path)["raw_bytes_sealed"],a.PARSE_CAP)
        report=a.analyze_local(path)
        self.assertEqual(report["operations"][0]["normalization_state"],"OBSERVED")
        self.assertEqual(report["operations"][0]["top_level_records_observed"],4500)
        self.assertFalse(report["full_inventory_verified"])

    def test_v2_safe_guest_inventory_reuses_projector_and_minimizes(self):
        source=[{"type":"qemu","vmid":123456789,"name":"fixture-secret-name","status":"running","node":"fixture-private-node"},
                {"type":"lxc","vmid":987654321,"status":"unrecognized","notes":"fixture-private-note"}]
        path=self.segmented(("pve-guests",),{"pve-guests":"print("+repr(json.dumps(source))+")"})
        out=self.base/"safe";out.mkdir(mode=0o700)
        doc=a.verify_local_safe_bundle(a.write_local_safe_bundle(path,out))
        self.assertEqual(doc["guest_inventory"]["state"],"OBSERVED")
        self.assertEqual([x["state"] for x in doc["guest_inventory"]["rows"]],["running","unknown"])
        for secret in ("123456789","987654321","fixture-secret-name","fixture-private-node","fixture-private-note"):
            self.assertNotIn(secret,json.dumps(doc))
        self.assertFalse(doc["full_inventory_verified"])
        self.assertTrue(doc["planned_commands_succeeded"])
        self.assertNotEqual(doc["run_ref"],a.verify_local_safe_bundle(a.write_local_safe_bundle(path,out))["run_ref"])

    def test_v2_safe_guest_projection_failure_fails_closed(self):
        source=[{"type":"qemu","vmid":101,"status":"running"}]*2
        path=self.segmented(("pve-guests",),{"pve-guests":"print("+repr(json.dumps(source))+")"})
        out=self.base/"safe";out.mkdir(mode=0o700)
        with self.assertRaises(a.LocalAuditError):a.write_local_safe_bundle(path,out)
        self.assertEqual(list(out.iterdir()),[])
        self.assertTrue(a.verify_local(path)["integrity_verified"])
        other=self.segmented(("pve-guests",),{"pve-guests":FileNotFoundError()})
        doc=a.verify_local_safe_bundle(a.write_local_safe_bundle(other,out))
        self.assertEqual(doc["guest_inventory"],{"state":"UNKNOWN","rows":[]})


    # UC guest route fixtures: the production argv is derived and checked but
    # only a fixed synthetic Python child is ever launched on the test runner.
    def guest_fixture(self, resources=None, alter=None, *, per=1024*1024, total=16*1024*1024, real=False, local_mode=False, partition=False, host_programs=None, extended_host=False, metadata=False, schedule=None, qga_metadata=False, control_host=False, maximum_host=False, real_ops=(), guest_runtime_paths=False, identity_host=False, personal_extended=False):
        if real_ops:
            self.assertFalse(local_mode or real)
        if resources is None:
            resources = [{"vmid": 101, "type": "lxc", "node": "fixture", "status": "running"},
                         {"vmid": 102, "type": "qemu", "node": "fixture", "status": "stopped"}]
        programs = {**(host_programs or {}), "pve-guests": "print(" + repr(json.dumps(resources)) + ")"}
        if extended_host or control_host or maximum_host:
            ops = (*a.REGISTRY, *a.HOST_DOMAIN_REGISTRY, *a.HOST_EXTRA_REGISTRY,
                   *(a.HOST_INVENTORY_REGISTRY if control_host or maximum_host else ()),
                   *(a.HOST_CONTROL_REGISTRY if control_host or maximum_host else ()),
                   *(a.HOST_IDENTITY_REGISTRY if maximum_host else ()),
                   *(a.HOST_RUNTIME_REGISTRY if maximum_host else ()),
                   *((*a.HOST_PERSONAL_REGISTRY, *a.PERSONAL_HEALTH_IDS, *a.HOST_PERSONAL_EXTENDED_REGISTRY) if personal_extended else ()),
                   *a.PAGE_IDS, *a.TASK_DETAIL_IDS, *a.ADAPTIVE_PAGE_IDS[5:]) if maximum_host else (*a.REGISTRY,*a.HOST_DOMAIN_REGISTRY,*a.HOST_EXTRA_REGISTRY,
                   *(a.HOST_INVENTORY_REGISTRY if control_host else ()), *(a.HOST_CONTROL_REGISTRY if control_host else ()),*(a.HOST_IDENTITY_REGISTRY if identity_host else ()),*a.PAGE_IDS)
            programs = {op: programs.get(op, 'print("[]")') for op in ops}
            host = self.run_fixture(ops, programs, segment_bytes=4096, per_command_bytes=65536,
                                    page_window={"node": "fixture", "since": 1780000000-90*86400,
                                                 "until": 1780000000}, whole_timeout=90)
        else:
            host = self.run_fixture(tuple(programs), programs)
        plan = a._guest_source_plan(host, "fixture", fixture=True, partition=partition, metadata=metadata, schedule=schedule, qga_metadata=qga_metadata, guest_runtime_paths=guest_runtime_paths)
        launched = {}
        payloads = {}
        def resolver(op, fd):
            argv = a._guest_expected_argv(fd, plan, op, 4096)
            if argv is None:
                raise PermissionError("fixture guard denied")
            from pve_deepaudit.admin_readonly_runtime import _registered_admin_argv
            self.assertTrue(a._registered_local_guest_argv(argv) if partition or guest_runtime_paths else _registered_admin_argv(argv))
            launched[op] = argv
            if op == "guest-nodes":
                payload = [{"node": "fixture", "status": "online"}]
            elif op == "guest-resources":
                payload = resources
            elif op.endswith("-config"):
                payload = {"digest": "a" * 40}
            elif op.endswith("-status"):
                payload = {"status": "running", "pid": 900, "uptime": 300}
            elif op.endswith("-capabilities"):
                payload = {"supported_commands": [{"name": name, "enabled": True} for name in
                           ("guest-exec", "guest-exec-status")]}
            elif argv[:3] == ("/usr/sbin/qm", "guest", "cmd"):
                payload = {"get-osinfo": {"id":"mswindows", "name":"PRIVATE-OS"},
                           "network-get-interfaces": [{"name":"PRIVATE-INTERFACE"}],
                           "get-fsinfo": [{"name":"PRIVATE-DISK", "mountpoint":"PRIVATE-MOUNT", "type":"ntfs", "disk":[]}],
                           "get-vcpus": [{"logical-id":0,"online":True}, {"logical-id":1,"online":False}]}[argv[-1]]
            else:
                probe = next(p for p in (*a.GUEST_PROBES, *a.DEB_PAGES, *a.GUEST_METADATA_PROBES, a.GUEST_RUNTIME_PROBE, *a.GUEST_APPLIANCE_REGISTRY) if op.endswith("-" + p + "-read"))
                payload = {"kernel": "Linux 6.8.0 amd64\n", "os": 'ID=debian\nVERSION_ID="12"\n',
                           "packages": "bash\t5.2\tamd64\tii \tlibc6\n",
                           "service-files": "ssh.service enabled\n", "service-units": "ssh.service loaded active running\n",
                           "timer-files": "apt-daily.timer enabled\n", "timer-units": "apt-daily.timer loaded active waiting\n",
                           "process-names": "systemd\nsshd\nsshd\n",
                           "process-executables": "1 /usr/bin/python3\n2 /opt/PRIVATE-EXE\n",
                           "interfaces": '[{"ifindex":1,"ifname":"PRIVATE-META"}]',
                           "listeners": "tcp LISTEN 0 128 192.0.2.5:22 0.0.0.0:*\n",
                           "mountinfo": "24 1 8:1 / /private-mount rw - ext4 /dev/sda1 rw\n",
                           **{key:"[]" for key in a.GUEST_APPLIANCE_REGISTRY},
                           **{page: a.DEB_GROUPS[i][0] + "fixture\t1\tamd64\tii \t\n" for i, page in enumerate(a.DEB_PAGES)}}[probe]
                if argv[0] == "/usr/sbin/qm":
                    payload = {"exited": 1, "exitcode": 0, "out-data": payload,
                               "out-truncated": 0, "err-truncated": 0}
            if alter:
                payload = alter(op, payload)
            if isinstance(payload, Exception):
                raise payload
            raw = payload if isinstance(payload, bytes) else (payload if isinstance(payload, str) else json.dumps(payload)).encode()
            payloads[op] = raw
            if local_mode:
                return (*a.RESOURCE_WRAPPER, *argv)
            return (sys.executable, "-I", "-B", "-c", "import os; os.write(1," + repr(raw) + ")")
        original_capture = a._capture
        real_calls = []
        def synthetic_capture(folder, prefix, argv, *, timeout, cap, reserve, segment_bytes):
            if prefix in real_ops:
                self.assertEqual(argv[:4], (sys.executable, "-I", "-B", "-c"))
                real_calls.append(prefix)
                return original_capture(folder, prefix, argv, timeout=timeout, cap=cap,
                                        reserve=reserve, segment_bytes=segment_bytes)
            # Reuse actual segmented sink for fast orchestration/fault fixtures.
            # No PVE/QGA/pct subprocess is started; positive real fixtures use
            # the genuine capture engine with a fixed Python child.
            payload = payloads[prefix]
            retained = payload[:cap]
            streams = {}
            for name, data in (("stdout", retained), ("stderr", b"")):
                sink = a._SegmentSink(folder, prefix + "." + name, segment_bytes)
                try:
                    sink.append(data)
                    sink.finish()
                    streams[name] = {"bytes": len(data), "discarded_bytes": len(payload)-len(retained) if name=="stdout" else 0,
                                     "sha256": a.hashlib.sha256(data).hexdigest(), "parts": sink.parts}
                finally:
                    sink.close()
            return {"state": "SUCCESS" if len(retained)==len(payload) else "OUTPUT_TRUNCATED",
                    "returncode":0,"execution_uncertain":False,"streams":streams}
        def run():
            return a._run(self.base, a._guest_operations(plan), resolver, timeout=schedule["timeout"] if schedule else 10,
                          whole_timeout=schedule["whole_timeout"] if schedule else 600,
                          per_command_bytes=per, total_bytes=total, reserve=0, segment_bytes=4096, guest_plan=plan,
                          execution_mode="LOCAL_HOST" if local_mode else "SYNTHETIC_FIXTURE")
        if real:
            self.assertFalse(local_mode)
            path = run()
        elif real_ops:
            with patch.object(a, "_capture", side_effect=synthetic_capture):
                path = run()
            self.assertEqual(real_calls, list(real_ops))
        else:
            with patch.object(a, "_capture", side_effect=synthetic_capture), patch.object(a.subprocess,"Popen",side_effect=AssertionError("live command prohibited")):
                path = run()
        return host, path, launched

    def test_guest_runtime_fixed_guarded_paths_and_replay(self):
        resources = [{"vmid":101,"type":"lxc","node":"fixture","status":"running"},
                     {"vmid":102,"type":"qemu","node":"fixture","status":"running"}]
        def alter(op, payload):
            if op.endswith("-packages-read"):
                packages = "procps\t1\tamd64\tii \t\n"
                return {**payload, "out-data": packages} if isinstance(payload, dict) else packages
            for suffix,value in (("service-files-read","docker.service enabled\n"),
                                 ("service-units-read","docker.service loaded active running\n"),
                                 ("process-executables-read","1 /usr/bin/python3\n2 /opt/PRIVATE-EXE\n3 /usr/bin/dockerd\n")):
                if op.endswith(suffix):
                    return {**payload,"out-data":value} if isinstance(payload,dict) else value
            return payload
        host, guest, calls = self.guest_fixture(resources, alter, metadata=True, qga_metadata=True,
            guest_runtime_paths=True, real_ops=("g000-process-executables-read", "g001-process-executables-read"))
        vector = ("/usr/bin/ps", "-ww", "-e", "-o", "pid=", "-o", "exe=")
        self.assertEqual(calls["g000-process-executables-read"], ("/usr/sbin/pct", "exec", "101", "--", *vector))
        self.assertEqual(calls["g001-process-executables-read"], ("/usr/sbin/qm", "guest", "exec", "102", "--synchronous", "1", "--timeout", "8", "--", *vector))
        from pve_deepaudit.admin_readonly_runtime import _registered_admin_argv
        for key in ("g000-process-executables-read", "g001-process-executables-read"):
            argv = calls[key]
            self.assertFalse(_registered_admin_argv(argv))
            self.assertFalse(a._registered_local_guest_argv((*argv[:-1], "args=")))
            self.assertFalse(a._registered_local_guest_argv((*argv, "--help")))
        verdict = a.verify_local(guest)
        self.assertTrue(verdict["integrity_verified"])
        self.assertEqual(verdict["guest_plan"]["runtime_profile"], "linux-executable-path-v1")
        self.assertTrue(a.verify_guest_origin(guest, host))
        for row in a.analyze_guest_local(guest)["guests"]:
            self.assertEqual(row["observations"]["runtime_executables"], {
                "state":"OBSERVED", "rows_observed":3,"qualified_paths":3,"unqualified_paths":0,
                "path_categories":{"SYSTEM":2,"OPT":1},"runtime_basename_counts":{"python3":1,"dockerd":1},
                "process_identity_verified":False,"application_binding_verified":False,"complete_inventory_verified":False})
            relation=row["runtime_service_label_observation"]
            self.assertEqual(relation["rows"],[{"runtime_label":"docker","reported_executable_count":1,"active_unit_label_observed":True,"both_labels_observed":True}])
            self.assertFalse(relation["service_process_binding_verified"])
        out = self.base / "out"; out.mkdir(mode=0o700)
        with patch.object(a.subprocess, "Popen", side_effect=AssertionError("offline only")):
            report = a.write_local_combined_report(host, guest, out)
            self.assertTrue(a.verify_local_combined_report(report, host, guest)["integrity_verified"])
            safe = a.write_local_combined_safe(host, guest, out)
            self.assertTrue(a.verify_local_combined_safe(safe)["structure_verified"])
        for f in (*report.iterdir(), *safe.iterdir()):
            self.assertNotIn("PRIVATE-EXE", f.read_text())
        doc = json.loads((safe / "guest-safe.json").read_text())
        self.assertEqual(doc["schema"], "pve-deepaudit-local-guest-safe-v4")
        self.assertEqual(doc["guests"][0]["probe_states"]["process-executables"], "OBSERVED")
        self.assertNotIn("runtime_executables", json.dumps(doc))
        self.assertNotIn("runtime_service_label_observation",json.dumps(doc))
        self.assertEqual(a.verify_local(guest), verdict)

    def test_guest_runtime_denied_without_package_and_postguard(self):
        def alter(op, payload):
            if op == "g000-packages-read":
                return "procps\t1\tamd64\tii \t\n"
            if op == "g000-process-executables-post-config":
                return {"digest":"b"*40}
            return payload
        host, guest, calls = self.guest_fixture(alter=alter, metadata=True, qga_metadata=True, guest_runtime_paths=True)
        self.assertIn("g000-process-executables-read", calls)
        row = a.analyze_guest_local(guest)["guests"][0]
        self.assertEqual(row["state"], "TARGET_CHANGED")
        self.assertEqual(row["observations"], {})
        host, guest, calls = self.guest_fixture(metadata=True, qga_metadata=True, guest_runtime_paths=True)
        self.assertNotIn("g000-process-executables-read", calls)
        row = a.analyze_guest_local(guest)["guests"][0]
        self.assertEqual(row["metadata_eligibility"]["process-executables"], "REQUIRED_PACKAGE_NOT_OBSERVED")
        self.assertIsNone(row["observations"]["runtime_executables"]["rows_observed"])

    def test_guest_metadata_profile_real_routes_and_private_safe(self):
        resources = [{"vmid": 101, "type": "lxc", "node": "fixture", "status": "running"},
                     {"vmid": 102, "type": "qemu", "node": "fixture", "status": "running"},
                     {"vmid": 103, "type": "qemu", "node": "fixture", "status": "stopped"}]
        def alter(op, payload):
            names = ("procps", "iproute2", "coreutils")
            if op == "g000-packages-read":
                return "".join(name+"\t1\tamd64\tii \t\n" for name in names)
            if op.startswith("g001-package-page-") and op.endswith("-read"):
                page = int(op.split("-")[-2])
                return {**payload, "out-data": "".join(name+"\t1\tamd64\tii \t\n" for name in names if name[0] in a.DEB_GROUPS[page])}
            return payload
        host, guest, calls = self.guest_fixture(resources, alter, partition=True, metadata=True, local_mode=True)
        verdict = a.verify_local(guest)
        self.assertTrue(verdict["integrity_verified"])
        self.assertEqual(verdict["guest_plan"]["metadata_profile"], "linux-metadata-v1")
        # Exact Local argv replay verified above. A synthetic host must not
        # be linked to a LOCAL_HOST guest; use a same-mode fixture for reports.
        with self.assertRaises(a.LocalAuditError): a.verify_guest_origin(guest, host)
        host, guest, calls = self.guest_fixture(resources, alter, partition=True, metadata=True)
        verdict = a.verify_local(guest)
        self.assertTrue(a.verify_guest_origin(guest, host))
        literal = {"process-names": ("/usr/bin/ps", "-e", "-o", "comm="),
                   "interfaces": ("/usr/sbin/ip", "-j", "link", "show"),
                   "listeners": ("/usr/bin/ss", "-H", "-lntu"),
                   "mountinfo": ("/bin/cat", "/proc/self/mountinfo")}
        from pve_deepaudit.admin_readonly_runtime import COMMAND_SECONDS
        for probe, argv in literal.items():
            self.assertEqual(calls["g000-"+probe+"-read"], ("/usr/sbin/pct", "exec", "101", "--", *argv))
            self.assertEqual(calls["g001-"+probe+"-read"], ("/usr/sbin/qm", "guest", "exec", "102", "--synchronous", "1", "--timeout", str(COMMAND_SECONDS), "--", *argv))
        report = a.analyze_local(guest)
        for row in report["guests"][:2]:
            self.assertEqual(row["metadata_eligibility"], dict.fromkeys(literal, "ELIGIBLE"))
            expected = {"process-names": 3, "interfaces": 1, "listeners": 1, "mountinfo": 1}
            self.assertEqual(row["observations"]["linux_metadata"], {"linux-"+p: {"status": "observed", "items_observed": count} for p,count in expected.items()})
            self.assertTrue(row["bounded_stage_complete"])
        self.assertEqual(report["guests"][2]["state"], "GUEST_STOPPED")
        self.assertTrue(report["bounded_stage_complete"])
        out = self.base/"out"; out.mkdir(mode=0o700)
        with patch.object(a.subprocess, "Popen", side_effect=AssertionError("offline only")):
            private = a.write_local_combined_report(host, guest, out)
            self.assertTrue(a.verify_local_combined_report(private, host, guest)["integrity_verified"])
            safe = a.write_local_combined_safe(host, guest, out)
            self.assertTrue(a.verify_local_combined_safe(safe)["structure_verified"])
        text = "".join(f.read_text() for f in safe.iterdir())
        for marker in ("PRIVATE-META", "192.0.2.5", "/private-mount", "linux_metadata", "metadata_eligibility"):
            self.assertNotIn(marker, text)
        self.assertEqual(a.verify_local(guest), verdict)
        path = guest/"manifest.json"; doc = json.loads(path.read_text()); del doc["guest_plan"]["metadata_profile"]
        path.write_text(json.dumps(doc))
        with self.assertRaises(a.LocalAuditError): a.verify_local(guest)

    def test_expanded_guest_configuration_external_and_guarded(self):
        resources = [{"vmid": 101, "type": "lxc", "node": "fixture", "status": "running"},
                     {"vmid": 102, "type": "qemu", "node": "fixture", "status": "stopped"},
                     {"vmid": 103, "type": "lxc", "node": "fixture", "status": "running", "lock": "backup"}]
        def alter(op, payload):
            if op.startswith("g000-") and op.endswith("-config"):
                return {"digest": "a"*40, "unprivileged": 1, "mp0": "/SECRET-HOST-PATH,mp=/private,ro=1",
                        "lxc.idmap": "u 0 100000 65536\ng 0 100000 65536"}
            if op == "e000-config":
                return {"digest": "b"*40, "vmid": 102, "scsi0": "private-store:secret-volume", "hostpci0": "private-device"}
            if op == "e001-config":
                return {"digest": "c"*40, "vmid": 999}
            return payload
        host, guest, calls = self.guest_fixture(resources, alter, metadata=True, local_mode=True)
        self.assertTrue(a.verify_local(guest)["integrity_verified"])
        self.assertEqual(calls["e000-config"], ("/usr/bin/pvesh", "get", "/nodes/fixture/qemu/102/config", "--output-format", "json"))
        self.assertEqual(calls["e001-config"], ("/usr/bin/pvesh", "get", "/nodes/fixture/lxc/103/config", "--output-format", "json"))
        self.assertTrue(all(not op.startswith("g001-") for op in calls))
        report = a.analyze_local(guest)
        first, stopped, locked = report["guests"]
        self.assertEqual(first["pve_configuration"]["detail"]["mounts"], [{"key":"mp0", "kind":"bind", "readonly_configured":True, "effective_readonly":None, "readonly_proven":False}])
        self.assertEqual(first["pve_configuration"]["evidence_operations"], ["g000-kernel-pre-config", "g000-kernel-post-config"])
        self.assertEqual(stopped["pve_configuration"]["detail"]["disk_slots_declared"], 1)
        self.assertEqual(stopped["pve_configuration"]["detail"]["passthrough_slots_declared"], 1)
        self.assertEqual(locked["pve_configuration"]["state"], "PARSE_FAILED")
        self.assertEqual(locked["state"], "ACCESS_UNAVAILABLE")
        text = json.dumps(report)
        for marker in ("SECRET-HOST-PATH", "secret-volume", "private-device"):
            self.assertNotIn(marker, text)
        out = self.base/"out"; out.mkdir(mode=0o700)
        safe = a.verify_local_safe_bundle(a.write_local_safe_bundle(guest, out))
        self.assertEqual(safe["schema"], a.GUEST_SAFE_SCHEMA_V2)
        self.assertEqual([row["configuration_state"] for row in safe["guests"]], ["OBSERVED", "OBSERVED", "PARSE_FAILED"])
        self.assertNotIn("disk_slots_declared", json.dumps(safe))
        # A failed stopped config cannot certify bounded completion.
        safe["guests"][1]["configuration_state"] = "PARSE_FAILED"
        with self.assertRaises(a.LocalAuditError): a._validate_guest_safe(safe)

    def test_guest_metadata_missing_package_and_malformed_are_not_zero(self):
        def alter(op, payload):
            if op == "g000-packages-read":
                return "procps\t1\tamd64\tii \t\ncoreutils\t1\tamd64\tii \t\n"
            if op == "g000-mountinfo-read": return "malformed private path"
            return payload
        host, guest, calls = self.guest_fixture(alter=alter, metadata=True)
        row = a.analyze_local(guest)["guests"][0]
        self.assertEqual(row["operations"]["process-names"], "OBSERVED")
        self.assertEqual(row["operations"]["mountinfo"], "PARSE_FAILED")
        for probe in ("listeners", "interfaces"):
            self.assertNotIn("g000-"+probe+"-read", calls)
            self.assertEqual(row["metadata_eligibility"][probe], "REQUIRED_PACKAGE_NOT_OBSERVED")
            self.assertEqual(row["operations"][probe], "ACCESS_UNAVAILABLE")
        for probe in ("mountinfo", "listeners", "interfaces"):
            self.assertEqual(row["observations"]["linux_metadata"]["linux-"+probe], {"status": "unknown", "items_observed": None})
        self.assertFalse(row["bounded_stage_complete"])
        out = self.base/"out"; out.mkdir(mode=0o700)
        safe = a.verify_local_safe_bundle(a.write_local_safe_bundle(guest, out))
        self.assertFalse(safe["bounded_stage_complete"])
        safe["guests"][0]["bounded_stage_complete"] = True
        safe["bounded_stage_complete"] = True
        with self.assertRaises(a.LocalAuditError): a._validate_guest_safe(safe)

    def test_guest_metadata_target_change_denies_later_reads(self):
        def alter(op, payload):
            if op == "g000-packages-read":
                return "".join(name+"\t1\tamd64\tii \t\n" for name in ("procps", "iproute2", "coreutils"))
            if op == "g000-process-names-post-config": return {"digest": "b"*40}
            return payload
        _, guest, calls = self.guest_fixture(alter=alter, metadata=True)
        row = a.analyze_local(guest)["guests"][0]
        self.assertEqual(row["state"], "TARGET_CHANGED")
        self.assertEqual(row["observations"], {})
        self.assertIn("g000-process-names-read", calls)
        self.assertNotIn("g000-interfaces-read", calls)
        out = self.base/"out"; out.mkdir(mode=0o700)
        self.assertEqual(a.verify_local_safe_bundle(a.write_local_safe_bundle(guest, out))["guests"][0]["state"], "TARGET_CHANGED")

    def test_guest_v3_lxc_raw_guarded_technical_and_safe(self):
        def alter(op, payload):
            if op.endswith("packages-read"):
                return "".join(f"pkg{i}\t1.0\tamd64\tii \tlibc6\n" for i in range(1000))
            return payload
        host, path, calls = self.guest_fixture(alter=alter, real=True)
        v = a.verify_local(path)
        self.assertEqual(v["schema"], a.SCHEMA_GUEST)
        self.assertTrue(v["integrity_verified"])
        self.assertEqual(v["guest_plan"]["origin_run"], host.name)
        self.assertGreater(len(v["sealed_evidence"]["g000-packages-read"]["stdout"]["parts"]), 1)
        self.assertTrue(all(argv[0] != "/usr/sbin/qm" for argv in calls.values()))
        self.assertEqual(calls["g000-kernel-read"], ("/usr/sbin/pct", "exec", "101", "--", "/usr/bin/uname", "-srm"))
        report = a.analyze_local(path)
        self.assertTrue(report["fresh_inventory_matched"])
        self.assertFalse(report["full_inventory_verified"])
        row, stopped = report["guests"]
        self.assertEqual(row["state"], "PARTIAL")
        self.assertEqual(row["observations"]["platform"]["distribution_id"], "debian")
        self.assertEqual(len(row["observations"]["packages"]["packages"]), 1000)
        self.assertEqual(row["observations"]["systemd"]["installed"][0]["unit"], "ssh.service")
        self.assertEqual(stopped["state"], "GUEST_STOPPED")
        self.assertFalse(row["independent_incarnation_verified"])
        output = self.base/"reports"; output.mkdir(mode=0o700)
        private = a.write_local_report(path, output)
        self.assertTrue((private/"report.json").is_file())
        detail = json.loads((private/"guest-000.json").read_text())
        self.assertEqual(detail["state"], "PARTIAL")
        pages = detail["observation_pages"]["packages"]["packages"]
        self.assertEqual(pages["count"], 1000)
        self.assertGreater(len(pages["pages"]), 1)
        self.assertTrue(a.verify_local_guest_report(private,path)["integrity_verified"])
        self.assertTrue(a.verify_guest_origin(path,host))
        self.assertTrue(report["bounded_stage_complete"])
        self.assertEqual(row["budget"]["planned_operations"],35)
        self.assertGreater(row["budget"]["sealed_raw_bytes"],4096)
        with patch.object(a,"run_segmented_local",return_value=host) as h, patch.object(a,"run_guest_local",return_value=path) as g:
            # Synthetic scheduling test bypasses only the live root/cgroup entrypoint;
            # the new boundary has separate fail-closed and nesting tests below.
            outcome = a.run_local_with_guests.__wrapped__(self.base,total_bytes=16*1024*1024,per_command_bytes=1024*1024,reserve=0,segment_bytes=4096)
            self.assertEqual(outcome["state"],"BOUNDED_STAGE_COMPLETE")
            self.assertEqual(h.call_args.kwargs["total_bytes"],8*1024*1024)
            self.assertEqual(g.call_args.kwargs["total_bytes"],16*1024*1024-a.verify_local(host)["raw_bytes_sealed"])
        page = private/pages["pages"][0]["file"]
        page.write_bytes(b"{}")
        with self.assertRaises(a.LocalAuditError):a.verify_local_guest_report(private,path)
        safe = a.write_local_safe_bundle(path, output)
        doc = a.verify_local_safe_bundle(safe)
        self.assertEqual(doc["guests"][0]["packages_observed"], 1000)
        self.assertEqual(doc["guests"][0]["services_observed"], 1)
        self.assertIsNone(doc["guests"][1]["packages_observed"])
        self.assertNotIn("pkg999", json.dumps(doc))
        self.assertTrue(doc["bounded_stage_complete"])
        self.assertEqual(doc["guests"][0]["probe_states"]["kernel"],"OBSERVED")
        self.assertNotIn("ssh.service", json.dumps(doc))
        self.assertNotIn("origin_run", doc)
        self.assertNotIn("vmid", json.dumps(doc))
        self.assertNotIn(v["guest_plan"]["origin_inventory_sha256"], json.dumps(doc))

    def test_guest_v3_fresh_inventory_drift_blocks_every_target(self):
        def alter(op, payload):
            if op == "guest-resources":
                return [{**row, "status": "stopped"} for row in payload]
            return payload
        _, path, calls = self.guest_fixture(alter=alter)
        self.assertEqual(set(calls), set(a.GUEST_DISCOVERY))
        self.assertFalse(a.analyze_local(path)["fresh_inventory_matched"])
        self.assertTrue(a.verify_local(path)["integrity_verified"])

    def test_guest_v3_post_guard_drift_preserves_raw_and_blocks_later(self):
        def alter(op, payload):
            if op == "g000-kernel-post-status":
                return {**payload, "pid": 901}
            return payload
        _, path, calls = self.guest_fixture(alter=alter)
        self.assertIn("g000-kernel-read", calls)
        self.assertNotIn("g000-os-read", calls)
        self.assertIn("g000-kernel-read", a.verify_local(path)["sealed_evidence"])
        row = a.analyze_local(path)["guests"][0]
        self.assertEqual(row["state"], "TARGET_CHANGED")
        self.assertEqual(row["observations"], {})

    def test_guest_v3_interprobe_drift_denies_and_invalidates_combination(self):
        def alter(op, payload):
            if op == "g000-os-pre-status":
                return {**payload, "pid": 901}
            return payload
        _, path, calls = self.guest_fixture(alter=alter)
        self.assertNotIn("g000-os-read", calls)
        self.assertEqual(a.analyze_local(path)["guests"][0]["state"], "TARGET_CHANGED")

    def test_guest_v3_missing_guard_blocks_exec(self):
        _, path, calls = self.guest_fixture(alter=lambda op,payload: {} if op.endswith("kernel-pre-config") else payload)
        self.assertNotIn("g000-kernel-read", calls)
        self.assertEqual(a.analyze_local(path)["guests"][0]["state"], "UNKNOWN")

    def test_guest_v3_qga_capability_and_decode(self):
        resources = [{"vmid": 101, "type": "qemu", "node": "fixture", "status": "running"}]
        _, path, calls = self.guest_fixture(resources, real=True)
        self.assertEqual(calls["g000-capabilities"], ("/usr/sbin/qm", "guest", "cmd", "101", "info"))
        self.assertIn("--synchronous", calls["g000-kernel-read"])
        report = a.analyze_local(path)
        self.assertEqual(report["guests"][0]["observations"]["platform"]["distribution_id"], "debian")
        self.assertEqual(report["guests"][0]["operations"]["packages"], "OBSERVED")
        _, path, calls = self.guest_fixture(resources, lambda op,payload: {} if op.endswith("capabilities") else payload)
        self.assertNotIn("g000-kernel-read", calls)
        self.assertEqual(a.analyze_local(path)["guests"][0]["state"], "UNKNOWN")

    def test_guest_v3_qga_unknown_isolated_from_independent_lxc(self):
        resources = [{"vmid": 101, "type": "qemu", "node": "fixture", "status": "running"},
                     {"vmid": 102, "type": "lxc", "node": "fixture", "status": "running"}]
        def alter(op, payload):
            if op == "g000-kernel-read":
                return {k:v for k,v in payload.items() if k != "err-truncated"}
            return payload
        _, path, calls = self.guest_fixture(resources, alter)
        self.assertNotIn("g000-os-read", calls)
        self.assertIn("g001-os-read", calls)
        rows = a.analyze_local(path)["guests"]
        self.assertEqual(rows[0]["operations"]["kernel"], "UNKNOWN")
        self.assertEqual(rows[1]["state"], "PARTIAL")

    def test_guest_v3_qga_guest_truncation_preserves_envelope(self):
        resources = [{"vmid": 101, "type": "qemu", "node": "fixture", "status": "running"}]
        _, path, calls = self.guest_fixture(resources, lambda op,payload: {**payload,"out-truncated":1} if op == "g000-packages-read" else payload)
        row = a.analyze_local(path)["guests"][0]
        self.assertEqual(row["operations"]["packages"], "GUEST_OUTPUT_TRUNCATED")
        self.assertEqual(row["observations"]["packages"]["status"], "truncated")
        self.assertIn("g000-service-files-read", calls)
        self.assertTrue(a.verify_local(path)["integrity_verified"])

    def test_guest_v3_tampered_guard_or_raw_rejected(self):
        _, path, _ = self.guest_fixture()
        file = path/"g000-kernel-pre-config.stdout.part-0000.bin"
        file.write_bytes(b'{}')
        with self.assertRaises(a.LocalAuditError):
            a.verify_local(path)

    def test_guest_v3_plan_cap_stopped_and_invalid_selectors(self):
        plan = {"node":"fixture", "origin_run":"run-"+"a"*32, "origin_inventory_sha256":"b"*64,
                "inventory":[{"vmid":str(i),"type":"lxc","status":"running","lock":None} for i in range(100,110)]}
        self.assertEqual(len(a._guest_selected(plan)), a.GUEST_LIMIT)
        self.assertEqual(len(a._guest_operations(plan)), 2+a.GUEST_LIMIT*len(a.GUEST_PHASES)*len(a.GUEST_PROBES))
        with self.assertRaises(a.LocalAuditError):
            a._validate_plan([*a._guest_operations(plan),"shell"],v2=True,guest_plan=plan)
        with self.assertRaises(a.LocalAuditError):
            a._guest_operations({**plan,"inventory":[{**plan["inventory"][0],"vmid":"101;id"}]})

    def test_guest_v3_live_root_gate_and_fixture_origin_rejected(self):
        from pve_deepaudit.cli import main
        host = self.run_fixture(("pve-guests",), {"pve-guests":"print('[]')"})
        with self.assertRaises(a.LocalAuditError):
            a._guest_source_plan(host,"fixture")
        with patch.object(a.os,"geteuid",return_value=12345), patch.object(a.subprocess,"Popen",side_effect=AssertionError("live call")):
            self.assertEqual(main(["local-guest-audit",str(host),"--output",str(self.base)]),2)


    def test_guest_v3_exact_local_command_digest_and_weighted_budget(self):
        _, path, calls = self.guest_fixture(local_mode=True)
        v = a.verify_local(path)
        self.assertEqual(v["execution_mode"],"LOCAL_HOST")  # injected synthetic capture only
        first = v["allocations"]["guest-nodes"]
        self.assertEqual(first["allocated_bytes"], min(1024*1024, min(16*1024*1024,first["available_bytes_observed"])//(2+7*8)))
        self.assertEqual(a._weighted_share(("g000-kernel-read","g000-kernel-post-config"),0,100,True),80)
        self.assertEqual(a._guest_min_timeout((*a.RESOURCE_WRAPPER,"/usr/sbin/qm","guest","exec")),9)
        self.assertEqual(a._guest_min_timeout((*a.RESOURCE_WRAPPER,*calls["g000-kernel-read"])),0)
        result = path/"g000-kernel-read.result.json"
        doc = json.loads(result.read_text())
        self.assertEqual(doc["argv_sha256"],a._argv_digest((*a.RESOURCE_WRAPPER,*calls["g000-kernel-read"])))
        doc["argv_sha256"]="f"*64
        result.write_text(json.dumps(doc))
        with self.assertRaises(a.LocalAuditError):a.verify_local(path)

    def test_guest_v3_host_output_truncation_is_not_guest_truncation(self):
        resources=[{"vmid":101,"type":"qemu","node":"fixture","status":"running"}]
        _,path,calls=self.guest_fixture(resources,lambda op,payload: {**payload,"out-data":"x"*10000} if op=="g000-packages-read" else payload,per=4096,total=1024*1024)
        row=a.analyze_local(path)["guests"][0]
        self.assertEqual(row["operations"]["packages"],"OUTPUT_TRUNCATED")
        self.assertEqual(row["capture_states"]["packages"],"OUTPUT_TRUNCATED")
        self.assertNotIn("g000-service-files-read",calls)
        self.assertFalse(row["bounded_stage_complete"])



    def test_host_global_lock_same_inode_across_different_bases(self):
        lock = self.base / "global-lock"
        with patch.object(a, "GLOBAL_LOCK", lock):
            with a._global_lock():
                inode = lock.stat().st_ino
                with self.assertRaises(a.LocalAuditError):
                    with a._global_lock():
                        self.fail("overlapping audit")
            with a._global_lock():
                self.assertEqual(lock.stat().st_ino, inode)
        self.assertEqual(stat.S_IMODE(lock.stat().st_mode), 0o700)
        self.assertEqual(list(lock.iterdir()), [])

    def test_production_boundary_nested_once_and_fails_closed(self):
        from contextlib import contextmanager
        calls = []
        sentinel = object()
        @contextmanager
        def lock():
            calls.append("lock-enter")
            try: yield
            finally: calls.append("lock-exit")
        @contextmanager
        def session():
            calls.append("cgroup-enter")
            try: yield sentinel
            finally: calls.append("cgroup-exit")
        @a._guarded_local
        def inner():
            self.assertIs(a._BOUNDARY.get(), sentinel)
            calls.append("inner")
        @a._guarded_local
        def outer():
            inner(); inner()
        with patch.object(a.os,"geteuid",return_value=0),patch.object(a.Path,"is_dir",return_value=True),patch.object(a.threading,"active_count",return_value=1),patch.object(a,"_global_lock",lock),patch.object(a,"_cgroup_session",session):
            outer()
            self.assertEqual(calls,["lock-enter","cgroup-enter","inner","inner","cgroup-exit","lock-exit"])
            self.assertIsNone(a._BOUNDARY.get())
            with patch.object(a,"_cgroup_session",side_effect=FileNotFoundError("delegation absent")):
                with self.assertRaises(FileNotFoundError): outer()
            self.assertIsNone(a._BOUNDARY.get())
            with patch.object(a.threading,"active_count",return_value=2):
                with self.assertRaises(a.LocalAuditError): outer()

    def test_cgroup_synthetic_attach_before_exec_and_budget(self):
        # Regular fixture files emulate control readback only. No real cgroup
        # is created/modified; the child really observes attach-before-exec.
        controls=self.base/"controls";controls.mkdir(mode=0o700)
        for name,value in {"cgroup.procs":"", "cgroup.events":"populated 0\nfrozen 0\n", "cpu.stat":"usage_usec 100\n", "cgroup.kill":"0", **dict(a.CGROUP_LIMITS)}.items():
            (controls/name).write_text(value)
        fd=a._private_dir(controls)
        try:
            b=a._CgroupBoundary(fd)
            self.assertFalse(b.exhausted())
            for name,value in a.CGROUP_LIMITS.items():
                a._control_write(fd,name,value)
                self.assertEqual(a._control_read(fd,name),value)
            with self.assertRaises(a.LocalAuditError):a._control_write(fd,"memory.max","max")
            with self.assertRaises(a.LocalAuditError):a._control_write(fd,"cgroup.subtree_control","+cpu")
            token=a._BOUNDARY.set(b)
            try:
                out=a._capture(fd,"attach",(sys.executable,"-I","-B","-c", "from pathlib import Path; assert Path("+repr(str(controls/"cgroup.procs"))+").read_text() == '0'; print('joined-before-exec')"),timeout=5,cap=8192,reserve=0,segment_bytes=4096)
                self.assertEqual(out["state"],"SUCCESS")
                self.assertEqual((controls/"attach.stdout.part-0000.bin").read_bytes(),b"joined-before-exec\n")
                (controls/"cpu.stat").write_text("usage_usec "+str(100+a.CPU_BUDGET_USEC)+"\n")
                self.assertTrue(b.exhausted())
                with self.assertRaises(a.LocalAuditError):b.spawn_kwargs()
            finally:a._BOUNDARY.reset(token)
            (controls/"cgroup.events").write_text("populated 1\n")
            def kill_leaf(target,name,value):
                self.assertEqual((target,name,value),(fd,"cgroup.kill","1"))
                (controls/"cgroup.events").write_text("populated 0\n")
            with patch.object(a,"_control_write",side_effect=kill_leaf) as kill:
                self.assertTrue(b.kill());kill.assert_called_once()
            (controls/"cpu.stat").write_text("usage_usec 99\n")
            with self.assertRaises(a.LocalAuditError):b.exhausted()
        finally:os.close(fd)

    def test_cgroup_cpu_budget_stops_before_launch(self):
        from types import SimpleNamespace
        token=a._BOUNDARY.set(SimpleNamespace(exhausted=lambda: True, usage=lambda: a.CPU_BUDGET_USEC))
        try:
            with patch.object(a.subprocess,"Popen",side_effect=AssertionError("budget exhausted")):
                path=a._run(self.base,("kernel",),lambda op: (sys.executable,"-c","pass"),timeout=3,whole_timeout=10,per_command_bytes=8192,total_bytes=8192,reserve=0,segment_bytes=4096,execution_mode="LOCAL_HOST")
            v=a.verify_local(path)
            self.assertEqual(v["stop_reason"],"CPU_BUDGET")
            self.assertEqual(v["outcomes"],[["kernel","NOT_ATTEMPTED"]])
            self.assertFalse(v["complete"])
            self.assertEqual(v["containment"],a.CONTAINMENT)
            self.assertEqual(v["cpu_end_usec"],a.CPU_BUDGET_USEC)
            summary=path/"summary.json";doc=json.loads(summary.read_text());doc["cpu_end_usec"]=0;summary.write_text(json.dumps(doc))
            with self.assertRaises(a.LocalAuditError):a.verify_local(path)
        finally:a._BOUNDARY.reset(token)

    def test_v2_publish_fault_matrix(self):
        import errno
        original=a._publish
        for filename in ("manifest.json","kernel.start.json","kernel.result.json","summary.json"):
            for phase in ("write","file-fsync","rename","directory-fsync"):
                with self.subTest(filename=filename,phase=phase):
                    before=set(self.base.iterdir())
                    def failing(folder,name,doc):
                        if name!=filename:return original(folder,name,doc)
                        real_write, real_fsync, real_rename=os.write,os.fsync,a._rename_noreplace
                        def write(fd,data):
                            if phase=="write":raise OSError(errno.ENOSPC,"injected metadata write")
                            return real_write(fd,data)
                        def fsync(fd):
                            is_dir=stat.S_ISDIR(os.fstat(fd).st_mode)
                            if (phase=="file-fsync" and not is_dir) or (phase=="directory-fsync" and is_dir):raise OSError(errno.EIO,"injected checkpoint")
                            return real_fsync(fd)
                        def rename(*args,**kwargs):
                            if phase=="rename":raise OSError(errno.EIO,"injected rename")
                            return real_rename(*args,**kwargs)
                        with patch.object(a.os,"write",side_effect=write),patch.object(a.os,"fsync",side_effect=fsync),patch.object(a,"_rename_noreplace",side_effect=rename):
                            return original(folder,name,doc)
                    with patch.object(a,"_publish",side_effect=failing):
                        with self.assertRaises(OSError):self.segmented()
                    path,=set(self.base.iterdir())-before
                    verdict=a.verify_local(path)
                    self.assertFalse(verdict["integrity_verified"])
                    self.assertFalse(verdict["complete"])
                    self.assertTrue(verdict["unsealed"])
                    self.assertTrue((path/(filename+".pending")).exists())

    def test_v2_actual_sigkill_after_start_checkpoint(self):
        import select,subprocess
        program = """
import sys, signal
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, sys.argv[1])
from pve_deepaudit import local_audit as a
original = a._publish
def checkpoint(fd,name,doc):
    original(fd,name,doc)
    if name == 'kernel.start.json':
        print('READY', flush=True)
        while True: signal.pause()
with patch.object(a,'_publish',side_effect=checkpoint):
    a._run(Path(sys.argv[2]),('kernel',),lambda op:(sys.executable,'-c','pass'),timeout=3,whole_timeout=10,per_command_bytes=8192,total_bytes=8192,reserve=0,segment_bytes=4096)
"""
        proc=subprocess.Popen((sys.executable,"-I","-B","-c",program,str(Path(a.__file__).parent.parent),str(self.base)),stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        try:
            self.assertTrue(select.select([proc.stdout],[],[],10)[0])
            self.assertEqual(proc.stdout.readline(),b"READY\n")
        finally:
            proc.kill()
            proc.communicate(timeout=5)
        self.assertEqual(proc.returncode,-9)
        path,=self.base.iterdir()
        v=a.verify_local(path)
        self.assertFalse(v["integrity_verified"])
        self.assertEqual(v["outcomes"],[["kernel","INTERRUPTED_UNSEALED"]])
        self.assertFalse(v["complete"])

    def test_qga_deb_partition_guarded_source_execution_and_empty(self):
        resources=[{"vmid":101,"type":"qemu","node":"fixture","status":"running"}]
        def alter(op,payload):
            if op=="g000-package-page-0-read":
                return {"exited":1,"exitcode":1,"out-data":"","err-data":"dpkg-query: no packages found matching "+a._deb_pattern(a.DEB_PAGES[0])+"\n","out-truncated":0,"err-truncated":0}
            return payload
        host,path,calls=self.guest_fixture(resources,alter,partition=True,local_mode=True)
        self.assertNotIn("g000-packages-read",calls)
        for page in a.DEB_PAGES:
            argv=calls["g000-"+page+"-read"]
            self.assertEqual(argv[9:13],a.DEB_ENV)
            self.assertEqual(argv[-1],a._deb_pattern(page))
            self.assertTrue(a._registered_local_guest_argv(argv))
            self.assertFalse(a._registered_local_guest_argv((*argv[:-1],"*")))
            self.assertFalse(a._registered_local_guest_argv((*argv,"--admindir=/tmp")))
        report=a.analyze_guest_local(path)
        row=report["guests"][0]
        self.assertTrue(row["package_partitions"]["all_selectors_observed"])
        self.assertFalse(row["package_partitions"]["snapshot_complete"])
        self.assertEqual(len(row["observations"]["packages"]["packages"]),5)
        self.assertEqual(row["operations"]["packages"],"OBSERVED")
        # This local-mode fixture deliberately uses synthetic Host Run; origin
        # binding is tested with same-mode fixtures in the next test.
        self.assertTrue(a.verify_local(path)["integrity_verified"])

    def test_qga_partition_rejects_wrong_rows_duplicates_and_unknown_empty(self):
        values={page:("", "observed") for page in a.DEB_PAGES}
        values[a.DEB_PAGES[1]]=("zfixture\t1\tamd64\tii \t\n", "observed")
        merged,coverage=a._merge_deb_partitions(values)
        self.assertEqual(merged["status"],"partial")
        self.assertFalse(coverage["all_selectors_observed"])
        values[a.DEB_PAGES[1]]=("alpha\t1\tamd64\tii \t\n"*2,"observed")
        merged,coverage=a._merge_deb_partitions(values)
        self.assertEqual(merged["status"],"partial")
        # Both copies of an ambiguous reported identity are unqualified.
        self.assertEqual(merged["packages"], [])
        self.assertEqual(merged["malformed"], 2)
        self.assertFalse(coverage["all_selectors_observed"])
        page=a.DEB_PAGES[0]
        no_match={"exited":1,"exitcode":1,"out-data":"","err-data":"dpkg-query: no packages found matching "+a._deb_pattern(page)+"\n","out-truncated":0,"err-truncated":0}
        self.assertTrue(a._empty_deb_partition(json.dumps(no_match).encode(),page))
        for change in ({"err-data":"database failed"},{"out-data":"partial"},{"exitcode":2},{"err-truncated":1}):
            self.assertFalse(a._empty_deb_partition(json.dumps({**no_match,**change}).encode(),page))

    def test_partition_origin_report_safe_and_incomplete_page(self):
        resources=[{"vmid":101,"type":"qemu","node":"fixture","status":"running"}]
        def alter(op,payload):
            if op=="g000-package-page-1-read":return {**payload,"out-truncated":1}
            return payload
        host,path,_=self.guest_fixture(resources,alter,partition=True)
        self.assertTrue(a.verify_guest_origin(path,host))
        report=a.analyze_guest_local(path)
        self.assertFalse(report["bounded_stage_complete"])
        self.assertEqual(report["guests"][0]["operations"]["packages"],"PARTIAL")
        output=self.base/"out";output.mkdir(mode=0o700)
        safe=a.verify_local_safe_bundle(a.write_local_safe_bundle(path,output))
        self.assertIsNone(safe["guests"][0]["packages_observed"])

    def test_extended_combined_host_lxc_qga_and_safe(self):
        resources = [{"vmid": 101, "type": "lxc", "node": "fixture", "status": "running"},
                     {"vmid": 102, "type": "qemu", "node": "fixture", "status": "running"},
                     {"vmid": 103, "type": "qemu", "node": "fixture", "status": "stopped"}]
        memory = 'total used free shared buff/cache available\nMem: 1000 300 200 100 500 600\nSwap: 0 0 0\n'
        programs = {"host-memory": 'print(' + repr(memory) + ')',
                    "block-devices": 'print(\'{"blockdevices":[]}\')',
                    "bridge-vlan-runtime": 'print(\'[{"ifname":"PRIVATE-EXTENDED-CANARY","vlans":[{"vlan":17}]}]\')',
                    "kernel-warnings": 'print("PRIVATE-EXTENDED-CANARY Buffer I/O error")',
                    "host-netdev": FileNotFoundError()}
        host, guest, calls = self.guest_fixture(resources, partition=True, host_programs=programs, extended_host=True)
        self.assertTrue(any(argv[0] == "/usr/sbin/pct" for argv in calls.values()))
        self.assertTrue(any(argv[0] == "/usr/sbin/qm" for argv in calls.values()))
        before = (a.verify_local(host), a.verify_local(guest))
        out = self.base / 'out'; out.mkdir(mode=0o700)
        with patch.object(a.subprocess, 'Popen', side_effect=AssertionError('offline analysis')):
            combined = a.analyze_local_combined(host, guest)
            detail = combined['host']['host_domain_detail']
            self.assertEqual(detail['extended_observations']['memory']['memory_bytes']['available'], 600)
            self.assertEqual(detail['extended_observations']['bridge_vlans']['interface_count'], 1)
            self.assertIsNone(detail['extended_observations']['network_counters'])
            self.assertEqual(detail['source_states']['host-netdev'], 'TOOL_MISSING')
            self.assertEqual(combined['guest']['guests'][-1]['state'], 'GUEST_STOPPED')
            self.assertFalse(combined['full_inventory_verified'])
            report = a.write_local_combined_report(host, guest, out)
            self.assertTrue(a.verify_local_combined_report(report, host, guest)['integrity_verified'])
            bundle = a.write_local_combined_safe(host, guest, out)
            self.assertTrue(a.verify_local_combined_safe(bundle)['structure_verified'])
            contents = ''.join(f.read_text() for f in bundle.iterdir())
            for private in ('PRIVATE-EXTENDED-CANARY', 'extended_observations', 'memory_bytes', 'sha256'):
                self.assertNotIn(private, contents)
        self.assertEqual((a.verify_local(host), a.verify_local(guest)), before)

    def test_combined_private_technical_and_safe_origin(self):
        disks={"blockdevices":[{"name":"sda","type":"disk","size":100,"model":"fixture","serial":"private-device"},{"name":"sdb","type":"disk","size":200,"model":"fixture","serial":"private-device"}]}
        host,guest,_=self.guest_fixture(host_programs={"block-devices":"print("+repr(json.dumps(disks))+")","interfaces":"print('[{\"ifname\":\"private-interface\"}]')"})
        output=self.base/"out";output.mkdir(mode=0o700)
        with patch.object(a.subprocess,"Popen",side_effect=AssertionError("offline analysis")):
            combined=a.analyze_local_combined(host,guest)
            self.assertTrue(combined["origin_cross_run_verified"])
            self.assertFalse(combined["full_inventory_verified"])
            self.assertEqual(combined["host_technical"]["storage_topology"]["status"],"partial")
            self.assertEqual(combined["host_technical"]["disk_metrics"][0]["smart_status"],"unknown")
            self.assertIn("DISK_IDENTITY_COLLISION",[f["rule_id"] for f in combined["host_technical"]["findings"]])
            report=a.write_local_combined_report(host,guest,output)
            self.assertTrue(a.verify_local_combined_report(report,host,guest)["integrity_verified"])
            bundle=a.write_local_combined_safe(host,guest,output)
            self.assertTrue(a.verify_local_combined_safe(bundle)["structure_verified"])
            joined="".join(f.read_text() for f in bundle.iterdir())
            for secret in ("private-device","private-interface",host.name,guest.name,"private_only","sha256"):
                self.assertNotIn(secret,joined)
            hs=json.loads((bundle/"host-safe.json").read_text());gs=json.loads((bundle/"guest-safe.json").read_text())
            self.assertEqual({r["guest_ref"] for r in hs["guest_inventory"]["rows"]},{r["guest_ref"] for r in gs["guests"]})
            gs["guests"][0]["guest_ref"]="a"*32;(bundle/"guest-safe.json").write_text(json.dumps(gs))
            with self.assertRaises(a.LocalAuditError):a.verify_local_combined_safe(bundle)
            (report/"host-disks-index.json").write_text("{}")
            with self.assertRaises(a.LocalAuditError):a.verify_local_combined_report(report,host,guest)
            with self.assertRaises(a.LocalAuditError):a.write_local_combined_report(host,guest,host)

    def test_local_run_comparison_observed_counts_not_identity_or_remediation(self):
        old=self.segmented(("interfaces",),{"interfaces":"print('[{},{}]')"})
        new=self.segmented(("interfaces",),{"interfaces":"print('[{}]')"})
        unknown=self.segmented(("interfaces",),{"interfaces":FileNotFoundError()})
        report=a.compare_local_runs(old,new)
        self.assertFalse(report["identity_verified"])
        self.assertEqual(report["counts"][0]["observed_count_delta"],-1)
        degraded=a.compare_local_runs(old,unknown)
        self.assertIsNone(degraded["counts"][0]["observed_count_delta"])
        self.assertEqual(degraded["coverage_regressions"],[{"area":"interfaces","from":"partial","to":"unknown"}])
        output=self.base/"out";output.mkdir(mode=0o700)
        from pve_deepaudit.cli import main
        from contextlib import redirect_stdout
        from io import StringIO
        with patch.object(a.subprocess,"Popen",side_effect=AssertionError("offline")),redirect_stdout(StringIO()):
            self.assertEqual(main(["local-compare",str(old),str(new),"--output",str(output)]),0)
        self.assertEqual(len(list(output.iterdir())),1)

    def test_guest_safe_rejects_contradictory_observation_and_probe_states(self):
        import copy
        row = {"guest_ref": "a"*32, "type": "lxc", "state": "PARTIAL",
               "platform_observed": True, "packages_observed": 0, "services_observed": 0,
               "probe_states": dict.fromkeys(a.GUEST_PROBES, "OBSERVED"),
               "bounded_stage_complete": True}
        doc = {"schema": a.GUEST_SAFE_SCHEMA, "run_ref": "b"*32, "raw_included": False,
               "full_inventory_verified": False, "fresh_inventory_matched": True,
               "bounded_stage_complete": True, "guests": [row]}
        a._validate_guest_safe(doc)
        for probe in a.GUEST_PROBES:
            with self.subTest(probe=probe):
                bad = copy.deepcopy(doc)
                bad["guests"][0]["probe_states"][probe] = "UNKNOWN"
                with self.assertRaises(a.LocalAuditError):
                    a._validate_guest_safe(bad)
        for probe in ("kernel", "os", "packages", "service-files"):
            with self.subTest(partial=probe):
                bad = copy.deepcopy(doc)
                bad["bounded_stage_complete"] = bad["guests"][0]["bounded_stage_complete"] = False
                bad["guests"][0]["probe_states"][probe] = "UNKNOWN"
                with self.assertRaises(a.LocalAuditError):
                    a._validate_guest_safe(bad)
        stopped = copy.deepcopy(doc)
        stopped["guests"][0].update(state="GUEST_STOPPED", platform_observed=False,
                                    packages_observed=None, services_observed=None)
        with self.assertRaises(a.LocalAuditError):
            a._validate_guest_safe(stopped)
        stopped["guests"][0]["probe_states"] = {}
        a._validate_guest_safe(stopped)
        apk = copy.deepcopy(doc)
        apk["guests"][0]["services_observed"] = None
        for probe in a.GUEST_PROBES[3:]:
            apk["guests"][0]["probe_states"][probe] = "NOT_APPLICABLE"
        a._validate_guest_safe(apk)

    def test_global_lock_independent_process_and_untrusted_inode(self):
        import subprocess
        lock = self.base / "independent-lock"
        program = ("import sys; from pathlib import Path; "
                   "sys.path.insert(0, " + repr(str(Path(a.__file__).resolve().parents[1])) + ");\n"
                   "from pve_deepaudit import local_audit as a\n"
                   "a.GLOBAL_LOCK=Path(" + repr(str(lock)) + ")\n"
                   "try:\n with a._global_lock(): pass\n"
                   "except a.LocalAuditError: sys.exit(73)\n")
        argv = (sys.executable, "-I", "-B", "-c", program)
        with patch.object(a, "GLOBAL_LOCK", lock):
            with a._global_lock():
                self.assertEqual(subprocess.run(argv, timeout=5, check=False).returncode, 73)
            self.assertEqual(subprocess.run(argv, timeout=5, check=False).returncode, 0)
            lock.chmod(0o755)
            with self.assertRaises(a.LocalAuditError):
                with a._global_lock(): self.fail("public lock accepted")
            lock.chmod(0o700)
            lock.rmdir()
            target = self.base / "other"
            target.mkdir(mode=0o700)
            lock.symlink_to(target, target_is_directory=True)
            with self.assertRaises(OSError):
                with a._global_lock(): self.fail("symlink lock accepted")

    def test_guest_v3_apk_nonapplicable_service_safe(self):
        def alter(op, payload):
            if op == "g000-os-read":
                return 'ID=alpine\nVERSION_ID="3.22"\n'
            if op == "g000-packages-read":
                return "busybox-1.37.0-r1\n"
            return payload
        _, path, calls = self.guest_fixture(alter=alter)
        row = a.analyze_guest_local(path)["guests"][0]
        self.assertTrue(row["bounded_stage_complete"])
        for probe in a.GUEST_PROBES[3:]:
            self.assertNotIn("g000-" + probe + "-read", calls)
            self.assertEqual(row["operations"][probe], "NOT_APPLICABLE")
        output = self.base / "out"
        output.mkdir(mode=0o700)
        doc = a.verify_local_safe_bundle(a.write_local_safe_bundle(path, output))
        self.assertEqual(doc["guests"][0]["packages_observed"], 1)
        self.assertIsNone(doc["guests"][0]["services_observed"])
        self.assertTrue(doc["bounded_stage_complete"])

if __name__ == "__main__":
    unittest.main()
