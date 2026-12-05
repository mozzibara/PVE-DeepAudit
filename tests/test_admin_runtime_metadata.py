import json,time,unittest
from unittest.mock import patch
from pve_deepaudit import admin_readonly_runtime as r
from pve_deepaudit.admin_readonly_projection import project_admin_qga_metadata, validate_admin_qga_metadata
from pve_deepaudit.technical_reports import _admin_linux_detail, _validate_admin_detail_sources

class QgaMetadataTests(unittest.TestCase):
    def test_projection_and_privacy(self):
        data=[{'name':'private-nic','hardware-address':'private-mac','ip-addresses':[{'ip-address':'private-ip'}]}]
        out=project_admin_qga_metadata('network-get-interfaces',data)
        self.assertEqual(out,{'status':'observed','items_observed':1})
        self.assertNotIn('private',json.dumps(out))
        self.assertEqual(project_admin_qga_metadata('get-fsinfo',{'result':[{'name':'private-dev','mountpoint':'private-path','type':'ext4','disk':[]}]}),{'status':'observed','items_observed':1})
        self.assertEqual(project_admin_qga_metadata('get-vcpus',[{'logical-id':0,'online':True},{'logical-id':1,'online':False}]),{'status':'observed','items_observed':2,'online_observed':1})
    def test_malformed_and_unknown(self):
        for command,data in [('network-get-interfaces',[{}]),('network-get-interfaces',[{'name':'x'},{'name':'x'}]),('get-fsinfo',[{'name':'x','mountpoint':'/','type':'ext4'}]),('get-vcpus',[{'logical-id':True,'online':True}]),('get-vcpus',[{'logical-id':0,'online':True},{'logical-id':0,'online':False}]),('get-vcpus',[{'logical-id':0,'online':1}]),('get-vcpus',[{}]*1025)]:
            self.assertEqual(project_admin_qga_metadata(command,data)['status'],'unknown')
        self.assertEqual(project_admin_qga_metadata('network-get-interfaces',[])['items_observed'],0)
        self.assertIsNone(project_admin_qga_metadata('network-get-interfaces',None)['items_observed'])
    def test_receipt_source_and_projection_validation(self):
        obs={'qga_metadata':{'get-vcpus':{'status':'observed','items_observed':2,'online_observed':1}}}
        self.assertEqual(_admin_linux_detail(obs),obs)
        detail={'source':'pve-admin-qga','attempted':True,'operations':{'qga-get-vcpus':'observed'},'observations':obs}
        _validate_admin_detail_sources('qemu',detail)
        for bad in ({**detail,'operations':{'qga-get-vcpus':'unknown'}},{**detail,'operations':{'qga-osinfo':'observed'}}):
            with self.assertRaises(ValueError):_validate_admin_detail_sources('qemu',bad)
        with self.assertRaises(ValueError):_validate_admin_detail_sources('lxc',detail)
        with self.assertRaises(ValueError):validate_admin_qga_metadata({'get-vcpus':{'status':'observed','items_observed':2,'online_observed':3}})
        with self.assertRaises(ValueError):validate_admin_qga_metadata({'get-vcpus':{'status':'observed','items_observed':2,'online_observed':1,'private':'x'}})
    def test_dispatch_allowlist_and_metadata_only(self):
        inventory=[{'type':'qemu','vmid':'123','status':'running'}]
        now=int(time.time());doc=r.build_admin_approval(inventory,commit='a'*40,control_manifest='b'*64,release_manifest='c'*64,prior_plan_sha256='d'*64,approval_id='e'*32,issued=now-1,expires=now+300,old_commit='1'*40,bundle_approval_sha256='2'*64)
        calls=[]
        def capture(argv,timeout,cap):
            calls.append(tuple(argv));self.assertTrue(r._registered_admin_argv(tuple(argv)))
            if argv[0]=='/usr/bin/pvesh':data={'digest':'a'*40} if argv[2].endswith('/config') else {'status':'running','pid':12,'uptime':100}
            elif argv[-1]=='info':data={'supported_commands':[{'name':'guest-get-vcpus','enabled':True},{'name':'guest-get-fsinfo','enabled':False},{'name':'guest-shutdown','enabled':True}]}
            elif argv[-1]=='get-vcpus':data=[{'logical-id':0,'online':True}]
            else:self.fail('unexpected operation')
            return json.dumps(data),'',0,False,False
        with patch('pve_deepaudit.command.bounded_capture',side_effect=capture):
            result=r._collect_claimed_linux(doc,inventory,secret=b'x'*32,read_inventory=lambda _: (inventory,'fixture'))
        self.assertEqual(result['rows'][0]['observations']['qga_metadata']['get-vcpus']['online_observed'],1)
        self.assertEqual(result['completion'],'PARTIAL')
        self.assertFalse(result['execution_uncertain'])
        self.assertEqual(sum(c[-1]=='get-vcpus' for c in calls),1)
        self.assertFalse(r._registered_admin_argv(('/usr/sbin/qm','guest','cmd','123','shutdown')))
        self.assertFalse(r._registered_admin_argv(('/usr/sbin/qm','guest','cmd','123','get-vcpus','extra')))


class LinuxMetadataTests(unittest.TestCase):
    def test_projection(self):
        from pve_deepaudit.admin_readonly_projection import project_admin_linux_metadata as project
        inputs={'linux-process-names':'private-process\nsshd\n','linux-interfaces':'[{"ifindex":1,"ifname":"private-interface","address":"private-address"}]','linux-listeners':'tcp LISTEN 0 128 127.0.0.1:22 0.0.0.0:*\nudp UNCONN 0 0 0.0.0.0:53 0.0.0.0:*','linux-mountinfo':'12 11 8:1 / /private-path rw - ext4 /dev/private rw'}
        for key,raw in inputs.items():
            out=project(key,raw)
            self.assertEqual(out['status'],'observed')
            self.assertNotIn('private',json.dumps(out))
        self.assertEqual(project('linux-listeners','')['items_observed'],0)
        for key,raw in [('linux-interfaces','[{"ifindex":1,"ifindex":2}]'),('linux-process-names','bad label'),('linux-mountinfo','invalid'),('linux-listeners','garbage'),('linux-process-names',None)]:
            self.assertEqual(project(key,raw),{'status':'unknown','items_observed':None})
    def test_package_gated_dispatch_and_receipt(self):
        inventory=[{'type':'lxc','vmid':'123','status':'running'}]
        now=int(time.time());doc=r.build_admin_approval(inventory,commit='a'*40,control_manifest='b'*64,release_manifest='c'*64,prior_plan_sha256='d'*64,approval_id='e'*32,issued=now-1,expires=now+300,old_commit='1'*40,bundle_approval_sha256='2'*64)
        calls=[]
        def capture(argv,timeout,cap):
            calls.append(tuple(argv));self.assertTrue(r._registered_admin_argv(tuple(argv)))
            if argv[0]=='/usr/bin/pvesh':raw=json.dumps({'digest':'a'*40} if argv[2].endswith('/config') else {'status':'running','pid':12,'uptime':100})
            else:
                cmd=tuple(argv[4:]);raw={r._FIXED[r.Operation.KERNEL]:'Linux 6.1 x86_64',r._FIXED[r.Operation.OS]:'ID=debian\nVERSION_ID=13',r._FIXED[r.Operation.DEB]:'procps\t1\tamd64\tii \t\niproute2\t1\tamd64\tii \t\n',r._FIXED[r.Operation.PROCESS_NAMES]:'sshd\n',r._FIXED[r.Operation.INTERFACES]:'[{"ifindex":1}]',r._FIXED[r.Operation.LISTENERS]:''}.get(cmd,'')
            return raw,'',0,False,False
        with patch('pve_deepaudit.command.bounded_capture',side_effect=capture):
            result=r._collect_claimed_linux(doc,inventory,secret=b'x'*32,read_inventory=lambda _: (inventory,'fixture'))
        row=result['rows'][0];obs=row['observations'];self.assertEqual(set(obs['linux_metadata']),{'linux-process-names','linux-interfaces','linux-listeners'})
        self.assertNotIn('linux-mountinfo',row['operations'])
        projected=_admin_linux_detail(obs);detail={'source':row['source'],'status':row['status'],'attempted':row['attempted'],'operations':row['operations'],'observations':projected}
        _validate_admin_detail_sources('lxc',detail)
        bad={**detail,'operations':{**detail['operations'],'linux-interfaces':'unknown'}}
        with self.assertRaises(ValueError):_validate_admin_detail_sources('lxc',bad)
        omitted={k:v for k,v in projected.items() if k!='linux_metadata'}
        with self.assertRaises(ValueError):_validate_admin_detail_sources('lxc',{**detail,'observations':omitted})
        bad={**detail,'observations':{**projected,'packages':{**projected['packages'],'packages':[]}}}
        with self.assertRaises(ValueError):_validate_admin_detail_sources('lxc',bad)

class PbsJobDetailTests(unittest.TestCase):
    def test_details_and_legacy(self):
        from pve_deepaudit.admin_readonly_projection import project_pbs_local, validate_pbs_local_projection
        args=('4.0.20-1','Installed: 4.0.20-1','',[{'name':'private-store'}],[{'id':'private-verify','store':'private-store','schedule':'daily','ns':'private-namespace','max-depth':0,'ignore-verified':False,'outdated-after':30}],[{'id':'private-prune','store':'private-store','schedule':'daily','keep-last':3,'disable':True}],[],[],[])
        old=project_pbs_local(*args,secret=b'x'*32)
        self.assertNotIn('job_config_detail',old)
        validate_pbs_local_projection(old)
        out=project_pbs_local(*args,secret=b'x'*32,detailed_jobs=True)
        self.assertEqual(out['job_config_detail']['verify']['namespace_scoped_jobs'],1)
        self.assertEqual(out['job_config_detail']['verify']['ignore_verified_effective_jobs'],0)
        self.assertEqual(out['job_config_detail']['prune']['retention_setting_counts']['keep-last'],1)
        self.assertNotIn('private',json.dumps(out))
        self.assertEqual(validate_pbs_local_projection(out),out)
        out['job_config_detail']['prune']['retention_setting_counts']['keep-last']=0
        with self.assertRaises(ValueError):validate_pbs_local_projection(out)
    def test_unknown_and_actual_dispatch(self):
        from pve_deepaudit.admin_readonly_projection import validate_pbs_local_projection
        def appliance(op,platform):
            if op in (r.ApplianceOperation.PBS_INSTALLED,r.ApplianceOperation.PBS_INSTALLED_FINAL):return '4.0.20-1','observed'
            if op==r.ApplianceOperation.PBS_VERIFY:return '[{}]','observed'
            return '[]','observed'
        out=r._collect_local_pbs(appliance,b'x'*32,'4.0.20-1')
        self.assertIsNone(out['job_config_detail']['verify'])
        self.assertEqual(out['job_config_detail']['prune']['visible_jobs'],0)
        validate_pbs_local_projection(out)
        out['job_config_detail']['verify']=out['job_config_detail']['prune']
        with self.assertRaises(ValueError):validate_pbs_local_projection(out)

if __name__=='__main__':unittest.main()
