import contextlib, importlib.util, io, json, os, pathlib, tempfile, unittest, zipfile, hashlib, subprocess, shutil, stat
from unittest.mock import patch
P=pathlib.Path(__file__).parent
spec=importlib.util.spec_from_file_location('a02',P/'a02-run.py'); a=importlib.util.module_from_spec(spec);spec.loader.exec_module(a)
D='a'*40
PREFIX='PVE-DeepAudit-'+D+'/'+a.DELIVERY+'/native-kit/'
K=P/'native-kit'
class Tests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.w=pathlib.Path(self.tmp.name);self.addCleanup(self.tmp.cleanup);self.old=os.umask(0o077);self.addCleanup(os.umask,self.old)
 def archive(self,mode='ok'):
  p=self.w/'archive.zip'
  with zipfile.ZipFile(p,'w',zipfile.ZIP_DEFLATED) as z:
   for f in K.rglob('*'):
    if f.is_file():
     n=f.relative_to(K).as_posix(); b=f.read_bytes()
     if mode=='missing' and n=='README.md':continue
     if mode=='tamper' and n=='README.md':b=b'X'+b[1:]
     if mode=='manifest' and n=='native-manifest.json':b=b'X'+b[1:]
     if mode=='symlink' and n=='README.md':
      x=zipfile.ZipInfo(PREFIX+n);x.external_attr=(stat.S_IFLNK|0o777)<<16;z.writestr(x,b);continue
     z.writestr(PREFIX+n,b)
   z.writestr('unrelated/ignored.txt',b'ignored')
   if mode=='extra':z.writestr(PREFIX+'extra.txt',b'x')
   if mode=='traversal':z.writestr(PREFIX+'../x',b'x')
   if mode=='duplicate':z.writestr(PREFIX+'README.md',b'x')
  return p
 def test_exact_kit(self):
  out=self.w/'kit';m=a.extract_kit(self.archive(),out,D)
  self.assertEqual(len(m['files']),133)
  self.assertEqual({f.relative_to(K):f.read_bytes() for f in K.rglob('*') if f.is_file()},{f.relative_to(out):f.read_bytes() for f in out.rglob('*') if f.is_file()})
  r=subprocess.run(a.py(out/'ops/native/native_kit.py','verify',*a.kit_args(out)),check=True,capture_output=True,text=True)
  self.assertEqual(json.loads(r.stdout)['status'],'VERIFIED_REVIEW_ONLY')
 def test_reject_archive(self):
  for i,mode in enumerate(['missing','tamper','manifest','symlink','extra','traversal','duplicate']):
   with self.subTest(mode=mode),self.assertRaises(ValueError): a.extract_kit(self.archive(mode),self.w/('kit'+str(i)),D)
 def test_wrong_delivery(self):
  with self.assertRaises(ValueError):a.extract_kit(self.archive(),self.w/'kit','b'*40)
 def ob(self):
  old='b'*40
  return {'schema':'pve-deepaudit-native-update-observation-v1','reviewed_commit':a.COMMIT,'kit_manifest':a.MANIFEST,'installed':{'commit':old,'release_id':'v0.5.51-'+old[:12],'control_manifest':'1'*64,'release_manifest':'2'*64,'control_signers':'3'*64,'release_signers':'4'*64},'preflight':{'schema':'pve-deepaudit-native-preflight-v1','mode':'READ_ONLY_NO_INSTALL','checks':{**{k:True for k in ('pve_marker_present','fixed_binaries_present','python_supported','root_observation','project_services_inactive','audit_space_at_least_1gib','protected_install_parents')},'pve_major':9,'guest_inventory_counts':{'qemu':1,'lxc':1},'pbs_storage_count':1},'trust_verified':False,'live_pve_acceptance_complete':False,'installation_authorized':False,'automatic_deployment_enabled':False,'status':'OPERATOR_REVIEW_REQUIRED'},'guests':[{'type':'qemu','vmid':'9001','state':'running'},{'type':'lxc','vmid':'9002','state':'stopped'}],'guest_transport':{'status':'MISSING','profile_sha256':None,'local_binding_sha256':None,'bindings':[]},'pbs':{'status':'MISSING','profile_sha256':None,'local_binding_sha256':None,'scope_count':0,'namespace_children':False}}
 def test_actual_plan(self):
  p=self.w/'observation.private.json';p.write_text(json.dumps(self.ob()));s=io.StringIO()
  with contextlib.redirect_stdout(s):a.plan_and_summary(self.w,K,a.sha(p.read_bytes()))
  data=json.loads((self.w/'A02-review.safe.json').read_bytes());self.assertEqual(data['profile'],'personal-local-v2');self.assertEqual(data['counts']['discovered'],2);self.assertNotIn('9001',s.getvalue());self.assertNotIn('9002',s.getvalue());self.assertNotIn('control_signers',s.getvalue());self.assertFalse(data['signing_authorized']);self.assertEqual(data['plan_sha256'],a.sha((self.w/'plan/enrollment-plan.private.json').read_bytes()));self.assertEqual(stat.S_IMODE((self.w/'plan/enrollment-plan.private.json').stat().st_mode),0o600)
 def test_bad_digest(self):
  (self.w/'observation.private.json').write_text(json.dumps(self.ob()))
  with self.assertRaises(ValueError):a.plan_and_summary(self.w,K,'0'*64)
  self.assertFalse((self.w/'plan').exists())
 def test_bad_observation(self):
  ob=self.ob();ob['preflight']['checks']['project_services_inactive']=False;p=self.w/'observation.private.json';p.write_text(json.dumps(ob))
  with self.assertRaises(subprocess.CalledProcessError):a.plan_and_summary(self.w,K,a.sha(p.read_bytes()))
  self.assertFalse((self.w/'A02-review.safe.json').exists())
 def test_mock_observe(self):
  def fake(args,**kw):
   self.assertEqual(args,a.observe_cmd(self.w/'bootstrap',K));self.assertEqual(args[4],'observe');kw['stdout'].write(json.dumps(self.ob()).encode())
  with patch.object(a,'run',side_effect=fake),patch('builtins.input',return_value='OBSERVE:'+a.COMMIT),contextlib.redirect_stdout(io.StringIO()):a.observe(self.w,K)
  self.assertEqual(json.loads((self.w/'observation.private.json').read_bytes()),self.ob())
 def test_wrong_confirm(self):
  with patch.object(a,'run') as r,patch('builtins.input',return_value='wrong'),contextlib.redirect_stdout(io.StringIO()):
   with self.assertRaises(ValueError):a.observe(self.w,K)
   r.assert_not_called()
 def test_checkout_local_fixture(self):
  src=self.w/'src';src.mkdir();m=json.loads((K/'native-manifest.json').read_bytes())
  for row in m['files']:
   f=src/row['path'];f.parent.mkdir(parents=True,exist_ok=True);f.write_bytes((K/row['path']).read_bytes())
  def g(*args):return subprocess.run(['git','-C',str(src),*args],check=True,capture_output=True,text=True).stdout.strip()
  g('init','-q');g('add','.');g('-c','user.name=Fixture','-c','user.email=fixture@example.invalid','commit','-qm','fixture');c=g('rev-parse','HEAD');t=g('rev-parse','HEAD^{tree}')
  kit=self.w/'fixture-kit';shutil.copytree(K,kit);m['commit']=c;m['tree']=t;(kit/'native-manifest.json').write_text(json.dumps(m,sort_keys=True,separators=(',',':'))+'\n')
  real=a.run
  def fake(args,**kw):
   args=list(args)
   if args[0]=='git' and 'remote' in args:args[-1]=str(src)
   return real(args,**kw)
  work=self.w/'work';work.mkdir()
  with patch.object(a,'COMMIT',c),patch.object(a,'TREE',t),patch.object(a,'run',side_effect=fake):a.checkout_exact(work,kit,m)
  self.assertTrue((work/'checkout/.git').is_dir())
if __name__=='__main__':unittest.main(verbosity=2)
