#!/usr/bin/env python3
"""L11-01 only. Run on PVE root console using /usr/bin/python3 -I -B.
No install, audit, service transition, signing, network call, or filesystem write.
Only stdout contains a fixed-schema minimized summary. No installed code imported.
"""
import ast
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import shutil
import stat
import subprocess
import sys
import time

PRODUCT = 'd37e8f67a54af0a0f149579231896811a213626c'
DOC = 'd5b840468098ee3ab0b935b378de36fa60f24c96'
BASE = Path('/opt/pve-deepaudit')
CONTROL = Path('/opt/pve-deepaudit-control')
TRUST = Path('/etc/pve-deepaudit/release-allowed-signers')
CTRUST = Path('/etc/pve-deepaudit/control-allowed-signers')
APPROVAL = Path('/etc/pve-deepaudit/control-approved-commit')
AUDITS = Path('/var/lib/pve-deepaudit/audits')
CGROUP = Path('/sys/fs/cgroup/pve-deepaudit-local')
LOCAL_LOCK = Path('/run/pve-deepaudit-local')
ENV = {'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C','LANG':'C','SYSTEMD_PAGER':'cat','PAGER':'cat'}
SHA40 = re.compile(r'[a-f0-9]{40}')
SHA64 = re.compile(r'[a-f0-9]{64}')
VER = re.compile(r'(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)')
RID = re.compile('v'+VER.pattern+'-[a-f0-9]{12}')
SCHEMA = 'pve-deepaudit-immutable-release-v1'
LAUNCHER = b"#!/usr/bin/env python3\nimport sys\nfrom pathlib import Path\nsys.path.insert(0, str(Path(__file__).resolve().parent / 'src'))\nfrom pve_deepaudit.cli import main\nraise SystemExit(main())\n"
MAX_RETAINED = 12
MAX_FILE = 3_000_000
MAX_TOTAL = 16_000_000
MAX_FILES = 256

class Denied(Exception):
    pass

def need(ok, code):
    if not ok:
        raise Denied(code)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def unique(pairs):
    out = {}
    for k,v in pairs:
        need(k not in out, 'DUPLICATE_JSON_KEY')
        out[k] = v
    return out

def parse(data):
    return json.loads(data, object_pairs_hook=unique, parse_constant=lambda _: fail('NONFINITE_JSON'))

def fail(code):
    raise Denied(code)

def safe(fn):
    try:
        return fn()
    except Denied as exc:
        return {'status':'BLOCKED','reason':str(exc)}
    except FileNotFoundError:
        return {'status':'MISSING'}
    except (OSError, ValueError, TypeError, KeyError, SyntaxError, RecursionError, subprocess.SubprocessError):
        return {'status':'UNKNOWN','reason':'OBSERVATION_FAILED'}

def protected_dir(p, private=False):
    for x in (p,*p.parents):
        m=x.lstat()
        need(stat.S_ISDIR(m.st_mode) and m.st_uid==0 and m.st_gid==0 and not m.st_mode&0o022,'UNPROTECTED_DIRECTORY')
    if private:
        need(stat.S_IMODE(p.lstat().st_mode)==0o700,'NOT_OWNER_PRIVATE')

def protected_file(p, cap, minimum=1):
    protected_dir(p.parent)
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
    try:
        m=os.fstat(fd)
        need(stat.S_ISREG(m.st_mode) and m.st_uid==0 and m.st_gid==0 and m.st_nlink==1 and not m.st_mode&0o022,'UNPROTECTED_FILE')
        need(minimum<=m.st_size<=cap,'FILE_SIZE_LIMIT')
        with os.fdopen(os.dup(fd),'rb') as f:
            data=f.read(cap+1)
        n=os.fstat(fd); b=p.lstat()
        key=lambda z:(z.st_dev,z.st_ino,z.st_size,z.st_mtime_ns,z.st_ctime_ns)
        need(len(data)==m.st_size and key(m)==key(n)==key(b),'FILE_CHANGED')
        return data
    finally:
        os.close(fd)

def fixed_read(p, cap=65536):
    # Only callers' fixed kernel/OS paths, not arbitrary user input.
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
    try:
        with os.fdopen(os.dup(fd),'rb') as f:
            data=f.read(cap+1)
        need(len(data)<=cap,'READ_LIMIT')
        return data
    finally:
        os.close(fd)

def cmd(argv, cap=131072, timeout=10):
    # Fixed, read-only host probes. Bound output and time; never print stderr.
    with subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env=ENV,shell=False) as p:
        end=time.monotonic()+timeout; buf=bytearray()
        try:
            with selectors.DefaultSelector() as sel:
                sel.register(p.stdout,selectors.EVENT_READ)
                while True:
                    remain=end-time.monotonic()
                    need(remain>0 and bool(sel.select(remain)),'COMMAND_TIMEOUT')
                    data=os.read(p.stdout.fileno(),min(65536,cap+1-len(buf)))
                    if not data: break
                    buf.extend(data); need(len(buf)<=cap,'COMMAND_OUTPUT_LIMIT')
            need(p.wait(timeout=max(0.01,end-time.monotonic()))==0,'COMMAND_FAILED')
            return bytes(buf)
        finally:
            if p.poll() is None:
                p.kill(); p.wait(timeout=5)

def valid_path(p):
    return type(p) is str and (p=='entrypoint.py' or bool(re.fullmatch(r'src/pve_deepaudit/(?:[a-zA-Z_][a-zA-Z0-9_]*\.py|data/[a-zA-Z0-9_]+\.json)',p)))

def verify_signature(raw, sig, anchor):
    # OpenSSH verify only. No private key, no signature creation, no temp file.
    r=subprocess.run(['/usr/bin/ssh-keygen','-Y','verify','-f',str(anchor),'-I','pve-deepaudit-release','-n','pve-deepaudit-release','-s',str(sig)],input=raw,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,env=ENV,timeout=15,check=False)
    need(r.returncode==0,'SIGNATURE_REJECTED')

def verify_bundle(folder, anchor, expected=None, release_id=None):
    # Independent read-only subset of pinned release_management.verify_bundle.
    # No Python import or execution from the installed bundle.
    protected_dir(folder)
    anchor_bytes=protected_file(anchor,32768)
    raw=protected_file(folder/'manifest.json',262144)
    sig=protected_file(folder/'manifest.sig',65536)
    verify_signature(raw,folder/'manifest.sig',anchor)
    m=parse(raw)
    need(type(m) is dict and set(m)=={'schema','release_id','version','commit','runtime_dependencies','interfaces','files'},'MANIFEST_SCHEMA')
    v,c,rid=m['version'],m['commit'],m['release_id']
    need(m['schema']==SCHEMA and type(v) is str and VER.fullmatch(v) and type(c) is str and SHA40.fullmatch(c) and rid=='v'+v+'-'+c[:12] and m['runtime_dependencies']==[],'MANIFEST_IDENTITY')
    need(expected is None or c==expected,'COMMIT_MISMATCH')
    need(release_id is None or rid==release_id,'RELEASE_ID_MISMATCH')
    interfaces=m['interfaces']; need(type(interfaces) is dict and set(interfaces)=={'privileged_broker','ssh_gateway'} and all(type(x) is str and re.fullmatch(r'pve-deepaudit-[a-z-]+-v[1-9][0-9]*',x) for x in interfaces.values()),'INTERFACES_INVALID')
    rows=m['files']; need(type(rows) is list and 3<=len(rows)<=MAX_FILES+1,'MANIFEST_COUNT')
    paths=set(); prior=''; total=0
    for row in rows:
        need(type(row) is dict and set(row)=={'path','size','sha256'},'MANIFEST_ENTRY')
        p,n,h=row['path'],row['size'],row['sha256']
        need(valid_path(p) and p>prior and type(n) is int and 0<=n<=MAX_FILE and type(h) is str and SHA64.fullmatch(h),'MANIFEST_ENTRY')
        prior=p; paths.add(p); total+=n
    need(total<=MAX_TOTAL,'BUNDLE_SIZE_LIMIT')
    required={'entrypoint.py','src/pve_deepaudit/__init__.py','src/pve_deepaudit/cli.py','src/pve_deepaudit/privileged_broker.py','src/pve_deepaudit/ssh_gateway.py'}
    need(required<=paths,'REQUIRED_SOURCE_MISSING')
    found=set()
    # Explicit finite depth and known directory names; reject extras, links and errors.
    def walk(p):
        protected_dir(p)
        for child in p.iterdir():
            rel=child.relative_to(folder).as_posix(); info=child.lstat()
            if stat.S_ISDIR(info.st_mode):
                need(rel in {'src','src/pve_deepaudit','src/pve_deepaudit/data'},'UNEXPECTED_DIRECTORY'); walk(child)
            else:
                need(rel in paths|{'manifest.json','manifest.sig'} and stat.S_ISREG(info.st_mode),'UNEXPECTED_FILE')
                found.add(rel); need(len(found)<=MAX_FILES+3,'FILE_COUNT_LIMIT')
    walk(folder); need(found==paths|{'manifest.json','manifest.sig'},'INVENTORY_MISMATCH')
    personal=False
    for row in rows:
        p=row['path']; data=protected_file(folder/p,MAX_FILE,0)
        need(len(data)==row['size'] and sha(data)==row['sha256'],'SIGNED_FILE_MISMATCH')
        if p=='entrypoint.py': need(data==LAUNCHER,'LAUNCHER_MISMATCH')
        if p=='src/pve_deepaudit/__init__.py':
            match=re.search(rb"(?m)^__version__\s*=\s*['\"]([0-9]+\.[0-9]+\.[0-9]+)['\"]\s*$",data)
            need(match and match.group(1).decode()==v,'VERSION_MISMATCH')
        if p in {'src/pve_deepaudit/privileged_broker.py','src/pve_deepaudit/ssh_gateway.py'}:
            mod=Path(p).stem; tree=ast.parse(data); values=[n.value.value for n in tree.body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='SCHEMA' for t in n.targets) and isinstance(n.value,ast.Constant) and type(n.value.value) is str]
            need(values==[interfaces[mod]],'INTERFACE_MISMATCH')
        if p=='src/pve_deepaudit/cli.py':
            tree=ast.parse(data)
            personal=any(isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute) and n.func.attr=='add_parser' and n.args and isinstance(n.args[0],ast.Constant) and n.args[0].value=='personal-audit' for n in ast.walk(tree))
    need(protected_file(folder/'manifest.json',262144)==raw and protected_file(folder/'manifest.sig',65536)==sig and protected_file(anchor,32768)==anchor_bytes,'SIGNATURE_INPUT_CHANGED')
    return {'status':'VERIFIED','commit':c,'version':v,'release_id':rid,'manifest_sha256':sha(raw),'signature_valid':True,'files_checked':len(rows),'root_owned_checked':True,'interfaces':interfaces,'personal_audit_cli_declared':personal}

def pointer():
    protected_dir(BASE); protected_dir(BASE/'releases')
    p=BASE/'active'; m=p.lstat()
    need(stat.S_ISLNK(m.st_mode) and m.st_uid==m.st_gid==0,'ACTIVE_POINTER_UNTRUSTED')
    t=os.readlink(p); need(t.startswith('releases/') and RID.fullmatch(t[9:]),'ACTIVE_POINTER_INVALID')
    return t[9:]

def anchor_info(p):
    # Public trust bytes only; never emit keys, comments or fingerprints.
    raw=protected_file(p,32768)
    return {'status':'PRESENT_PROTECTED','_bytes':raw}

def approval_info():
    v=protected_file(APPROVAL,41,40).decode('ascii').rstrip('\n')
    need(SHA40.fullmatch(v),'CONTROL_PIN_INVALID')
    return {'status':'PRESENT_PROTECTED','commit':v}

def list_candidates(parent, pattern, exclude=None):
    protected_dir(parent); selected=[]; count=0
    # Do not output names outside fixed identity grammar.
    with os.scandir(parent) as entries:
        for ent in entries:
            count+=1; need(count<=1024,'DIRECTORY_SCAN_LIMIT')
            if ent.name!=exclude and pattern.fullmatch(ent.name):
                selected.append(ent.name)
    return sorted(selected),len(selected)>MAX_RETAINED

def installation():
    ct=safe(lambda:anchor_info(CTRUST)); rt=safe(lambda:anchor_info(TRUST)); pin=safe(approval_info)
    rid=safe(lambda:{'status':'PRESENT','release_id':pointer()})
    # Check anchors against their actual public-key token, not just file hashes.
    def keys(raw):
        parts=raw.strip().split()
        if len(raw.splitlines())!=1 or len(parts)<3 or parts[:2]!=[b'pve-deepaudit-release',b'ssh-ed25519'] or not re.fullmatch(rb'[A-Za-z0-9+/=]+',parts[2]): return set()
        return {parts[2]}
    distinct=None
    if '_bytes' in ct and '_bytes' in rt:
        a,b=keys(ct['_bytes']),keys(rt['_bytes']); distinct=bool(a and b and a.isdisjoint(b))
    cv=safe(lambda:verify_bundle(CONTROL,CTRUST,pin['commit'])) if 'commit' in pin else {'status':'NOT_VERIFIED_PIN_UNAVAILABLE'}
    rv=safe(lambda:verify_bundle(BASE/'releases'/rid['release_id'],TRUST,release_id=rid['release_id'])) if 'release_id' in rid else {'status':'NOT_VERIFIED_POINTER_UNAVAILABLE'}
    consistent=cv.get('status')==rv.get('status')=='VERIFIED' and cv['commit']==rv['commit']==pin.get('commit') and cv['version']==rv['version']
    stable=safe(lambda:{'status':'PASS' if pointer()==rid.get('release_id') and approval_info()==pin and protected_file(CTRUST,32768)==ct.get('_bytes') and protected_file(TRUST,32768)==rt.get('_bytes') else 'CHANGED'}) if consistent else {'status':'NOT_VERIFIED'}
    current_ok=bool(consistent and distinct and stable.get('status')=='PASS')
    retention_slot_available=(not os.path.lexists(CONTROL.parent/(CONTROL.name+'-retained-'+cv['commit']))) if current_ok else None
    def switch_lock():
        p=BASE/'.release-switch.lock'; protected_file(p,65536,0)
        need(stat.S_IMODE(p.lstat().st_mode)==0o600,'RELEASE_LOCK_MODE')
        return {'status':'PRESENT_PROTECTED','held_state':'NOT_TESTED'}
    lock=safe(switch_lock)
    # Current signed pair can be retained on a future update; older pairs are
    # merely verified candidates. Never execute or change pointers here.
    def recover():
        rels,tr=list_candidates(BASE/'releases',RID,rid.get('release_id'))
        cons,tc=list_candidates(CONTROL.parent,re.compile(r'pve-deepaudit-control-retained-[a-f0-9]{40}'))
        rr=[safe(lambda n=n:verify_bundle(BASE/'releases'/n,TRUST,release_id=n)) for n in rels[:MAX_RETAINED]]
        cc=[safe(lambda n=n:verify_bundle(CONTROL.parent/n,CTRUST,expected=n.rsplit('-',1)[1])) for n in cons[:MAX_RETAINED]]
        pairs=[]
        for a in rr:
            for b in cc:
                if a.get('status')==b.get('status')=='VERIFIED' and a['commit']==b['commit'] and a['version']==b['version']:
                    older=rv.get('status')=='VERIFIED' and tuple(map(int,a['version'].split('.')))<tuple(map(int,rv['version'].split('.')))
                    pairs.append({'commit':a['commit'],'release_id':a['release_id'],'release_manifest_sha256':a['manifest_sha256'],'control_manifest_sha256':b['manifest_sha256'],'strictly_older_than_active':older,'legacy_interface_match':a['interfaces']==rv.get('interfaces')})
        return {'status':'OBSERVED','retained_release_count':len(rels),'retained_control_count':len(cons),'release_verified_count':sum(x.get('status')=='VERIFIED' for x in rr),'control_verified_count':sum(x.get('status')=='VERIFIED' for x in cc),'scan_truncated':tr or tc,'verified_pairs':pairs,'actual_recovery_tested':False}
    recovery=safe(recover)
    # Remove all public-key bytes before output.
    ct.pop('_bytes',None);rt.pop('_bytes',None)
    return {'control_anchor':ct,'release_anchor':rt,'distinct_public_key_tokens':distinct,'control_approval':pin,'active_pointer':rid,'control':cv,'release':rv,'control_release_match':consistent,'anchor_pointer_recheck':stable,'current_signed_pair_verified':current_ok,'current_pair_is_future_retention_candidate':bool(current_ok and retention_slot_available),'control_retention_slot_available':retention_slot_available,'release_switch_lock':lock,'version_bump_required_if_candidate_0_5_51':(tuple(map(int,rv['version'].split('.')))>=(0,5,51) if rv.get('status')=='VERIFIED' else None),'recovery':recovery}

def service_state(name):
    raw=cmd(['/usr/bin/systemctl','show',name,'--no-pager','--property=LoadState','--property=ActiveState'],4096,5)
    rows=dict(line.split('=',1) for line in raw.decode('ascii').splitlines() if line.count('=')==1)
    load,active=rows.get('LoadState'),rows.get('ActiveState')
    need(load in {'loaded','not-found','masked','error','bad-setting','stub','merged'} and active in {'active','inactive','failed','activating','deactivating','reloading','maintenance','refreshing'},'SERVICE_STATE_UNKNOWN')
    return {'status':'OBSERVED','load':load,'active':active}

def services():
    names=['pve-deepaudit-broker.service','pve-deepaudit-native.service','pve-deepaudit-native.socket']
    states={k:safe(lambda k=k:service_state(k)) for k in names}
    def sessions():
        raw=cmd(['/usr/bin/systemctl','list-units','--all','--plain','--no-legend','--no-pager','pve-deepaudit-native-session@*.service'],65536,5)
        rows=[x.split() for x in raw.decode('ascii').splitlines() if x.strip()]; need(all(len(x)>=3 and re.fullmatch(r'pve-deepaudit-native-session@[^\s]+\.service',x[0]) for x in rows),'SESSION_STATE_UNKNOWN')
        return {'status':'OBSERVED','count':len(rows),'all_inactive':all(x[2]=='inactive' for x in rows)}
    sess=safe(sessions)
    inactive=all(x.get('load') in {'loaded','not-found'} and x.get('active')=='inactive' for x in states.values()) and sess.get('all_inactive') is True
    return {'units':states,'sessions':sess,'all_inactive':inactive}

def cgroups():
    mount=fixed_read(Path('/proc/self/mountinfo'),2_000_000).decode('ascii')
    unified=any(' - ' in l and l.split(' - ',1)[0].split()[4:5]==['/sys/fs/cgroup'] and l.split(' - ',1)[1].split()[:1]==['cgroup2'] for l in mount.splitlines())
    def parent():
        need(unified,'CGROUP_V2_NOT_MOUNTED'); protected_dir(CGROUP)
        read=lambda name:fixed_read(CGROUP/name).decode('ascii').strip()
        kind=read('cgroup.type'); enabled=set(read('cgroup.subtree_control').split()); available=set(read('cgroup.controllers').split()); procs=read('cgroup.procs').split()
        need(all(x.isdigit() for x in procs),'CGROUP_PROCS_INVALID')
        children=0
        with os.scandir(CGROUP) as entries:
            for i,ent in enumerate(entries):
                need(i<4096,'CGROUP_SCAN_LIMIT')
                if ent.is_dir(follow_symlinks=False): children+=1
        required={'cpu','memory','pids'}
        ready=kind=='domain' and not procs and children==0 and required<=enabled
        return {'status':'OBSERVED','domain':kind=='domain','empty_processes':not procs,'child_count':children,'controllers_available':{x:x in available for x in sorted(required)},'controllers_enabled':{x:x in enabled for x in sorted(required)},'parent_kill_file_present':(CGROUP/'cgroup.kill').is_file(),'read_only_prerequisites_met':ready,'leaf_creation_and_kill_tested':False}
    def lock():
        protected_dir(LOCAL_LOCK,True)
        # Existing lock directory is expected; presence alone does not imply busy.
        return {'status':'PRESENT_PROTECTED','held_state':'NOT_TESTED'}
    return {'unified_mount':unified,'dedicated_parent':safe(parent),'local_lock':safe(lock)}

def host():
    def versions():
        raw=cmd(['/usr/bin/pveversion','-v'],131072,10)
        m=re.search(rb'(?m)^pve-manager: ([0-9]+\.[0-9]+\.[0-9]+)(?:-[0-9]+)?(?:\s|$)',raw)
        # Some PVE package versions have only major.minor before -revision.
        if not m: m=re.search(rb'(?m)^pve-manager: ([0-9]+\.[0-9]+(?:\.[0-9]+)?)(?:-[0-9]+)?(?:\s|$)',raw)
        need(m is not None,'PVE_VERSION_UNPARSED')
        full=re.search(rb'(?m)^pve-manager: ([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:-[0-9]+)?)(?:\s|$)',raw)
        return {'status':'OBSERVED','pve_manager_version':full.group(1).decode() if full else m.group(1).decode(),'major':int(m.group(1).split(b'.')[0]),'legacy_installer_supported_major':int(m.group(1).split(b'.')[0]) in (8,9)}
    def os_version():
        # /usr/lib/os-release is the standard non-symlink source on Debian.
        raw=fixed_read(Path('/usr/lib/os-release'),16384).decode('ascii'); d={}
        for line in raw.splitlines():
            if '=' in line:
                k,v=line.split('=',1)
                if k in {'ID','VERSION_ID'}:
                    v=v.strip('"\''); need(bool(re.fullmatch(r'[a-z0-9][a-z0-9.\-_]{0,31}',v)),'OS_VERSION_UNPARSED'); d[k]=v
        need(set(d)=={'ID','VERSION_ID'},'OS_VERSION_UNPARSED')
        return {'status':'OBSERVED','id':d['ID'],'version_id':d['VERSION_ID']}
    def space():
        f=shutil.disk_usage('/var/lib');return {'status':'OBSERVED','free_mib':f.free//1048576,'legacy_min_1gib':f.free>=1073741824,'planning_min_2gib':f.free>=2147483648,'final_output_path_capacity_not_proven':True}
    def counts():
        rows=parse(cmd(['/usr/bin/pvesh','get','/cluster/resources','--type','vm','--output-format','json'],2_000_000,15))
        need(type(rows) is list and len(rows)<=4096,'GUEST_INVENTORY_INVALID')
        seen=set(); nodes=set(); result={'qemu':0,'lxc':0}
        for row in rows:
            need(type(row) is dict,'GUEST_INVENTORY_INVALID')
            k=row.get('type'); v=row.get('vmid'); node=row.get('node')
            need(k in ('qemu','lxc') and type(v) in (str,int) and re.fullmatch(r'[1-9][0-9]{2,8}',str(v)) and str(v) not in seen and ('id' not in row or row['id']==k+'/'+str(v)) and type(node) is str and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}',node),'GUEST_INVENTORY_INVALID')
            seen.add(str(v)); nodes.add(node); result[k]+=1
        need(len(nodes)<=1,'SINGLE_NODE_REQUIRED')
        return {'status':'OBSERVED','counts':result}
    def pbs_count():
        rows=parse(cmd(['/usr/bin/pvesh','get','/storage','--output-format','json'],2_000_000,15))
        need(type(rows) is list and len(rows)<=4096,'STORAGE_CONFIG_INVALID')
        seen=set(); n=0
        for row in rows:
            need(type(row) is dict,'STORAGE_CONFIG_INVALID')
            name,k=row.get('storage'),row.get('type')
            need(type(name) is str and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}',name) and name not in seen and type(k) is str and re.fullmatch(r'[a-z][a-z0-9_-]{0,63}',k),'STORAGE_CONFIG_INVALID')
            seen.add(name); n+=k=='pbs'
        return {'status':'OBSERVED','configured_pbs_storage_count':n,'remote_pbs_contacted':False}
    tools=['python3','pveversion','pvesh','ssh-keygen','systemctl','systemd-run','qm','pct','lsblk','smartctl','nvme','zpool','zfs','lvs','pvs','vgs','dmsetup','journalctl','nft','ip','dpkg-query','findmnt','timeout']
    return {'pve_marker_present':Path('/etc/pve').is_dir(),'pve_version':safe(versions),'os':safe(os_version),'python_version':'.'.join(map(str,sys.version_info[:3])),'python_supported':sys.version_info[:2]>=(3,11),'guest_inventory':safe(counts) if Path('/etc/pve').is_dir() else {'status':'NOT_PVE'},'pbs_storage_config':safe(pbs_count) if Path('/etc/pve').is_dir() else {'status':'NOT_PVE'},'commands_present':{x:shutil.which(x,path=ENV['PATH']) is not None for x in tools},'storage':safe(space),'audit_directory':safe(lambda:(protected_dir(AUDITS,True) or {'status':'PRESENT_PROTECTED'}))}

def main():
    report={'schema':'pve-deepaudit-l11-01-readonly-v1','created_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'reference_product_commit':PRODUCT,'reference_document_commit':DOC,'mode':'READ_ONLY_NO_INSTALL_NO_AUDIT','step11_complete':False,'full_inventory_verified':False,'installation_performed':False,'audit_performed':False,'recovery_performed':False,'signing_performed':False,'service_change_performed':False,'automatic_deployment_enabled':False}
    if len(sys.argv)!=1 or os.geteuid()!=0 or os.getegid()!=0 or 'SSH_ORIGINAL_COMMAND' in os.environ or sys.version_info[:2]<(3,11):
        report.update(status='BLOCKED_OPERATOR_CONTEXT',root_observation=False); print(json.dumps(report,indent=2,sort_keys=True));return 2
    report['root_observation']=True
    report['host']=safe(host);report['services']=safe(services);report['installation']=safe(installation);report['cgroup']=safe(cgroups)
    # No overall live PASS: all results are observations for human review.
    report['status']='OBSERVATION_RETURNED_REVIEW_REQUIRED'
    print(json.dumps(report,indent=2,sort_keys=True,allow_nan=False));return 0

if __name__=='__main__':
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print('{"schema":"pve-deepaudit-l11-01-readonly-v1","status":"INTERRUPTED","step11_complete":false}')
        sys.exit(130)
