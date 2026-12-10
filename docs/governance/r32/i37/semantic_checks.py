#!/usr/bin/env python3
"""Independent bounded synthetic R32 review. No real PVE/network/signing."""
import copy, hashlib, hmac, json, os, pathlib, sys, unittest, collections
from pve_deepaudit.privacy_projection import project_cluster_resources, project_storage_inventory, project_guest_snapshot_list, project_network_metadata, project_portable_report
from pve_deepaudit.portable_persistence import project_report
from pve_deepaudit.verify import _safe_diagnostic_field
from test_command_privacy_function_matrix_v0528 import PrivacyProjectorMatrix
from test_privacy_semantic_parity_red_v0532 import PrivacySemanticDifferentialTests, synthetic_report, OPAQUE
assert os.geteuid()!=0
suite=unittest.TestSuite()
selected=[(PrivacyProjectorMatrix,'test_one_run_stable_but_different_runs_unlinkable'),(PrivacyProjectorMatrix,'test_real_empty_and_explicit_zero_preserved_without_default_success'),(PrivacyProjectorMatrix,'test_malformed_source_shapes_never_project_as_empty_success'),(PrivacyProjectorMatrix,'test_derived_report_masks_newly_registered_raw_values'),(PrivacySemanticDifferentialTests,'test_run_scoped_identity_links_and_unregistered_dynamic_keys')]
for cls,name in selected:suite.addTest(cls(name))
ROOT=str(pathlib.Path(sys.argv[1]).resolve())+'/';edges=collections.Counter();lines=collections.Counter();cache={}
def identify(f):
 code=f.f_code
 if code not in cache:
  path=code.co_filename
  cache[code]=(path[len(ROOT):],code.co_qualname) if path.startswith((ROOT+'src/pve_deepaudit/',ROOT+'tests/')) else None
 v=cache[code]
 return (*v,f.f_lineno) if v else None
def profile(f,event,arg):
 if event=='call' and f.f_back:
  a=identify(f.f_back);b=identify(f)
  if a and b:edges[(*a,b[0],b[1])]+=1
def trace(f,event,arg):
 if event=='call':
  a=identify(f)
  return trace if a and a[0].startswith('tests/') else None
 if event=='line':
  a=identify(f)
  if a:lines[a]+=1
 return trace
sys.setprofile(profile);sys.settrace(trace)
try:result=unittest.TextTestRunner(verbosity=2).run(suite)
finally:sys.settrace(None);sys.setprofile(None)
assert result.wasSuccessful() and result.testsRun==5 and not result.skipped
checks=[]
def eq(label,actual,expected):
 if actual!=expected or type(actual)!=type(expected):raise AssertionError(label)
 checks.append(label)
def tag(key,domain,value):return hmac.new(key,domain.encode()+b'\0'+value.encode(),hashlib.sha256).hexdigest()[:32]
K=b'K'*32;Z=b'Z'*32
for key in (K,Z):
 expected=[{'type':'qemu','vmid':101,'status':'unknown','name_hmac':tag(key,'guest-inventory-name','opaque-guest')}]
 eq('cluster exact '+key[:1].decode(),json.loads(project_cluster_resources('[{"type":"qemu","vmid":101,"name":"opaque-guest"}]',key)),expected)
 eq('cluster irrelevant fields '+key[:1].decode(),json.loads(project_cluster_resources('[{"type":"qemu","vmid":101,"name":"opaque-guest","token":{"x":"secret"}}]',key)),expected)
 eq('storage exact '+key[:1].decode(),json.loads(project_storage_inventory('[{"storage":"opaque-store","type":"dir","secret":"private"}]','node-storage',key)),[{'storage_hmac':tag(key,'pve-storage-id','opaque-store'),'type':'dir'}])
 eq('snapshot exact '+key[:1].decode(),json.loads(project_guest_snapshot_list('[{"name":"opaque-snapshot","description":"private"}]',key)),[{'is_current':False,'name_hmac':tag(key,'pve-snapshot-name','opaque-snapshot')}])
eq('storage explicit zero',json.loads(project_storage_inventory('[{"storage":"local","type":"dir","active":0,"used":0,"total":100}]','node-storage',K)),[{'storage_hmac':tag(K,'pve-storage-id','local'),'type':'dir','active':0,'used':0,'total':100}])
eq('storage missing active',json.loads(project_storage_inventory('[{"storage":"local","type":"dir"}]','node-storage',K)),[{'storage_hmac':tag(K,'pve-storage-id','local'),'type':'dir'}])
eq('snapshot empty',json.loads(project_guest_snapshot_list('[]',K)),[])
eq('network empty',json.loads(project_network_metadata('[]','ip-address')),{'items_observed':0,'scope':'bounded-network-structural-metadata-no-addresses-or-names'})
eq('network count',json.loads(project_network_metadata('[{"dst":"default","gateway":"192.0.2.1"},{"dst":"198.51.100.0/24"}]','ip-route')),{'items_observed':2,'default_routes_observed':1,'scope':'bounded-network-structural-metadata-no-addresses-or-names'})
malformed=[(project_cluster_resources,('{}',K)),(project_cluster_resources,('[{"type":"qemu","vmid":true}]',K)),(project_cluster_resources,('[{"type":"weird","vmid":101}]',K)),(project_network_metadata,('{}','ip-address')),(project_network_metadata,('[null]','ip-route')),(project_network_metadata,('[]','not-allowed')),(project_storage_inventory,('{}','node-storage',K)),(project_storage_inventory,('[{"type":"dir"}]','node-storage',K)),(project_storage_inventory,('[]','unapproved',K)),(project_guest_snapshot_list,('{}',K)),(project_guest_snapshot_list,('[{"description":"secret"}]',K)),(project_guest_snapshot_list,(json.dumps([{'name':'x'}]*513),K))]
for i,(fn,args) in enumerate(malformed):eq('malformed '+str(i),fn(*args),None)
report={'summary':{'guests':[]},'metrics':{},'topology':{},'findings':[{'severity':'unknown','rule_id':'TEST','detail':'backend private-store network PRIVATE-ADDRESS-MARKER','target':'private-store','evidence_ids':['1']}]}
orig=copy.deepcopy(report);out=project_portable_report(report,K,{'private-store':'storage-id-hmac:'+'a'*32,'PRIVATE-ADDRESS-MARKER':'network-hmac:'+'b'*32})
eq('portable substitution exact',out['findings'],[{'severity':'unknown','rule_id':'TEST','detail':'backend storage-id-hmac:'+'a'*32+' network network-hmac:'+'b'*32,'target':'storage-id-hmac:'+'a'*32,'evidence_ids':['1']}]);eq('portable input unchanged',report,orig)
raw=synthetic_report();raw['metrics']['runtime_api_assurance']['vmid']=101;before=copy.deepcopy(raw)
for key in (b'A'*32,b'B'*32):
 one=project_report(raw,key);guest='id-hmac:'+tag(key,'vmid','101');eq('report guest HMAC '+key[:1].decode(),one['summary']['guests'][0]['vmid'],guest);eq('report cross field '+key[:1].decode(),one['metrics']['runtime_api_assurance']['vmid'],guest);eq('report dynamic key '+key[:1].decode(),one['metrics']['metadata']['field-hmac:'+tag(key,'report-key',OPAQUE)],{'status':'unknown','count':0});eq('report severity '+key[:1].decode(),one['findings'][0]['severity'],'critical');eq('report raw unchanged '+key[:1].decode(),raw,before);eq('report private sentinel absent '+key[:1].decode(),OPAQUE in json.dumps(one),False)
# Diagnostic display is grammar only; a syntactically valid token does not
# authenticate a producer. Do not use this as a Local raw/public authority.
for x,y in [('status','status'),('field-hmac:'+'a'*32,'field-hmac:'+'a'*32),('field-hmac:'+'A'*32,'[dynamic]'),('field-hmac:'+'a'*15,'[dynamic]'),('field-hmac:'+'a'*65,'[dynamic]'),('private-field','[dynamic]'),(True,'[dynamic]'),(None,'[dynamic]')]:eq('diagnostic '+str(x),_safe_diagnostic_field(x),y)
print(json.dumps({'selected_methods':5,'independent_checks':len(checks),'checks':checks,'runtime_edges':[{'caller_path':a,'caller_scope':b,'line':c,'callee_path':d,'callee_scope':e,'count':n} for (a,b,c,d,e),n in sorted(edges.items())],'test_line_events':[{'path':a,'scope':b,'line':c,'count':n} for (a,b,c),n in sorted(lines.items())],'euid':os.geteuid()},sort_keys=True))
