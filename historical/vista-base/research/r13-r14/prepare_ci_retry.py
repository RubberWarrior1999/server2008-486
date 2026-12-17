"""Apply the admitted CI correction and retry Setup without forcing completion."""
from prepare_media import *
from guest_hive import Hive

tests=json.loads((REPORTS/'ci-phase2-tests.json').read_text());ci=json.loads((REPORTS/'ci-phase2-component.json').read_text())
assert tests['status']=='pass' and tests['candidate_sha256']==ci['sha256']==digest(ci['path'])
source=ROOT/'retry/failure-CI-3460/p1-0-SYSTEM';target=ROOT/'hives/retry-ci-phase2-SYSTEM';assert not target.exists()
assert digest(source)=='a934585a69091dfc315d46103785234f36f80dfbf07134a059ad0448d6e5d34e'
with Hive(source) as h:
    key='Setup\\Status\\ChildCompletion';kind,data=h.get(key,'setup.exe');assert kind==4 and int.from_bytes(data,'little')==1
    h.put(key,'setup.exe',4,(0).to_bytes(4,'little'))
    for k,n,v in [('Setup\\Status\\SysprepStatus','GeneralizationState',4),('Setup','SetupPhase',4),('Setup','SetupType',2),('Setup','SystemSetupInProgress',1),('Setup','OOBEInProgress',1)]:
        kind,data=h.get(k,n);assert kind==4 and int.from_bytes(data,'little')==v
    h.save(target)
with Hive(target) as h:assert int.from_bytes(h.get(key,'setup.exe')[1],'little')==0
report('retry-ci-phase2-hive.json',{'utc':now(),'prior_vm_stopped_pid':3460,'source_sha256':digest(source),'sha256':digest(target),'edits':[{'key':key,'value':'setup.exe','before':1,'after':0}],'completion_forced':False,'GeneralizationState_unchanged':4,'account_hives_modified':False})
paths=['/Windows/System32/ci.dll','/Windows/winsxs/x86_microsoft-windows-codeintegrity_31bf3856ad364e35_6.0.6002.18005_none_a2636a4a01e1af92/ci.dll']
writes=[{'guest_path':p,'source':ci['path'],'sha256':ci['sha256'],'expected_old_sha256':ci['source_sha256']} for p in paths]
writes.append({'guest_path':'/Windows/System32/config/SYSTEM','source':str(target),'sha256':digest(target),'expected_old_sha256':digest(source)})
(ROOT/'retry-ci-phase2-plan.json').write_text(json.dumps({'writes':writes},indent=2),encoding='utf-8')
s=(ROOT/'apply_inactive_retry_wsl.py').read_text()
s=s.replace('retry-inactive-applied.json','retry-ci-phase2-applied.json').replace('retry-inactive-hive.json','retry-ci-phase2-hive.json').replace('retry-inactive-plan.json','retry-ci-phase2-plan.json').replace('.before-r13-inactive','.before-r13-ci-phase2')
(ROOT/'apply_ci_retry_wsl.py').write_text(s,encoding='utf-8',newline='\n')
state=json.loads((REPORTS/'continuation-state.json').read_text())
state.update({'generated_utc':now(),'stage':'Captured 0x7E CI null callback; VM closed, CI phase2 candidate passed tests, preparing RC3 trial','bugcheck':['0x7e','0xc0000005','0x81d356f0','0x8e2e8a3c','0x8e2e8738'],'latest_error':'CI.dll!I_LoadCatalogCache+0x32, null g_MincrypkCallbacks in PEWorkerThread','bugcheck_evidence':'bugcheck-captured.json','fault_analysis':'ci-null-analysis.json','candidate':'ci-phase2-component.json','tests':'ci-phase2-tests.json','candidate_runtime_validated':False,'full_installation_complete':False})
report('continuation-state.json',state)
print(json.dumps({'writes':len(writes),'setup_retry_only':True,'new_CI_sha256':ci['sha256']}))
