"""Small deterministic offline closure suite; stage-7 sources/reports stay immutable."""
from pathlib import Path
import sys,subprocess,os
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from common import *

HERE=Path(__file__).resolve().parent
STEPS=['build_profile8.py','test_aliases8.py','test_guard8.py']

def digest(path):
    with Path(path).open('rb') as stream:return hashlib.file_digest(stream,'sha256').hexdigest()

def main():
    if not __debug__:raise RuntimeError('Assertions must stay enabled')
    start=utc_now();old=json.loads((REPORTS/'etapa7-resumen.json').read_text())
    assert old['status']=='isolated_stage7_pass'
    assert {p.name:digest(p) for p in ROOT.glob('*.py')}==old['test_source_sha256']
    inputs=list(old['preserved_input_sha256'])
    inputs += [str(p) for p in REPORTS.glob('*.json') if not p.name.startswith('etapa8-')]
    for folder in ['candidatos-etapa7','fuentes-etapa7','fuentes-medios-etapa7','fuentes-etapa8']:
        inputs += [str(p) for p in (PLAN/folder).rglob('*') if p.is_file()]
    inputs += [str(REPORTS/'etapa8-fuentes-servicing.json')]
    frozen={str(p):digest(p) for p in inputs}
    code={p.name:digest(p) for p in HERE.glob('*.py')};steps=[]
    for script in STEPS:
        result=subprocess.run([sys.executable,'-B','-u',str(HERE/script)],cwd=HERE,text=True,encoding='utf-8',capture_output=True,timeout=300)
        row={'command':script,'exit_code':result.returncode,'stdout':result.stdout.strip(),'stderr':result.stderr.strip()}
        steps.append(row);print(json.dumps(row,ensure_ascii=False),flush=True)
        if result.returncode or result.stderr.strip():
            write_json('etapa8-resumen.json',{'status':'fail','started_utc':start,'ended_utc':utc_now(),'steps':steps})
            raise RuntimeError('Failed or unexpected diagnostic output: '+script)
    assert code=={p.name:digest(p) for p in HERE.glob('*.py')}
    assert all(digest(p)==value for p,value in frozen.items())
    profile=json.loads((REPORTS/'etapa8-perfil-servicing.json').read_text())
    alias=json.loads((REPORTS/'etapa8-pruebas-nombres-privados.json').read_text())
    guard=json.loads((REPORTS/'etapa8-pruebas-guardia.json').read_text())
    assert alias['status']==guard['status']=='pass' and profile['all_21_previous_review_entries_have_explicit_disposition']
    assert not any(p.suffix.lower() in {'.iso','.img','.wim','.vhd','.vhdx','.vmdk','.qcow2'} for p in PLAN.rglob('*') if p.is_file())
    outputs=sum(p.stat().st_size for p in (PLAN/'candidatos-etapa8').rglob('*') if p.is_file())
    assert outputs<5*1024*1024
    write_json('etapa8-resumen.json',{'generated_utc':utc_now(),'status':'isolated_stage8_pass','started_utc':start,'ended_utc':utc_now(),
        'steps':steps,'preserved_input_sha256':frozen,'stage8_script_sha256':code,'stage7_script_set_unchanged':True,
        'backup_paths_classified':len(profile['legacy_decisions']),'unique_legacy_streams':len(profile['known_legacy_hashes']),
        'previous_review_entries_with_disposition':21,'legacy_runtime_ported':False,
        'native_selector_cases':alias['native_selector_cases'],'native_inf_sections':alias['native_inf_sections'],
        'guard_cases':guard['cases'],'metadata_files_verified':len(json.loads((REPORTS/'etapa8-fuentes-servicing.json').read_text())['files']),
        'candidate_bytes':outputs,'private_kernel_and_hal_byte_identical_to_stage7':True,
        'canonical_kernel_hal_and_legacy_backups_preserved_by_profile':True,
        'disk_vm_iso_or_wim_created':False,'host_bcd_registry_or_trust_modified':False,
        'actual_cbs_sfc_pnp_or_full_boot_validated':False,'automatic_guest_boot_repair_hook_installed':False,
        'lfh_clean_install_ab_validated':False,'legacy_service_pack_rollback_supported':False,
        'profile':'etapa8-perfil-servicing.json'})
    print(json.dumps({'status':'isolated_stage8_pass','preserved_inputs':len(frozen),'selector_cases':alias['native_selector_cases'],
        'guard_cases':guard['cases'],'candidate_bytes':outputs}),flush=True)

if __name__=='__main__':main()
