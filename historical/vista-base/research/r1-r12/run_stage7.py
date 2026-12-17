"""Rebuild and verify bounded offline candidates; never start a VM or create media."""
import subprocess,os
from common import *

REGRESS=['test_early_stage5.py','test_calibration_stage5.py','test_cycle_sites5.py',
         'test_loader_policy5.py','test_transfer_stage5.py','test_microcode_stage5.py','test_ci_stage6.py']
STEPS=[['build_ci7.py'],['build_clock7.py'],['build_kernel_ud7.py'],['build_bcd7.py'],['build_media_plan7.py'],
       ['test_dual7.py'],['test_clock_integration7.py'],['test_ci_sha7.py'],['test_acpi7.py'],
       ['test_bootstrap7.py','--paired'],['test_ud7.py']]
STEPS += [['regress_stage7.py',name] for name in REGRESS]
REPORT_NAMES=['etapa7-pruebas-pit-doble.json','etapa7-pruebas-integracion-reloj.json','etapa7-pruebas-ci-sha.json',
              'etapa7-pruebas-acpi.json','etapa7-pruebas-bootstrap-pareado.json','etapa7-pruebas-ud-global.json']
REPORT_NAMES += ['etapa7-regresion-'+s for s in ['pruebas-rutas-tempranas.json','pruebas-calibracion.json',
    'pruebas-consumidores-ciclos.json','pruebas-politica-cargador.json','pruebas-transferencia.json',
    'pruebas-microcodigo.json','pruebas-politica-ci.json']]

def main():
    if not __debug__:raise RuntimeError('Assertions must remain enabled')
    start=utc_now();steps=[];inputs=list(source_paths())+list((VISTA/'tables').glob('*'))
    for folder in ['fuentes-etapa3','fuentes-etapa5','fuentes-etapa7','fuentes-medios-etapa7',
                   'candidatos-etapa3','candidatos-etapa4','candidatos-etapa5','candidatos-etapa6']:
        inputs+=list((PLAN/folder).rglob('*'))
    inputs+=list(CANDIDATES.glob('*'))
    inputs+=[p for p in REPORTS.glob('*.json') if not p.name.startswith('etapa7-')]
    for name in ['etapa7-inventario-medios.json','etapa7-auditoria-isa-medios.json','etapa7-configuracion-setup-original.json']:
        inputs.append(REPORTS/name)
    inputs+=list((PLAN/'evidencias').glob('etapa5-*.json'))
    frozen={str(p):sha256(p.read_bytes()) for p in inputs if p.is_file()}
    code={p.name:sha256(p.read_bytes()) for p in ROOT.glob('*.py')}
    for args in STEPS:
        env=os.environ.copy();env.pop('VISTA486_KERNEL_CANDIDATE',None)
        result=subprocess.run([sys.executable,'-B',str(ROOT/args[0]),*args[1:]],cwd=ROOT,env=env,
            text=True,encoding='utf-8',capture_output=True,timeout=900)
        row={'command':args,'exit_code':result.returncode,'stdout':result.stdout.strip(),'stderr':result.stderr.strip()}
        steps.append(row);print(json.dumps(row,ensure_ascii=False),flush=True)
        if result.returncode:
            write_json('etapa7-resumen.json',{'status':'fail','started_utc':start,'ended_utc':utc_now(),'steps':steps})
            raise RuntimeError('Failed: '+' '.join(args))
    assert {p.name:sha256(p.read_bytes()) for p in ROOT.glob('*.py')}==code
    assert all(sha256(Path(path).read_bytes())==digest for path,digest in frozen.items())
    summaries={}
    for name in REPORT_NAMES:
        report=json.loads((REPORTS/name).read_text());assert report['status']=='pass'
        summaries[name]={k:v for k,v in report.items() if k=='status' or k.endswith('_cases') or k.endswith('_checked')}
    meta=json.loads((REPORTS/'etapa7-candidatos.json').read_text())['components']
    for row in meta.values():assert sha256(Path(row['path']).read_bytes())==row['candidate_sha256']
    bootstrap=json.loads((REPORTS/'etapa7-pruebas-bootstrap-pareado.json').read_text())
    for row in bootstrap['results']:
        if row['variant']=='paired_candidate':assert row['native_output_matches_expected_pe']
    files=[p for p in PLAN.rglob('*') if p.is_file()]
    assert not any(p.suffix.lower() in {'.iso','.img','.wim','.vhd','.vhdx','.vmdk','.qcow2'} for p in files)
    extra=sum(p.stat().st_size for p in (PLAN/'candidatos-etapa7').rglob('*') if p.is_file())
    assert extra<10*1024*1024
    write_json('etapa7-resumen.json',{'generated_utc':utc_now(),'status':'isolated_stage7_pass',
        'started_utc':start,'ended_utc':utc_now(),'steps':steps,'test_summaries':summaries,
        'preserved_input_sha256':frozen,'test_source_sha256':code,'new_candidate_bytes':extra,
        'previous_reports_preserved':True,'disk_or_media_artifacts_created':False,'vm_started_or_restarted':False,
        'full_windows_boot_validated':False,'unsigned_core_acceptance_validated':False,
        'lfh_clean_install_ab_validated':False,'all_source_pe_named_streams_read_and_sha1_verified':True,
        'all_wim_non_pe_data_or_integrity_table_verified':False,
        'arbitrary_multiwrap_exact_time_recovery':False,'guest_bcd_candidates_prepared':True,
        'media_operation_manifest':'etapa7-plan-integracion-medios.json'})
    print(json.dumps({'status':'isolated_stage7_pass','preserved_inputs':len(frozen),'new_candidate_bytes':extra}),flush=True)

if __name__=='__main__':main()
