"""Bounded offline closure suite. Old code/reports/candidates stay immutable."""
import subprocess,os
from common import *
import vista_symbols as vs

REGRESS=['test_early_stage5.py','test_calibration_stage5.py','test_clock_stage5.py','test_cycle_sites5.py']
STEPS=[['build_stage6.py'],['test_timer_stage6.py'],['test_ci_stage6.py'],['test_preflight_stage6.py']]
STEPS += [['regress_stage6.py',name] for name in REGRESS]
STEPS += [['audit_stage6.py']]

def main():
    if not __debug__:raise RuntimeError('Assertions must stay enabled')
    start=utc_now();steps=[]
    inputs=list(source_paths())+list((VISTA/'tables').glob('*'))
    for folder in ['fuentes-etapa3','fuentes-etapa5','candidatos-etapa3','candidatos-etapa4','candidatos-etapa5']:
        inputs+=list((PLAN/folder).rglob('*'))
    inputs+=list(CANDIDATES.glob('*'))
    inputs+=[p for p in REPORTS.glob('*.json') if not p.name.startswith('etapa6-')]
    inputs+=list((PLAN/'evidencias').glob('etapa5-*.json'))
    frozen={str(p):sha256(p.read_bytes()) for p in inputs if p.is_file()}
    code={p.name:sha256(p.read_bytes()) for p in ROOT.glob('*.py')}
    for args in STEPS:
        env=os.environ.copy();env.pop('VISTA486_KERNEL_CANDIDATE',None)
        result=subprocess.run([sys.executable,'-B',str(ROOT/args[0]),*args[1:]],cwd=ROOT,env=env,
            text=True,encoding='utf-8',capture_output=True,timeout=600)
        row={'command':args,'exit_code':result.returncode,'stdout':result.stdout.strip(),'stderr':result.stderr.strip()}
        steps.append(row);print(json.dumps(row,ensure_ascii=False),flush=True)
        if result.returncode:
            write_json('etapa6-resumen.json',{'status':'fail','started_utc':start,'ended_utc':utc_now(),'steps':steps})
            raise RuntimeError('Failed: '+' '.join(args))
    assert {p.name:sha256(p.read_bytes()) for p in ROOT.glob('*.py')}==code
    assert all(sha256(Path(path).read_bytes())==digest for path,digest in frozen.items())
    summaries={}
    names=['etapa6-pruebas-temporizadores.json','etapa6-pruebas-politica-ci.json','etapa6-pruebas-preflight.json']
    names += ['etapa6-regresion-'+s for s in ['pruebas-rutas-tempranas.json','pruebas-calibracion.json',
        'pruebas-reloj-unidades.json','pruebas-consumidores-ciclos.json']]
    for name in names:
        report=json.loads((REPORTS/name).read_text());assert report['status']=='pass'
        summaries[name]={k:v for k,v in report.items() if k=='status' or k.endswith('_cases')}
    meta=json.loads((REPORTS/'etapa6-candidatos.json').read_text())['components']
    for name,row in meta.items():assert sha256(Path(row['path']).read_bytes())==row['candidate_sha256']
    assert meta['kernel']==json.loads((REPORTS/'etapa5-candidatos.json').read_text())['components']['kernel']
    files=[p for p in PLAN.rglob('*') if p.is_file()]
    assert not any(p.suffix.lower() in {'.iso','.img','.wim','.vhd','.vhdx','.vmdk','.qcow2'} for p in files)
    extra=sum(p.stat().st_size for p in (PLAN/'candidatos-etapa6').glob('*') if p.is_file());assert extra<256*1024
    write_json('etapa6-resumen.json',{'generated_utc':utc_now(),'status':'isolated_stage6_pass',
        'started_utc':start,'ended_utc':utc_now(),'steps':steps,'test_summaries':summaries,
        'preserved_input_sha256':frozen,'test_source_sha256':code,'new_candidate_bytes':extra,
        'previous_reports_preserved':True,'disk_or_media_artifacts_created':False,'vm_started_or_restarted':False,
        'full_windows_boot_validated':False,'unsigned_core_acceptance_validated':False,
        'arbitrary_multiwrap_exact_time_recovery':False,'source_media_complete':False,
        'remaining_gates_report':'etapa6-auditoria-y-pendientes.json'})
    print(json.dumps({'status':'isolated_stage6_pass','preserved_inputs':len(frozen),'new_candidate_bytes':extra}),flush=True)

if __name__=='__main__':main()
