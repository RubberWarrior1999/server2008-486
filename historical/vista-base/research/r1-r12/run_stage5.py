"""Final pre-platform isolated regression; preserves prior inputs and reports."""
import subprocess,os
from common import *
import vista_symbols as vs
import build_stage5 as build

STEPS=['build_stage5.py','build_bootmgr5.py','test_early_stage5.py','test_calibration_stage5.py',
    'test_clock_stage5.py','test_cycle_sites5.py','test_ntdll_stage5.py','test_microcode_stage5.py',
    'test_bootmgr_stage5.py','test_loader_policy5.py','test_transfer_stage5.py','regress_cx8_stage5.py','audit_readiness5.py']
NAMES=['etapa5-pruebas-rutas-tempranas.json','etapa5-pruebas-calibracion.json',
    'etapa5-pruebas-reloj-unidades.json','etapa5-pruebas-consumidores-ciclos.json','etapa5-pruebas-ntdll-usuario.json',
    'etapa5-pruebas-microcodigo.json','etapa5-pruebas-bootmgr.json','etapa5-pruebas-politica-cargador.json','etapa5-pruebas-transferencia.json',
    'etapa5-regresion-pruebas-puente-vista.json','etapa5-regresion-pruebas-cx8-kernel.json']


def main():
    if not __debug__:raise RuntimeError('Assertions must remain enabled')
    start=utc_now();steps=[]
    inputs=list(source_paths())+list(vs.SOURCES.rglob('*'))+list((PLAN/'fuentes-etapa5').rglob('*'))
    for name in ['candidatos-etapa3','candidatos-etapa4']:inputs+=list((PLAN/name).glob('*'))
    inputs+=list(CANDIDATES.glob('*'))
    inputs+=[p for p in REPORTS.glob('*.json') if not p.name.startswith('etapa5-')]
    recovery=json.loads((REPORTS/'etapa5-bootmgr-recuperado.json').read_text());inputs.append(Path(recovery['source_image']))
    frozen={str(p):sha256(p.read_bytes()) for p in inputs if p.is_file()}
    code={p.name:sha256(p.read_bytes()) for p in ROOT.glob('*.py')}
    for script in STEPS:
        env=os.environ.copy();env.pop('VISTA486_KERNEL_CANDIDATE',None)
        result=subprocess.run([sys.executable,'-B',str(ROOT/script)],cwd=ROOT,env=env,
            text=True,encoding='utf-8',capture_output=True)
        row={'script':script,'exit_code':result.returncode,'stdout':result.stdout.strip(),'stderr':result.stderr.strip()}
        steps.append(row);print(json.dumps(row,ensure_ascii=False),flush=True)
        if result.returncode:
            write_json('etapa5-resumen.json',{'status':'fail','started_utc':start,'ended_utc':utc_now(),
                'steps':steps,'full_windows_boot_validated':False});raise RuntimeError('Failed: '+script)
    assert all(sha256(Path(path).read_bytes())==digest for path,digest in frozen.items())
    assert {p.name:sha256(p.read_bytes()) for p in ROOT.glob('*.py')}==code
    summaries={}
    for name in NAMES:
        report=json.loads((REPORTS/name).read_text());assert report['status']=='pass'
        summaries[name]={k:v for k,v in report.items() if k.endswith('_cases') or k in
            ['status','qpc_reentry_boundaries','exact_multiwrap_recovery','native_sites_checked','native_kernel_sites']}
    candidates=json.loads((REPORTS/'etapa5-candidatos.json').read_text())['components']
    for component in candidates.values():assert sha256(Path(component['path']).read_bytes())==component['candidate_sha256']
    files=[p for p in PLAN.rglob('*') if p.is_file()]
    assert not any(p.suffix.lower() in {'.iso','.img','.wim','.vhd','.vhdx','.vmdk','.qcow2'} for p in files)
    implementation_size=sum(p.stat().st_size for p in ROOT.rglob('*') if p.is_file());assert implementation_size<5*1024*1024
    candidate_size=sum(p.stat().st_size for p in build.DEST.glob('*') if p.is_file());assert candidate_size<8*1024*1024
    write_json('etapa5-resumen.json',{'generated_utc':utc_now(),'status':'isolated_stage5_pass',
        'started_utc':start,'ended_utc':utc_now(),'steps':steps,'test_summaries':summaries,
        'preserved_input_sha256':frozen,'test_source_sha256':code,'implementation_bytes_before_summary':implementation_size,
        'candidate_bytes':candidate_size,'disk_or_media_artifacts_created':False,'vm_started_or_restarted':False,
        'full_windows_boot_validated':False,'exact_multiwrap_recovery':False,
        'platform_dependencies':['Full BIOS/GRUB/bootmgr native decompression and signature-policy acceptance.',
            'Real page-table construction, MM/COW, IRQ/NMI paths and sample-latency/ownership validation.',
            'Global MSR/power-path/indirect-entry coverage and all complete consumer algorithms.',
            'Complete clean source media inventory, LFH A/B and native Setup/OOBE/desktop/reboot acceptance.']})
    print(json.dumps({'status':'isolated_stage5_pass','preserved_inputs':len(frozen),'candidate_bytes':candidate_size,
        'full_windows_boot_validated':False,'exact_multiwrap_recovery':False}),flush=True)


if __name__=='__main__':main()
