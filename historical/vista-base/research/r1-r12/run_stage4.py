"""Stage-4 isolated regression. Never creates disk/media or starts a VM."""
import subprocess,os
from common import *
import vista_symbols as vs
import build_stage4 as build

STEPS=['inspect_stage4.py','build_stage4.py','test_isa_stage4.py','test_clock_stage4.py','regress_cx8_stage4.py']
REPORT_NAMES=['etapa4-pruebas-isa.json','etapa4-pruebas-reloj.json',
    'etapa4-regresion-pruebas-puente-vista.json','etapa4-regresion-pruebas-cx8-kernel.json']


def main():
    if not __debug__:raise RuntimeError('Assertions must remain enabled')
    start=utc_now();steps=[]
    old=list(source_paths())+list(vs.SOURCES.rglob('*'))+list((PLAN/'candidatos-etapa3').glob('*'))
    old+=list(CANDIDATES.glob('*'))
    old+=[p for p in REPORTS.glob('*.json') if not p.name.startswith('etapa4-')]
    old=[p for p in old if p.is_file()]
    frozen={str(p):sha256(p.read_bytes()) for p in old}
    code={p.name:sha256(p.read_bytes()) for p in ROOT.glob('*.py')}
    for script in STEPS:
        env=os.environ.copy();env.pop('VISTA486_KERNEL_CANDIDATE',None)
        result=subprocess.run([sys.executable,'-B',str(ROOT/script)],cwd=ROOT,env=env,
            text=True,encoding='utf-8',capture_output=True)
        steps.append({'script':script,'exit_code':result.returncode,
            'stdout':result.stdout.strip(),'stderr':result.stderr.strip()})
        # Context inventory is kept in JSON; avoid flooding console with disassembly.
        print(json.dumps({'script':script,'exit_code':result.returncode,
            'stdout':result.stdout.strip() if script!='inspect_stage4.py' else 'Static contexts saved in report',
            'stderr':result.stderr.strip()},ensure_ascii=False),flush=True)
        if result.returncode:
            write_json('etapa4-resumen.json',{'status':'fail','started_utc':start,'ended_utc':utc_now(),
                'steps':steps,'runtime_acceptance_pass':False})
            raise RuntimeError('Failed: '+script)
    assert all(sha256(Path(path).read_bytes())==digest for path,digest in frozen.items())
    assert {p.name:sha256(p.read_bytes()) for p in ROOT.glob('*.py')}==code
    candidates=json.loads((REPORTS/'etapa4-candidatos.json').read_text())
    assert all(not c['deferred_sites'] for c in candidates['components'].values())
    summaries={}
    for name in REPORT_NAMES:
        report=json.loads((REPORTS/name).read_text());assert report['status']=='pass'
        summaries[name]={k:v for k,v in report.items() if k.endswith('_cases') or k in
            ['long_gap_exact_qpc_solved','native_sites_checked','native_kernel_sites','status','tested_image_sha256']}
    files=[p for p in PLAN.rglob('*') if p.is_file()]
    assert not any(p.suffix.lower() in {'.iso','.img','.wim','.vhd','.vhdx','.vmdk','.qcow2'} for p in files)
    size=sum(p.stat().st_size for p in ROOT.rglob('*') if p.is_file());assert size<5*1024*1024
    assert sum(p.stat().st_size for p in build.DEST.glob('*') if p.is_file())<6*1024*1024
    write_json('etapa4-resumen.json',{'generated_utc':utc_now(),'status':'isolated_stage4_pass',
        'started_utc':start,'ended_utc':utc_now(),'steps':steps,'test_summaries':summaries,
        'preserved_inputs_and_historical_artifacts':frozen,'test_source_sha256':code,
        'implementation_bytes_before_summary':size,'disk_or_media_artifacts_created':False,
        'vm_started_or_restarted':False,'runtime_acceptance_pass':False,'long_gap_exact_qpc_solved':False,
        'remaining':['End-to-end early boot, PAE-disabled selection, MSR-path and indirect-entry reachability.',
            'TSC-cycle accounting frequency/unit consumers and full power/resume paths.',
            'Exclusive PIT2 ownership, NMI reentrancy, hardware timing and multiwrap gap recovery.',
            'PE/signature/loader acceptance, integration into every Setup source and clean native installation.']})
    print(json.dumps({'status':'isolated_stage4_pass','preserved_artifacts':len(frozen),
        'runtime_acceptance_pass':False,'long_gap_exact_qpc_solved':False}),flush=True)


if __name__=='__main__':main()
