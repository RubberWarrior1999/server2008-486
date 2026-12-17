"""Offline stage-3 regression, with a separately packaged PE and explicit models."""
import os
import subprocess
from common import *
import vista_symbols as vs
import package_vista_kernel as package

STEPS=['audit_vista_kernel.py','vista_cx8_bridge.py','package_vista_kernel.py',
    'test_vista_bridge.py','test_vista_kernel_cx8.py','test_vista_cpu_detection.py','test_pit_counter_486.py']
REPORT_NAMES=['etapa3-pruebas-puente-vista.json','etapa3-pruebas-cx8-kernel.json',
    'etapa3-pruebas-detector-cpu.json','etapa3-pruebas-contador-pit.json']


def main():
    if not __debug__:raise RuntimeError('Run without Python optimization')
    start=utc_now()
    originals={str(p):sha256(p.read_bytes()) for p in source_paths()}
    recovered={str(p):sha256(p.read_bytes()) for p in vs.SOURCES.rglob('*') if p.is_file()}
    if sha256(vs.KERNEL.read_bytes())!=vs.KERNEL_SHA:raise ValueError('Unrecognized kernel')
    frozen={str(p):sha256(p.read_bytes()) for p in CANDIDATES.glob('*')
        if p.is_file() and p.name not in ['vista-cx8-user-bridge.experimental.bin','pit-pm24-bounded-update.experimental.bin']}
    for name in ['etapa-aislada.json','etapa2-resumen.json']:
        p=REPORTS/name;frozen[str(p)]=sha256(p.read_bytes())
    code={p.name:sha256(p.read_bytes()) for p in ROOT.glob('*.py')}
    steps=[]
    for script in STEPS:
        env=os.environ.copy()
        env.pop('VISTA486_KERNEL_CANDIDATE',None)
        if script in ['test_vista_bridge.py','test_vista_kernel_cx8.py']:
            env['VISTA486_KERNEL_CANDIDATE']=str(package.DEST)
        result=subprocess.run([sys.executable,'-B',str(ROOT/script)],cwd=ROOT,env=env,
            text=True,encoding='utf-8',capture_output=True)
        steps.append({'script':script,'exit_code':result.returncode,
            'stdout':result.stdout.strip(),'stderr':result.stderr.strip()})
        print(json.dumps(steps[-1],ensure_ascii=False),flush=True)
        if result.returncode:
            write_json('etapa3-resumen.json',{'status':'fail','started_utc':start,
                'ended_utc':utc_now(),'steps':steps,'runtime_acceptance_pass':False})
            raise RuntimeError(f'Failed: {script}')
    assert {str(p):sha256(p.read_bytes()) for p in source_paths()}==originals
    assert {str(p):sha256(p.read_bytes()) for p in vs.SOURCES.rglob('*') if p.is_file()}==recovered
    assert all(sha256(Path(p).read_bytes())==digest for p,digest in frozen.items())
    assert {p.name:sha256(p.read_bytes()) for p in ROOT.glob('*.py')}==code
    summaries={}
    for name in REPORT_NAMES:
        item=json.loads((REPORTS/name).read_text(encoding='utf-8'))
        assert item['status']=='pass'
        if 'packaged_pe_used' in item:assert item['packaged_pe_used']
        summaries[name]={k:v for k,v in item.items() if k.endswith('_cases') or k in
            ['status','native_sites_checked','native_kernel_sites','bridge_sha256','tested_image_sha256','packaged_pe_used']}
    forbidden={'.iso','.img','.wim','.vhd','.vhdx','.vmdk','.qcow2'}
    assert not any(p.suffix.lower() in forbidden for p in PLAN.rglob('*') if p.is_file())
    implementation_size=sum(p.stat().st_size for p in ROOT.rglob('*') if p.is_file())
    assert implementation_size<5*1024*1024
    assert sum(p.stat().st_size for p in vs.SOURCES.rglob('*') if p.is_file())<12*1024*1024
    report={'status':'isolated_stage3_pass','started_utc':start,'ended_utc':utc_now(),
        'steps':steps,'test_summaries':summaries,'test_source_sha256':code,
        'original_inputs_unchanged':len(originals),'recovered_source_sha256':recovered,
        'historical_artifacts_preserved':frozen,'implementation_bytes_before_summary':implementation_size,
        'disk_or_media_artifacts_created':False,'vm_started_or_restarted':False,
        'runtime_acceptance_pass':False,
        'remaining_dependencies':['Early boot/loader CPU and CPUID/CR4/RDTSC reachability audit and required replacements.',
            'Actual memory manager/COW/page fault/IRQ execution and full consumer residency audit.',
            'Hardware elapsed-bound provider, PIT ownership/IRQ/reprogramming and long-IF0 clock design.',
            'Loader signature policy and integration of every effective Setup/installed component source.',
            'LFH clean-source A/B, clean native Setup/OOBE/login/desktop and reboot validation.']}
    write_json('etapa3-resumen.json',report)
    print(json.dumps({'status':report['status'],'original_inputs_unchanged':len(originals),
        'runtime_acceptance_pass':False,'disk_or_media_artifacts_created':False}),flush=True)


if __name__=='__main__':main()
