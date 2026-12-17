"""Second isolated stage. Preserves all original inputs and stage-1 artifacts."""
import subprocess
from common import *

STEPS=['hal_486_tlb_candidate.py','test_hal_cr4_paths.py','test_pit_reader.py','test_cx8_faults.py']
REPORT_NAMES=['etapa2-pruebas-hal-cr4.json','etapa2-pruebas-pit-lector.json','etapa2-pruebas-cx8-fallos.json']
STAGE1_FILES=['informes/etapa-aislada.json','candidatos/ntdll-classic-heap.experimental.dll',
    'candidatos/cx8-up-resident-primitive.bin','candidatos/cx8-up-resident-esi.bin',
    'candidatos/cx8-up-resident-edi.bin','candidatos/cx8-up-resident-ebp.bin']


def main():
    if not __debug__: raise RuntimeError('Assertions must remain enabled; do not use optimized Python')
    started=utc_now()
    if not (REPORTS/'auditoria-componentes.json').is_file():
        raise ValueError('Run the first isolated stage to generate the pinned component audit')
    sources={str(p):sha256(p.read_bytes()) for p in source_paths()}
    frozen={name:sha256((ROOT/name).read_bytes()) for name in STAGE1_FILES}
    code_identity={p.name:sha256(p.read_bytes()) for p in ROOT.glob('*.py')}
    steps=[]
    for script in STEPS:
        result=subprocess.run([sys.executable,'-B',str(ROOT/script)],cwd=ROOT,
            text=True,encoding='utf-8',capture_output=True)
        steps.append({'script':script,'exit_code':result.returncode,
                      'stdout':result.stdout.strip(),'stderr':result.stderr.strip()})
        if result.returncode:
            write_json('etapa2-resumen.json',{'status':'fail','started_utc':started,
                'ended_utc':utc_now(),'steps':steps,'runtime_acceptance_pass':False})
            raise RuntimeError(f'{script}: {result.stderr}')
        print(result.stdout.strip(),flush=True)
    if {str(p):sha256(p.read_bytes()) for p in source_paths()}!=sources:
        raise AssertionError('A retained original input changed')
    if {name:sha256((ROOT/name).read_bytes()) for name in STAGE1_FILES}!=frozen:
        raise AssertionError('A historical first-stage artifact changed')
    if {p.name:sha256(p.read_bytes()) for p in ROOT.glob('*.py')}!=code_identity:
        raise AssertionError('Test source code changed during execution')
    summaries={}
    for name in REPORT_NAMES:
        report=json.loads((REPORTS/name).read_text(encoding='utf-8'))
        if report['status']!='pass': raise AssertionError('Nonpassing step report')
        summaries[name]={k:v for k,v in report.items() if k.endswith('_cases') or k in
            {'status','normalization_rejections','negative_input_guards','primitive_bytes'}}
    files=[p for p in ROOT.rglob('*') if p.is_file()]
    forbidden=[str(p) for p in files if p.suffix.lower() in {'.iso','.img','.wim','.vhd','.vhdx','.vmdk','.qcow2'}]
    if forbidden: raise AssertionError('Unexpected disk/media artifacts')
    size=sum(p.stat().st_size for p in files)
    if size>5*1024*1024: raise AssertionError('Isolated implementation exceeds 5 MiB budget')
    report={'status':'isolated_stage2_pass','started_utc':started,'ended_utc':utc_now(),
        'steps':steps,'test_summaries':summaries,'test_source_sha256':code_identity,
        'original_inputs_unchanged':len(sources),'first_stage_artifacts_preserved':frozen,
        'implementation_bytes_before_summary':size,'disk_or_media_artifacts_created':False,
        'vm_started_or_restarted':False,'runtime_acceptance_pass':False,
        'findings':['Original HAL non-PGE path can reload CR3 without CR4 but first executes CPUID.',
            'A guarded local specialization removes that CPUID only for profiles without PGE.',
            'Original HAL already contains a PIT channel-0 latch reader at RVA 0x12728.',
            'CX8 v2 restores destination write-back on comparison failure; read-only mismatch regression is fixed.',
            'Invalid residency/permission/exclusion still exposes partial writes and un-restored IF in raw primitives.'],
        'remaining_dependencies':['Original Vista kernel not located: actual Vista trap frame and IRETD tests remain pending.',
            'Full kernel memory admission/COW/fault cleanup backend remains unimplemented.',
            'No paging/TLB correctness proof, only original local control flow tested.',
            'No completed non-TSC HAL, hardware PIT ownership validation or long-interval time source.',
            'No clean Setup/OOBE/desktop/persistence validation.']}
    write_json('etapa2-resumen.json',report)
    print(json.dumps({'status':report['status'],'original_inputs_unchanged':len(sources),
        'implementation_bytes':size,'disk_or_media_artifacts_created':False}))


if __name__=='__main__': main()
