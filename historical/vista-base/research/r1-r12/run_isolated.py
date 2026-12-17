"""Reproducible small-file research stage. No ISO/WIM/disk construction or VM."""
import subprocess
from common import *

STEPS = ['audit_components.py', 'lfh_candidate.py', 'test_lfh_candidate.py',
         'test_cx8_primitive.py', 'cx8_sites.py', 'test_cx8_sites.py', 'test_pit_clock_model.py',
         'test_ntdll_backoff.py']


def main():
    if not __debug__:
        raise RuntimeError('Run without Python optimization: test assertions must remain enabled')
    started = utc_now()
    before = {str(p): sha256(p.read_bytes()) for p in source_paths()}
    if not before:
        raise ValueError('No retained components found')
    steps = []
    for name in STEPS:
        result = subprocess.run([sys.executable, '-B', str(ROOT/name)], cwd=ROOT,
                                text=True, encoding='utf-8', capture_output=True)
        steps.append({'script': name, 'exit_code': result.returncode,
                      'stdout': result.stdout.strip(), 'stderr': result.stderr.strip()})
        if result.returncode:
            write_json('etapa-aislada.json', {'status': 'fail', 'started_utc': started,
                'ended_utc': utc_now(), 'steps': steps, 'runtime_acceptance_pass': False})
            raise RuntimeError(f'{name} failed: {result.stderr}')
        print(result.stdout.strip(), flush=True)
    after = {str(p): sha256(p.read_bytes()) for p in source_paths()}
    if before != after:
        raise AssertionError('A source component changed during the stage')
    files = list(ROOT.rglob('*'))
    forbidden = [str(p) for p in files if p.is_file() and p.suffix.lower() in
                 {'.iso', '.wim', '.img', '.vhd', '.vhdx', '.vmdk', '.qcow2'}]
    if forbidden:
        raise AssertionError(f'Unexpected disk/media artifact: {forbidden}')
    size = sum(p.stat().st_size for p in files if p.is_file())
    if size > 5*1024*1024:
        raise AssertionError('Research stage exceeded its 5 MiB file-size budget')
    report_names = ['pruebas-candidato-lfh.json', 'pruebas-cx8-primitiva.json',
                    'pruebas-cx8-sitios.json', 'pruebas-reloj-pit-modelo.json',
                    'pruebas-ruta-ntdll-rdtsc.json']
    summaries = {}
    for name in report_names:
        report = json.loads((REPORTS/name).read_text(encoding='utf-8'))
        if report.get('status') != 'pass':
            raise AssertionError(f'No passing report: {name}')
        summaries[name] = {k: v for k, v in report.items()
                          if k.endswith('_cases') or k in {'status', 'static_sites_checked', 'negative_input_guards'}}
    coverage = {
        'T013': 'partial: exact ntdll hash/size/already-patched guards only',
        'T014': 'partial: ntdll SEH prologue/relocations and bounded primitive ABI',
        'T021': 'partial: pure PIT conversion model only; no HAL code',
        'T022': 'partial: bounded phase arithmetic and explicit ambiguity rejection, not hardware',
        'T026': 'partial: machine-code resident-memory primitive, not integrated Vista backend',
        'T027': 'partial: 42 pinned static sites/three forms with CPL0 adapters; Python admission only',
        'T029': 'partial: modeled IRQ observations at instruction boundaries only',
        'T031': 'not_run: actual Vista trap frames/IRETD require a retained kernel',
        'T008-T012': 'not_run: clean LFH causality and full heap behavior require native trials',
        'T040-T050': 'not_run: installation, persistence, portability, servicing and release'}
    final = {'status': 'isolated_stage_pass', 'started_utc': started, 'ended_utc': utc_now(),
        'source_components_unchanged': len(before), 'steps': steps, 'test_summaries': summaries,
        'coverage_is_partial': coverage, 'implementation_directory_bytes_before_this_summary': size,
        'disk_or_media_artifacts_created': False, 'vm_started_or_restarted': False,
        'input_media_or_guest_files_modified': False, 'runtime_acceptance_pass': False,
        'remaining_critical_dependencies': ['Vista kernel and early loader sources for CPUID/CR4/trap audit',
            'Real memory admission/exception bridge for user-mode CX8',
            'Hardware counter sampling/bound provider and full non-TSC HAL',
            'Clean LFH A/B and loader/heap compatibility', 'Complete verified WIM/ISO sources and native acceptance']}
    write_json('etapa-aislada.json', final)
    print(json.dumps({'status': final['status'], 'source_components_unchanged': len(before),
                      'disk_or_media_artifacts_created': False,
                      'implementation_bytes': size, 'runtime_acceptance_pass': False}))


if __name__ == '__main__':
    main()
