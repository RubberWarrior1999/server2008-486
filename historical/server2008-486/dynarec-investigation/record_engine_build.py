"""Freeze the private engine build identity and compiler-derived read-only offsets."""
from pathlib import Path
import sys,re,argparse
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
from build_support import *
HERE=Path(__file__).resolve().parent/'engine-comparison'
def main():
    parser=argparse.ArgumentParser();parser.add_argument('--engine',choices=['new','legacy','new-umc'],default='new');args=parser.parse_args()
    legacy=args.engine=='legacy';build_dir=HERE/('build-legacy-fixed' if legacy else 'build-new')
    builds=[HERE/'fixed-new-umc/86Box.exe'] if args.engine=='new-umc' else list(build_dir.rglob('86Box.exe'));assert len(builds)==1 and builds[0].exists(),builds
    exe=builds[0];pe=pefile.PE(str(exe));base=pe.OPTIONAL_HEADER.ImageBase
    umc=HERE/'86Box-6.0/src/chipset/umc_8886.c';umc_text=umc.read_text()
    assert 'dev->pci_conf_sb[0][0x0e] = 0x80;' in umc_text and 'dev->pci_conf_sb[1][0x09] = 0x00;' in umc_text
    assert exe.stat().st_mtime_ns>=umc.stat().st_mtime_ns, 'UMC source corrected after this executable was linked; rebuild'
    nm=WORK/'86box-ezra-local/deps/ucrt64/bin/nm.exe'
    proc=subprocess.run([str(nm),'--defined-only',str(exe)],capture_output=True,text=True,check=True)
    symbols={}
    for line in proc.stdout.splitlines():
        match=re.fullmatch(r'([0-9a-fA-F]+)\s+([A-Za-z])\s+(.+)',line)
        if match:symbols[match[3]]=int(match[1],16)-base
    required={k:symbols[k] for k in ('cpu_state','CPUID','cpu_CPUID')}
    layout=json.loads((HERE/('cpu-layout-legacy.json' if legacy else 'cpu-layout.json')).read_text(encoding='utf-8-sig'))
    assert layout=={'bytes':416 if legacy else 424,'registers':0,'ea_seg':40,'pc':68,'CR0':396 if legacy else 404,'flags':400 if legacy else 408,'CS':262 if legacy else 270,'FS_base':348 if legacy else 356}
    cache=(build_dir/'CMakeCache.txt').read_text();assert ('NEW_DYNAREC:BOOL=OFF' if legacy else 'NEW_DYNAREC:BOOL=ON') in cache and 'GDBSTUB:BOOL=OFF' in cache
    plugins=list((WORK/'86box-ezra-local/deps/ucrt64').rglob('qwindows.dll'));assert len(plugins)==1
    result={'status':'built_not_runtime_validated','executable':str(exe),'sha256':digest(exe),
            'source_manifest':json.loads((HERE/'source-identity.json').read_text()),
            'source_CPU_header_sha256':digest(HERE/'86Box-6.0/src/cpu/cpu.h'),
            'cpu_offsets':layout,'symbol_rvas':required,'CPUID_function_verify_bytes':64,
            'runtime_bin':str(WORK/'86box-ezra-local/deps/ucrt64/bin'),'QT_PLUGIN_PATH':str(plugins[0].parent.parent),
            'new_dynarec':not legacy,'stock_guest_CPU_components':True,'only_chipset_change':'same UMC BF IDE enumeration correction'}
    result['UMC_source']={'path':str(umc),'sha256':digest(umc),'PCI_HeaderType_index':14,'PCI_ProgIF_index':9,'structure_offsets':[18,269]}
    fix=HERE/'cmpxchg8b-abort-fix.json'
    if fix.exists():
        patch=json.loads(fix.read_text());pinned_file(patch['source'],patch['patched_sha256'])
        assert exe.stat().st_mtime_ns>=Path(patch['source']).stat().st_mtime_ns,'Corrected build is not complete'
        result['CMPXCHG8B_abort_fix']=patch
        (HERE/('engine-build-new-umc-fixed.json' if args.engine=='new-umc' else 'engine-build-legacy-fixed.json' if legacy else 'engine-build-fixed.json')).write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    if not legacy and args.engine!='new-umc':(HERE/'engine-build.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    print(json.dumps(result,indent=2))
if __name__=='__main__':main()
