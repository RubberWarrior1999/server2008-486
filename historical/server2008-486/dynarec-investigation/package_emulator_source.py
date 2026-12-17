"""Bundle upstream source plus exact guarded replacements; exclude guest binaries/RAM."""
from pathlib import Path
import sys,tarfile,zipfile
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
from build_support import *
HERE=Path(__file__).resolve().parent

def main():
    meta=json.loads((HERE/'engine-comparison/engine-build-legacy-fixed.json').read_text())
    source=Path(meta['source_manifest']['source']);archive=pinned_file(meta['source_manifest']['archive'],meta['source_manifest']['archive_sha256'])
    names=['src/cpu/x86_ops_atomic.h','src/chipset/umc_8886.c','src/cpu/808x.c','CMakeLists.txt']
    rows=[]
    with tarfile.open(archive,'r:gz') as tar:
        for name in names:
            old=tar.extractfile('86Box-6.0/'+name).read();new=(source/name).read_bytes()
            assert old!=new
            rows.append({'path':name,'original_sha256':hashlib.sha256(old).hexdigest(),'patched_sha256':hashlib.sha256(new).hexdigest()})
    manifest={'upstream_archive':archive.name,'upstream_sha256':digest(archive),'files':rows,'tested_executable_sha256':meta['sha256'],'build':'CMake Release MinGW x64, NEW_DYNAREC=OFF; see build_new_engine.ps1'}
    script='''from pathlib import Path
import argparse,json,hashlib
p=argparse.ArgumentParser();p.add_argument('--source',type=Path,required=True);a=p.parse_args()
bundle=Path(__file__).resolve().parent;m=json.loads((bundle/'source-manifest.json').read_text())
root=a.source.resolve();pending=[]
for row in m['files']:
 target=(root/row['path']).resolve();assert target.is_relative_to(root)
 raw=target.read_bytes();h=hashlib.sha256(raw).hexdigest()
 assert h in (row['original_sha256'],row['patched_sha256']), 'Unexpected source: '+str(target)
 replacement=(bundle/'patched'/row['path']).read_bytes()
 assert hashlib.sha256(replacement).hexdigest()==row['patched_sha256']
 pending.append((target,replacement))
for target,replacement in pending:target.write_bytes(replacement)
print('Applied four exact source replacements; all input hashes verified.')
'''
    readme='''86Box 6.0: CMPXCHG8B page-fault restart correction\n
Includes the original upstream source archive and four exact source replacements.
No Microsoft Windows binaries, ISO, disk images, ROMs or memory dumps are included.

Extract the archive, then run:
  python Apply-Patches.py --source path/to/86Box-6.0

The Python script uses only the standard library and validates every input before
writing any file. Original and patched hashes are in source-manifest.json.
The four changes are CMPXCHG8B abort returns, BF-only UMC HeaderType/ProgIF,
renaming the file-local 808x access() helper for current MinGW, and explicitly
linking SetupAPI/WinMM. The UMC structure starts its PCI array at offset four.

Configure with CMake + Ninja + MinGW/Qt5, Release, NEW_DYNAREC=OFF,
STATIC_BUILD=OFF, OPENAL=ON, RTMIDI=OFF, FLUIDSYNTH=OFF, MUNT=OFF,
DISCORD=OFF, DEBUGREGS486=ON, GDBSTUB=OFF. Dependencies and toolchain are
external. build_new_engine.ps1 records the paths used in the local workspace.

Atomic tests cover restart after a read page fault with 16/32-bit addressing.
The compiled UMC reset test stubs device helper effects. Windows Setup testing
is separate; consult EMULADOR-CMPXCHG8B.md for the current observed outcome.
The upstream license is included as COPYING and in the source archive.
'''
    target=ROOT/'r2/86Box-CMPXCHG8B-source.zip';assert not target.exists()
    with zipfile.ZipFile(target,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
        z.write(archive,archive.name)
        z.writestr('source-manifest.json',json.dumps(manifest,indent=2)+'\n');z.writestr('Apply-Patches.py',script);z.writestr('README.txt',readme)
        z.write(source/'COPYING','COPYING')
        for name in names:z.write(source/name,'patched/'+name)
        for name in ('cmpxchg8b-pagefault.asm','build_new_engine.ps1','test_compiled_umc.py'):
            z.write(HERE/name,'local-workspace-tools/'+name)
        z.write(HERE/'engine-comparison/cmpxchg8b-abort.patch','cmpxchg8b-abort.patch')
        z.write(HERE/'atomic-regression/results.json','atomic-results.json')
        z.write(ROOT/'EMULADOR-CMPXCHG8B.md','EMULADOR-CMPXCHG8B.md')
    with zipfile.ZipFile(target) as z:assert z.testzip() is None
    result={'path':str(target),'sha256':digest(target),'bytes':target.stat().st_size,'files':rows,'contains_Windows_binaries_or_memory':False}
    (target.parent/'emulator-source-package.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result,indent=2))
if __name__=='__main__':main()
