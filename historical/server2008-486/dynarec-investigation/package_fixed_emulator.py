"""Deploy the hash-checked host emulator and its private non-system runtimes."""
from pathlib import Path
import sys,argparse
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
from build_support import *
HERE=Path(__file__).resolve().parent
def main():
    parser=argparse.ArgumentParser();parser.add_argument('--engine',choices=['new','legacy'],default='new');args=parser.parse_args()
    legacy=args.engine=='legacy';suffix='-legacy' if legacy else ''
    meta=json.loads((HERE/'engine-comparison'/('engine-build-legacy-fixed.json' if legacy else 'engine-build-fixed.json')).read_text())
    tests=json.loads((HERE/'atomic-regression/results.json').read_text())
    fixed=[r for r in tests['rows'] if r['engine']==('legacy-fixed' if legacy else 'fixed')];assert len(fixed)==2 and all(r['status']=='pass' and r['executable_sha256']==meta['sha256'] for r in fixed)
    if legacy:
        umc=json.loads((HERE/'engine-comparison/compiled-UMC-test.json').read_text());assert umc['status']=='pass' and umc['sha256']==meta['sha256']
    source=pinned_file(meta['executable'],meta['sha256']);dest=ROOT/('r2/emulator'+suffix);dest.mkdir(parents=True,exist_ok=True)
    exe=write_once(dest/'86Box.exe',source.read_bytes());kit=Path(meta['runtime_bin']);plugins=Path(meta['QT_PLUGIN_PATH'])
    env=os.environ.copy();env['PATH']=str(kit)+os.pathsep+env['PATH'];env['QT_PLUGIN_PATH']=str(plugins)
    command=[str(kit/'windeployqt-qt5.exe'),'--release','--no-translations','--no-angle','--no-opengl-sw','--no-system-d3d-compiler','--compiler-runtime','--dir',str(dest),str(exe)]
    deploy=subprocess.run(command,env=env,capture_output=True,text=True)
    (dest.parent/('qt-deploy'+suffix+'.log')).write_text(deploy.stdout+deploy.stderr,encoding='utf-8')
    # Ensure the required platform and image plugins even if the deploy utility's prefix is stale.
    for path in [plugins/'platforms/qwindows.dll',*sorted((plugins/'imageformats').glob('*.dll'))]:
        assert path.exists();relative=path.relative_to(plugins);target=dest/'plugins'/relative
        write_once(target,path.read_bytes())
    write_once(dest/'qt.conf',b'[Paths]\nPrefix=.\nPlugins=plugins\n')
    available={p.name.lower():p for p in kit.glob('*.dll')};queue=[exe,*dest.rglob('*.dll')];seen=set();system=set();missing=set()
    system_dir=Path(os.environ['WINDIR'])/'System32'
    while queue:
        path=queue.pop();key=str(path.resolve()).lower()
        if key in seen:continue
        seen.add(key);pe=pefile.PE(str(path),fast_load=True);assert pe.FILE_HEADER.Machine==0x8664
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT'],pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT']])
        imports=[d.dll.decode('ascii') for d in getattr(pe,'DIRECTORY_ENTRY_IMPORT',[])]+[d.dll.decode('ascii') for d in getattr(pe,'DIRECTORY_ENTRY_DELAY_IMPORT',[])]
        for name in imports:
            lower=name.lower();target=dest/name
            if target.exists():queue.append(target);continue
            if lower.startswith(('api-ms-','ext-ms-')):system.add(name);continue
            candidate=available.get(lower)
            if candidate:
                target=write_once(target,candidate.read_bytes());queue.append(target)
            elif (system_dir/name).exists():system.add(name)
            else:missing.add(name)
    assert not missing,sorted(missing)
    for name in ('COPYING','LICENSE'):
        license_file=HERE/'engine-comparison/86Box-6.0'/name
        if license_file.exists():write_once(dest/('LICENSE-86BOX-'+name),license_file.read_bytes())
    portable={**meta,'executable':str(exe),'runtime_bin':str(dest),'QT_PLUGIN_PATH':str(dest/'plugins'),
              'runtime_dependencies_verified':True,'dependencies':[{'path':str(p.relative_to(dest)),'sha256':digest(p),'bytes':p.stat().st_size} for p in sorted(dest.rglob('*')) if p.is_file()]}
    (ROOT/('r2/portable-engine'+suffix+'.json')).write_text(json.dumps(portable,indent=2)+'\n',encoding='utf-8')
    (dest/'LEEME.txt').write_text('86Box 6.0, dynarec y correccion de salida de CMPXCHG8B ante fallos de memoria.\nPruebas aisladas de 16/32 bits verificadas; consultar la documentacion de Server 2008 para el resultado de instalacion.\nEl perfil HOT-433A/P24T necesita sus ROMs y configuracion de VM; los discos e ISO se mantienen separados.\nFuente y parche: ../../dynarec-investigation/engine-comparison/\n',encoding='utf-8')
    report={'status':'packaged_not_yet_portable_runtime_tested','executable':str(exe),'sha256':digest(exe),'files':len(portable['dependencies']),
            'bytes':sum(r['bytes'] for r in portable['dependencies']),'qt_deploy_exit':deploy.returncode,'unresolved_imports':sorted(missing),'system_imports':sorted(system)}
    (ROOT/('r2/emulator-package'+suffix+'.json')).write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8');print(json.dumps(report,indent=2))
if __name__=='__main__':main()
