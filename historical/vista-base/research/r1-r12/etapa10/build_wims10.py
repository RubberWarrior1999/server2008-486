"""Integrate the pinned stage-8 profile into separate temporary WIM copies."""
from pathlib import Path
import sys,subprocess,time,shutil
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from common import *
from wim_read7 import Wim
import pycdlib
from context10 import SOURCE,WORK,digest

EXE=PLAN/'herramientas-etapa9/wimlib-1.14.5/wimlib-imagex.exe'

def run(args,name,commands=None):
    stdout=PLAN/f'evidencias/etapa10-{name}.stdout.txt';stderr=PLAN/f'evidencias/etapa10-{name}.stderr.txt'
    begin=time.monotonic()
    with stdout.open('wb') as out,stderr.open('wb') as err:
        process=subprocess.Popen([str(EXE),*map(str,args)],stdin=subprocess.PIPE if commands is not None else subprocess.DEVNULL,
            stdout=out,stderr=err,cwd=EXE.parent)
        if commands is not None:process.stdin.write(commands.encode('utf-8'));process.stdin.close()
        last=time.monotonic()
        while process.poll() is None:
            time.sleep(1)
            if time.monotonic()-last>20:
                print(json.dumps({'phase':name,'seconds':round(time.monotonic()-begin,1)}),flush=True);last=time.monotonic()
            if time.monotonic()-begin>1800:process.terminate();raise TimeoutError(name)
    if process.returncode:raise RuntimeError(f'{name}: {process.returncode}: '+stderr.read_text(errors='replace')[-3000:])
    return {'command':[str(EXE),*map(str,args)],'exit_code':process.returncode,'seconds':round(time.monotonic()-begin,2),
        'stdout':str(stdout),'stderr':str(stderr),'stdout_sha256':digest(stdout),'stderr_sha256':digest(stderr)}

def check_image(path,index,operations,preserved,before):
    rows=[]
    with Wim(path) as w:
        h=w.image(index)
        for row in operations:
            target=row['image_path']
            if before and row.get('absent_allowed'):
                try:w.stat(h,target)
                except OSError as e:
                    if e.winerror not in [2,3]:raise
                else:raise ValueError('Unexpected preexisting alias/config: '+target)
                continue
            data=w.read(h,target,limit=16*1024*1024)
            expected=row['source_sha256'] if before else row['desired_sha256']
            assert sha256(data)==expected,(target,expected,sha256(data))
            rows.append({'image_path':target,'sha256':expected,'bytes':len(data)})
        for row in preserved:
            data=w.read(h,row['image_path'],limit=16*1024*1024);assert sha256(data)==row['sha256'],row['image_path']
    return rows

def main():
    if not __debug__:raise RuntimeError('Assertions required')
    start=utc_now();context=json.loads((REPORTS/'etapa10-contexto-medios.json').read_text())
    profile=json.loads((REPORTS/'etapa8-perfil-servicing.json').read_text())
    original=json.loads((REPORTS/'etapa9-verificacion-wim.json').read_text())
    assert digest(SOURCE)==context['source_iso_sha256']==profile['source_iso_sha256']
    assert digest(EXE)==original['tool_binary_sha256'][str(EXE.relative_to(PLAN))]
    WORK.mkdir(exist_ok=True)
    needed=sum(x['bytes'] for x in original['results'])+3200*1024*1024+400*1024*1024
    assert shutil.disk_usage(WORK).free>needed,'Insufficient construction headroom'
    iso=pycdlib.PyCdlib();iso.open(str(SOURCE));kind=context['iso_lookup_kind'];results=[]
    for name in ['boot','install']:
        target=WORK/f'{name}.wim'
        if target.exists():raise FileExistsError('Temporary WIM already exists: '+str(target))
        source=next(x for x in context['files'] if x['path'].lower()==f'/sources/{name}.wim')
        print(json.dumps({'phase':'copy_source_wim','wim':name,'bytes':source['bytes']}),flush=True)
        iso.get_file_from_iso(str(target),**{kind:source['source_lookup']})
        baseline=next(r for r in original['results'] if r['wim']==name)
        assert target.stat().st_size==baseline['bytes'] and digest(target)==baseline['sha256']
        image_results=[]
        for index in ([1,2] if name=='boot' else [1]):
            key=f'{name}:{index}';ops=[r for r in profile['operations'] if r['profile']==key]
            preserve=[r for r in profile['preserve'] if r['profile']==key]
            check_image(target,index,ops,preserve,True)
            changes=[r for r in ops if r.get('absent_allowed') or r['source_sha256']!=r['desired_sha256']]
            commands=''.join(f'add "{Path(r["desired_path"]).as_posix()}" "/{r["image_path"].replace(chr(92),chr(47))}"\n' for r in changes)
            command_path=PLAN/f'evidencias/etapa10-{name}-{index}-update.txt';command_path.write_text(commands,encoding='utf-8')
            # Capture no host ACLs: new nodes inherit the Windows destination directory permissions on deployment.
            update=run(['update',target,index,'--check','--no-acls','--threads=2'],f'{name}-{index}-update',commands)
            rows=check_image(target,index,ops,preserve,False)
            image_results.append({'index':index,'changed_files':len(changes),'operations_verified':rows,
                'preserved_paths_verified':len(preserve),'update':update,'command_file':str(command_path)})
            print(json.dumps({'phase':'image_integrated','profile':key,'changes':len(changes),'preserved_paths':len(preserve)}),flush=True)
        verify=run(['verify',target],name+'-patched-verify')
        result={'wim':name,'path':str(target),'bytes':target.stat().st_size,'sha256':digest(target),
            'images':image_results,'full_verification':verify}
        results.append(result)
        print(json.dumps({'phase':'patched_wim_verified','wim':name,'bytes':result['bytes'],'sha256':result['sha256']}),flush=True)
    iso.close();assert digest(SOURCE)==context['source_iso_sha256']
    write_json('etapa10-wim-integrados.json',{'generated_utc':utc_now(),'status':'patched_wims_integrated_and_verified',
        'started_utc':start,'ended_utc':utc_now(),'profile_sha256':digest(REPORTS/'etapa8-perfil-servicing.json'),
        'source_iso_unchanged':True,'results':results,'canonical_kernel_hal_and_legacy_payloads_preserved':True,
        'host_acls_not_captured':True,'full_windows_boot_or_clean_install_validated':False})
    print(json.dumps({'status':'patched_wims_integrated_and_verified'}),flush=True)

if __name__=='__main__':main()
