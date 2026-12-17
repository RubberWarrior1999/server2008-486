"""Retain RC4 and initialize CI before all common catalog lookups."""
from build_media_wims import run
from prepare_media import *
import shutil

def main():
    ci=json.loads((REPORTS/'ci-catalog-init-component.json').read_text());tests=json.loads((REPORTS/'ci-catalog-init-tests.json').read_text())
    assert tests['status']=='pass' and tests['candidate_sha256']==ci['sha256']==digest(ci['path'])
    parent=json.loads((ROOT/'wim-build-rc4.json').read_text());assert parent['status']=='pass'
    plan=json.loads((ROOT/'media-plan.json').read_text());profile=json.loads((PLAN/'implementacion/informes/etapa8-perfil-servicing.json').read_text(encoding='utf-8-sig'))
    folder=ROOT/'media/rc5';folder.mkdir(exist_ok=True);results=[];writes=[]
    for source in parent['wims']:
        name=source['wim'];target=folder/(name+'.wim');assert not target.exists()
        assert digest(source['path'])==source['sha256'];shutil.copyfile(source['path'],target)
        images=[i for i in plan['images'] if i['wim']==name]
        for image in images:
            paths=[r['image_path'] for r in image['baseline'] if r['image_path'].lower().endswith('\\ci.dll')];assert paths
            with Wim(source['path']) as w:
                for path in paths:assert sha(w.read(w.image(image['index']),path))==ci['source_sha256']
            script='\n'.join(f'add "{Path(ci["path"]).as_posix()}" "/{path.replace(chr(92),chr(47))}"' for path in paths)+'\n'
            (folder/f'{name}-{image["index"]}-CI.commands.txt').write_text(script,encoding='utf-8')
            run(['update',target,image['index'],'--check','--no-acls','--threads=2'],f'rc5-{name}-{image["index"]}-update',script)
            writes.extend({'wim':name,'index':image['index'],'path':p,'source':ci['path'],'sha256':ci['sha256'],'before_sha256':ci['source_sha256']} for p in paths)
        run(['optimize',target,'--check','--threads=2'],f'rc5-{name}-optimize');run(['verify',target],f'rc5-{name}-verify');verified=0
        with Wim(target) as w:
            for image in images:
                h=w.image(image['index']);ops={o['image_path'].lower():o for o in image['operations']}
                retained={o['path'].lower():o for o in parent['operations'] if o['wim']==name and o['index']==image['index']}
                for row in image['baseline']:
                    path=row['image_path'];expected=retained.get(path.lower(),ops.get(path.lower(),row))['sha256']
                    if path.lower().endswith('\\ci.dll'):expected=ci['sha256']
                    assert sha(w.read(h,path))==expected;verified+=1
                for op in image['operations']:
                    assert sha(w.read(h,op['image_path']))==retained.get(op['image_path'].lower(),op)['sha256'];verified+=1
                for op in retained.values():assert sha(w.read(h,op['path']))==op['sha256'];verified+=1
                for row in profile['preserve']:
                    if row['profile']==f"{name}:{image['index']}":assert sha(w.read(h,row['image_path']))==row['sha256'];verified+=1
        results.append({'wim':name,'path':str(target),'sha256':digest(target),'bytes':target.stat().st_size,'parent_sha256':source['sha256'],'full_verify':'pass','paths_checked':verified})
        (ROOT/'wim-build-rc5.json').write_text(json.dumps({'status':'building','wims':results},indent=2),encoding='utf-8');print(json.dumps(results[-1]),flush=True)
    assert len(writes)==4
    (ROOT/'wim-build-rc5.json').write_text(json.dumps({'status':'pass','wims':results,'CI_candidate_sha256':ci['sha256'],'operations':writes,'retained_RC4_operations':parent['operations'],'installation_runtime_validated':False},indent=2),encoding='utf-8')

if __name__=='__main__':main()
