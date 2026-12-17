"""Add only the tested CI phase-2 correction to copied RC2 WIMs."""
from build_media_wims import run
from prepare_media import *
import shutil

def main():
    ci=json.loads((REPORTS/'ci-phase2-component.json').read_text());tests=json.loads((REPORTS/'ci-phase2-tests.json').read_text())
    assert tests['status']=='pass' and tests['candidate_sha256']==ci['sha256']==digest(ci['path'])
    parent=json.loads((ROOT/'wim-build.json').read_text());assert parent['status']=='pass'
    plan=json.loads((ROOT/'media-plan.json').read_text())
    profile=json.loads((PLAN/'implementacion/informes/etapa8-perfil-servicing.json').read_text(encoding='utf-8-sig'))
    folder=ROOT/'media/rc3';folder.mkdir(exist_ok=True);results=[];writes=0
    for source in parent['wims']:
        name=source['wim'];target=folder/(name+'.wim');assert not target.exists()
        assert digest(source['path'])==source['sha256'];shutil.copyfile(source['path'],target)
        images=[i for i in plan['images'] if i['wim']==name];ci_paths=[]
        with Wim(source['path']) as w:
            for image in images:
                paths=[r['image_path'] for r in image['baseline'] if r['image_path'].lower().endswith('\\ci.dll')]
                assert paths
                for path in paths:assert sha(w.read(w.image(image['index']),path))==ci['source_sha256']
                ci_paths.append((image['index'],paths))
        for index,paths in ci_paths:
            script='\n'.join(f'add "{Path(ci["path"]).as_posix()}" "/{path.replace(chr(92),chr(47))}"' for path in paths)+'\n'
            (folder/f'{name}-{index}-CI.commands.txt').write_text(script,encoding='utf-8')
            run(['update',target,index,'--check','--no-acls','--threads=2'],f'rc3-{name}-{index}-update',script);writes+=len(paths)
        run(['optimize',target,'--check','--threads=2'],f'rc3-{name}-optimize')
        run(['verify',target],f'rc3-{name}-verify');verified=0
        with Wim(target) as w:
            for image in images:
                h=w.image(image['index']);ops={o['image_path'].lower():o for o in image['operations']}
                for row in image['baseline']:
                    expected=ci['sha256'] if row['image_path'].lower().endswith('\\ci.dll') else ops.get(row['image_path'].lower(),row)['sha256']
                    assert sha(w.read(h,row['image_path']))==expected;verified+=1
                for op in image['operations']:assert sha(w.read(h,op['image_path']))==op['sha256'];verified+=1
                for row in profile['preserve']:
                    if row['profile']==f"{name}:{image['index']}":assert sha(w.read(h,row['image_path']))==row['sha256'];verified+=1
        results.append({'wim':name,'path':str(target),'sha256':digest(target),'bytes':target.stat().st_size,'parent_sha256':source['sha256'],'full_verify':'pass','paths_checked':verified,'CI_paths':[{'index':idx,'paths':paths} for idx,paths in ci_paths]})
        (ROOT/'wim-build-rc3.json').write_text(json.dumps({'status':'building','wims':results},indent=2),encoding='utf-8');print(json.dumps(results[-1]),flush=True)
    assert writes==4
    (ROOT/'wim-build-rc3.json').write_text(json.dumps({'status':'pass','wims':results,'CI_candidate_sha256':ci['sha256'],'CI_paths_updated':writes,'installation_runtime_validated':False},indent=2),encoding='utf-8')

if __name__=='__main__':main()
