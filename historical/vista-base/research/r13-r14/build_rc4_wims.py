"""Build RC4 copies: valid driver section extents and CPU-gated media tests."""
from build_media_wims import run
from prepare_media import *
import shutil

def main():
    admission=json.loads((REPORTS/'driver-image-admission.json').read_text())
    drivers=json.loads((ROOT/'direct-driver-components.json').read_text())['components']
    guard=json.loads((REPORTS/'winsat-guard-component.json').read_text())
    assert json.loads((REPORTS/'winsat-guard-tests.json').read_text())['status']=='pass'
    assert digest(guard['path'])==guard['sha256']
    fixes=[]
    for row in admission['components']:
        assert row['rc3_admission']['NTSTATUS']=='0xc000007b'
        assert row['candidate_admission']['section_created'] and row['candidate_admission']['NTSTATUS']=='0x0'
        driver=next(d for d in drivers if d['name']==row['driver'])
        assert driver['sha256']==row['rc3_sha256'] and digest(row['candidate'])==row['candidate_sha256']
        for location in driver['locations']:
            fixes.append({**location,'source':row['candidate'],'sha256':row['candidate_sha256'],'before_sha256':driver['sha256'],'kind':'driver_virtual_extent'})
    inventory=json.loads((REPORTS/'r12-all-PE-audit.json').read_text())
    winsat=next(r for r in inventory['components'] if r['sha256']==guard['source_sha256'])
    for location in winsat['locations']:
        fixes.append({**location,'source':guard['path'],'sha256':guard['sha256'],'before_sha256':guard['source_sha256'],'kind':'WinSAT_MMX_guard'})
    parent=json.loads((ROOT/'wim-build-rc3.json').read_text());assert parent['status']=='pass'
    plan=json.loads((ROOT/'media-plan.json').read_text())
    ci=json.loads((REPORTS/'ci-phase2-component.json').read_text())
    profile=json.loads((PLAN/'implementacion/informes/etapa8-perfil-servicing.json').read_text(encoding='utf-8-sig'))
    folder=ROOT/'media/rc4';folder.mkdir(exist_ok=True);results=[];writes=0
    for source in parent['wims']:
        name=source['wim'];target=folder/(name+'.wim');assert not target.exists()
        assert digest(source['path'])==source['sha256'];shutil.copyfile(source['path'],target)
        images=[i for i in plan['images'] if i['wim']==name]
        with Wim(source['path']) as w:
            for image in images:
                for op in fixes:
                    if op['wim']==name and op['index']==image['index']:
                        assert sha(w.read(w.image(image['index']),op['path']))==op['before_sha256']
        for image in images:
            ops=[o for o in fixes if o['wim']==name and o['index']==image['index']]
            if not ops:continue
            script='\n'.join(f'add "{Path(o["source"]).as_posix()}" "/{o["path"].replace(chr(92),chr(47))}"' for o in ops)+'\n'
            (folder/f'{name}-{image["index"]}.commands.txt').write_text(script,encoding='utf-8')
            run(['update',target,image['index'],'--check','--no-acls','--threads=2'],f'rc4-{name}-{image["index"]}-update',script)
            writes+=len(ops)
        run(['optimize',target,'--check','--threads=2'],f'rc4-{name}-optimize')
        run(['verify',target],f'rc4-{name}-verify');verified=0
        with Wim(target) as w:
            for image in images:
                h=w.image(image['index']);ops={o['image_path'].lower():o for o in image['operations']}
                replacements={o['path'].lower():o for o in fixes if o['wim']==name and o['index']==image['index']}
                for row in image['baseline']:
                    path=row['image_path'];expected=replacements.get(path.lower(),ops.get(path.lower(),row))['sha256']
                    if path.lower().endswith('\\ci.dll'):expected=ci['sha256']
                    assert sha(w.read(h,path))==expected;verified+=1
                for op in image['operations']:
                    expected=replacements.get(op['image_path'].lower(),op)['sha256']
                    assert sha(w.read(h,op['image_path']))==expected;verified+=1
                for op in replacements.values():
                    assert sha(w.read(h,op['path']))==op['sha256'];verified+=1
                for row in profile['preserve']:
                    if row['profile']==f"{name}:{image['index']}":assert sha(w.read(h,row['image_path']))==row['sha256'];verified+=1
        results.append({'wim':name,'path':str(target),'sha256':digest(target),'bytes':target.stat().st_size,'parent_sha256':source['sha256'],'full_verify':'pass','paths_checked':verified})
        (ROOT/'wim-build-rc4.json').write_text(json.dumps({'status':'building','wims':results},indent=2),encoding='utf-8')
        print(json.dumps(results[-1]),flush=True)
    assert writes==len(fixes)
    (ROOT/'wim-build-rc4.json').write_text(json.dumps({'status':'pass','wims':results,'CI_candidate_sha256':ci['sha256'],'writes':writes,'operations':fixes,'installation_runtime_validated':False},indent=2),encoding='utf-8')

if __name__=='__main__':main()
