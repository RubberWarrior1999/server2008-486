"""Preserve the failed native media, fixing P5 microcode admission and retaining MMX guard."""
from build_media_wims import run
from prepare_media import *
import shutil,copy

folder=ROOT/'native/rc2';folder.mkdir(exist_ok=True);assert not (folder/'native-profile.json').exists()
parent=json.loads((ROOT/'native/native-profile.json').read_text());assert parent['status']=='pass'
micro=json.loads((REPORTS/'native-microcode-guard.json').read_text());mt=json.loads((REPORTS/'native-microcode-guard-tests.json').read_text())
assert mt['status']=='pass' and mt['candidate_sha256']==micro['sha256']==digest(micro['path'])
winsat=json.loads((REPORTS/'winsat-guard-component.json').read_text());wt=json.loads((REPORTS/'winsat-guard-tests.json').read_text())
assert wt['status']=='pass' and wt['cases']==48 and winsat['sha256']==digest(winsat['path'])
plans=copy.deepcopy(parent['plans']);results=[];changes=[]
for source in parent['wims']:
    name=source['wim'];assert digest(source['path'])==source['sha256']
    target=folder/(name+'.wim');assert not target.exists();shutil.copyfile(source['path'],target)
    with Wim(source['path']) as w:
        for image in [i for i in plans if i['wim']==name]:
            index=image['index'];handle=w.image(index);updated=[]
            for op in image['operations']:
                leaf=op['image_path'].replace('\\','/').rsplit('/',1)[-1].lower()
                component=micro if leaf=='mcupdate_genuineintel.dll' else winsat if leaf=='winsat.exe' else None
                if component is None:continue
                assert sha(w.read(handle,op['image_path']))==component['source_sha256']
                change={'wim':name,'index':index,'path':op['image_path'],'before_sha256':op['sha256'],
                        'source':component['path'],'sha256':component['sha256']}
                changes.append(change);updated.append(change)
                op.update(source=component['path'],sha256=component['sha256'],kind='P5_microcode_CPU_admission' if component is micro else 'actual_MMX_feature_guard')
            assert updated
            lines=['add "'+Path(op['source']).as_posix()+'" "/'+op['path'].replace('\\','/')+'"' for op in updated]
            run(['update',target,index,'--check','--no-acls','--threads=2'],f'native-rc2-{name}-{index}-update','\n'.join(lines)+'\n')
    run(['optimize',target,'--check','--threads=2'],f'native-rc2-{name}-optimize');run(['verify',target],f'native-rc2-{name}-verify')
    checked=0
    with Wim(target) as w:
        for image in [i for i in plans if i['wim']==name]:
            handle=w.image(image['index'])
            for op in image['operations']:assert sha(w.read(handle,op['image_path']))==op['sha256'];checked+=1
            for leaf in ['ntoskrnl.exe','ntdll.dll','ci.dll','halacpi.dll']:
                expected=next(op['sha256'] for op in image['operations'] if op['image_path'].replace('\\','/').lower()=='windows/system32/'+leaf)
                assert sha(w.read(handle,'Windows/System32/'+leaf))==expected;checked+=1
    result={'wim':name,'path':str(target),'sha256':digest(target),'bytes':target.stat().st_size,'full_verify':'pass','paths_checked':checked}
    results.append(result);print(json.dumps(result),flush=True)
assert len(changes)==6
parent.update(wims=results,plans=plans,revision='r14-rc2-cpu-auto',changes=changes,
              microcode_guard=micro,WinSAT_guard_retained=True,microcode_P6_plus_native_path_preserved=True,
              native_boot_validated=False,fresh_install_validated=False)
(folder/'native-profile.json').write_text(json.dumps(parent,indent=2)+'\n');print('Native RC2 images built and verified',flush=True)
