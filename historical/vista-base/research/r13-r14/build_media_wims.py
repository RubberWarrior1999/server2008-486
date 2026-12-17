"""Build copied WIMs with exact-input checks, full integrity verification and readback."""
from prepare_media import *
import subprocess,shutil

def run(args,label,stdin=None):
    exe=PLAN/'herramientas-etapa9/wimlib-1.14.5/wimlib-imagex.exe'
    p=subprocess.run([str(exe),*map(str,args)],input=stdin,encoding='utf-8',stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    for name,data in [('stdout',p.stdout),('stderr',p.stderr)]:
        (ROOT/'media'/f'{label}.{name}.txt').write_text(data,encoding='utf-8')
    if p.returncode:raise RuntimeError(label+': '+p.stderr[-2000:])

def main():
    plan=json.loads((ROOT/'media-plan.json').read_text());results=[]
    profile=json.loads((PLAN/'implementacion/informes/etapa8-perfil-servicing.json').read_text(encoding='utf-8-sig'))
    for source in plan['source_wims']:
        name=source['wim'];target=ROOT/'media'/(name+'.wim');assert not target.exists()
        assert digest(source['path'])==source['sha256'];shutil.copyfile(source['path'],target)
        images=[i for i in plan['images'] if i['wim']==name]
        for image in images:
            ops=image['operations']
            for op in ops:assert digest(op['source'])==op['sha256']
            script='\n'.join(f'add "{Path(o["source"]).as_posix()}" "/{o["image_path"].replace(chr(92),chr(47))}"' for o in ops)+'\n'
            (ROOT/'media'/f'{name}-{image["index"]}.commands.txt').write_text(script,encoding='utf-8')
            run(['update',target,image['index'],'--check','--no-acls','--threads=2'],f'{name}-{image["index"]}-update',script)
        run(['optimize',target,'--check','--threads=2'],name+'-optimize')
        run(['verify',target],name+'-verify')
        verified=0
        with Wim(target) as w:
            for image in images:
                h=w.image(image['index']);ops={o['image_path'].lower():o for o in image['operations']}
                for row in image['baseline']:
                    expected=ops.get(row['image_path'].lower(),row)['sha256']
                    assert sha(w.read(h,row['image_path']))==expected;verified+=1
                for op in image['operations']:assert sha(w.read(h,op['image_path']))==op['sha256'];verified+=1
                for row in profile['preserve']:
                    if row['profile']==f"{name}:{image['index']}":
                        assert sha(w.read(h,row['image_path']))==row['sha256'];verified+=1
        results.append({'wim':name,'path':str(target),'sha256':digest(target),'bytes':target.stat().st_size,'full_verify':'pass','paths_checked':verified})
        (ROOT/'wim-build.json').write_text(json.dumps({'status':'building','wims':results},indent=2))
        print(json.dumps(results[-1]),flush=True)
    (ROOT/'wim-build.json').write_text(json.dumps({'status':'pass','wims':results,'installation_runtime_validated':False},indent=2))

if __name__=='__main__':main()
