"""Export Enterprise only, integrate two CPU profiles, verify all image files."""
from build_support import *

def verify_image(target,image):
    original = json.loads((REPORTS/f'tree-{image["wim"]}-{image["source_index"]}.json').read_text())['files']
    expected = {r['path'].replace('\\','/').lower():r['sha1'] for r in original if not r['attrs']&16}
    for operation in image['operations']:
        source = pinned_file(operation['source'],operation['sha256'])
        path = operation['image_path'].replace('\\','/').lower()
        if operation.get('before_sha1'): assert expected[path] == operation['before_sha1']
        expected[path] = digest(source,'sha1')
    with wim_read.Wim(target) as wim:
        handle = wim.image(image['output_index'])
        actual = {r['path'].replace('\\','/').lower():r['sha1'] for r in wim.walk(handle) if not r['attrs']&16}
        if actual != expected:
            difference = [p for p in sorted(set(actual)|set(expected)) if actual.get(p)!=expected.get(p)]
            raise ValueError('Unexpected WIM file changes: '+repr(difference[:30]))
        for operation in image['operations']:
            raw = wim.read(handle,operation['image_path'],limit=64*1024*1024)
            assert hashlib.sha256(raw).hexdigest()==operation['sha256'],operation['image_path']
        for entry in image['preserve']:
            assert hashlib.sha256(wim.read(handle,entry['image_path'],limit=64*1024*1024)).hexdigest()==entry['sha256']
        xml = wim.xml(handle)
        if image['wim']=='install': assert 'SERVERENTERPRISE' in xml and 'SERVERSTANDARD' not in xml
    return {'index':image['output_index'],'file_count':len(actual),'all_file_resource_hashes_verified':True,
            'operations_verified':len(image['operations']),'original_Server_account_hives_preserved':True}

def main():
    plan = json.loads((REPORTS/'r1-integration-plan.json').read_text())
    assert plan['status']=='prepared' and not plan['embedded_WIMs']
    inputs = json.loads((REPORTS/'iso-inventory.json').read_text())['extracted']
    progress_path = REPORTS/'r1-wim-build.json'
    previous = json.loads(progress_path.read_text()) if progress_path.exists() else {'wims':[]}
    completed = {(r['profile'],r['wim']):r for r in previous['wims']}
    results = []
    for profile in ('486','native'):
        for kind in ('boot','install'):
            target = MEDIA/profile/(kind+'.wim')
            target.parent.mkdir(exist_ok=True)
            if (profile,kind) in completed:
                result = completed[profile,kind]
                pinned_file(target,result['sha256'])
                results.append(result)
                continue
            if target.exists(): raise ValueError('Preserve incomplete output before retry: '+str(target))
            source = pinned_file(SOURCE/'sources'/f'{kind}.wim',inputs[f'sources/{kind}.wim']['sha256'])
            label = f'r1-{profile}-{kind}'
            if kind=='boot':
                shutil.copyfile(source,target)
            else:
                wim_command(['export',source,'2',target,'--compress=LZX','--check','--threads=2'],label+'-export')
            images = [r for r in plan['images'] if r['profile']==profile and r['wim']==kind]
            for image in images:
                commands = []
                for operation in image['operations']:
                    source_file = pinned_file(operation['source'],operation['sha256'])
                    commands.append('add "'+source_file.as_posix()+'" "/'+operation['image_path'].replace('\\','/')+'"')
                script = '\n'.join(commands)+'\n'
                (REPORTS/f'{label}-{image["output_index"]}.commands.txt').write_text(script,encoding='utf-8')
                wim_command(['update',target,str(image['output_index']),'--check','--no-acls','--threads=2'],
                            label+f'-{image["output_index"]}-update',script)
            wim_command(['optimize',target,'--check','--threads=2'],label+'-optimize')
            wim_command(['verify',target],label+'-verify')
            checks = [verify_image(target,image) for image in images]
            result = {'profile':profile,'wim':kind,'path':str(target),'bytes':target.stat().st_size,
                      'sha256':digest(target),'full_integrity':'pass','images':checks}
            results.append(result)
            save('r1-wim-build.json',{'status':'building','wims':results})
            print(json.dumps(result),flush=True)
    save('r1-wim-build.json',{'status':'pass','wims':results,'Enterprise_only':True,
         'all_WIM_file_resource_hashes_verified':True,'original_WIMs_modified':False,
         'boot_or_installation_validated':False})

if __name__=='__main__': main()
