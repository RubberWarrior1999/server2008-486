"""One-time capture from the historical workspace, before its removal.
Not needed to regenerate the ISO: use regenerar_iso.py instead.
"""
from recovery_common import *
import sys, io, shutil, zipfile
sys.path.insert(0, str(ROOT/'vendor'))
import pycdlib
from wim_reader import Wim

WORK = Path(r'C:\Users\user\Downloads')
OLD = WORK/'server2008-486'

def read_json(path):
    return json.loads(path.read_text(encoding='utf-8-sig'))

def main():
    source_iso = WORK/'en_windows_server_2008_with_sp2_x86_dvd_342333.iso'
    source_hash = file_sha(source_iso)
    if source_hash != '9fa2bc8eeb4e8d0d594ba6a199709db2cc79da37cdec549b047516999ff15bed':
        raise ValueError('Wrong source ISO')
    plan = read_json(OLD/'reports/r1-integration-plan.json')
    iso_plan = read_json(OLD/'reports/r1-ISO.json')
    source_inventory = read_json(OLD/'reports/iso-inventory.json')
    original_paths = {p.casefold(): p for p in source_inventory['files']}
    manifest = {'format':1, 'source_iso': {'name':source_iso.name,'sha256':source_hash,
        'bytes':source_iso.stat().st_size}, 'source_wims':{}, 'images':[], 'iso_files':[],
        'historical_iso_sha256':{'r1':iso_plan['sha256'],
        'r2':'bc2add6dcfc5c461eb62cd9fc6dbac1f7d2bbd84fc5c87bd389649713c69a27c'},
        'full_installation_validated':False}
    aliases = {'nt486krn.exe':'ntoskrnl.exe','hal486.dll':'halacpi.dll','halnat.dll':'halacpi.dll'}
    for kind in ('boot','install'):
        path = OLD/'source/sources'/f'{kind}.wim'
        manifest['source_wims'][kind] = {'sha256':file_sha(path),'bytes':path.stat().st_size}
        with Wim(path) as wim:
            for image in (i for i in plan['images'] if i['wim']==kind):
                handle = wim.image(image['source_index'])
                frozen = {k:image[k] for k in ('profile','wim','source_index','output_index')}
                frozen['operations'] = []
                tree = read_json(OLD/f'reports/tree-{kind}-{image["source_index"]}.json')['files']
                expected = {r['path'].replace('\\','/').casefold():r['sha1'] for r in tree if not r['attrs']&16}
                ops = list(image['operations'])
                if image['profile']=='native' and kind=='boot' and image['source_index']==2:
                    ops.append({'source':str(OLD/'dynarec-investigation/media-fix/winsetup-native-source.dll'),
                        'image_path':'sources/winsetup.dll','r2_only':True})
                for op in ops:
                    target = Path(op['source']).read_bytes()
                    target_path = op['image_path'].replace('\\','/')
                    base_path = target_path
                    name = target_path.split('/')[-1].casefold()
                    if name in aliases:
                        base_path = '/'.join(target_path.split('/')[:-1]+[aliases[name]])
                    base = None
                    if base_path.casefold() in expected:
                        base = wim.read(handle, base_path, limit=128*1024*1024)
                    elif name not in ('s08-486.exe','s08-native.exe','winpeshl.ini'):
                        raise ValueError('Unexpected new file: '+target_path)
                    if op.get('before_sha1') and hashlib.sha1(base).hexdigest()!=op['before_sha1']:
                        raise ValueError('Original resource mismatch')
                    patch = create_patch(base,target)
                    assert apply_patch(patch,base)==target
                    entry = {'target':target_path,'base_path':base_path if base is not None else None,
                             'patch':patch,'sha1':hashlib.sha1(target).hexdigest()}
                    if op.get('r2_only'): entry['r2_only']=True
                    else: expected[target_path.casefold()] = entry['sha1']
                    frozen['operations'].append(entry)
                frozen['expected_resources_r1'] = expected
                frozen['preserve'] = image['preserve']
                manifest['images'].append(frozen)
                print('Captured',image['profile'],kind,image['source_index'],len(ops),flush=True)
    iso = pycdlib.PyCdlib();iso.open(str(source_iso))
    wim_paths={'/sources/boot.wim':('486','boot'),'/sources/install.wim':('486','install'),
               '/nativex/boot.wim':('native','boot'),'/nativex/install.wim':('native','install')}
    try:
        for row in iso_plan['verified_files']:
            key=row['path'].casefold()
            entry={k:row[k] for k in ('path','iso9660','joliet','bytes','sha256')}
            if key in wim_paths:
                entry['wim']=list(wim_paths[key])
            else:
                base_key={'/bootnat':'/bootmgr','/natv/bcd':'/boot/bcd'}.get(key,key)
                base_path=original_paths.get(base_key)
                target=Path(row['local_source']).read_bytes()
                assert sha(target)==row['sha256']
                base=None
                if base_path:
                    stream=io.BytesIO();iso.get_file_from_iso_fp(stream,udf_path=base_path);base=stream.getvalue()
                entry['source_iso']=base_path
                if base==target:
                    entry['unchanged']=True
                else:
                    entry['patch']=create_patch(base,target)
                    assert apply_patch(entry['patch'],base)==target
            manifest['iso_files'].append(entry)
    finally: iso.close()
    helper=WORK/'Server2008-486-swap-256MB.img'
    manifest['swap_helper']=create_patch(None,helper.read_bytes())
    assert manifest['swap_helper']['sha256']=='8030abd6a21df66512a7a889a9c5173e9c87992ef73c399631adc88fb2872df4'
    (ROOT/'recovery.json').write_text(json.dumps(manifest,indent=2,ensure_ascii=False)+'\n',encoding='utf-8',newline='\n')
    print('Recovery manifest complete;',len(manifest['iso_files']),'ISO paths',flush=True)

if __name__=='__main__':main()
