"""Prepare read-only checkpoint inventory, then exact guest-only writes."""
from prepare_media import *
import argparse

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--plan',action='store_true');args=parser.parse_args()
    media=json.loads((ROOT/'media-plan.json').read_text());install=next(i for i in media['images'] if i['wim']=='install')
    if not args.plan:
        paths=['/Windows/System32/ntdll.dll','/Windows/System32/ci.dll']
        paths += ['/'+o['image_path'].replace('\\','/') for o in install['operations'] if o['kind'] in ('driver','bcd')]
        s=(ROOT/'read_checkpoint_wsl.py').read_text();a=s.index('paths=[');b=s.index('\nreport=',a)
        s=s[:a]+'paths='+repr(sorted(set(paths)))+s[b:]
        s=s.replace("out=RUN/'readback'","out=RUN/'readback-extra'")
        (ROOT/'read_checkpoint_extra_wsl.py').write_text(s,encoding='utf-8',newline='\n');return
    files={}
    for label in ('readback','readback-extra'):
        data=json.loads((ROOT/'checkpoint'/label/'read-report.json').read_text())
        for part in data['partitions']:
            for row in part['files']:
                if row['exit_code']==0:files[row['guest_path'].lower()]={**row,'local':ROOT/'checkpoint'/label/row['saved']}
    operations=[]
    def add(path,source,expected):
        assert files[path.lower()]['sha256']==expected,(path,files[path.lower()]['sha256'],expected)
        operations.append({'guest_path':path,'source':str(source),'sha256':digest(source),'expected_old_sha256':expected})
    add('/Windows/System32/nt486krn.exe',ROOT/'bin/nt486krn.exe','2ba028c4d69765ef49943cf1515657365301e27c21f1e540742a4e481439bbb7')
    parent=PLAN/'ejecuciones/20261128-I486-advanced-first'
    add('/Windows/System32/winload.exe',parent/'winload.signature-r12.exe','20a55137d10345b470c19054174414ac6a9499be719b76e487fefac17e6c77e0')
    bcd_paths=['/Boot/BCD']+['/'+o['image_path'].replace('\\','/') for o in install['operations'] if o['kind']=='bcd']
    for n,path in enumerate(bcd_paths):
        if path.lower() not in files:raise ValueError('Missing checkpoint BCD: '+path)
        row=files[path.lower()];candidate=marker(row['local'],f'checkpoint-BCD-{n}')
        add(path,Path(candidate['source']),row['sha256'])
    for op in install['operations']:
        if op['kind']=='driver':
            path='/'+op['image_path'].replace('\\','/')
            if path.lower() in files:add(path,Path(op['source']),op['before_sha256'])
    assert files['/windows/system32/ntdll.dll']['sha256']=='cf7345884443eb6e43c42b97c049c9f1b2900af535a576321e342e3e90c4ba03'
    assert files['/windows/system32/ci.dll']['sha256']=='a4473ddbe7cfdb603178a25dc2eeb1f47ca16e97024911dfe63c30380d866e2c'
    (ROOT/'checkpoint-plan.json').write_text(json.dumps({'writes':operations,'original_disk_not_modified':True},indent=2))
    print(json.dumps({'writes':len(operations)}))

if __name__=='__main__':main()
