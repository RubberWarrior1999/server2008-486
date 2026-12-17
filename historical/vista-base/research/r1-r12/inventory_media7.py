"""Inventory original Vista WIMs in place; save only small deduplicated inputs."""
import hashlib,xml.etree.ElementTree as ET
from common import *
from wim_read7 import Wim

DEST=PLAN/'fuentes-medios-etapa7';MAX_SAVED=160*1024*1024
CORE={'ntdll.dll','hal.dll','halacpi.dll','halmacpi.dll','ntoskrnl.exe','ntkrnlmp.exe','ntkrnlpa.exe','ntkrpamp.exe',
    'winload.exe','ci.dll','acpi.sys','mcupdate_genuineintel.dll','kernel32.dll','user32.dll','gdi32.dll','msvcrt.dll',
    'setup.exe','winsetup.dll','spwizeng.dll','setupcore.dll','setupcompat.dll','bcd-template','bcd','bootmgr'}
PE_EXT={'.dll','.exe','.sys','.ocx','.cpl','.drv','.acm','.ax','.scr','.efi'}

def save(data,name):
    digest=sha256(data);path=DEST/(digest[:16]+'-'+name)
    if path.exists():assert path.read_bytes()==data
    else:
        if sum(p.stat().st_size for p in DEST.iterdir() if p.is_file())+len(data)>MAX_SAVED:raise ValueError('Small-component extraction cap')
        path.write_bytes(data)
    return {'path':str(path),'bytes':len(data),'sha256':digest,'sha1':hashlib.sha1(data).hexdigest()}

def main():
    DEST.mkdir(exist_ok=True);mount=json.loads((PLAN/'evidencias/etapa7-iso-mount.json').read_text(encoding='utf-8-sig'))
    root=Path(mount['volume_path']);iso=Path(mount['iso_path']);digests=[hashlib.sha1(),hashlib.sha256()]
    with iso.open('rb') as stream:
        while block:=stream.read(8*1024*1024):
            for d in digests:d.update(block)
    report={'generated_utc':utc_now(),'iso_path':str(iso),'iso_bytes':iso.stat().st_size,
        'iso_sha1':digests[0].hexdigest(),'iso_sha256':digests[1].hexdigest(),'wims':{},'core_copies':[],
        'saved_pe_bytes':0,'source_wims_copied':False,'source_iso_modified':False,'image_mounted_or_applied':False}
    cache={}
    for kind in ['boot','install']:
        with Wim(root/'sources'/f'{kind}.wim') as w:
            xml=w.xml();(PLAN/f'evidencias/etapa7-{kind}-xml.xml').write_text(xml,encoding='utf-8')
            count=w.api.WIMGetImageCount(w.h);images=[]
            for index in range(1,count+1):
                h=w.image(index);metadata=w.xml(h);node=ET.fromstring(metadata.lstrip('\ufeff'))
                image_name=node.findtext('NAME') or node.findtext('./IMAGE/NAME')
                catalog=PLAN/f'evidencias/etapa7-{kind}-{index}-inventario.jsonl'
                files=dirs=pe=0;seen=set()
                with catalog.open('w',encoding='utf-8') as output:
                    for row in w.walk(h):
                        output.write(json.dumps(row,ensure_ascii=False)+'\n')
                        if row['attrs']&16:dirs+=1;continue
                        files+=1
                        if Path(row['name']).suffix.lower() in PE_EXT:pe+=1;seen.add(row['sha1'])
                        if row['attrs']&0x400 or row['name'].lower() not in CORE:continue
                        key=row['sha1']
                        if key not in cache:
                            data=w.read(h,row['path'],limit=16*1024*1024);cache[key]=save(data,row['name'])
                        report['core_copies'].append({'wim':kind,'index':index,'image_path':row['path'],**cache[key]})
                        if files%5000==0:print(json.dumps({'wim':kind,'index':index,'files':files}),flush=True)
                images.append({'index':index,'name':image_name,'files':files,'directories':dirs,
                    'pe_path_count':pe,'unique_pe_streams':len(seen),'catalog':str(catalog)})
                print(json.dumps({'wim':kind,**images[-1]}),flush=True)
                # Close each image before moving on; the WIM itself remains read-only.
                w.api.WIMCloseHandle(h);w.handles.remove(h)
            report['wims'][kind]={'bytes':(root/'sources'/f'{kind}.wim').stat().st_size,'image_count':count,'images':images}
    for path in [root/'bootmgr',root/'setup.exe',root/'boot/BCD']:
        if path.exists():report['core_copies'].append({'wim':'iso','index':None,'image_path':str(path.relative_to(root)),**save(path.read_bytes(),path.name)})
    auto=root/'Autounattend.xml'
    if auto.exists():
        # Report structure only. Do not copy or expose product keys/passwords.
        tree=ET.fromstring(auto.read_bytes());tags=[e.tag.rsplit('}',1)[-1] for e in tree.iter()]
        report['unattend']={'present':True,'bytes':auto.stat().st_size,'sha256':sha256(auto.read_bytes()),
            'has_product_key':any(t.lower()=='productkey' for t in tags),'has_disk_configuration':'DiskConfiguration' in tags,
            'has_run_commands':any(t in tags for t in ['RunSynchronousCommand','FirstLogonCommands','RunAsynchronousCommand']),
            'settings_values_not_copied':True}
    report['saved_pe_bytes']=sum(p.stat().st_size for p in DEST.iterdir() if p.is_file())
    report['unique_saved_components']=len(list(DEST.iterdir()));report['status']='inventory_and_verified_core_extraction_pass'
    write_json('etapa7-inventario-medios.json',report)
    print(json.dumps({'status':report['status'],'core_copy_paths':len(report['core_copies']),
        'unique_saved_components':report['unique_saved_components'],'saved_bytes':report['saved_pe_bytes'],
        'iso_sha256':report['iso_sha256']}),flush=True)

if __name__=='__main__':main()
