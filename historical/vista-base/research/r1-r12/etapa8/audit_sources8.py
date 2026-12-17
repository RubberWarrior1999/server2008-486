"""Read only selected servicing metadata from the existing Vista WIM."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from common import *
from wim_read7 import Wim
import xml.etree.ElementTree as ET
import re
import pefile

DEST=PLAN/'fuentes-etapa8'

def local(tag):return tag.rsplit('}',1)[-1]

def decode(data):
    return data.decode('utf-16' if data.startswith((b'\xff\xfe',b'\xfe\xff')) else 'utf-8-sig')

def main():
    mount=json.loads((PLAN/'evidencias/etapa8-iso-mount.json').read_text(encoding='utf-8-sig'))
    inventory=json.loads((REPORTS/'etapa7-inventario-medios.json').read_text())
    review=json.loads((REPORTS/'etapa7-plan-integracion-medios.json').read_text())['review_required']
    catalog=[json.loads(s) for s in (PLAN/'evidencias/etapa7-install-1-inventario.jsonl').read_text().splitlines()]
    by_path={r['path'].lower():r for r in catalog};selected=set();component_dirs=set()
    for row in inventory['core_copies']:
        if row['wim']!='install':continue
        parts=Path(row['image_path']).parts
        if len(parts)>3 and parts[1].lower()=='winsxs' and parts[-1].lower() in ['winload.exe','bootmgr','halacpi.dll','acpi.sys','ntoskrnl.exe','ntdll.dll','ci.dll','mcupdate_genuineintel.dll']:
            component_dirs.add(parts[2])
    for directory in component_dirs:
        for suffix,subdir in [('.manifest','Manifests'),('.cat','Catalogs')]:
            path='Windows\\winsxs\\'+subdir+'\\'+directory+suffix
            if path.lower() in by_path:selected.add(by_path[path.lower()]['path'])
    for row in catalog:
        p=row['path'].lower()
        if row['attrs']&16:continue
        if re.match(r'windows\\system32\\driverstore\\filerepository\\(hal|acpi)\.inf_[^\\]+\\[^\\]+\.(inf|cat)$',p):selected.add(row['path'])
        if p.startswith('windows\\servicing\\packages\\') and p.endswith(('.mum','.cat')) and (
            'kb948465' in p or 'vistaservicepack' in p or Path(p).name.startswith('kb936330~')):selected.add(row['path'])
    DEST.mkdir(exist_ok=True);files=[];total=0;xmls=[];infs=[]
    with Wim(Path(mount['volume_path'])/'sources/install.wim') as w:
        image=w.image(1)
        for path in sorted(selected):
            data=w.read(image,path,limit=8*1024*1024);total+=len(data)
            if total>24*1024*1024:raise ValueError('Metadata extraction cap exceeded')
            target=DEST/(sha256(data)[:16]+'-'+Path(path).name);target.write_bytes(data)
            item={'image_path':path,'path':str(target),'bytes':len(data),'sha256':sha256(data),
                'wim_sha1_verified':hashlib.sha1(data).hexdigest()==by_path[path.lower()]['sha1']}
            files.append(item)
            if path.lower().endswith(('.manifest','.mum')):
                try:root=ET.fromstring(data)
                except ET.ParseError:
                    xmls.append({'image_path':path,'xml_decoded':False,'prefix_hex':data[:16].hex()});continue
                identities=[dict(n.attrib) for n in root.iter() if local(n.tag)=='assemblyIdentity']
                packages=[dict(n.attrib) for n in root.iter() if local(n.tag)=='package']
                payload=[]
                for n in root.iter():
                    if local(n.tag)=='file' and Path(n.attrib.get('name','')).name.lower() in ['winload.exe','bootmgr','halacpi.dll','acpi.sys','ntoskrnl.exe','ntdll.dll','ci.dll','mcupdate_genuineintel.dll']:
                        payload.append({'attributes':dict(n.attrib),'nested_hashes':[{'tag':local(x.tag),'attributes':dict(x.attrib),
                            'text':(x.text or '').strip()} for x in n.iter() if 'hash' in local(x.tag).lower() or local(x.tag)=='DigestValue']})
                xmls.append({'image_path':path,'xml_decoded':True,'identities':identities,'packages':packages,'target_files':payload})
            if path.lower().endswith('.inf'):
                text=decode(data);infs.append({'image_path':path,'driverver':re.findall(r'^\s*DriverVer\s*=\s*(.+)$',text,re.I|re.M),
                    'catalogfile':re.findall(r'^\s*CatalogFile\S*\s*=\s*(.+)$',text,re.I|re.M),
                    'target_lines':[s.strip() for s in text.splitlines() if re.search(r'halacpi|halmacpi|acpi\.sys|CopyFiles|\[.*Copy|DriverVer',s,re.I)]})
    backups=[]
    for row in review:
        if row['component']=='unselected_hal':continue
        sources=[r for r in inventory['core_copies'] if r['sha256']==row['sha256']]
        assert sources;data=Path(sources[0]['path']).read_bytes();assert sha256(data)==row['sha256']
        fi=None
        try:
            pe=pefile.PE(data=data,fast_load=True)
            pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_RESOURCE']])
            fi=pe.VS_FIXEDFILEINFO[0] if hasattr(pe,'VS_FIXEDFILEINFO') else None
        except pefile.PEFormatError:
            if row['component']!='packed_bootmgr':raise
        version='.'.join(str(x) for x in [fi.FileVersionMS>>16,fi.FileVersionMS&65535,fi.FileVersionLS>>16,fi.FileVersionLS&65535]) if fi else None
        backups.append({**row,'source_path':sources[0]['path'],'bytes':len(data),'pe_file_version':version,
            'component_version_from_path':re.findall(r'6\.0\.\d+\.\d+',row['image_path']),
            'metadata_locations':[x['image_path'] for x in files if str(Path(row['image_path']).parent).lower() in x['image_path'].lower()
                or (len(Path(row['image_path']).parts)>2 and Path(row['image_path']).parts[2].lower() in Path(x['image_path']).name.lower())]})
    report={'generated_utc':utc_now(),'status':'verified_metadata_read','source_iso_sha256':inventory['iso_sha256'],
        'files':files,'extracted_bytes':total,'xml_metadata':xmls,'driver_inf_metadata':infs,'backup_paths':backups,
        'unique_backup_streams':len(set(r['sha256'] for r in backups)),
        'pending_xml_present':any(r['path'].lower()=='windows\\winsxs\\pending.xml' for r in catalog),
        'files_modified_in_iso_or_wim':False,'registry_or_cbs_activation_state_read':False,
        'source_metadata_is_not_runtime_servicing_proof':True}
    write_json('etapa8-fuentes-servicing.json',report)
    print(json.dumps({'status':report['status'],'metadata_files':len(files),'extracted_bytes':total,
        'backup_paths':len(backups),'unique_backups':report['unique_backup_streams'],
        'xml_decode_failures':sum(not x['xml_decoded'] for x in xmls),'inf_packages':len(infs)}))

if __name__=='__main__':main()
