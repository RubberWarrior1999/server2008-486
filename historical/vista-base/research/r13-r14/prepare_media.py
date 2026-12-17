"""Prepare exact Vista r12 -> r13 WIM operations; never edit source media."""
from common import *
from wim_read import Wim
from guest_hive import Hive
import copy,io
import pycdlib

def digest(path):
    h=hashlib.sha256()
    with Path(path).open('rb') as f:
        for b in iter(lambda:f.read(8*1024*1024),b''):h.update(b)
    return h.hexdigest()

def marker(source,label):
    target=ROOT/'hives'/label
    assert not target.exists(),target
    with Hive(source) as h:
        before=h.snapshot();expected=copy.deepcopy(before);loaders=[]
        for guid,obj in before.items():
            if int.from_bytes(obj['type'][1],'little') not in (0x10200003,0x20200003):continue
            prior=obj['elements'].get('12000030',(1,b'\0\0'));assert prior[0]==1
            text=prior[1].decode('utf-16le').rstrip('\0')
            assert 'VISTA_486_CI_OFF' not in text.upper()
            value=(1,(text+' /VISTA_486_CI_OFF\0').encode('utf-16le'))
            h.put('Objects\\'+guid+'\\Elements\\12000030','Element',*value)
            expected[guid]['elements']['12000030']=value;loaders.append(guid)
        assert loaders
        h.save(target)
    with Hive(target) as h:assert h.snapshot()==expected
    return {'source':str(target),'sha256':digest(target),'loaders':loaders,'only_loadoptions_changed':True}

def main():
    profile=json.loads((PLAN/'implementacion/informes/etapa8-perfil-servicing.json').read_text(encoding='utf-8-sig'))
    parent=json.loads((PLAN/'ejecuciones/20261128-I486-advanced-first/media-r12-integration.json').read_text())
    replacements={r['source_sha256']:r for r in parent['replacements']}
    drivers=json.loads((ROOT/'direct-driver-components.json').read_text());tests=json.loads((ROOT/'direct-driver-tests.json').read_text())
    assert tests['status']=='pass' and tests['component_manifest_sha256']==digest(ROOT/'direct-driver-components.json')
    kernel=ROOT/'bin/nt486krn.exe';assert digest(kernel)==json.loads((ROOT/'components.json').read_text())['components']['ntoskrnl.exe']['sha256']
    images=[];bcd=[];nested=[]
    for row in parent['wims']:
        assert digest(row['path'])==row['sha256']
        with Wim(row['path']) as w:
            for idx in range(1,w.api.WIMGetImageCount(w.h)+1):
                h=w.image(idx);tag=f"{row['wim']}:{idx}";ops=[];baseline=[]
                for op in profile['operations']:
                    if op['profile']!=tag:continue
                    expected=replacements.get(op['desired_sha256'],{}).get('sha256',op['desired_sha256'])
                    raw=w.read(h,op['image_path']);assert sha(raw)==expected,(tag,op['image_path'])
                    baseline.append({'image_path':op['image_path'],'sha256':expected})
                    if op['component']=='kernel_private':
                        ops.append({'image_path':op['image_path'],'source':str(kernel),'sha256':digest(kernel),'before_sha256':expected,'kind':'kernel'})
                    elif op['component']=='bcd':
                        label=f"{row['wim']}-{idx}-{len(bcd)}";source=ROOT/'hives'/(label+'-original');source.write_bytes(raw)
                        candidate=marker(source,label+'-marker');bcd.append(candidate)
                        ops.append({'image_path':op['image_path'],**candidate,'before_sha256':expected,'kind':'bcd'})
                for driver in drivers['components']:
                    for loc in driver['locations']:
                        if loc['wim']!=row['wim'] or loc['index']!=idx:continue
                        assert sha(w.read(h,loc['path']))==driver['source_sha256']
                        if driver['changes']:
                            assert digest(driver['path'])==driver['sha256']
                            ops.append({'image_path':loc['path'],'source':driver['path'],'sha256':driver['sha256'],'before_sha256':driver['source_sha256'],'kind':'driver'})
                for entry in w.walk(h):
                    if not entry['attrs']&16 and entry['path'].lower().endswith('.wim'):nested.append({'image':tag,**entry})
                if row['wim']=='boot' and idx==2:
                    ini=ROOT/'bin/winpeshl.ini';ini.write_bytes(b'[LaunchApp]\r\nAppPath=%SYSTEMROOT%\\System32\\486boot.exe\r\n')
                    for p in (ROOT/'bin/486boot.exe',ini):ops.append({'image_path':'Windows\\System32\\'+p.name,'source':str(p),'sha256':digest(p),'kind':'bootstrap'})
                images.append({'wim':row['wim'],'index':idx,'operations':ops,'baseline':baseline})
    assert not nested,'Nested recovery image requires explicit integration'
    iso=pycdlib.PyCdlib();iso.open(str(WORKSPACE/'Windows-Vista-SP2-x86-486-ACPI-r12.iso'))
    try:
        f=io.BytesIO();iso.get_file_from_iso_fp(f,joliet_path='/boot/bcd');source=ROOT/'hives/DVD-BCD-original';source.write_bytes(f.getvalue())
        dvd=marker(source,'DVD-BCD-marker')
    finally:iso.close()
    result={'source_wims':parent['wims'],'images':images,'dvd_bcd':dvd,'bcd_stores':bcd,'embedded_wims':nested,'generated_utc':now()}
    (ROOT/'media-plan.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps({'images':len(images),'operations':sum(len(i['operations']) for i in images),'bcd_stores':len(bcd)+1,'nested':nested}))

if __name__=='__main__':main()
