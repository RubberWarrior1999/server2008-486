"""Separate Vista native CPU WIMs; preserve the sealed RC5 486 images."""
from prepare_media import *
from stage2lib import checksum,normalize
from build_media_wims import run
from guest_hive import Hive
import ctypes as C,shutil,subprocess,pefile

FOLDER=ROOT/'native'

def filtered(raw,site):
    data=bytearray(raw);pe=pefile.PE(data=data);at=pe.get_offset_from_rva(site)
    assert data[at:at+4]==bytes.fromhex('f6450c20')
    data[at:at+4]=bytes.fromhex('33c9eb21')
    security=pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
    struct.pack_into('<II',data,security.get_file_offset(),0,0)
    if security.Size:
        assert security.VirtualAddress+security.Size==len(data)
        del data[security.VirtualAddress:]
    return normalize(bytes(data))[0]

def decompress(raw):
    header=raw.index(b'BMCI');_,compressed,expanded,offset=struct.unpack_from('<4I',raw,header)
    start=header+offset;assert 0<expanded<4*1024*1024 and start+compressed<=len(raw)
    source=C.create_string_buffer(raw[start:start+compressed]);dest=C.create_string_buffer(expanded);size=C.c_ulong()
    fn=C.WinDLL('ntdll').RtlDecompressBuffer
    fn.argtypes=[C.c_ushort,C.c_void_p,C.c_ulong,C.c_void_p,C.c_ulong,C.POINTER(C.c_ulong)];fn.restype=C.c_long
    assert fn(2,dest,expanded,source,compressed,C.byref(size))==0 and size.value==expanded
    return dest.raw,{'header':header,'start':start}

def pack(template,app):
    _,meta=decompress(template);dll=C.WinDLL('ntdll');ws=C.c_ulong();fragment=C.c_ulong()
    fn=dll.RtlGetCompressionWorkSpaceSize;fn.argtypes=[C.c_ushort,C.POINTER(C.c_ulong),C.POINTER(C.c_ulong)];fn.restype=C.c_long
    assert fn(0x102,C.byref(ws),C.byref(fragment))==0
    workspace=C.create_string_buffer(ws.value);source=C.create_string_buffer(app);dest=C.create_string_buffer(len(app)*2);size=C.c_ulong()
    fn=dll.RtlCompressBuffer;fn.argtypes=[C.c_ushort,C.c_void_p,C.c_ulong,C.c_void_p,C.c_ulong,C.c_ulong,C.POINTER(C.c_ulong),C.c_void_p];fn.restype=C.c_long
    assert fn(0x102,source,len(app),dest,len(dest),4096,C.byref(size),workspace)==0
    prefix=bytearray(template[:meta['start']]);struct.pack_into('<II',prefix,meta['header']+4,size.value,len(app))
    result=bytearray(prefix+dest.raw[:size.value]+b'\0');envelope=meta['header']+16
    fixed=checksum(bytes(result[envelope:]));p=pefile.PE(data=fixed)
    field=envelope+p.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum')
    result[field:field+4]=fixed[p.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum'):p.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum')+4]
    assert decompress(bytes(result))[0]==app
    assert pefile.PE(data=result[envelope:]).verify_checksum()
    return bytes(result)

def bcd_candidate(raw,label,dvd=False):
    source=ROOT/'hives'/('native-'+label+'-source');source.write_bytes(raw)
    target=ROOT/'hives'/('native-'+label);assert not target.exists()
    with Hive(source) as hive:
        expected=hive.snapshot()
        for guid,obj in expected.items():
            kind=int.from_bytes(obj['type'][1],'little');changes={}
            if kind==0x10100002:changes={'16000048':(3,b'\1'),'16000049':(3,b'\0')}
            if kind in (0x10200003,0x20200003):
                changes={'22000011':(1,'ntoskrnl.exe\0'.encode('utf-16le')),
                         '22000012':(1,'halnat.dll\0'.encode('utf-16le')),
                         '16000048':(3,b'\1'),'16000049':(3,b'\0'),
                         '12000030':(1,'\0'.encode('utf-16le'))}
            if dvd:
                for element,(typ,data) in obj['elements'].items():
                    old=data
                    for path in ('\\sources\\boot.wim','\\Sources\\boot.wim'):
                        data=data.replace(path.encode('utf-16le'),'\\NATIVEX\\boot.wim'.encode('utf-16le'))
                    if data!=old:changes[element]=(typ,data)
            for element,(typ,data) in changes.items():
                hive.put('Objects\\'+guid+'\\Elements\\'+element,'Element',typ,data)
                expected[guid]['elements'][element]=(typ,data)
        hive.save(target)
    with Hive(target) as check:assert check.snapshot()==expected
    assert all('VISTA_486_CI_OFF'.encode('utf-16le') not in data for obj in expected.values() for typ,data in obj['elements'].values())
    if dvd:assert any('\\NATIVEX\\boot.wim'.encode('utf-16le') in data for obj in expected.values() for typ,data in obj['elements'].values())
    return target

def launcher():
    text=(ROOT/'486boot.c').read_text();needle='void WINAPI entry(void)'
    extra=r'''
static void native_image_argument(WCHAR *command){
    WCHAR media=0;DWORD drives=GetLogicalDrives();
    for(WCHAR drive=L'C';drive<=L'Z';drive++){
        if(!(drives&(1u<<(drive-L'A'))) || drive==L'X')continue;
        WCHAR tag[]=L"C:\\VISTANAT.TAG";tag[0]=drive;
        if(GetFileAttributesW(tag)==INVALID_FILE_ATTRIBUTES)continue;
        if(media && media!=drive)fail(L"Multiple Vista native media found.",ERROR_DUP_NAME);
        media=drive;
    }
    if(!media)fail(L"Vista native installation media is missing.",ERROR_FILE_NOT_FOUND);
    WCHAR image[]=L"C:\\NATIVEX\\install.wim";image[0]=media;
    if(GetFileAttributesW(image)==INVALID_FILE_ATTRIBUTES)fail(L"Vista native image is missing.",ERROR_FILE_NOT_FOUND);
    WCHAR *end=command;while(*end)end++;
    end=append(end,L" /installfrom:\"");end=append(end,image);append(end,L"\"");
}
'''
    assert text.count(needle)==1;text=text.replace(needle,extra+'\n'+needle)
    needle='code=run(exe,command);logcode("Windows Setup exit ",code);ExitProcess(code);'
    assert text.count(needle)==1;text=text.replace(needle,'native_image_argument(command);\n    '+needle)
    text=text.replace('Vista 486 WinPE bootstrap','Vista native WinPE bootstrap')
    (FOLDER/'486boot.c').write_text(text,encoding='utf-8',newline='\n')
    (FOLDER/'bin').mkdir(exist_ok=True)
    script=(ROOT/'build-bootstrap.sh').read_text().replace('task_root=/mnt/c/Users/user/Downloads/vista-486-r13','task_root=/mnt/c/Users/user/Downloads/vista-486-r13/native')
    (FOLDER/'build-bootstrap.sh').write_text(script,encoding='utf-8',newline='\n')
    result=subprocess.run(['wsl','-u','root','--','bash','/mnt/c/Users/user/Downloads/vista-486-r13/native/build-bootstrap.sh'],capture_output=True,text=True)
    (FOLDER/'bootstrap-build.txt').write_text(result.stdout+result.stderr,encoding='utf-8');assert result.returncode==0,result.stderr
    output=FOLDER/'vistanat.exe';shutil.copyfile(FOLDER/'bin/486boot.exe',output)
    (FOLDER/'winpeshl.ini').write_text('[LaunchApp]\r\nAppPath=%SYSTEMROOT%\\System32\\vistanat.exe\r\n',encoding='ascii')
    return output

def main():
    FOLDER.mkdir(exist_ok=True);assert not (FOLDER/'native-profile.json').exists()
    audit=json.loads((REPORTS/'native-profile-audit.json').read_text())
    tests=json.loads((FOLDER/'selector-native-tests.json').read_text());assert tests['status']=='pass'
    hal=FOLDER/'halnat.dll';assert digest(hal)==tests['native_hal_sha256']
    native=audit['native_sources']
    winload=FOLDER/'winload.exe';winload.write_bytes(filtered(Path(native['winload']['path']).read_bytes(),0x21d42))
    original_bootmgr=Path(native['packed_bootmgr']['path']).read_bytes();original_app,unused=decompress(original_bootmgr)
    assert sha(original_app)=='b9bc1cf550aaa2b120be678837e47f06876bb3e922c894ca56d293d9e2cfe347'
    app=filtered(original_app,0x208b5);bootmgr=FOLDER/'BOOTMGR';bootmgr.write_bytes(pack(original_bootmgr,app))
    needle='\\Boot\\BCD'.encode('utf-16le');assert app.count(needle)==1
    dvdapp=checksum(app.replace(needle,'\\Natv\\BCD'.encode('utf-16le')))
    dvdboot=FOLDER/'BOOTNAT';dvdboot.write_bytes(pack(original_bootmgr,dvdapp))
    plan=json.loads((ROOT/'media-plan.json').read_text());parent=json.loads((ROOT/'wim-build-rc5.json').read_text());assert parent['status']=='pass'
    profile=json.loads((PLAN/'implementacion/informes/etapa8-perfil-servicing.json').read_text(encoding='utf-8-sig'))
    dvd=bcd_candidate(Path(plan['dvd_bcd']['source']).read_bytes(),'DVD-BCD',dvd=True)
    launch=launcher();drivers=json.loads((ROOT/'direct-driver-components.json').read_text())['components']
    winsat=json.loads((REPORTS/'winsat-guard-component.json').read_text())
    results=[];plans=[]
    for source in parent['wims']:
        name=source['wim'];assert digest(source['path'])==source['sha256']
        target=FOLDER/(name+'.wim');assert not target.exists();shutil.copyfile(source['path'],target)
        with Wim(source['path']) as w:
            for image in [i for i in plan['images'] if i['wim']==name]:
                index=image['index'];handle=w.image(index);operations={}
                def add(path,source,expected=None,kind='native_original'):
                    source=Path(source);actual=digest(source)
                    if expected is not None:assert actual==expected
                    operations[path.lower()]={'image_path':path,'source':str(source),'sha256':actual,'kind':kind}
                for row in profile['operations']:
                    if row['profile']!=f'{name}:{index}':continue
                    component=row['component'];path=row['image_path']
                    if not row.get('source_path'):continue
                    if component=='bcd':add(path,bcd_candidate(w.read(handle,path),f'{name}-{index}-{len(operations)}'),kind='native_bcd')
                    elif component=='winload':add(path,winload,kind='platform_loader_filter')
                    elif component=='packed_bootmgr':add(path,bootmgr,kind='platform_loader_filter')
                    else:add(path,row['source_path'],row['source_sha256'])
                for driver in drivers:
                    for loc in driver['locations']:
                        if loc['wim']==name and loc['index']==index:add(loc['path'],driver['source'],driver['source_sha256'])
                for row in parent['retained_RC4_operations']:
                    if row['wim']==name and row['index']==index and row['path'].lower().endswith('winsat.exe'):
                        add(row['path'],ROOT/'inputs/originals/Vista-winsat.exe',winsat['source_sha256'])
                add('Windows/System32/halnat.dll',hal,kind='P24T_platform_adapter')
                if name=='boot' and index==2:
                    add('Windows/System32/vistanat.exe',launch,kind='native_installfrom_launcher')
                    add('Windows/System32/winpeshl.ini',FOLDER/'winpeshl.ini',kind='native_installfrom_launcher')
                lines=['add "'+Path(o['source']).as_posix()+'" "/'+o['image_path'].replace('\\','/')+'"' for o in operations.values()]
                for alias in ['nt486krn.exe','hal486.dll']:
                    assert w.read(handle,'Windows/System32/'+alias)
                    lines.append('delete "/Windows/System32/'+alias+'"')
                run(['update',target,index,'--check','--no-acls','--threads=2'],f'native-{name}-{index}-update','\n'.join(lines)+'\n')
                plans.append({'wim':name,'index':index,'operations':list(operations.values()),'removed_private_aliases':['nt486krn.exe','hal486.dll']})
        run(['optimize',target,'--check','--threads=2'],f'native-{name}-optimize');run(['verify',target],f'native-{name}-verify')
        checked=0
        with Wim(target) as w:
            for image in [i for i in plans if i['wim']==name]:
                handle=w.image(image['index'])
                for op in image['operations']:assert sha(w.read(handle,op['image_path']))==op['sha256'];checked+=1
                for component,leaf in [('kernel','ntoskrnl.exe'),('ntdll','ntdll.dll'),('ci','ci.dll'),('hal','halacpi.dll'),('mcupdate','mcupdate_GenuineIntel.dll')]:
                    assert sha(w.read(handle,'Windows/System32/'+leaf))==native[component]['sha256'];checked+=1
                entries={e['path'].replace('\\','/').lower().lstrip('/') for e in w.walk(handle)}
                assert 'windows/system32/nt486krn.exe' not in entries and 'windows/system32/hal486.dll' not in entries
        result={'wim':name,'path':str(target),'sha256':digest(target),'bytes':target.stat().st_size,'full_verify':'pass','paths_checked':checked}
        results.append(result);print(json.dumps(result),flush=True)
        (FOLDER/'native-build-progress.json').write_text(json.dumps({'wims':results},indent=2))
    result={'status':'pass','profile':'CPUID effective family >=5 native CPU paths; P24T-only platform timer adapter',
        'wims':results,'plans':plans,'dvd_bootmgr':str(dvdboot),'installed_bootmgr':str(bootmgr),'dvd_bcd':str(dvd),
        'native_kernel_ntdll_CI_drivers':True,'486_aliases_removed':True,'software_CX8_installed':False,
        'synthetic_100MHz_clock_installed':False,'VISTA_486_CI_OFF_marker':False,
        'platform_loader_signature_filter':True,'native_boot_validated':False,'fresh_install_validated':False}
    (FOLDER/'native-profile.json').write_text(json.dumps(result,indent=2)+'\n');print('Native Vista profile built and verified',flush=True)

if __name__=='__main__':main()
