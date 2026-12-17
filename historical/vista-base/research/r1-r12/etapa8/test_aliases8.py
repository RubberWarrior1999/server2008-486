"""Native Vista selector/string copy plus read-only native INF parsing."""
from pathlib import Path
import sys,struct,itertools,ctypes as C
from ctypes import wintypes as W
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from common import *
from offline_hive7 import Hive
import fixture_stage5 as f
from unicorn import UC_HOOK_CODE
from unicorn.x86_const import *

f.META=json.loads((REPORTS/'etapa7-candidatos.json').read_text())['components'];f.image.cache_clear()

def selector(base,options,detect=False,fail_allocation=False):
    u=f.machine('winload',base);pool=f.DATA+0x10000;requests=[];allocated=[];freed=[];detect_path=[]
    kernel,hal=f.DATA+0x200,f.DATA+0x300
    u.mem_write(kernel,bytes(8));u.mem_write(hal,bytes(8));u.mem_write(base+0x5a364,struct.pack('<I',1))
    def allocate(data):
        nonlocal pool
        pointer=pool;pool+=(len(data)+15)&~15;u.mem_write(pointer,data);return pointer
    def api(m,addr,size,_):
        sp=m.reg_read(UC_X86_REG_ESP);rva=addr-base
        if rva in [0x1eb07,0x1ebd4]:
            _,kind,out=struct.unpack('<III',m.mem_read(sp+4,12));requests.append(hex(kind))
            if kind==0x26000010:m.mem_write(out,bytes([int(detect)]));f.finish_api(m,0,12)
            elif kind in options:
                pointer=allocate(options[kind]);allocated.append(pointer)
                m.mem_write(out,struct.pack('<I',pointer));f.finish_api(m,0,12)
            else:f.finish_api(m,0xc0000034,12)
        elif rva==0x27e1e:
            length=struct.unpack('<I',m.mem_read(sp+4,4))[0]
            f.finish_api(m,0 if fail_allocation else allocate(bytes(length+16)),4)
        elif rva==0x27e6f:
            pointer=struct.unpack('<I',m.mem_read(sp+4,4))[0];freed.append(pointer);f.finish_api(m,0,4)
        elif rva==0x6d45 and detect:
            detect_path.append(True);f.finish_api(m,0xc00000bb,4)
    u.hook_add(UC_HOOK_CODE,api);u.reg_write(UC_X86_REG_ESI,kernel);f.prepare(u,[hal])
    u.emu_start(base+0x1ea9,f.STOP,count=10000)
    assert u.reg_read(UC_X86_REG_EIP)==f.STOP
    status=u.reg_read(UC_X86_REG_EAX)
    def string(ptr):
        length,maximum,buffer=struct.unpack('<HHI',u.mem_read(ptr,8))
        if not buffer:return None
        return bytes(u.mem_read(buffer,length)).decode('utf-16le')
    result=(string(kernel),string(hal))
    if detect:assert detect_path and status==0xc00000bb and not allocated
    elif fail_allocation:assert status==0xc0000017 and result==(None,None) and allocated==freed
    else:
        expected=(options.get(0x22000011,'ntoskrnl.exe\0'.encode('utf-16le')).decode('utf-16le').rstrip('\0'),
                  options.get(0x22000012,'hal.dll\0'.encode('utf-16le')).decode('utf-16le').rstrip('\0'))
        assert status==0 and result==expected,(hex(status),result,expected)
        assert allocated==freed
    return {'base':hex(base),'requested_options':requests,'selected':result,'status':hex(status),
        'detecthal':detect,'allocation_failure_modeled':fail_allocation,'native_string_copy_executed':not detect,
        'native_image_loading_executed':False}

class CONTEXT(C.Structure):
    _fields_=[('Inf',C.c_void_p),('CurrentInf',C.c_void_p),('Section',W.UINT),('Line',W.UINT)]

def inf_rows(path,section):
    api=C.WinDLL('C:\\Windows\\System32\\setupapi.dll',use_last_error=True);p=C.POINTER
    for name,args,result in [
        ('SetupOpenInfFileW',[W.LPCWSTR,W.LPCWSTR,W.DWORD,p(W.UINT)],W.HANDLE),
        ('SetupFindFirstLineW',[W.HANDLE,W.LPCWSTR,W.LPCWSTR,p(CONTEXT)],W.BOOL),
        ('SetupFindNextLine',[p(CONTEXT),p(CONTEXT)],W.BOOL),
        ('SetupGetStringFieldW',[p(CONTEXT),W.DWORD,W.LPWSTR,W.DWORD,p(W.DWORD)],W.BOOL),
        ('SetupCloseInfFile',[W.HANDLE],None)]:
        f=getattr(api,name);f.argtypes=args;f.restype=result
    line=W.UINT();handle=api.SetupOpenInfFileW(str(path),None,2,C.byref(line))
    if handle==C.c_void_p(-1).value:raise C.WinError(C.get_last_error())
    try:
        context=CONTEXT()
        if not api.SetupFindFirstLineW(handle,section,None,C.byref(context)):raise C.WinError(C.get_last_error())
        rows=[]
        while True:
            fields=[]
            for index in [1,2]:
                buffer=C.create_unicode_buffer(1024);required=W.DWORD()
                if not api.SetupGetStringFieldW(C.byref(context),index,buffer,len(buffer),C.byref(required)):
                    if index==2:fields.append('');continue
                    raise C.WinError(C.get_last_error())
                fields.append(buffer.value)
            rows.append({'destination':fields[0],'source':fields[1] or fields[0]})
            following=CONTEXT()
            if not api.SetupFindNextLine(C.byref(context),C.byref(following)):break
            context=following
        return rows
    finally:api.SetupCloseInfFile(handle)

def main():
    profile=json.loads((REPORTS/'etapa8-perfil-servicing.json').read_text());cases=[];stores=[]
    for item in profile['bcd_candidates'].values():
        assert sha256(Path(item['path']).read_bytes())==item['sha256']
        with Hive(item['path']) as hive:
            for guid,row in hive.snapshot().items():
                if int.from_bytes(row['type'][1],'little') not in [0x10200003,0x20200003]:continue
                options={int(k,16):data for k,(_,data) in row['elements'].items() if k in ['22000011','22000012']}
                assert options[0x22000011]=='nt486krn.exe\0'.encode('utf-16le') and options[0x22000012]=='hal486.dll\0'.encode('utf-16le')
                assert row['elements']['26000010']==(3,b'\0')
                cases += [selector(base,options) for base in [0x400000,0x804d7000]]
                stores.append({'path':item['path'],'object':guid,'alias_options_verified':True})
    alias={0x22000011:'nt486krn.exe\0'.encode('utf-16le'),0x22000012:'hal486.dll\0'.encode('utf-16le')}
    for base,which in itertools.product([0x400000,0x804d7000],[{}, {0x22000011:alias[0x22000011]}, {0x22000012:alias[0x22000012]}]):
        cases.append(selector(base,which))
    cases += [selector(base,alias,detect=detect,fail_allocation=not detect) for base,detect in itertools.product([0x400000,0x804d7000],[False,True])]
    metadata=json.loads((REPORTS/'etapa8-fuentes-servicing.json').read_text());native=[]
    for row in metadata['files']:
        if not row['image_path'].lower().endswith('hal.inf'):continue
        for section in ['ACPIPIC_HAL.CopyFiles','ACPIAPIC_HAL.CopyFiles']:
            fields=inf_rows(Path(row['path']),section)
            assert {x['destination'].lower() for x in fields}=={'hal.dll','halacpi.dll','halmacpi.dll'}
            assert all(x['destination'].lower() not in ['hal486.dll','nt486krn.exe'] for x in fields)
            native.append({'image_path':row['image_path'],'section':section,'fields':fields})
    write_json('etapa8-pruebas-nombres-privados.json',{'generated_utc':utc_now(),'status':'pass','native_selector_cases':len(cases),
        'bcd_objects_checked':len(stores),'native_inf_sections':len(native),'native_inf_copy_destinations':sum(len(x['fields']) for x in native),
        'selector_results':cases,'bcd_objects':stores,'inf_results':native,
        'limitations':['BCD lookup and allocator/free boundaries are fixtures; native selector and Unicode string copy execute.',
            'DetectHAL=true is a negative control that deliberately bypasses overrides; its hardware-detection body is stubbed.',
            'INF parsing is native host SetupAPI, not Vista PnP installation or a CBS transaction.',
            'No PE authentication, complete image load, installed BCD propagation or Windows boot is proven.']})
    print(json.dumps({'status':'pass','selector_cases':len(cases),'bcd_objects':len(stores),'native_inf_sections':len(native)}))

if __name__=='__main__':main()
