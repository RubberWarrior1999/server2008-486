"""Read, never modify, the native emulator CPUID capability gate."""
from prepare_media import *
R2=ROOT
REVISION="r6"
record=report
import ctypes as C,pefile,configparser
from ctypes import wintypes as W

def main():
    assert REVISION in ('r4','r6')
    proof=json.loads((R2/'native/rc2/control-p24t/process.json').read_text());location=json.loads((W7/'r4/86box-cpuid-gate-location.json').read_text())
    assert digest(proof['executable'])==proof['executable_sha256']==location['executable_sha256']
    candidates=location['candidates'];flags={int(c['cpuid_flag_rva'],16) for c in candidates};assert len(flags)==1
    flag=next(iter(flags));pe=pefile.PE(proof['executable'],fast_load=True)
    api=C.WinDLL('kernel32',use_last_error=True)
    class Module(C.Structure):
        _fields_=[('size',W.DWORD),('module_id',W.DWORD),('pid',W.DWORD),('global_count',W.DWORD),('count',W.DWORD),
                  ('base',C.c_void_p),('bytes',W.DWORD),('module',W.HMODULE),('name',W.WCHAR*256),('path',W.WCHAR*260)]
    api.OpenProcess.argtypes=[W.DWORD,W.BOOL,W.DWORD];api.OpenProcess.restype=W.HANDLE
    api.GetProcessTimes.argtypes=[W.HANDLE,*([C.POINTER(W.FILETIME)]*4)]
    api.QueryFullProcessImageNameW.argtypes=[W.HANDLE,W.DWORD,W.LPWSTR,C.POINTER(W.DWORD)]
    api.CreateToolhelp32Snapshot.argtypes=[W.DWORD,W.DWORD];api.CreateToolhelp32Snapshot.restype=W.HANDLE
    api.Module32FirstW.argtypes=[W.HANDLE,C.POINTER(Module)];api.Module32NextW.argtypes=[W.HANDLE,C.POINTER(Module)]
    api.ReadProcessMemory.argtypes=[W.HANDLE,C.c_void_p,C.c_void_p,C.c_size_t,C.POINTER(C.c_size_t)]
    api.CloseHandle.argtypes=[W.HANDLE]
    handle=api.OpenProcess(0x410,False,proof['pid']);assert handle
    def read(address,length):
        data=C.create_string_buffer(length);count=C.c_size_t()
        assert api.ReadProcessMemory(handle,address,data,length,C.byref(count)) and count.value==length
        return data.raw
    try:
        name=C.create_unicode_buffer(4096);length=W.DWORD(4096)
        assert api.QueryFullProcessImageNameW(handle,0,name,C.byref(length)) and Path(name.value).resolve()==Path(proof['executable']).resolve()
        times=[W.FILETIME() for _ in range(4)];assert api.GetProcessTimes(handle,*(C.byref(t) for t in times))
        assert ((times[0].dwHighDateTime<<32)|times[0].dwLowDateTime)==proof['created_filetime']
        snapshot=api.CreateToolhelp32Snapshot(0x18,proof['pid']);assert snapshot!=C.c_void_p(-1).value
        try:
            item=Module();item.size=C.sizeof(item);present=api.Module32FirstW(snapshot,C.byref(item));base=None
            while present:
                if Path(item.path).resolve()==Path(proof['executable']).resolve():base=item.base;break
                present=api.Module32NextW(snapshot,C.byref(item))
            assert base
        finally:api.CloseHandle(snapshot)
        for candidate in candidates:
            rva=int(candidate['function_rva'],16);size=int(candidate['end_rva'],16)-rva
            assert read(base+rva,size)==pe.get_data(rva,size),'Native gate code differs from the pinned executable'
        gate=struct.unpack('<i',read(base+flag,4))[0]
    finally:api.CloseHandle(handle)
    config=configparser.ConfigParser(interpolation=None); config_text=(Path(proof['trial_dir'])/'86box.cfg').read_text(encoding='utf-8-sig'); config.read_string(config_text if config_text.lstrip().startswith('[') else '[EmulatorRoot]\n'+config_text)
    result={'utc':now(),'pid':proof['pid'],'created_filetime':proof['created_filetime'],'read_only':True,
        'executable_sha256':proof['executable_sha256'],'host_module_base':hex(base),'host_cpuid_gate_rva':hex(flag),
        'native_cpuid_gate_value':gate,'native_cpuid_supported':gate!=0,'gate_code_verified_against_pinned_exe':True,
        'matching_interpreter_gate_functions':[c['function_rva'] for c in candidates],
        'configured_cpu':dict(config['Machine']),'guest_global_ud_handler_is_a_separate_software_layer':True,
        'host_or_guest_memory_modified':False}
    record('dx2-native-cpuid-gate.json' if REVISION=='r4' else 'native-p24t-rc2-cpuid-gate.json',result)
    print(json.dumps({'native_cpuid_gate':gate,'native_cpuid_supported':gate!=0,'host_gate_rva':hex(flag),
                      'cpu_family':config['Machine']['cpu_family'],'speed':config['Machine']['cpu_speed'],'read_only':True}))

if __name__=='__main__':main()
