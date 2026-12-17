"""Isolated diskless CPU regression and read-only physical marker inspection."""
from pathlib import Path
import sys,argparse,configparser,uuid
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT));sys.path.insert(0,str(ROOT/'r1'))
from build_support import *
from read_boot_state import MBI
from ctypes import wintypes as W
C=ctypes;HERE=Path(__file__).resolve().parent/'atomic-regression/v2'
def main():
    global HERE
    parser=argparse.ArgumentParser();parser.add_argument('action',choices=['launch','read']);parser.add_argument('--engine',choices=['interpreter','legacy','new','fixed','legacy-fixed','portable-legacy','new-fixed-umc','legacy-fixed-interpreter'],required=True);parser.add_argument('--address-bits',type=int,choices=[16,32],default=32);parser.add_argument('--suite',choices=['atomic','arithmetic','arithmetic-timing'],default='atomic');args=parser.parse_args()
    if args.suite.startswith('arithmetic'):
        assert args.address_bits==32
        HERE=Path(__file__).resolve().parent/'arithmetic-regression'/('v2' if args.suite=='arithmetic-timing' else 'v1')
    if args.address_bits==16:HERE=HERE/'a16'
    trial=HERE/args.engine
    build=json.loads((HERE/'probe-build.json').read_text(encoding='utf-8'))
    magic=build.get('record_magic','S08CX8PF').encode('ascii');assert len(magic)==8
    api=C.WinDLL('kernel32',use_last_error=True)
    for name,(params,result) in {'OpenProcess':([W.DWORD,W.BOOL,W.DWORD],W.HANDLE),
      'ReadProcessMemory':([W.HANDLE,C.c_void_p,C.c_void_p,C.c_size_t,C.POINTER(C.c_size_t)],W.BOOL),
      'GetProcessTimes':([W.HANDLE,*([C.POINTER(W.FILETIME)]*4)],W.BOOL),
      'QueryFullProcessImageNameW':([W.HANDLE,W.DWORD,W.LPWSTR,C.POINTER(W.DWORD)],W.BOOL),
      'VirtualQueryEx':([W.HANDLE,C.c_void_p,C.POINTER(MBI),C.c_size_t],C.c_size_t),
      'CloseHandle':([W.HANDLE],W.BOOL)}.items():
        fn=getattr(api,name);fn.argtypes=params;fn.restype=result
    def created(handle):
        times=[W.FILETIME() for _ in range(4)];assert api.GetProcessTimes(handle,*(C.byref(t) for t in times))
        return (times[0].dwHighDateTime<<32)|times[0].dwLowDateTime
    if args.action=='launch':
        trial.mkdir(exist_ok=True);assert not (trial/'process.json').exists()
        image=pinned_file(build['image'],build['sha256'])
        baseline=WORK/'vista-overdrive-acpi/emulator-86box60-idefix/86Box.exe'
        exe=pinned_file(baseline,'c0c07afc0a175bf6b192113b46d22e978c65362ececd9d3563ee83fe1d173af8');env=os.environ.copy()
        if args.engine in ('new','fixed','legacy-fixed','portable-legacy','new-fixed-umc','legacy-fixed-interpreter'):
            engine_file=Path(__file__).resolve().parent/'engine-comparison'/('engine-build-baseline.json' if args.engine=='new' else 'engine-build-legacy-fixed.json' if args.engine in ('legacy-fixed','legacy-fixed-interpreter') else 'engine-build-fixed.json')
            if args.engine=='portable-legacy':engine_file=ROOT/'r2/portable-engine-legacy.json'
            if args.engine=='new-fixed-umc':engine_file=Path(__file__).resolve().parent/'engine-comparison/engine-build-new-umc-fixed.json'
            engine=json.loads(engine_file.read_text());exe=pinned_file(engine['executable'],engine['sha256'])
            env['PATH']=engine['runtime_bin']+os.pathsep+env['PATH'];env['QT_PLUGIN_PATH']=engine['QT_PLUGIN_PATH']
            if args.engine=='portable-legacy':
                env['PATH']=str(Path(os.environ['WINDIR'])/'System32')+os.pathsep+os.environ['WINDIR']
        template=VISTA/'trial-rc5';cfg=configparser.ConfigParser(interpolation=None)
        raw=(template/'86box.cfg').read_text(encoding='utf-8-sig');cfg.read_string('[General]'+raw.partition('[General]')[2])
        cfg.remove_section('Hard disks');cfg['General']['confirm_exit']='0';cfg['General']['uuid']=str(uuid.uuid5(uuid.NAMESPACE_URL,'S08-C8-page-fault-'+args.engine))
        cfg['Machine'].update({'cpu_family':'pentium_p24t','cpu_multi':'2.5','cpu_speed':'83333333','cpu_use_dynarec':'0' if args.engine in ('interpreter','legacy-fixed-interpreter') else '1','fpu_type':'internal','mem_size':'262144','time_sync':'disabled'})
        section=cfg['Floppy and CD-ROM drives']
        for key in list(section):
            if key.startswith('cdrom_'):del section[key]
        section['fdd_01_type']='35_2hd';section['fdd_01_fn']=image.as_posix();section['fdd_02_type']='none'
        with (trial/'86box.cfg').open('w',encoding='utf-8') as stream:cfg.write(stream)
        shutil.copyfile(template/'86box_global.cfg',trial/'86box_global.cfg');shutil.copytree(template/'nvr',trial/'nvr')
        title='S08 '+('MUL ADC big integer regression' if args.suite.startswith('arithmetic') else 'CMPXCHG8B page-fault regression')+' - '+args.engine
        arguments=[str(exe),'-P',str(trial),'-R',str(baseline.parent/'roms'),'-O',str(trial/'86box_global.cfg'),'-V',title]
        startup=subprocess.STARTUPINFO();startup.dwFlags|=subprocess.STARTF_USESHOWWINDOW;startup.wShowWindow=0
        process=subprocess.Popen(arguments,cwd=trial,env=env,startupinfo=startup)
        handle=api.OpenProcess(0x1000,False,process.pid);assert handle
        try:stamp=created(handle)
        finally:api.CloseHandle(handle)
        proof={'pid':process.pid,'created_filetime':stamp,'executable':str(exe),'executable_sha256':digest(exe),'engine':args.engine,'address_bits':args.address_bits,'arguments':arguments,'no_hard_disks':True,'guest':'Standalone 512-byte CPU probe, no Windows','utc':datetime.now(timezone.utc).isoformat()}
        proof['suite']=args.suite
        if args.engine=='portable-legacy':proof['portable_environment']={'PATH':env['PATH'],'QT_PLUGIN_PATH':env['QT_PLUGIN_PATH'],'compiler_runtime_directory_removed_from_PATH':True}
        (trial/'process.json').write_text(json.dumps(proof,indent=2)+'\n',encoding='utf-8');print(json.dumps(proof));return
    proof=json.loads((trial/'process.json').read_text());pinned_file(proof['executable'],proof['executable_sha256'])
    handle=api.OpenProcess(0x410,False,proof['pid']);assert handle
    def read(address,length):
        out=C.create_string_buffer(length);done=C.c_size_t()
        if not api.ReadProcessMemory(handle,address,out,length,C.byref(done)) or done.value!=length:raise C.WinError(C.get_last_error())
        return out.raw
    try:
        path=C.create_unicode_buffer(4096);size=W.DWORD(4096)
        assert api.QueryFullProcessImageNameW(handle,0,path,C.byref(size)) and Path(path.value).resolve()==Path(proof['executable']).resolve() and created(handle)==proof['created_filetime']
        address=0;hits=[]
        while address<0x7fffffffffff:
            info=MBI()
            if not api.VirtualQueryEx(handle,address,C.byref(info),C.sizeof(info)):break
            start=info.BaseAddress or 0
            if info.State==0x1000 and info.Protect&0xff in (4,0x40) and 256*1024*1024<=info.RegionSize<=512*1024*1024:
                try:
                    low=read(start,65536);at=low.find(magic)
                    if 0x500<=at<0x2500:
                        words=struct.unpack('<16I',read(start+at,64))
                        if args.suite.startswith('arithmetic'):
                            hits.append({'RAM_base':hex(start+at-0x500),'status_code':words[2],'completed_products':words[3],
                                'failed_case':words[4],'failed_word_offset':words[5],'actual':hex(words[6]),'expected':hex(words[7])})
                            if args.suite=='arithmetic-timing':
                                start_tsc=words[8]|(words[9]<<32);end_tsc=words[10]|(words[11]<<32)
                                hits[-1].update(start_TSC=start_tsc,end_TSC=end_tsc,emulated_cycles=(end_tsc-start_tsc)&0xffffffffffffffff)
                        else:
                            hits.append({'RAM_base':hex(start+at-0x500),'status_code':words[2],'page_faults':words[3],
                              'EAX_at_fault':hex(words[4]),'EDX_at_fault':hex(words[5]),'fault_EIP':hex(words[8]),
                              'page_fault_error':hex(words[9]),'CR2':hex(words[10]),'expected_EIP':hex(words[14])})
                except OSError:pass
            address=start+info.RegionSize
    finally:api.CloseHandle(handle)
    assert len(hits)<=1
    result={'utc':datetime.now(timezone.utc).isoformat(),'pid':proof['pid'],'engine':args.engine,'read_only':True,
            'status':'pending' if not hits or hits[0]['status_code']==0 else 'pass' if hits[0]['status_code']==1 else 'fail','observations':hits}
    result['suite']=args.suite
    (trial/'result.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8');print(json.dumps(result,indent=2))
if __name__=='__main__':main()
