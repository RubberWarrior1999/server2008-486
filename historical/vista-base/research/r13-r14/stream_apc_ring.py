"""Stream only the diagnostic guest ring, with exact native process admission."""
from common import *
import ctypes as C,time
from ctypes import wintypes as W

proof=json.loads((ROOT/'trial-process.json').read_text());assert proof['ISO_revision']=='r13-rc4-apc-trace'
scan=json.loads((REPORTS/'rc2-ram-scan.json').read_text());progress=json.loads((ROOT/'r13-progress.json').read_text())
assert scan['pid']==progress['pid']==proof['pid']
meta=json.loads((REPORTS/'apc-trace-kernel.json').read_text());base=int(progress['kernel_base'],16);dtb=int(progress['page_directory'],16)
host=int(scan['guest_ram_candidates'][0]['host_ram_base'],16)
api=C.WinDLL('kernel32',use_last_error=True);api.OpenProcess.argtypes=[W.DWORD,W.BOOL,W.DWORD];api.OpenProcess.restype=W.HANDLE
api.ReadProcessMemory.argtypes=[W.HANDLE,C.c_void_p,C.c_void_p,C.c_size_t,C.POINTER(C.c_size_t)]
api.GetProcessTimes.argtypes=[W.HANDLE,*([C.POINTER(W.FILETIME)]*4)];api.GetExitCodeProcess.argtypes=[W.HANDLE,C.POINTER(W.DWORD)]
api.QueryFullProcessImageNameW.argtypes=[W.HANDLE,W.DWORD,W.LPWSTR,C.POINTER(W.DWORD)];api.CloseHandle.argtypes=[W.HANDLE]
h=api.OpenProcess(0x410,False,proof['pid']);assert h
times=[W.FILETIME() for _ in range(4)];assert api.GetProcessTimes(h,*(C.byref(t) for t in times))
assert (times[0].dwHighDateTime<<32)|times[0].dwLowDateTime==proof['created_filetime']
name=C.create_unicode_buffer(4096);length=W.DWORD(len(name));assert api.QueryFullProcessImageNameW(h,0,name,C.byref(length))
assert Path(name.value).resolve()==Path(proof['executable']).resolve()
with Path(proof['executable']).open('rb') as f:assert hashlib.file_digest(f,'sha256').hexdigest()==proof['executable_sha256']
def readp(at,n):
    assert 0<=at<256*1024*1024 and at+n<=256*1024*1024
    data=C.create_string_buffer(n);count=C.c_size_t()
    assert api.ReadProcessMemory(h,host+at,data,n,C.byref(count)) and count.value==n
    return data.raw
def pd(at):return struct.unpack('<I',readp(at,4))[0]
def physical(at):
    de=pd(dtb+(at>>22)*4);assert de&1
    if de&128:return (de&0xffc00000)+(at&0x3fffff)
    te=pd((de&0xfffff000)+((at>>12)&1023)*4);assert te&1
    return (te&0xfffff000)+(at&4095)
def readv(at,n):
    out=bytearray()
    while n:
        size=min(n,4096-(at&4095));out.extend(readp(physical(at),size));at+=size;n-=size
    return bytes(out)
assert readp(0x90000,4)==b'FACS'
assert readv(base+meta['hooks'][0]['site_rva'],1)==b'\xe9'
symbols=json.loads((REPORTS/'symbols-ntoskrnl.exe.json').read_text())['symbols']
bug_address=base+symbols['KiBugCheckData']['rva'];state=base+meta['state_rva']
folder=REPORTS/f"apc-stream-{proof['pid']}";assert not folder.exists();folder.mkdir()
start=time.monotonic();cursor=None;lost=0;written=0;initial=None;last_status=0;bug=[0]*5
try:
    with (folder/'events.bin').open('xb') as output:
        while time.monotonic()-start<1800:
            status=W.DWORD();assert api.GetExitCodeProcess(h,C.byref(status))
            if status.value!=259:break
            count=struct.unpack('<I',readv(state,4))[0]
            bug=list(struct.unpack('<5I',readv(bug_address,20)))
            end=count if bug[0] else max(0,count-1)
            if cursor is None:cursor=max(0,end-meta['record_capacity']);initial=cursor
            if end-cursor>meta['record_capacity']:lost+=end-cursor-meta['record_capacity'];cursor=end-meta['record_capacity']
            ring=readv(state+32,meta['record_capacity']*32)
            for sequence in range(cursor,end):
                record=ring[(sequence%meta['record_capacity'])*32:((sequence%meta['record_capacity'])+1)*32]
                values=struct.unpack('<8I',record)
                if values[3] not in [1,2] or not values[7]&2:raise ValueError('Incomplete diagnostic ring record')
                output.write(struct.pack('<I',sequence)+record);written+=1
            cursor=end
            if bug[0]:output.flush();print(json.dumps({'event':'stream_finished_at_bugcheck','bugcheck':bug,'records':written,'lost':lost}),flush=True);break
            if time.monotonic()-last_status>10:
                output.flush();last_status=time.monotonic()
                report('apc-stream-status.json',{'utc':now(),'pid':proof['pid'],'folder':str(folder),'records':written,'lost':lost,'last_sequence':cursor,'active':True})
            time.sleep(.1)
finally:
    api.CloseHandle(h)
    report('apc-stream-status.json',{'utc':now(),'pid':proof['pid'],'folder':str(folder),'records':written,'lost':lost,'last_sequence':cursor,'active':False,'bugcheck':bug})
    (folder/'metadata.json').write_text(json.dumps({'utc':now(),'pid':proof['pid'],'record_bytes':36,'initial_sequence':initial,'end_sequence_exclusive':cursor,'lost':lost,'records':written,'kernel_base':hex(base),'fields':['sequence','thread','caller','APC_before','event','EBP','ESP','ticks','flags'],'read_only':True},indent=2),encoding='utf-8')
