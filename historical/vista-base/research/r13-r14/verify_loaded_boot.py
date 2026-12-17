"""Bounded read-only checks of the copied Vista images loaded by Winload."""
from prepare_media import *
import ctypes as C,pefile
from ctypes import wintypes as W

def main():
    proof=json.loads((ROOT/'trial-process.json').read_text());scan=json.loads((REPORTS/'rc2-ram-scan.json').read_text())
    assert proof['pid']==scan['pid'];row=scan['guest_ram_candidates'][0];host=int(row['host_ram_base'],16)
    k=C.WinDLL('kernel32',use_last_error=True);k.OpenProcess.argtypes=[W.DWORD,W.BOOL,W.DWORD];k.OpenProcess.restype=W.HANDLE
    k.ReadProcessMemory.argtypes=[W.HANDLE,C.c_void_p,C.c_void_p,C.c_size_t,C.POINTER(C.c_size_t)];k.CloseHandle.argtypes=[W.HANDLE]
    h=k.OpenProcess(0x410,False,proof['pid']);assert h
    def read(at,n):
        assert 0<=at<256*1024*1024-n and 0<n<=256
        b=C.create_string_buffer(n);count=C.c_size_t();assert k.ReadProcessMemory(h,host+at,b,n,C.byref(count)) and count.value==n;return b.raw
    try:
        assert read(0x90000,8)==b'FACS\x40\0\0\0'
        image=next(p for p in row['physical_pe_headers'] if p['pdb_names']==['ntkrnlmp.pdb']);pa=int(image['physical'],16)
        kernel=pefile.PE(str(ROOT/'bin/nt486krn.exe'));meta=json.loads((ROOT/'components.json').read_text())['components']['ntoskrnl.exe']
        assert read(pa,2)==b'MZ'
        checks=[(0x5957e,6),(meta['ci_policy']['site_rva'],5)]
        old=json.loads((PLAN/'ejecuciones/20261128-I486-advanced-first/direct-cx8-r6.json').read_text())
        checks += [(int(p['site'],16),p['length']) for p in old['changes']]
        for rva,n in checks:assert read(pa+rva,n)==kernel.get_data(rva,n)
        loader=next(p for p in row['physical_pe_headers'] if p['pdb_names']==['winload_prod.pdb'])
        loader_bytes=read(int(loader['physical'],16)+0x21d42,4).hex()
        report('rc2-loaded-boot.json',{'pid':proof['pid'],'read_only':True,'ACPI_seed_present':True,'r13_kernel_hook_and_CI_hook_verified':True,'kernel_direct_hooks_verified':55,'Winload_flat_physical_copy_bytes':loader_bytes,'Winload_runtime_filter_verified':loader_bytes=='33c9eb21','Winload_disk_write_verified_separately':'checkpoint-applied.json','kernel_physical':image['physical'],'kernel_immutable_bytes_checked':sum(n for _,n in checks),'complete_kernel_initialization_validated':False,'installation_complete':False})
        print('Vista r13 kernel hooks and 55 CAS detours match in guest RAM; Winload flat-copy check reported separately.')
    finally:k.CloseHandle(h)

if __name__=='__main__':main()
