"""Check driver PE admission with non-executable image sections; never load drivers."""
from stage2lib import *
import ctypes as C
from ctypes import wintypes as W

api=C.WinDLL('kernel32',use_last_error=True);nt=C.WinDLL('ntdll')
api.CreateFileW.argtypes=[W.LPCWSTR,W.DWORD,W.DWORD,C.c_void_p,W.DWORD,W.DWORD,W.HANDLE];api.CreateFileW.restype=W.HANDLE
api.CloseHandle.argtypes=[W.HANDLE];api.CloseHandle.restype=W.BOOL
nt.NtCreateSection.argtypes=[C.POINTER(W.HANDLE),W.DWORD,C.c_void_p,C.c_void_p,W.DWORD,W.DWORD,W.HANDLE];nt.NtCreateSection.restype=C.c_long
def admit(path):
    handle=api.CreateFileW(str(Path(path).resolve()),0x80000000,7,None,3,0x80,None)
    if handle==C.c_void_p(-1).value:raise C.WinError(C.get_last_error())
    section=W.HANDLE()
    try:
        status=nt.NtCreateSection(C.byref(section),1,None,None,2,0x11000000,handle)
        return {'NTSTATUS':hex(status&0xffffffff),'section_created':bool(section.value),
                'mode':'SEC_IMAGE_NO_EXECUTE; section queried only, never mapped/executed; driver never loaded'}
    finally:
        if section.value:assert api.CloseHandle(section)
        assert api.CloseHandle(handle)

out=ROOT/'drivers-rc4-admission';out.mkdir(exist_ok=True);rows=[]
for row in json.loads((ROOT/'direct-driver-components.json').read_text())['components']:
    if not row['path']:continue
    raw=Path(row['path']).read_bytes();assert sha(raw)==row['sha256'];p=pefile.PE(data=raw)
    data=bytearray(raw);changes=[]
    for section,nxt in zip(p.sections,p.sections[1:]):
        end=align(section.VirtualAddress+max(section.Misc_VirtualSize,section.SizeOfRawData),p.OPTIONAL_HEADER.SectionAlignment)
        assert end<=nxt.VirtualAddress
        if end!=nxt.VirtualAddress:
            assert section.Name.rstrip(b'\0')==b'.w7dcas' and nxt.Name.rstrip(b'\0')==b'.w7time'
            size=nxt.VirtualAddress-section.VirtualAddress
            struct.pack_into('<I',data,section.get_field_absolute_offset('Misc_VirtualSize'),size)
            changes.append({'section':section.Name.decode().rstrip('\0'),'field':'VirtualSize',
                            'old':section.Misc_VirtualSize,'new':size,'gap_bytes':nxt.VirtualAddress-end,
                            'existing_virtual_addresses_preserved':True})
    corrected=checksum(bytes(data));dest=out/Path(row['path']).name
    if dest.exists():assert dest.read_bytes()==corrected
    else:dest.write_bytes(corrected)
    q=pefile.PE(data=corrected)
    assert all(a.VirtualAddress==b.VirtualAddress and a.get_data()==b.get_data() for a,b in zip(p.sections,q.sections))
    rows.append({'driver':row['name'],'source':row['source'],'rc3':row['path'],'candidate':str(dest),
                 'rc3_sha256':sha(raw),'candidate_sha256':sha(corrected),'changes':changes,
                 'original_admission':admit(row['source']),'rc3_admission':admit(row['path']),
                 'candidate_admission':admit(dest)})
report('driver-image-admission.json',{'utc':now(),'runtime_Vista_test_pending':True,
       'scope':'Read-only image format validation by host kernel, not a guest driver load test. Candidate only extends new-section zero-filled virtual extent without changing executable bytes or addresses.',
       'components':rows})
print(json.dumps({'components':[{'driver':r['driver'],'gaps':r['changes'],'original':r['original_admission']['NTSTATUS'],'rc3':r['rc3_admission']['NTSTATUS'],'candidate':r['candidate_admission']['NTSTATUS']} for r in rows]},indent=2))
