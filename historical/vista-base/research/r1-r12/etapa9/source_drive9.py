"""Temporary per-session DOS alias for the task's read-only optical source.

wimlib CLI cannot normalize this Volume{GUID} path. No volume is written.
"""
from pathlib import Path
import sys,ctypes as C
from ctypes import wintypes as W
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from common import *

RECORD=PLAN/'evidencias/etapa9-iso-mount.json'
K=C.WinDLL('kernel32',use_last_error=True)
K.QueryDosDeviceW.argtypes=[W.LPCWSTR,W.LPWSTR,W.DWORD];K.QueryDosDeviceW.restype=W.DWORD
K.DefineDosDeviceW.argtypes=[W.DWORD,W.LPCWSTR,W.LPCWSTR];K.DefineDosDeviceW.restype=W.BOOL

def query(name):
    buffer=C.create_unicode_buffer(32768)
    if not K.QueryDosDeviceW(name,buffer,len(buffer)):
        error=C.get_last_error()
        if error in [2,3]:return None
        raise C.WinError(error)
    return buffer.value

def main():
    record=json.loads(RECORD.read_text(encoding='utf-8-sig'))
    if '--remove' in sys.argv:
        drive=record['temporary_dos_drive'];target=record['dos_drive_target_nt']
        if query(drive)!=target:raise ValueError('Alias ownership mismatch; refusing removal')
        if not K.DefineDosDeviceW(15,drive,target):raise C.WinError(C.get_last_error())
        assert query(drive) is None
        record['temporary_dos_drive_removed']=True;record['dos_drive_removed_utc']=utc_now()
    else:
        assert not record['attached_before_task'] and record['mounted_read_only_by_task']
        target=query(record['volume_path'].removeprefix('\\\\?\\').rstrip('\\'))
        assert target and target.lower().startswith('\\device\\cdrom'),target
        drive=next((x+':' for x in 'VWXYZUTSRQPONMLKJIHGF' if query(x+':') is None),None)
        if not drive:raise ValueError('No free temporary drive alias')
        if not K.DefineDosDeviceW(9,drive,target):raise C.WinError(C.get_last_error())
        assert query(drive)==target
        record.update(temporary_dos_drive=drive,dos_drive_target_nt=target,temporary_dos_drive_removed=False,
            dos_drive_created_utc=utc_now(),alias_is_temporary_and_source_is_read_only=True)
    RECORD.write_text(json.dumps(record,indent=2)+'\n',encoding='utf-8')
    print(json.dumps({k:v for k,v in record.items() if 'dos_drive' in k or k=='alias_is_temporary_and_source_is_read_only'}))

if __name__=='__main__':main()
