"""Run an existing read-only observer only after exact VM identity checks."""
import argparse
import ctypes as C
from ctypes import wintypes as W
from datetime import datetime,timezone
import json
from pathlib import Path
import subprocess
import sys
from collections import Counter

RUN = Path(__file__).resolve().parents[2]/'ejecuciones/20261128-I486-advanced-first'
parser = argparse.ArgumentParser()
parser.add_argument('--revision',choices=['r3','r4','r6','r7','r8','r9','r10','r11','r12'],required=True)
parser.add_argument('--run',type=Path,default=RUN)
parser.add_argument('--mode',choices=['cpu','ram'],required=True)
parser.add_argument('--label',default='current')
args = parser.parse_args()
RUN=args.run.resolve(strict=True)
assert RUN.is_relative_to(Path(__file__).resolve().parents[2]/'ejecuciones')
assert args.label.replace('-','').isalnum()
proof = json.loads((RUN/f'{args.revision}-process-identity.json').read_text(encoding='utf-8-sig'))
api = C.WinDLL('kernel32',use_last_error=True)
api.OpenProcess.argtypes=[W.DWORD,W.BOOL,W.DWORD];api.OpenProcess.restype=W.HANDLE
api.QueryFullProcessImageNameW.argtypes=[W.HANDLE,W.DWORD,W.LPWSTR,C.POINTER(W.DWORD)]
api.GetProcessTimes.argtypes=[W.HANDLE,*([C.POINTER(W.FILETIME)]*4)]
api.CloseHandle.argtypes=[W.HANDLE]
h = api.OpenProcess(0x1000,False,proof['pid'])
if not h:raise C.WinError(C.get_last_error())
try:
    name,size = C.create_unicode_buffer(4096),W.DWORD(4096)
    assert api.QueryFullProcessImageNameW(h,0,name,C.byref(size))
    assert Path(name.value).resolve() == Path(proof['executable']).resolve()
    times=[W.FILETIME() for _ in range(4)]
    assert api.GetProcessTimes(h,*(C.byref(t) for t in times))
    stamp=((times[0].dwHighDateTime<<32)|times[0].dwLowDateTime)/1e7-11644473600
    assert abs(stamp-datetime.fromisoformat(proof['created_utc'].replace('Z','+00:00')).timestamp())<0.01
finally:api.CloseHandle(h)
legacy=RUN.parents[2]/'windows7-overdrive-acpi'
if args.mode=='cpu':
    command=[sys.executable,str(legacy/'read_cpu_state.py'),str(proof['pid']),'--rva','0x45070c0','--sample']
    destination=RUN/f'{args.revision}-cpu-{args.label}.json'
else:
    command=[sys.executable,str(legacy/'observe_ram.py'),str(proof['pid']),'--scan']
    destination=RUN/f'{args.revision}-loaded-images.json'
result=subprocess.run(command,capture_output=True,check=True,timeout=120)
payload=json.loads(result.stdout.decode('utf-8-sig'))
destination.write_text(json.dumps(payload,indent=2),encoding='utf-8')
summary={'report':str(destination),'pid':proof['pid'],'identity_checked':True,'read_only':True}
if args.mode=='cpu':summary['sampled_pcs']=Counter(s['pc'] for s in payload['samples']).most_common(8)
else:
    summary['guest_ram_candidates']=[]
    for ram in payload.get('guest_ram_candidates',[]):
        headers=ram.get('physical_pe_headers',[])
        summary['guest_ram_candidates'].append({'host_ram_base':ram['host_ram_base'],
            'pe_headers':len(headers),'primary_images':[r for r in headers
                if any(n in ['ntkrnlmp.pdb','halacpi.pdb','winload_prod.pdb'] for n in r.get('pdb_names',[]))]})
print(json.dumps(summary))
