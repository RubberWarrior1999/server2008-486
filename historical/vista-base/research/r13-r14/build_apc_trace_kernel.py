"""Diagnostic kernel only: preserve API behavior and log critical-region calls."""
from stage2lib import *

raw=(BIN/'nt486krn.exe').read_bytes()
assert sha(raw)=='40293e8a65f414a42ae3c38d72ceac1e02aea7c8db28fe2eddb7b29fe8458f45'
syms=json.loads((REPORTS/'symbols-ntoskrnl.exe.json').read_text())['symbols']
o=Overlay(ensure_slots(raw,1));o.targets.update(v['rva'] for v in syms.values())
state=o.rva+0x1000;c=Code(o.rva);changes=[]
for event,name,old in [(1,'KeEnterCriticalRegion','64a124010000'),(2,'KeLeaveCriticalRegion','648b0d24010000')]:
    site=syms[name]['rva'];expected=bytes.fromhex(old);assert o.pe.get_data(site,len(expected))==expected
    entry=c.rva+len(c.data);c.emit('9c60fa648b0d24010000')
    c.address(state);c.emit('8b10ff0023d2 81e2ff0f0000 c1e205 8d7c1020')
    c.emit('890f8b7424248977048bb180000000897708c7470c'+struct.pack('<I',event).hex())
    c.emit('8b7424088977108b74240c897714')
    c.address(syms['KeTickCount']['rva']);c.emit('8b308977188b74242089771c619d')
    c.data.extend(expected);c.branch('e9',site+len(expected))
    hook(o,site,entry,'Diagnostic_'+name,length=len(expected))
    changes.append({'function':name,'event':event,'site_rva':site,'entry_rva':entry,'old':old,'continuation':site+len(expected)})
payload=bytearray(c.finish());assert len(payload)<0x1000
payload.extend(bytes(0x1000-len(payload)));payload.extend(bytes(32+4096*32))
result=o.finish(bytes(payload),name=b'.apclog',writable=True)
dest=BIN/'nt486krn.apc-trace.exe'
if dest.exists():assert dest.read_bytes()==result
else:dest.write_bytes(result)
report('apc-trace-kernel.json',{'utc':now(),'path':str(dest),'sha256':sha(result),'bytes':len(result),
       'source_sha256':sha(raw),'state_rva':state,'record_bytes':32,'record_capacity':4096,'hooks':changes,
       'diagnostic_only':True,'integrated_into_release_ISO':False,
       'scope':'UP VM: logs calls before native API execution. Thread, return address, combined APC disable, API event, saved EBP/ESP, ticks and flags. Original instructions and return path preserved.'})
print(json.dumps({'diagnostic_kernel':str(dest),'sha256':sha(result),'state_rva':hex(state),'hooks':changes}))
