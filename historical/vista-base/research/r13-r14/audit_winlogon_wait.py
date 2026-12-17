"""Read-only Vista-specific audit of the Win7 logon-server wait correction."""
from prepare_media import *
import symbols as sy
import bisect,capstone,pefile

dest=SOURCES/'Vista-winlogon.exe'
with Wim(ROOT/'media/install.wim') as w:raw=w.read(w.image(1),'Windows/System32/winlogon.exe')
assert sha(raw)=='0530b49018b59d4dcd3ecbc19e95b81438208af34bc876bd07129a79896b4d7e'
if dest.exists():assert dest.read_bytes()==raw
else:dest.write_bytes(raw)
name='v13-Vista-winlogon.exe';report_path=REPORTS/('symbols-'+name+'.json')
if not report_path.exists():sy.collect(name,dest)
meta=json.loads(report_path.read_text());assert meta['source_sha256']==sha(raw)
matches={k:v for k,v in meta['symbols'].items() if 'wait' in k.lower() and any(x in k.lower() for x in ('server','logon','ready'))}
pe=pefile.PE(data=raw);base=pe.OPTIONAL_HEADER.ImageBase;decoder=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
all_symbols=sorted((v['rva'],k) for k,v in meta['symbols'].items());rows=[]
for name,value in matches.items():
    start=value['rva'];at=bisect.bisect_right(all_symbols,(start,chr(0x10ffff)));end=all_symbols[at][0] if at<len(all_symbols) else start+0x400
    code=[{'rva':hex(i.address-base),'bytes':i.bytes.hex(),'asm':i.mnemonic+' '+i.op_str} for i in decoder.disasm(pe.get_data(start,min(0x800,end-start)),base+start)]
    rows.append({'name':name,'rva':hex(start),'instructions':code})
report('vista-winlogon-wait-audit.json',{'utc':now(),'source':str(dest),'sha256':sha(raw),'source_modified':False,'W7_offsets_used':False,'functions':rows})
print(json.dumps({'matching_functions':[(r['name'],r['rva']) for r in rows],'binary_modified':False}))
