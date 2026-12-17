"""Read-only analysis of the driver used by SLsvc around the APC mismatch."""
from prepare_media import *
import symbols as sy
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
import pefile,bisect,urllib.error

raw=None
with Wim(ROOT/'media/rc4/install.wim') as w:raw=w.read(w.image(1),'Windows/System32/drivers/spsys.sys')
assert sha(raw)=='52f742ba0df75cbd3625808fc38119c3f417a074ab65c6cc2b07610168d89cb7'
dest=SOURCES/'Vista-spsys.sys'
if dest.exists():assert dest.read_bytes()==raw
else:dest.write_bytes(raw)
name='v13-Vista-spsys.sys';symbolfile=REPORTS/('symbols-'+name+'.json')
if not symbolfile.exists():
    try:sy.collect(name,dest)
    except urllib.error.HTTPError as error:
        if error.code!=404:raise
meta=json.loads(symbolfile.read_text()) if symbolfile.exists() else {'source_sha256':sha(raw),'symbols':{}}
assert meta['source_sha256']==sha(raw)
p=pefile.PE(data=raw);base=p.OPTIONAL_HEADER.ImageBase;decoder=Cs(CS_ARCH_X86,CS_MODE_32)
syms=sorted((v['rva'],k) for k,v in meta['symbols'].items())
def symbolic(rva):
    at=bisect.bisect_right(syms,(rva,chr(0x10ffff)))-1
    return syms[at][1]+'+'+hex(rva-syms[at][0]) if at>=0 else hex(rva)
imports=[{'name':i.name.decode() if i.name else i.ordinal,'iat_rva':i.address-base} for d in p.DIRECTORY_ENTRY_IMPORT for i in d.imports]
rows=[]
for sec in p.sections:
    if not sec.Characteristics&0x20000000:continue
    previous=[]
    for i in decoder.disasm(sec.get_data(),sec.VirtualAddress):
        if i.mnemonic in ['inc','dec','add','sub'] and ('0x80]' in i.op_str or '0x82]' in i.op_str):
            rows.append({'rva':hex(i.address),'symbol':symbolic(i.address),'instruction':i.mnemonic+' '+i.op_str,'bytes':i.bytes.hex(),'preceding':previous[-8:]})
        previous.append({'rva':hex(i.address),'asm':i.mnemonic+' '+i.op_str})
        previous=previous[-8:]
calls=[];dump=[]
for imp in imports:
    if imp['name'] not in ['KeEnterCriticalRegion','KeLeaveCriticalRegion']:continue
    pattern=b'\xff\x15'+struct.pack('<I',base+imp['iat_rva'])
    start=0
    while (at:=raw.find(pattern,start))>=0:
        rva=p.get_rva_from_offset(at);calls.append({'import':imp['name'],'rva':hex(rva)})
        dump.append(imp['name']+' at '+hex(rva))
        dump.extend(hex(i.address)+' '+i.bytes.hex()+' '+i.mnemonic+' '+i.op_str for i in decoder.disasm(p.get_data(max(0,rva-48),112),max(0,rva-48)))
        start=at+1
(REPORTS/'spsys-critical-region-call-sites.txt').write_text('\n'.join(dump),encoding='utf-8')
near=[]
for rva in [0x33518,0x56f42,0x5fc45,0x604dc,0x817b9]:
    near.append({'rva':hex(rva),'symbol':symbolic(rva),'instructions':[{'rva':hex(i.address),'bytes':i.bytes.hex(),'asm':i.mnemonic+' '+i.op_str} for i in decoder.disasm(p.get_data(rva-32,96),rva-32)]})
report('spsys-apc-audit.json',{'utc':now(),'sha256':sha(raw),'source_modified':False,'imports':imports,'critical_region_call_sites':calls,'possible_APC_field_operations':rows,'stack_nearby_symbols':near})
print(json.dumps({'symbols':len(syms),'imports':[i for i in imports if any(t.lower() in str(i['name']).lower() for t in ['critical','guarded','mutex','resource','processor'])],'possible_APC_field_operations':rows,'stack_symbols':[(r['rva'],r['symbol']) for r in near]},indent=2))
