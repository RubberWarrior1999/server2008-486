"""Inventory exact Vista native components and candidate platform-only call sites."""
from stage2lib import *
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
import bisect

profile=json.loads((PLAN/'implementacion/informes/etapa8-perfil-servicing.json').read_text(encoding='utf-8-sig'))
sources={}
for row in profile['operations']:
    if row.get('source_path'):
        path=Path(row['source_path'])
        raw=path.read_bytes();assert sha(raw)==row['source_sha256']
        sources[row['component']]={'path':str(path),'sha256':sha(raw),'bytes':len(raw)}
decoder=Cs(CS_ARCH_X86,CS_MODE_32)
decoder.skipdata=True
hal=Path(sources['hal']['path']).read_bytes();pe=pefile.PE(data=hal)
port=next(s.address for s in pe.DIRECTORY_ENTRY_EXPORT.symbols if s.name==b'READ_PORT_ULONG')
symbols=json.loads((PLAN/'implementacion/informes/etapa3-simbolos-hal.json').read_text())
assert symbols['kernel_sha256']==sha(hal)
ordered=sorted((r['rva'],n) for n,r in symbols['all_symbols'].items())
calls=[]
for sec in pe.sections:
    if not sec.Characteristics&0x20000000:continue
    for i in decoder.disasm(sec.get_data(),sec.VirtualAddress):
        if i.bytes[:1]==b'\xe8' and i.address+5+struct.unpack('<i',i.bytes[1:])[0]==port:
            at=bisect.bisect_right(ordered,(i.address,chr(0x10ffff)))-1
            start,name=ordered[at]
            calls.append({'rva':hex(i.address),'function':name,'function_offset':hex(i.address-start),
                          'bytes':i.bytes.hex(),'before':pe.get_data(max(0,i.address-20),40).hex()})
app=PLAN/'fuentes-etapa5/bootmgr-embedded.retained.exe'
assert sha(app.read_bytes())=='b9bc1cf550aaa2b120be678837e47f06876bb3e922c894ca56d293d9e2cfe347'
filters={}
for name,path in [('bootmgr-app',app),('winload',Path(sources['winload']['path']))]:
    raw=path.read_bytes();p=pefile.PE(data=raw);rows=[]
    for section in p.sections:
        if not section.Characteristics&0x20000000:continue
        data=section.get_data();pos=-1
        while (pos:=data.find(bytes.fromhex('f6450c20'),pos+1))!=-1:
            rva=section.VirtualAddress+pos
            rows.append({'rva':hex(rva),'instructions':[f'{i.address:x}: {i.mnemonic} {i.op_str}' for i in decoder.disasm(p.get_data(rva,64),rva)]})
    filters[name]={'path':str(path),'sha256':sha(raw),'candidates':rows}
result={'utc':now(),'native_sources':sources,'HAL_READ_PORT_ULONG':hex(port),'HAL_call_sites':calls,'loader_filters':filters}
result['HAL_timer_functions']={name:{'rva':hex(row['rva']),'instructions':[f'{i.address:x}: {i.mnemonic} {i.op_str}' for i in decoder.disasm(pe.get_data(row['rva'],180),row['rva'])]} for name,row in symbols['all_symbols'].items() if name in ['HalpReadPmTimer','HalpQueryPmCounter','HalpGetPmTimerPerfCounterValue','HalpPmTimerQueryPerformanceCounter','HalpPmTimerTickCountStall','READ_PORT_ULONG','HalpGenerateConsistentPmTimerRead']}
report('native-profile-audit.json',result)
print(json.dumps({'sources':list(sources),'HAL_calls':calls,'filters':filters}))
