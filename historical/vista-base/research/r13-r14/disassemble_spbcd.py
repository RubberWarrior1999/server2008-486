"""Annotate the exact BIOS system-store selection path for the setup failure."""
from common import *
import pefile,capstone,bisect

meta=json.loads((REPORTS/'spbcd-module.json').read_text());raw=Path(meta['source']).read_bytes();assert sha(raw)==meta['sha256']
pe=pefile.PE(data=raw);base=pe.OPTIONAL_HEADER.ImageBase
syms=json.loads((REPORTS/'symbols-v13-Vista-spbcd.dll.json').read_text());assert syms['source_sha256']==sha(raw)
names={v['rva']:k for k,v in syms['symbols'].items()};ordered=sorted(names)
imports={i['iat_rva']:d+'!'+str(i['name']) for d,items in meta['imports'].items() for i in items}
decoder=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);decoder.detail=True
chosen=['Sysprep_Specialize_Bcd','SpecializeBcdStore','GetSystemPartitionName','BiOpenSystemStore','BiLoadSystemStore','BiGetSystemPartition','BiGetSystemStorePath','SiGetSystemPartition','SiCheckForAlternateSystemDisk','SiGetBiosSystemDisk','SiGetBiosSystemPartition','BiGetBiosSystemStorePath']
lines=[]
for name in chosen:
    start=syms['symbols'][name]['rva'];n=bisect.bisect_right(ordered,start);end=ordered[n] if n<len(ordered) else start+0x400
    end=min(end,start+0x1200);lines.append('\n'+name+' '+hex(start))
    for ins in decoder.disasm(pe.get_data(start,end-start),base+start):
        label=''
        if ins.mnemonic in ('call','jmp') and ins.operands:
            op=ins.operands[0]
            if op.type==capstone.x86.X86_OP_IMM:label=names.get(op.imm-base,'')
            elif op.type==capstone.x86.X86_OP_MEM:label=imports.get(op.mem.disp-base,'')
        lines.append(f'{ins.address-base:08x} {ins.bytes.hex():20} {ins.mnemonic:8} {ins.op_str} {label}')
(REPORTS/'spbcd-system-store-disassembly.txt').write_text('\n'.join(lines)+'\n',encoding='utf-8')
print('\n'.join(lines[:90]))
