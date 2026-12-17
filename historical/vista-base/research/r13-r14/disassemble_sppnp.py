from common import *
import pefile,capstone,bisect

source=SOURCES/'Vista-sppnp.dll';raw=source.read_bytes();pe=pefile.PE(data=raw);base=pe.OPTIONAL_HEADER.ImageBase
meta=json.loads((REPORTS/'symbols-v13-Vista-sppnp.dll.json').read_text());assert sha(raw)==meta['source_sha256']
names={v['rva']:k for k,v in meta['symbols'].items()};ordered=sorted(names)
imports={i.address-base:d.dll.decode()+'!'+(i.name.decode() if i.name else str(i.ordinal)) for d in pe.DIRECTORY_ENTRY_IMPORT for i in d.imports}
decoder=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);decoder.detail=True;lines=[]
for name in ['Sysprep_Specialize_Pnp','EnsureSystemServicesAreStarted','OrchestrateStartSystemServices','OrchestrateSystemServicesStarted','WaitForOpenEvent']:
    start=meta['symbols'][name]['rva'];n=bisect.bisect_right(ordered,start);end=ordered[n] if n<len(ordered) else start+0x400
    lines.append('\n'+name+' '+hex(start))
    for ins in decoder.disasm(pe.get_data(start,min(end-start,0x1200)),base+start):
        label=''
        if ins.mnemonic in ('call','jmp') and ins.operands:
            op=ins.operands[0]
            if op.type==capstone.x86.X86_OP_IMM:label=names.get(op.imm-base,'')
            elif op.type==capstone.x86.X86_OP_MEM:label=imports.get(op.mem.disp-base,'')
        lines.append(f'{ins.address-base:08x} {ins.bytes.hex():20} {ins.mnemonic:8} {ins.op_str} {label}')
(REPORTS/'sppnp-services-disassembly.txt').write_text('\n'.join(lines)+'\n',encoding='utf-8');print('\n'.join(lines))
