from common import *
import pefile,capstone,bisect

raw=(SOURCES/'Vista-CI.r13.dll').read_bytes();pe=pefile.PE(data=raw);base=pe.OPTIONAL_HEADER.ImageBase
meta=json.loads((REPORTS/'symbols-v13-Vista-CI.dll.json').read_text());assert sha(raw)==meta['source_sha256']
names={v['rva']:k for k,v in meta['symbols'].items()};ordered=sorted(names)
imports={i.address-base:d.dll.decode()+'!'+(i.name.decode() if i.name else str(i.ordinal)) for d in pe.DIRECTORY_ENTRY_IMPORT for i in d.imports}
decoder=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);decoder.detail=True;lines=[]
for name in ['CiInitialize','CipInitialize','CiInitializePhase2','MinCrypK_Initialize','I_LoadCatalogCache','PEWorkerThread','I_PEVerifyBootDrivers','PESetPhase1Initialization','PESetInitialState','CiQueryInformation']:
    start=meta['symbols'][name]['rva'];n=bisect.bisect_right(ordered,start);end=ordered[n] if n<len(ordered) else start+0x400
    lines.append('\n'+name+' '+hex(start))
    for ins in decoder.disasm(pe.get_data(start,min(end-start,0x3000)),base+start):
        labels=[]
        for op in ins.operands:
            if op.type==capstone.x86.X86_OP_IMM:
                label=names.get(op.imm-base)
                if label:labels.append(label)
            elif op.type==capstone.x86.X86_OP_MEM and not op.mem.base:
                label=names.get(op.mem.disp-base) or imports.get(op.mem.disp-base)
                if label:labels.append(label)
        lines.append(f'{ins.address-base:08x} {ins.bytes.hex():20} {ins.mnemonic:8} {ins.op_str} {";".join(labels)}')
(REPORTS/'ci-initialization-disassembly.txt').write_text('\n'.join(lines)+'\n',encoding='utf-8');print('\n'.join(lines[:130]))
