"""Admit the observed dword-aligned, same-page kernel SList CX8 operand."""
from pathlib import Path
import itertools
import json
import struct
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from common import PLAN, REPORTS, sha256, utc_now
from build_stage5 import ensure_header_slots
from pe_stage4 import Overlay
from vista_cx8_bridge import Code
from normalize_pe import native_file_checksum
import pefile
from unicorn import UC_HOOK_CODE
from unicorn.x86_const import *

RUN=PLAN/'ejecuciones/20261128-I486-advanced-first'


def rejected(test,base,pointer):
    u=test.machine(base)
    u.mem_map(pointer&~4095,8192)
    u.mem_map(0xc0000000,0x400000)
    for p in [pointer,pointer+7]:
        u.mem_write(0xc0300000+((p>>20)&0xffc),struct.pack('<I',3))
        u.mem_write(0xc0000000+((p>>10)&0x3ffffc),struct.pack('<I',3))
    frame=bytearray(0x8c)
    fields={'SegCs':8,'EFlags':0x202,'Eip':base+0x5b579,'Eax':0x33334444,'Edx':0x11112222,
            'Ecx':0xaaaabbbb,'Ebx':0xccccdddd,'Esi':pointer,'Edi':pointer,'Ebp':pointer,'SegDs':0x23}
    for n,v in fields.items():struct.pack_into('<I',frame,test.RECORD['trap_offsets'][n],v)
    u.mem_write(test.t.FRAME,bytes(frame))
    u.mem_write(test.t.STACK+0xe000,struct.pack('<II',test.t.STOP,test.t.FRAME))
    u.reg_write(UC_X86_REG_ESP,test.t.STACK+0xe000)
    u.reg_write(UC_X86_REG_EFLAGS,2)
    model=test.Model(u,base,pointer=pointer)
    u.hook_add(UC_HOOK_CODE,model.trace)
    u.emu_start(base+test.RECORD['labels']['worker'],test.t.STOP,count=20000)
    assert u.reg_read(UC_X86_REG_EAX)==0
    assert bytes(u.mem_read(test.t.FRAME,len(frame)))==bytes(frame)
    assert not model.calls and not any(model.resources.values())
    return {'base':hex(base),'pointer':hex(pointer),'rejected_without_mdl':True}


def main():
    source=RUN/'nt486krn.interrupt-template-r4.exe'
    raw=source.read_bytes()
    assert sha256(raw)=='4c46b861a4943b5481de4c0e93b3190fade33347064564be6278ce4beff93085'
    bridge=json.loads((REPORTS/'etapa7-puente-ud.json').read_text())
    site=bridge['labels']['kernel_pointer']
    cleanup=bridge['labels']['cleanup']
    pe=pefile.PE(data=raw)
    before=pe.get_data(site,12)
    assert before[:8]==bytes.fromhex('f7c7070000000f85')
    assert site+12+struct.unpack('<i',before[8:])[0]==cleanup
    overlay=Overlay(ensure_header_slots(raw,1))
    code=Code(overlay.rva)
    code.emit('f7c703000000');code.branch('0f85',cleanup)
    code.emit('89f8 25ff0f0000 3df80f0000');code.branch('0f87',cleanup)
    code.branch('e9',site+12)
    payload=code.finish()
    overlay.edit(site,before,b'\xe9'+struct.pack('<i',overlay.rva-site-5)+b'\x90'*7,'kernel_dword_same_page_cx8')
    fixed=overlay.finish(payload,name=b'.v486u4',writable=False)
    assert native_file_checksum(fixed)[0]==native_file_checksum(fixed)[1]
    destination=RUN/'nt486krn.kernel-alignment-r5.exe'
    destination.write_bytes(fixed)

    import test_ud7 as test
    test.t.SOURCE=fixed
    test.t.kernel_image.cache_clear()
    code_bytes=json.loads((REPORTS/'etapa7-puente-ud.json').read_text())['code_bytes']
    test.CODE=pefile.PE(data=fixed).get_data(test.RECORD['code_rva'],code_bytes)
    test.t.CODE=test.CODE
    # Native 486 #UD -> original KiTrap06 -> patched bridge -> IRETD, not
    # just a leaf test. MM/PTE state and hardware fault transition are modeled.
    original_pointer=test.k.KDATA
    baseline=[]
    for base,site_rva,match in itertools.product([0x400000,0x8a00a000],
            [int(s,16) for s in test.RECORD['kernel_sites']],[False,True]):
        baseline.append(test.k.native(base,site_rva,match))
    results=[]
    selected=[0x5b579]
    for operand in ['esi','edi']:
        selected.append(next(int(s,16) for s,row in test.RECORD['kernel_sites'].items() if row['operand']==operand))
    for pointer in [0x9000012c,0x81299194,0x90000ff4,0x90000ff8]:
        test.k.KDATA=pointer
        for base,site_rva,match,irql,flags in itertools.product([0x400000,0x8a00a000],selected,[False,True],[0,31],[2,0x246]):
            row=test.k.native(base,site_rva,match,irql=irql,flags=flags)
            row['pointer']=hex(pointer);results.append(row)
    test.k.KDATA=original_pointer
    negative=[rejected(test,base,pointer) for base,pointer in itertools.product([0x400000,0x8a00a000],
              [0x90000129,0x9000012a,0x9000012b,0x90000ffc])]
    preserved=[test.k.rejected(base,scenario) for base,scenario in itertools.product([0x400000,0x8a00a000],
        ['unknown_site','large_page','uncached','high_irql_pageable','if_clear_pageable'])]
    report={'generated_utc':utc_now(),'status':'isolated_tests_pass','source':str(source),
        'source_sha256':sha256(raw),'destination':str(destination),'sha256':sha256(fixed),'bytes':len(fixed),
        'observed_operand':'0x81299194','observed_instruction_rva':'0x5b579','observed_alignment':4,
        'hook_rva':hex(site),'gate_rva':hex(overlay.rva),'gate_bytes':payload.hex(),
        'contract':'CPL0 UP non-PAE; 4-byte aligned 8-byte operand wholly inside one ordinary RAM page; existing PTE/IRQL/MDL checks retained',
        'user_alignment_policy_unchanged':True,'baseline_native_cases':len(baseline),
        'new_native_cases':results,'alignment_page_boundary_rejections':negative,'preserved_rejections':preserved,
        'physical_paging_nmi_dma_and_native_mm_unvalidated':True,'runtime_boot_validated':False}
    (RUN/'kernel-alignment-r5.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    print(json.dumps({k:report[k] for k in ['status','destination','sha256','baseline_native_cases']}))
    print('New native cases:',len(results),'negative:',len(negative)+len(preserved))


if __name__=='__main__':main()
