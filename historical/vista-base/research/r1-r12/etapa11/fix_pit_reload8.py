"""Patch and execute the actual HAL/Winload/BOOTMGR paired-PIT consumers."""
from pathlib import Path
import json
import struct
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from common import PLAN,REPORTS,sha256,utc_now
from pe_stage4 import Overlay
from build_stage5 import ensure_header_slots
from vista_cx8_bridge import Code
from build_bootmgr5 import unpack,repack
from normalize_pe import native_file_checksum,bootmgr_checksum
import pefile
import pit_reload8 as candidate
from test_pit_reload8 import PhasePit,REGS
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_INSN
from unicorn.x86_const import *

RUN=PLAN/'ejecuciones/20261128-I486-advanced-first'


def actual_pe_tests(raw,meta):
    results=[]
    for base in [0x400000,0x88000000]:
        pe=pefile.PE(data=raw)
        image=pe.get_memory_mapped_image(ImageBase=base)
        size=(pe.OPTIONAL_HEADER.SizeOfImage+4095)&~4095
        state=base+int(meta['state_rva'],16)
        entry=base+int(meta['dual_labels']['clock_update'],16)
        for owned,mode,pattern in [(False,3,(1,0,-1,0)),(False,2,(-1,1)),(True,2,(0,1))]:
            u=Uc(UC_ARCH_X86,UC_MODE_32);u.ctl_set_cpu_model(UC_CPU_X86_486)
            u.mem_map(base,size);u.mem_write(base,image)
            u.mem_write(state,bytes(64))
            if owned:u.mem_write(state+56,struct.pack('<I',1))
            stack,stop=0x2000000,0x2010000
            u.mem_map(stack,4096);u.mem_map(stop,4096)
            p=PhasePit(owned,mode,pattern=pattern);p.step=731
            u.hook_add(UC_HOOK_INSN,p.input,None,1,0,UC_X86_INS_IN)
            u.hook_add(UC_HOOK_INSN,p.output,None,1,0,UC_X86_INS_OUT)
            for reg in REGS:u.reg_write(reg,0x12340000+reg)
            before={reg:u.reg_read(reg) for reg in REGS}
            epoch=None
            for gap in [731,17,65521,1193182,20*1193182+23]:
                p.step=gap
                u.mem_write(stack+0x800,struct.pack('<I',stop))
                u.reg_write(UC_X86_REG_ESP,stack+0x800);u.reg_write(UC_X86_REG_EFLAGS,0x646)
                u.emu_start(entry,stop,count=10000000)
                assert u.reg_read(UC_X86_REG_EIP)==stop
                assert u.reg_read(UC_X86_REG_ESP)==stack+0x804
                assert u.reg_read(UC_X86_REG_EFLAGS)==0x646
                assert all(u.reg_read(reg)==value for reg,value in before.items())
                value=u.reg_read(UC_X86_REG_EAX)|(u.reg_read(UC_X86_REG_EDX)<<32)
                if epoch is None:epoch=p.ticks
                assert value==p.ticks-epoch,(hex(base),owned,mode,gap,value,p.ticks-epoch)
            results.append({'base':hex(base),'owned':owned,'mode':mode,'pattern':pattern,
                            'calls':5,'actual_pe_clock_entry':hex(entry),'abi_flags_counter':'pass'})
    return results


def patch(raw,meta,name):
    labels={k:int(v,16) for k,v in meta['dual_labels'].items()}
    o=Overlay(ensure_header_slots(raw,1));c=Code(o.rva)
    candidate.verifier(c,labels['read_pair'],labels['clock_invalid'])
    candidate.phase_decoder(c)
    for site,target,length in [(labels['verify_reload'],c.labels['period_verify'],6),
                               (labels['crt'],c.labels['phase_tolerant_crt'],5)]:
        old=o.pe.get_data(site,length)
        if length==6:assert old==bytes.fromhex('83ec14891c24')
        elif name=='hal':assert old==b'\xe9'+struct.pack('<i',0x3f000-site-5)
        else:assert old==bytes.fromhex('9c53565755')
        o.edit(site,old,b'\xe9'+struct.pack('<i',target-site-5)+b'\x90'*(length-5),'paired_pit_multiedge_r8')
    result=o.finish(c.finish(),name=b'.pit8',writable=False)
    pe=pefile.PE(data=result)
    assert native_file_checksum(result)[0]==native_file_checksum(result)[1]==pe.generate_checksum()
    assert bootmgr_checksum(result)==pe.OPTIONAL_HEADER.CheckSum
    assert pe.OPTIONAL_HEADER.DATA_DIRECTORY[4].Size==0
    sections=sorted((s for s in pe.sections if s.SizeOfRawData),key=lambda s:s.PointerToRawData)
    assert sections[0].PointerToRawData==pe.OPTIONAL_HEADER.SizeOfHeaders
    assert all(a.PointerToRawData+a.SizeOfRawData==b.PointerToRawData for a,b in zip(sections,sections[1:]))
    assert sections[-1].PointerToRawData+sections[-1].SizeOfRawData==len(result)
    tests=actual_pe_tests(result,meta)
    return result,{'component':name,'embedded_source_sha256':sha256(raw),
        'embedded_sha256':sha256(result),'new_labels':{k:hex(v) for k,v in c.labels.items()},
        'hook_rvas':[hex(labels['verify_reload']),hex(labels['crt'])],
        'checksums':'ImageHlp, pefile and real BOOTMGR BlUtlCheckSum agree',
        'actual_pe_tests':tests,'hal_watchdog_bypass':False}


def main():
    tests=json.loads((RUN/'pit-reload-r8-tests.json').read_text())
    assert tests['status']=='isolated_period_and_phase_pass'
    parent=json.loads((RUN/'media-r7-integration.json').read_text())
    meta=json.loads((REPORTS/'etapa7-candidatos.json').read_text())['components']
    sources={'hal':RUN/'hal486.phase-tolerant-r3.dll',
             'winload':RUN/'pe-normalized/winload.paired-pit-stage7.experimental.exe',
             'bootmgr':RUN/'media-r2/BOOTMGR.normalized'}
    targets={'hal':RUN/'hal486.pit-r8.dll','winload':RUN/'winload.pit-r8.exe',
             'bootmgr':RUN/'BOOTMGR.pit-r8'}
    rows=[]
    for name,path in sources.items():
        raw=path.read_bytes();digest=sha256(raw)
        assert any(r['sha256']==digest for r in parent['replacements'])
        app,_=unpack(raw) if name=='bootmgr' else (raw,None)
        fixed,row=patch(app,meta[name],name)
        if name=='bootmgr':
            (RUN/'bootmgr-app.pit-r8.exe').write_bytes(fixed)
            fixed,compression=repack(raw,fixed)
            assert unpack(fixed)[0]==(RUN/'bootmgr-app.pit-r8.exe').read_bytes()
            row['compression_roundtrip']='pass';row['compression']=compression
        targets[name].write_bytes(fixed)
        row.update({'source':str(path),'source_sha256':digest,'destination':str(targets[name]),
                    'sha256':sha256(fixed),'bytes':len(fixed)})
        rows.append(row);print(json.dumps({'component':name,'sha256':row['sha256'],'actual_pe_tests':len(row['actual_pe_tests'])}),flush=True)
    report={'generated_utc':utc_now(),'status':'pit_r8_components_tested',
        'replacements':rows,'isolated_tests':'pit-reload-r8-tests.json',
        'actual_pe_calls':sum(sum(t['calls'] for t in r['actual_pe_tests']) for r in rows),
        'kernel_and_ntdll_unchanged':True,'runtime_boot_validated':False}
    (RUN/'pit-r8-components.json').write_text(json.dumps(report,indent=2),encoding='utf-8')


if __name__=='__main__':main()
