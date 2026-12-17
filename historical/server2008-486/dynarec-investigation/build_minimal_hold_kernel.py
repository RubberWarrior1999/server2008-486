"""Diagnostic first-chance LSASS error hold without changing kernel image size."""
from pathlib import Path
import sys
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
from build_support import *
from common import Code
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE
from unicorn.x86_const import *
TERMINATION=os.environ.get('S08_MIN_TERMINATE')=='1'
RPC=os.environ.get('S08_MIN_RPC')=='1';assert not (TERMINATION and RPC)
HERE=Path(__file__).resolve().parent/('minimal-rpc' if RPC else 'minimal-terminate' if TERMINATION else 'minimal');HERE.mkdir(exist_ok=True)

def main():
    source=ROOT/'inputs/install-2/Windows/System32/ntoskrnl.exe';raw=source.read_bytes()
    assert digest(source)=='45c9cb0604b9da7ba15e8824ff4b446064ab40ffa8412679a49ec16eaf36f7fc'
    p=pefile.PE(data=raw);site=0x218f5f if TERMINATION else 0x31dcd;cave=0xe2d50;space=81
    before=bytes.fromhex('8bff558bec' if TERMINATION else '6894030000')
    assert p.get_data(site,5)==before
    assert p.get_data(cave,space)==b'\xcc'*space
    section=next(s for s in p.sections if s.VirtualAddress<=cave<s.VirtualAddress+s.Misc_VirtualSize)
    assert section.Name.rstrip(b'\0')==b'.text' and section.Characteristics&0x8000000
    spec=importlib.util.spec_from_file_location('minimal_overlay',VISTA/'pe_overlay.py')
    overlay=importlib.util.module_from_spec(spec);spec.loader.exec_module(overlay)
    analysis=overlay.Overlay(raw)
    assert cave in analysis.caves and not any(cave<=t<cave+space for t in analysis.targets)
    assert not any(cave<=r<cave+space for r in analysis.old_relocs)
    types=json.loads((VISTA/'vista-process-types.json').read_text())['types']
    wait=json.loads((VISTA/'vista-wait-types.json').read_text())['types']
    proc=0x48 if TERMINATION or RPC else wait['_KTHREAD']['members']['Process'];name=types['_EPROCESS']['members']['ImageFileName']
    c=Code(cave);c.emit('9c608d6c2424')
    if RPC:
        c.emit('8b7504813e050000c0');c.branch('0f85','done')
        c.emit('8b460c668138f3a6');c.branch('0f85','done')
    else:
        c.emit('807d0bc0' if TERMINATION else '8b7504807e03c0');c.branch('0f82','done')
    if not TERMINATION and not RPC:c.emit('807d1001');c.branch('0f85','done')
    c.emit('64a1240100008b90'+struct.pack('<I',proc).hex())
    if not TERMINATION and not RPC:c.emit('81ba'+struct.pack('<I',name).hex()+b'lsas'.hex());c.branch('0f85','done')
    c.emit('fa');c.label('hold');c.emit('ebfe')
    c.label('done');c.emit('619d'+before.hex());c.branch('e9',site+5)
    code=c.finish();assert len(code)<=space
    candidate=bytearray(raw)
    for rva,data in [(site,b'\xe9'+struct.pack('<i',cave-site-5)),(cave,code)]:
        at=p.get_offset_from_rva(rva);candidate[at:at+len(data)]=data
    check=p.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum');struct.pack_into('<I',candidate,check,0)
    struct.pack_into('<I',candidate,check,pefile.PE(data=bytes(candidate)).generate_checksum())
    output=write_once(HERE/'ntoskrnl-lsass-trace.exe',bytes(candidate))
    cases=[]
    for base in (0x82000000,0x89000000):
        for status,mode,owner in [(0xc0000005,1,b'lsass.exe'),(0xc0000374,1,b'lsass.exe'),(0xc000001d,1,b'lsass.exe'),(0x80000003,1,b'lsass.exe'),(0xc0000005,0,b'lsass.exe'),(0xc0000005,1,b'smss.exe')]:
            q=pefile.PE(str(output));q.relocate_image(base);mapped=q.get_memory_mapped_image()
            u=Uc(UC_ARCH_X86,UC_MODE_32);u.ctl_set_cpu_model(UC_CPU_X86_PENTIUM)
            u.mem_map(base,(len(mapped)+4095)&~4095);u.mem_write(base,mapped)
            for page in (0,0x90000000,0x91000000,0x92000000):u.mem_map(page,4096)
            stack=0x90000800;thread=0x91000000;process=0x92000000;record=0x90000100
            u.mem_write(0x124,struct.pack('<I',thread));u.mem_write(thread+proc,struct.pack('<I',process))
            u.mem_write(process+name,owner);u.mem_write(record,struct.pack('<4I',status,0,0,0x90000200))
            u.mem_write(0x90000200,b'\xf3\xa6')
            u.mem_write(stack,struct.pack('<6I',0x12345678,0xffffffff if TERMINATION else record,status if TERMINATION else 0,0,mode,1))
            regs=[UC_X86_REG_EAX,UC_X86_REG_ECX,UC_X86_REG_EDX,UC_X86_REG_EBX,UC_X86_REG_EBP,UC_X86_REG_ESI,UC_X86_REG_EDI]
            saved={reg:0x11223300+i for i,reg in enumerate(regs)}
            for reg,value in saved.items():u.reg_write(reg,value)
            u.reg_write(UC_X86_REG_ESP,stack);u.reg_write(UC_X86_REG_EFLAGS,0x646)
            holds=[]
            def trace(machine,address,size,_):
                if address==base+c.labels['hold']:
                    holds.append(address);assert not machine.reg_read(UC_X86_REG_EFLAGS)&0x200
                    assert machine.reg_read(UC_X86_REG_EBP)==stack
                    machine.reg_write(UC_X86_REG_EIP,base+c.labels['done'])
            u.hook_add(UC_HOOK_CODE,trace)
            u.emu_start(base+site,base+site+5,count=300)
            expected=(status==0xc0000005) if RPC else status>=0xc0000000 and (TERMINATION or (mode==1 and owner==b'lsass.exe'))
            assert bool(holds)==expected and u.reg_read(UC_X86_REG_EFLAGS)==0x646
            assert u.reg_read(UC_X86_REG_ESP)==stack-4
            assert all(u.reg_read(reg)==(stack-4 if TERMINATION and reg==UC_X86_REG_EBP else value) for reg,value in saved.items())
            cases.append({'load_base':hex(base),'status':hex(status),'mode':mode,'owner':owner.decode(),'held':expected})
    meta={'status':'built','path':str(output),'sha256':digest(output),'source_sha256':digest(source),
          'hooks':[{'name':'NtTerminateProcess' if TERMINATION else 'KiDispatchException','event':2 if TERMINATION else 1,'rva':site,'trampoline':cave,'length':5}],
          'hold_rva':c.labels['hold'],'labels':c.labels,'cave_rva':cave,'cave_bytes':len(code),
          'original_file_size':len(raw),'image_size':p.OPTIONAL_HEADER.SizeOfImage,'image_size_unchanged':True,
          'diagnostic_only':True,'section_layout_unchanged':True,'cave_admission':'Nonpageable .text INT3 padding after transfer; no known direct/export/entry target or relocation; indirect reachability not proved'}
    if RPC:meta['rpc_instruction_filter']='Access violation at REPE CMPSB, any process or previous mode'
    (HERE/'trace-kernel.json').write_text(json.dumps(meta,indent=2)+'\n',encoding='utf-8')
    (HERE/'trace-kernel-tests.json').write_text(json.dumps({'status':'pass','candidate_sha256':digest(output),'cases':len(cases),'results':cases},indent=2)+'\n',encoding='utf-8')
    print(json.dumps(meta,indent=2))
if __name__=='__main__':main()
