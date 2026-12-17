"""Execute the compiled BF reset with device helpers stubbed; verify PCI indexes."""
from pathlib import Path
import sys,re,argparse
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
from build_support import *
import capstone
from unicorn import Uc,UC_ARCH_X86,UC_MODE_64
from unicorn.x86_const import *
HERE=Path(__file__).resolve().parent/'engine-comparison'

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--engine',choices=['legacy','new-umc'],default='legacy');args=parser.parse_args()
    meta=json.loads((HERE/('engine-build-new-umc-fixed.json' if args.engine=='new-umc' else 'engine-build-legacy-fixed.json')).read_text())
    exe=pinned_file(meta['executable'],meta['sha256']);pe=pefile.PE(str(exe),fast_load=True);base=pe.OPTIONAL_HEADER.ImageBase
    nm=WORK/'86box-ezra-local/deps/ucrt64/bin/nm.exe'
    output=subprocess.run([str(nm),'--defined-only',str(exe)],capture_output=True,text=True,check=True).stdout
    symbols={m[2]:int(m[1],16) for line in output.splitlines() if (m:=re.fullmatch(r'([0-9a-fA-F]+)\s+[A-Za-z]\s+(.+)',line))}
    entry=symbols['umc_8886_reset'];end=min(v for v in symbols.values() if v>entry)
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
    code=pe.get_data(entry-base,end-entry);helpers=set()
    for instruction in md.disasm(code,entry):
        if instruction.mnemonic in ('call','jmp') and instruction.operands[0].type==capstone.x86.X86_OP_IMM:
            target=instruction.operands[0].imm
            if not entry<=target<end:helpers.add(target)
    assert helpers
    rows=[]
    for name,sb,ide,has in [('BF',0x888a,0x673a,1),('AF',0x886a,0x1001,1),('F',0x8886,0,0)]:
        u=Uc(UC_ARCH_X86,UC_MODE_64);pages=set()
        for address in [entry,*helpers]:
            page=address&~4095
            if page not in pages:u.mem_map(page,4096);pages.add(page)
        for page in range(entry&~4095,(end+4095)&~4095,4096):
            if page not in pages:u.mem_map(page,4096);pages.add(page)
        u.mem_write(entry,code)
        for helper in helpers:u.mem_write(helper,b'\xc3')
        device,stack,stop=0x180000000,0x180010000,0x180020000
        for page in (device,stack,stop):u.mem_map(page,4096)
        data=bytearray(b'\xa5'*0x20c);data[0]=int(name=='BF');struct.pack_into('<HHI',data,0x204,sb,ide,has)
        u.mem_write(device,bytes(data));rsp=stack+0x808;u.mem_write(rsp,struct.pack('<Q',stop))
        u.reg_write(UC_X86_REG_RSP,rsp);u.reg_write(UC_X86_REG_RCX,device)
        u.reg_write(UC_X86_REG_RBX,0x1122334455667788);u.reg_write(UC_X86_REG_RSI,0x9988776655443322)
        u.emu_start(entry,stop,count=10000)
        assert u.reg_read(UC_X86_REG_RSP)==rsp+8
        assert u.reg_read(UC_X86_REG_RBX)==0x1122334455667788 and u.reg_read(UC_X86_REG_RSI)==0x9988776655443322
        after=bytes(u.mem_read(device,0x20c));header=after[4+0x0e];prog=after[4+256+0x09]
        assert header==(0x80 if name=='BF' else 0)
        assert prog==(0 if name in ('BF','F') else 0x8f)
        rows.append({'chipset':name,'PCI_HeaderType':hex(header),'PCI_IDE_ProgIF':hex(prog),'stack_and_nonvolatile_registers_preserved':True})
    result={'status':'pass','executable':str(exe),'sha256':meta['sha256'],'reset_rva':hex(entry-base),'stubbed_helper_rvas':[hex(x-base) for x in sorted(helpers)],'scope':'Actual compiled reset register initialization; helper device side effects are stubbed','rows':rows}
    (HERE/('compiled-UMC-test-new-umc.json' if args.engine=='new-umc' else 'compiled-UMC-test.json')).write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result,indent=2))
if __name__=='__main__':main()
