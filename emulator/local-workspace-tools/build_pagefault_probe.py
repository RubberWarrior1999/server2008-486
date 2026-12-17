"""Assemble the NASM-style probe with the existing local GNU binutils, no downloads."""
from pathlib import Path
import sys,re,argparse
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
from build_support import *
HERE=Path(__file__).resolve().parent/'atomic-regression/v2';HERE.mkdir(parents=True,exist_ok=True)
def main():
    global HERE
    parser=argparse.ArgumentParser();parser.add_argument('--address-bits',type=int,choices=[16,32],default=32);args=parser.parse_args()
    if args.address_bits==16:HERE=HERE/'a16';HERE.mkdir(exist_ok=True)
    lines=['.intel_syntax noprefix','.section .text','.global start']
    source=Path(__file__).resolve().parent/'cmpxchg8b-pagefault.asm'
    source_text=source.read_text()
    if args.address_bits==16:
        for a,b in [('0x20800','0x20010'),('0x20804','0x20014'),('0x200000','0x4000'),('0x201000','0x5000'),('[esi]','[si]')]:source_text=source_text.replace(a,b)
    for line in source_text.splitlines():
        code=line.split(';',1)[0].strip()
        if not code or code.startswith('org '):continue
        if code=='bits 16':code='.code16'
        elif code=='bits 32':code='.code32'
        elif code=='jmp 8:protected':code='.byte 0xea\n.word protected\n.word 8'
        elif code.startswith('times 510'):code='.org 510'
        elif code.startswith('align '):code='.balign 8,0'
        elif code.startswith('dq '):code='.quad '+code[3:]
        elif code.startswith('dd '):code='.long '+code[3:]
        elif code.startswith('dw '):code='.word '+code[3:]
        code=re.sub(r'\b(dword|word)\s+\[',lambda m:m[1]+' ptr [',code)
        code=code.replace('jmp short ','jmp ').replace('iretd','iret')
        code=re.sub(r', (cmp8b_fault|page_fault)$',r', OFFSET FLAT:\1',code)
        lines.append(code)
    gas=write_once(HERE/'cmpxchg8b-pagefault.s',('\n'.join(lines)+'\n').encode())
    kit=WORK/'86box-ezra-local/deps/ucrt64/bin';env=os.environ.copy();env['PATH']=str(kit)+os.pathsep+env['PATH']
    commands=[[kit/'as.exe','--32',gas,'-o',HERE/'probe.o'],
              [kit/'ld.exe','-mi386pe','--image-base=0','--section-alignment=1','--file-alignment=512','--disable-reloc-section','-Ttext=0x7c00','-e','start',HERE/'probe.o','-o',HERE/'probe.exe'],
              [kit/'objcopy.exe','-O','binary','--only-section=.text',HERE/'probe.exe',HERE/'probe.bin']]
    for i,command in enumerate(commands):
        result=subprocess.run(list(map(str,command)),capture_output=True,text=True,env=env)
        (HERE/f'assemble-{i}.log').write_text(result.stdout+result.stderr,encoding='utf-8')
        if result.returncode:raise RuntimeError(result.stderr)
    raw=(HERE/'probe.bin').read_bytes();assert len(raw)==512 and raw[-2:]==b'\x55\xaa',len(raw)
    image=write_once(HERE/'cmpxchg8b-pagefault.img',raw+bytes(1474560-len(raw)))
    result={'status':'built_not_runtime_validated','image':str(image),'sha256':digest(image),'source_sha256':digest(source),'address_bits':args.address_bits,'boot_sector_bytes':len(raw),'hard_disks_required':False,'record_physical':hex(0x500),'record_magic':'S08CX8PF'}
    (HERE/'probe-build.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8');print(json.dumps(result))
if __name__=='__main__':main()
