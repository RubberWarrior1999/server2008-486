from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from common import *
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32

def main():
    meta=json.loads((REPORTS/'etapa7-candidatos.json').read_text())['components']['winload']
    p=pefile.PE(meta['path']);symbols=json.loads((PLAN/'evidencias/etapa5-simbolos.json').read_text())['components']['winload']['symbols']
    sym=symbols['OslpDetermineKernelHal'];rva=sym['rva'];print(json.dumps(sym))
    limit=min(0x700,sym.get('length',0x700));lines=[]
    for ins in Cs(CS_ARCH_X86,CS_MODE_32).disasm(p.get_data(rva,limit),rva):
        lines.append(f'{ins.address:08x} {ins.bytes.hex():22} {ins.mnemonic} {ins.op_str}')
    (PLAN/'evidencias/etapa8-selector-kernel-hal.txt').write_text('\n'.join(lines)+'\n')
    print('\n'.join(lines[:210]))
    print('STRING COPY HELPER')
    for ins in Cs(CS_ARCH_X86,CS_MODE_32).disasm(p.get_data(0x20821,0x94),0x20821):
        print(f'{ins.address:08x} {ins.mnemonic} {ins.op_str}')

if __name__=='__main__':main()
