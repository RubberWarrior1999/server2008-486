"""Reproducible static instruction candidates; not runtime reachability."""
from common import *
import vista_symbols as vs
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32


def main():
    raw=vs.KERNEL.read_bytes()
    if sha256(raw)!=vs.KERNEL_SHA:raise ValueError('Kernel identity mismatch')
    pe=pefile.PE(data=raw);decoder=Cs(CS_ARCH_X86,CS_MODE_32);decoder.skipdata=True
    counts={name:0 for name in ['cmpxchg8b','cpuid','cr4','rdtsc']};sites=[]
    for section in pe.sections:
        if not section.Characteristics&0x20000000:continue
        for ins in decoder.disasm(section.get_data()[:section.Misc_VirtualSize],section.VirtualAddress):
            name=ins.mnemonic.removeprefix('lock ')
            category=name if name in ['cmpxchg8b','cpuid','rdtsc'] else 'cr4' if 'cr4' in ins.op_str else None
            if category:
                counts[category]+=1
                sites.append({'rva':hex(ins.address),'category':category,'bytes':ins.bytes.hex(),
                    'asm':ins.mnemonic+' '+ins.op_str})
    assert counts=={'cmpxchg8b':55,'cpuid':5,'cr4':30,'rdtsc':89},counts
    write_json('etapa3-auditoria-kernel.json',{'generated_utc':utc_now(),'kernel_sha256':vs.KERNEL_SHA,
        'kind':'static_candidates_not_runtime','counts':counts,'sites':sites})
    print(json.dumps(counts))


if __name__=='__main__':main()
