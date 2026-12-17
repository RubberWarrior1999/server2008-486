"""Read-only contexts and direct incoming edges for ISA-replacement planning."""
from common import *
import vista_symbols as vs
import hal_486_tlb_candidate as hal
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32


def inventory(raw):
    pe=pefile.PE(data=raw);decoder=Cs(CS_ARCH_X86,CS_MODE_32);decoder.skipdata=True
    rows=[]
    for section in pe.sections:
        if section.Characteristics&0x20000000:
            rows.extend({'rva':i.address,'bytes':i.bytes.hex(),'mnemonic':i.mnemonic,'op_str':i.op_str}
                for i in decoder.disasm(section.get_data()[:section.Misc_VirtualSize],section.VirtualAddress))
    return pe,rows


def main():
    result={}
    for name,path in [('kernel',vs.KERNEL),('hal',hal.SOURCE),('winload',next(p for p in source_paths() if p.name=='Windows_System32_winload.exe'))]:
        raw=path.read_bytes();pe,rows=inventory(raw);hits=[]
        for index,row in enumerate(rows):
            if row['mnemonic'] in ['cpuid','rdtsc','rdmsr','wrmsr'] or 'cr4' in row['op_str']:
                hits.append({'site':row,'context':rows[max(0,index-5):index+6]})
        result[name]={'path':str(path),'sha256':sha256(raw),'image_size':pe.OPTIONAL_HEADER.SizeOfImage,
            'entry':pe.OPTIONAL_HEADER.AddressOfEntryPoint,'hits':hits}
    write_json('etapa4-contextos-isa.json',{'generated_utc':utc_now(),'kind':'static_not_reachability','components':result})
    for name,r in result.items():
        print(name,'size',hex(r['image_size']),'hash',r['sha256'])
        for h in r['hits']:
            if h['site']['mnemonic']=='rdtsc':continue
            print(' / '.join(f"{i['rva']:x}: {i['mnemonic']} {i['op_str']}" for i in h['context']))


if __name__=='__main__':main()
