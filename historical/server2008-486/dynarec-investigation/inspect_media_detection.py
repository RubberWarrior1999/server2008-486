"""Disassemble exact setup-media callbacks using matching Microsoft symbols."""
from pathlib import Path
import sys
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from build_support import *
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
HERE=Path(__file__).resolve().parent

def main():
    meta=json.loads((HERE/'symbols-server-winsetup.json').read_text());source=ROOT/'source/sources/winsetup.dll'
    pinned_file(source,meta['source_sha256']);pe=pefile.PE(str(source));base=pe.OPTIONAL_HEADER.ImageBase
    symbols=meta['symbols'];names={r['rva']:name for name,r in symbols.items()};order=sorted(names)
    imports={entry.address-base:entry.name.decode('ascii',errors='replace') for dll in pe.DIRECTORY_ENTRY_IMPORT for entry in dll.imports if entry.name}
    def string(pointer):
        if not base<=pointer<base+pe.OPTIONAL_HEADER.SizeOfImage:return ''
        raw=pe.get_data(pointer-base,500)
        if len(raw)>2 and raw[1]==0:
            value=raw.decode('utf-16le',errors='replace').split('\0')[0]
        else:value=raw.split(b'\0')[0].decode('ascii',errors='replace')
        return repr(value) if len(value)>2 and all(c.isprintable() for c in value) else ''
    lines=[]
    selected=['DeserializeBootWIMXML','FindSetupMedia','DeserializeWIMDescXML','DetermineSetupSourcesPath','Callback_WinPE_SetSourceMediaInfo','Callback_WinPE_SetSourceMediaInfo_Unattend','SetSourceMediaInfoOnBB','Callback_SourceMedia_Validate']
    for name in selected:
        rva=symbols[name]['rva'];end=min(v for v in order if v>rva)
        lines+=['',name+' '+hex(rva)]
        for address,size,mnemonic,operand in Cs(CS_ARCH_X86,CS_MODE_32).disasm_lite(pe.get_data(rva,end-rva),rva):
            note=''
            if mnemonic in ('call','jmp') and operand.startswith('0x'):
                destination=int(operand,16);note=names.get(destination,'')
            if mnemonic=='call' and operand.startswith('dword ptr [0x'):
                note=imports.get(int(operand.split('0x')[1].rstrip(']'),16)-base,'')
            if mnemonic=='push' and operand.startswith('0x'):note=string(int(operand,16))
            lines.append(hex(address)+' '+mnemonic+' '+operand+(' ; '+note if note else ''))
    output=HERE/'media-callback-disassembly.txt';output.write_text('\n'.join(lines)+'\n',encoding='utf-8')
    print('\n'.join(lines[:180]))

if __name__=='__main__':main()
