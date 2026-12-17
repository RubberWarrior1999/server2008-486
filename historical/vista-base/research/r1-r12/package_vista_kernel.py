"""Package an isolated PE test candidate, never an install/boot release."""
import struct
from common import *
import pefile
import vista_symbols as vs
import vista_cx8_bridge as bridge

DEST=PLAN/'candidatos-etapa3'/'ntoskrnl-cx8-486.experimental.exe'


def align(value,unit):return (value+unit-1)//unit*unit


def build():
    original=vs.KERNEL.read_bytes()
    if sha256(original)!=vs.KERNEL_SHA:raise ValueError('Unrecognized source kernel')
    pe=pefile.PE(data=original);code,record=bridge.build()
    section_offset=pe.sections[-1].get_file_offset()+40
    if section_offset+40>min(s.PointerToRawData for s in pe.sections if s.PointerToRawData):
        raise ValueError('No space for a section header')
    if any(original[section_offset:section_offset+40]):raise ValueError('Nonzero section-header padding')
    rva=bridge.CODE_RVA
    if rva<align(pe.OPTIONAL_HEADER.SizeOfImage,pe.OPTIONAL_HEADER.SectionAlignment):
        raise ValueError('New section overlaps original image')
    raw_offset=align(len(original),pe.OPTIONAL_HEADER.FileAlignment)
    raw_size=align(len(code),pe.OPTIONAL_HEADER.FileAlignment)
    candidate=bytearray(original)+bytes(raw_offset-len(original))+code+bytes(raw_size-len(code))
    header=struct.pack('<8sIIIIIIHHI',b'.v486\0\0\0',len(code),rva,raw_size,raw_offset,0,0,0,0,0x60000020)
    candidate[section_offset:section_offset+40]=header
    struct.pack_into('<H',candidate,pe.FILE_HEADER.get_field_absolute_offset('NumberOfSections'),len(pe.sections)+1)
    for field,value in [('SizeOfImage',align(rva+len(code),pe.OPTIONAL_HEADER.SectionAlignment)),
                        ('SizeOfCode',pe.OPTIONAL_HEADER.SizeOfCode+raw_size)]:
        struct.pack_into('<I',candidate,pe.OPTIONAL_HEADER.get_field_absolute_offset(field),value)
    security=pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
    candidate[security.get_file_offset():security.get_file_offset()+8]=bytes(8)
    hook=pe.get_offset_from_rva(bridge.HOOK)
    candidate[hook:hook+6]=bytes.fromhex(record['hook_detour'])
    checksum=pe.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum')
    struct.pack_into('<I',candidate,checksum,0)
    struct.pack_into('<I',candidate,checksum,pefile.PE(data=bytes(candidate)).generate_checksum())
    result=bytes(candidate);parsed=pefile.PE(data=result)
    assert parsed.get_data(rva,len(code))==code
    assert parsed.get_data(bridge.HOOK,6)==bytes.fromhex(record['hook_detour'])
    assert parsed.OPTIONAL_HEADER.CheckSum==parsed.generate_checksum()
    assert parsed.get_data(pe.OPTIONAL_HEADER.DATA_DIRECTORY[5].VirtualAddress,
        pe.OPTIONAL_HEADER.DATA_DIRECTORY[5].Size)==pe.get_data(pe.OPTIONAL_HEADER.DATA_DIRECTORY[5].VirtualAddress,
        pe.OPTIONAL_HEADER.DATA_DIRECTORY[5].Size)
    for section in pe.sections:
        offset=section.PointerToRawData;size=section.SizeOfRawData
        before=original[offset:offset+size];after=bytearray(result[offset:offset+size])
        if offset<=hook<offset+size:after[hook-offset:hook-offset+6]=original[hook:hook+6]
        assert bytes(after)==before
    return result,{'source_sha256':sha256(original),'candidate_sha256':sha256(result),
        'bridge_sha256':sha256(code),'bytes':len(result),'new_section_rva':hex(rva),
        'new_section_bytes':len(code),'original_sections_preserved_except_hook':True,
        'original_relocation_table_preserved':True,'pe_checksum_valid':True,
        'signed':False,'bootable_release':False,'early_cpu_support_validated':False,
        'limitations':['PE serialization and isolated execution only; no Windows loader/signature acceptance test.',
            'All pre-handler CPUID/CR4/RDTSC paths and physical MM behavior remain outside acceptance.',
            'Original signature invalidated; original certificate bytes remain unreferenced.']}


def main():
    result,report=build();DEST.parent.mkdir(exist_ok=True);DEST.write_bytes(result)
    assert sha256(vs.KERNEL.read_bytes())==vs.KERNEL_SHA
    write_json('etapa3-empaquetado-kernel.json',{'generated_utc':utc_now(),
        'status':'experimental_pe_candidate','path':str(DEST),**report})
    print(json.dumps({'status':'experimental_pe_candidate','bytes':len(result),'sha256':sha256(result)}))


if __name__=='__main__':main()
