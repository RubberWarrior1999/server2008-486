"""Experimental non-PGE specialization of one original Vista HAL routine.

Not a complete 486 HAL. Other CPUID, RDTSC, CR4 and MSR paths remain unchanged.
Must never replace a global-TLB flush when CR4.PGE can be enabled.
"""
import struct
from common import *
import pefile

SOURCE_SHA = '84ea2181d16c1d971d7c719603bab2f003ad611305ba9029eddd6bbd1aea275d'
SOURCE = ORIGINALS / 'boot/1/Windows/System32/halacpi.dll'
ENTRY, CPUID_RVA = 0x2874, 0x2880


def supported_profile(*, pge_supported, pge_enabled):
    # Python reference admission only, not a runtime hardware check in the HAL.
    return not pge_supported and not pge_enabled


def patch(source):
    if len(source)!=140776 or sha256(source)!=SOURCE_SHA:
        raise ValueError('Exact original Vista HAL required')
    pe=pefile.PE(data=source)
    if pe.get_data(ENTRY,14)!=bytes.fromhex('9c 53 56 fa 0f20de b801000000 0fa2'):
        raise ValueError('Original routine entry mismatch')
    if pe.get_data(CPUID_RVA+2,8)!=bytes.fromhex('f7c2002000007416'):
        raise ValueError('Original capability test mismatch')
    result=bytearray(source)
    site=pe.get_offset_from_rva(CPUID_RVA)
    result[site:site+2]=bytes.fromhex('31d2')  # xor edx,edx -> existing no-PGE path
    security=pe.OPTIONAL_HEADER.DATA_DIRECTORY[4].get_file_offset()
    result[security:security+8]=bytes(8)
    checksum=pe.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum')
    result[checksum:checksum+4]=bytes(4)
    struct.pack_into('<I',result,checksum,pefile.PE(data=bytes(result)).generate_checksum())
    allowed=set(range(site,site+2))|set(range(security,security+8))|set(range(checksum,checksum+4))
    changed=[i for i,(a,b) in enumerate(zip(source,result)) if a!=b]
    if any(i not in allowed for i in changed): raise AssertionError('Unexpected patch scope')
    patched=pefile.PE(data=bytes(result))
    reloc=pe.OPTIONAL_HEADER.DATA_DIRECTORY[5]
    assert pe.get_data(reloc.VirtualAddress,reloc.Size)==patched.get_data(reloc.VirtualAddress,reloc.Size)
    return bytes(result),{'entry_rva':hex(ENTRY),'site_rva':hex(CPUID_RVA),
        'file_offset':hex(site),'original_bytes':'0fa2','patched_bytes':'31d2',
        'changed_file_offsets':[hex(i) for i in changed],'relocations_unchanged':True}


def main():
    source=SOURCE.read_bytes();candidate,details=patch(source)
    CANDIDATES.mkdir(exist_ok=True)
    path=CANDIDATES/'halacpi-nopge-path.experimental.dll'
    path.write_bytes(candidate)
    assert sha256(path.read_bytes())==sha256(candidate)
    report={'generated_utc':utc_now(),'status':'isolated_candidate_not_integrated',
        'source_sha256':SOURCE_SHA,'candidate_sha256':sha256(candidate),'bytes':len(candidate),
        'details':details,'policy':'Only profiles with PGE unsupported and disabled',
        'signature':'Unsigned; directory cleared; original certificate bytes unreferenced',
        'original_modified':False,'complete_486_hal':False,'windows_loader_acceptance_tested':False,
        'limitations':['Specializes one local capability decision; not general CPUID emulation.',
            'Other HAL CPUID/RDTSC/CR4/MSR instructions remain.',
            'Python profile admission is not enforced inside the emitted HAL.',
            'No page-table/TLB correctness test or Windows load validation yet.']}
    write_json('etapa2-candidato-hal-tlb.json',report)
    print(json.dumps({'hal_candidate_bytes':len(candidate),'sha256':sha256(candidate)}))


if __name__=='__main__': main()
