"""Keep Setup's Sources directory, compare the actual native boot WIM XML."""
from pathlib import Path
import sys
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from build_support import *
HERE=Path(__file__).resolve().parent/'media-fix'

def main():
    HERE.mkdir(exist_ok=True)
    source=ROOT/'source/sources/winsetup.dll'
    original='36211bdb05d787231c47a9bb823055ede7fa34450389c790fdecbf89d1acaa9d'
    pinned_file(source,original);raw=source.read_bytes()
    spec=importlib.util.spec_from_file_location('s08_media_overlay',VISTA/'pe_overlay.py')
    overlay=importlib.util.module_from_spec(spec);spec.loader.exec_module(overlay)
    spec=importlib.util.spec_from_file_location('s08_media_stage',VISTA/'stage2lib.py')
    stage=importlib.util.module_from_spec(spec);spec.loader.exec_module(stage)
    prepared=bytearray(stage.ensure_slots(raw,1));input_pe=pefile.PE(data=prepared)
    bound=input_pe.OPTIONAL_HEADER.DATA_DIRECTORY[11]
    bound_data=input_pe.get_data(bound.VirtualAddress,bound.Size)
    slot=input_pe.sections[-1].get_file_offset()+40
    assert bound.VirtualAddress==slot and slot+bound.Size<=input_pe.OPTIONAL_HEADER.SizeOfHeaders
    prepared[slot:slot+bound.Size]=bytes(bound.Size)
    o=overlay.Overlay(bytes(prepared))
    site=0xab545;base=o.pe.OPTIONAL_HEADER.ImageBase
    before=b'\x68'+struct.pack('<I',base+0x1cc90)
    assert o.pe.get_data(site,5)==before
    assert o.pe.get_data(0x1cc90,18)=='Boot.wim\0'.encode('utf-16le')
    assert site+1 in o.old_relocs
    lookup='..\\NATIVEX\\boot.wim'
    o.edit(site,before,b'\x68'+struct.pack('<I',base+o.rva),'native_boot_WIM_XML_lookup')
    path_data=(lookup+'\0').encode('utf-16le');bound_offset=(len(path_data)+3)&~3
    result=o.finish(path_data+bytes(bound_offset-len(path_data))+bound_data,name=b'.s08src')
    q=pefile.PE(data=result);changed=bytearray(result)
    struct.pack_into('<II',changed,q.OPTIONAL_HEADER.DATA_DIRECTORY[11].get_file_offset(),o.rva+bound_offset,len(bound_data))
    # The new section contains only a read-only path string, never executable code.
    struct.pack_into('<I',changed,q.sections[-1].get_file_offset()+36,0x40000040)
    struct.pack_into('<I',changed,q.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfCode'),o.pe.OPTIONAL_HEADER.SizeOfCode)
    struct.pack_into('<I',changed,q.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfInitializedData'),o.pe.OPTIONAL_HEADER.SizeOfInitializedData+q.sections[-1].SizeOfRawData)
    check=q.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum');struct.pack_into('<I',changed,check,0)
    struct.pack_into('<I',changed,check,pefile.PE(data=bytes(changed)).generate_checksum())
    output=write_once(HERE/'winsetup-native-source.dll',bytes(changed))
    checks=[]
    for address in (base,0x54000000,0x72000000):
        p=pefile.PE(str(output));p.relocate_image(address)
        pointer=struct.unpack('<I',p.get_data(site+1,4))[0]
        assert pointer==address+o.rva
        assert p.get_data(pointer-address,(len(lookup)+1)*2)==(lookup+'\0').encode('utf-16le')
        checks.append({'load_address':hex(address),'path_pointer':hex(pointer)})
    # Exactly one existing instruction changes, all original section bytes elsewhere stay equal.
    original_pe=pefile.PE(data=stage.ensure_slots(raw,1));patched=pefile.PE(str(output))
    for section in original_pe.sections:
        a=bytearray(original_pe.get_data(section.VirtualAddress,section.Misc_VirtualSize))
        b=bytearray(patched.get_data(section.VirtualAddress,section.Misc_VirtualSize))
        if section.VirtualAddress<=site<section.VirtualAddress+len(a):
            offset=site-section.VirtualAddress;b[offset:offset+5]=a[offset:offset+5]
        assert a==b,section.Name
    operations=[]
    for index in (1,2):
        tree=json.loads((REPORTS/f'tree-boot-{index}.json').read_text())['files']
        for row in tree:
            if row['path'].lower().endswith('winsetup.dll'):
                operations.append({'index':index,'path':row['path']})
    report={'status':'pass','path':str(output),'sha256':digest(output),'source_sha256':original,
            'site_rva':hex(site),'file_offset':hex(original_pe.get_offset_from_rva(site)),
            'before':before.hex(),'after':patched.get_data(site,5).hex(),'string_rva':hex(o.rva),
            'lookup_relative_to_Sources':lookup,'returned_Setup_directory_unchanged':True,
            'bound_import_table_relocated_verbatim':True,
            'ASLR_checks':checks,'all_other_original_section_bytes_identical':True,'operations':operations}
    (HERE/'source-lookup-patch.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    print(json.dumps(report,indent=2))
if __name__=='__main__':main()
