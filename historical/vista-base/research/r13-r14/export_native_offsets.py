"""Export native profile byte edits with exact input/output file offsets."""
from build_native_profile import *
from inspect_grub_selector import FatImage
from grub_cpu_selector import patch_grub
import csv

kit=WORKSPACE/'Vista-486-documentation-and-reproduction';rows=[]
audit=json.loads((REPORTS/'native-profile-audit.json').read_text())
def add(component,original,candidate,rva,length):
    p=pefile.PE(data=original);q=pefile.PE(data=candidate)
    rows.append([component,'RVA',hex(rva),hex(p.get_offset_from_rva(rva)),hex(q.get_offset_from_rva(rva)),
        p.get_data(rva,length).hex(),q.get_data(rva,length).hex(),sha(original),sha(candidate)])
source=Path(audit['native_sources']['hal']['path']).read_bytes();candidate=(ROOT/'native/halnat.dll').read_bytes()
for change in json.loads((ROOT/'native/native-hal.json').read_text())['changes']:add('halnat.dll P24T PM call',source,candidate,int(change['rva'],16),5)
source=Path(audit['native_sources']['mcupdate']['path']).read_bytes();candidate=(ROOT/'native/mcupdate_GenuineIntel.dll').read_bytes()
add('mcupdate pre-P6 detector return',source,candidate,0x4066,5)
source=Path(audit['native_sources']['winload']['path']).read_bytes();candidate=(ROOT/'native/winload.exe').read_bytes()
add('native winload INVALID_IMAGE_HASH filter',source,candidate,0x21d42,4)
source=Path(audit['loader_filters']['bootmgr-app']['path']).read_bytes();candidate=decompress((ROOT/'native/BOOTMGR').read_bytes())[0]
add('native BOOTMGR inner app INVALID_IMAGE_HASH filter',source,candidate,0x208b5,4)
old=(ROOT/'inputs/originals/GRLDR-r12').read_bytes();new,meta=patch_grub(old)
for offset,length,label in [(int(meta['function_file_offset'],16),meta['selector_bytes'],'checktype code'),(int(meta['name_file_offset'],16),10,'checktype command name')]:
    rows.append(['GRUB4DOS '+label,'file_offset','',hex(offset),hex(offset),old[offset:offset+length].hex(),new[offset:offset+length].hex(),sha(old),sha(new)])
with (kit/'offsets/NATIVE-PROFILE-PATCHES.csv').open('w',encoding='utf-8',newline='') as stream:
    writer=csv.writer(stream);writer.writerow(['component','address_kind','RVA','source_file_offset','candidate_file_offset','before_hex','after_hex','source_sha256','candidate_sha256']);writer.writerows(rows)
print(json.dumps({'native_patch_records':len(rows)}))
extents=[]
for row in json.loads((REPORTS/'driver-image-admission.json').read_text())['components']:
    before=Path(row['rc3']).read_bytes();after=Path(row['candidate']).read_bytes()
    p=pefile.PE(data=before);q=pefile.PE(data=after)
    section=next(s for s in p.sections if s.Name.rstrip(b'\0')==b'.w7dcas')
    updated=next(s for s in q.sections if s.Name.rstrip(b'\0')==b'.w7dcas')
    for field,a,b in [('VirtualSize',section.get_file_offset()+8,updated.get_file_offset()+8),
                      ('CheckSum',p.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum'),q.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum'))]:
        extents.append([row['driver'],field,hex(a),hex(b),before[a:a+4].hex(),after[b:b+4].hex(),row['rc3_sha256'],row['candidate_sha256']])
with (kit/'offsets/DRIVER-PE-EXTENTS.csv').open('w',encoding='utf-8',newline='') as stream:
    writer=csv.writer(stream);writer.writerow(['driver','field','RC3_file_offset','RC4_RC5_file_offset','before_hex','after_hex','RC3_sha256','RC4_RC5_sha256']);writer.writerows(extents)
assert len(extents)==30
print(json.dumps({'driver_header_records':len(extents)}))
