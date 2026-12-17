"""Specialize retained HAL timer initialization for the PIT-only UP profile.

No host/guest store, media, disk image or previous candidate is edited.
"""
import struct
from common import *
import pefile
from pe_stage4 import Overlay
from build_stage5 import ensure_header_slots
from vista_cx8_bridge import Code

DEST=PLAN/'candidatos-etapa6'
HAL_SHA='efb40496e54b06c839d72f0e9335e890e903dfa0f7a9f398b9f96f96e9277c70'

def build(raw,meta):
    if sha256(raw)!=HAL_SHA:raise ValueError('Exact stage-5 HAL required')
    o=Overlay(ensure_header_slots(raw,1));c=Code(o.rva)
    c.label('pit_only_setup');c.emit('52')
    # Resolve image-relative addresses at execution time; no absolute pointers.
    c.address(0x124ec);c.emit('89c2');c.address(0x1416c);c.emit('8910')
    for rva,value in [(0x13ec4,2),(0x1415c,0),(0x14168,0)]:
        c.address(rva);c.emit('c700');c.data.extend(struct.pack('<I',value))
    for rva in [0x13d14,0x13e78,0x13e9e]:
        c.address(rva);c.emit('c60000')
    c.emit('5a31c0c3')
    c.label('pit_carry_callback');c.emit('9c60')
    c.branch('e8',int(meta['labels']['clock_update'],16));c.emit('619dc3')
    def replace(site,old,new,label):
        old=bytes.fromhex(old) if isinstance(old,str) else old
        if any(site<t<site+len(old) for t in o.targets):raise ValueError('Interior direct target: '+label)
        o.edit(site,old,new,label)
        for r in o.old_relocs:
            if site<=r<site+len(old):o.removed_relocations.add(r)
    def jump(site,old,label,target):
        old=bytes.fromhex(old);new=b'\xe9'+struct.pack('<i',target-site-5)+b'\x90'*(len(old)-5)
        replace(site,old,new,label)
    jump(0xb36a,'803d143d028000','pit_only_setup',c.labels['pit_only_setup'])
    # Phase 0 originally chooses HPET or PM QPC independently of system clock.
    # Choose native RTC profiling, and reserve selector 0 for our detoured QPC/
    # stall API. This prevents native PM save/restore and transition dispatch.
    replace(0x22a04,'7418',bytes.fromhex('eb18'),'force_rtc_profile_selection')
    replace(0x22a1e,'6a02',bytes.fromhex('6a00'),'detoured_counter_selector_zero')
    # Published ACPI callback otherwise reads PM timer port even when FADT is 0.
    jump(0xb95c,'803d783e028000','acpi_carry_uses_pit',c.labels['pit_carry_callback'])
    jump(0xad8c,'8bff558bec','legacy_carry_uses_pit',c.labels['pit_carry_callback'])
    # Keep native PM initialization data harmless; it does not access I/O. The
    # future ACPI driver itself remains an unavailable source dependency.
    result=o.finish(c.finish(),name=b'.v486e',writable=False)
    p=pefile.PE(data=result)
    assert p.OPTIONAL_HEADER.CheckSum==p.generate_checksum()
    for section in p.sections:
        if section.Name.startswith(b'.v486'):
            assert not(section.Characteristics&0x80000000 and section.Characteristics&0x20000000)
    return result,{'source_sha256':HAL_SHA,'candidate_sha256':sha256(result),'bytes':len(result),
        'labels':{k:hex(v) for k,v in c.labels.items()},'edits':o.edits,
        'removed_relocations':[hex(r) for r in sorted(o.removed_relocations)],
        'counter_selector':0,'selector_zero_is_not_a_native_pit_qpc_implementation':True,
        'system_clock_source':2,'system_clock':'native PIT0 IRQ0','profiling_source':'native RTC IRQ8',
        'qpc_and_stall':'stage-5 PIT2 API detours retained','s3_s4_support':False}

def main():
    previous=json.loads((REPORTS/'etapa5-candidatos.json').read_text())['components']
    meta=previous['hal'];raw=Path(meta['path']).read_bytes();result,report=build(raw,meta)
    DEST.mkdir(exist_ok=True);path=DEST/'halacpi.486-stage6.experimental.dll';path.write_bytes(result)
    report['path']=str(path)
    # Other components are references to identical stage-5 artifacts, no copies.
    components=dict(previous);components['hal']={**meta,**report,'stage5_labels':meta['labels'],
        'labels':{**meta['labels'],**report['labels']}}
    write_json('etapa6-candidatos.json',{'generated_utc':utc_now(),'status':'experimental_candidates',
        'components':components,'new_artifact_bytes':len(result),'full_boot_validated':False,
        'source_media_complete':False,'fadt_changed':False})
    print(json.dumps({'component':'hal','bytes':len(result),'new_patches':len(report['edits'])}))

if __name__=='__main__':main()
