"""Integrate paired PIT into separate bootmgr/winload/HAL candidates.

HAL profile deliberately fixes IRQ0 at its native family-4 maximum interval.
"""
import struct
from common import *
import pefile
from build_stage5 import ensure_header_slots
from pe_stage4 import Overlay
from vista_cx8_bridge import Code
import pit_dual7 as dual
import build_ci7 as ci
import build_bootmgr5 as boot

def component(name,parent):
    raw=Path(parent['path']).read_bytes();assert sha256(raw)==parent['candidate_sha256']
    p=pefile.PE(data=raw);state=int(parent['state_rva'],16)
    section=next(s for s in p.sections if s.VirtualAddress==state)
    assert section.SizeOfRawData>=dual.STATE_BYTES and section.Misc_VirtualSize==40
    data=bytearray(raw);struct.pack_into('<I',data,section.get_field_absolute_offset('Misc_VirtualSize'),dual.STATE_BYTES)
    o=Overlay(ensure_header_slots(bytes(data),1));c=Code(o.rva);dual.emit(c,state)
    def jump(site,target,label):
        original=o.pe.get_data(site,5)
        assert not any(site<t<site+5 for t in o.targets)
        o.edit(site,original,b'\xe9'+struct.pack('<i',target-site-5),label)
        for r in o.old_relocs:
            if site<=r<site+5:o.removed_relocations.add(r)
    jump(int(parent['labels']['clock_update'],16),c.labels['clock_update'],'paired_pit_backend')
    fixed_increment=None
    if name=='hal':
        reload,increment=struct.unpack('<II',o.pe.get_data(0x32bc,8));assert reload==dual.HAL_RELOAD
        fixed_increment=increment
        old_minimum=o.pe.get_data(0x3278,4)
        assert 0<struct.unpack('<I',old_minimum)[0]<=increment
        # Publish the fixed granularity honestly through native KeSetTimeIncrement.
        # This table entry is no longer selected for hardware programming in
        # this specialized profile (HalSetTimeIncrement is replaced below).
        o.edit(0x3278,old_minimum,struct.pack('<I',increment),'advertise_fixed_minimum_interval')
        for label,native,first in [('initialize_clock',0x17684,True),('resume_clock',0x176f0,False)]:
            c.label(label);c.emit('9cfa60');c.address(state);c.emit('89c7')
            c.branch('e8','clock_update');c.emit('c7473c01000000 c7471001000000')
            c.branch('e8',native)
            # Admit only the selected known native reload, never a guessed one.
            c.address(0x130d0);c.emit('8138');c.data.extend(struct.pack('<I',reload))
            c.branch('0f85','clock_invalid')
            c.emit('c7473801000000 c7471000000000');c.branch('e8','clock_update')
            c.emit('c7473c00000000 619dc3')
        c.label('fixed_interval');c.emit('b8');c.data.extend(struct.pack('<I',increment));c.emit('c20400')
        jump(0xb3a6,c.labels['initialize_clock'],'bounded_pit0_owner_transition')
        jump(0xb3d6,c.labels['resume_clock'],'bounded_pit0_reprogram_transition')
        jump(0xb3f2,c.labels['fixed_interval'],'fixed_native_family4_irq0_interval')
    result=o.finish(c.finish(),name=b'.v486f',writable=False)
    path=ci.DEST/(f'{name}.paired-pit-stage7.experimental'+('.dll' if name=='hal' else '.exe'))
    path.write_bytes(result)
    return {**parent,'path':str(path),'candidate_sha256':sha256(result),'bytes':len(result),
        'stage7_parent_sha256':parent['candidate_sha256'],'dual_labels':{k:hex(v) for k,v in c.labels.items()},
        'stage7_edits':o.edits,'clock_state_bytes':dual.STATE_BYTES,'pit2_reload':dual.P2,
        'fixed_irq0_increment_100ns':fixed_increment,'fixed_irq0_resolution_is_profile_tradeoff':name=='hal',
        'fixed_irq0_minimum_advertised_100ns':fixed_increment,
        'initial_bios_pit0_reload_contract':65536,'owned_hal_pit0_reload_contract':dual.HAL_RELOAD if name=='hal' else None,
        'arbitrary_multiwrap_recovery':False}

def main():
    meta=json.loads((REPORTS/'etapa7-candidatos.json').read_text())
    parent=json.loads((REPORTS/'etapa6-candidatos.json').read_text())['components']
    for name in ['hal','winload','bootmgr']:meta['components'][name]=component(name,parent[name])
    app=meta['components']['bootmgr'];raw=Path(app['path']).read_bytes()
    packed,compression=boot.repack(boot.SOURCE.read_bytes(),raw)
    path=ci.DEST/'BOOTMGR.paired-pit-stage7.experimental';path.write_bytes(packed)
    app['packed_bootmgr']={'path':str(path),'sha256':sha256(packed),'bytes':len(packed),'compression':compression,
        'native_bootstrap_decompression_validated':False}
    meta['generated_utc']=utc_now();meta['clock_profile']='paired-PIT, fixed HAL IRQ0, bounded exactness'
    write_json('etapa7-candidatos.json',meta)
    print(json.dumps({'status':'candidates_built','fixed_hal_increment_100ns':meta['components']['hal']['fixed_irq0_increment_100ns'],
        'candidate_bytes':sum(p.stat().st_size for p in ci.DEST.iterdir() if p.is_file())}))

if __name__=='__main__':main()
