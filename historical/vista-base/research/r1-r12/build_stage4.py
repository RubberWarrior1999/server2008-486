"""486-profile early ISA overlays and a bounded PIT HAL backend.

Experimental, unsigned components only. No bootability/install acceptance claim.
"""
import struct
from common import *
import vista_symbols as vs
import hal_486_tlb_candidate as hal
import package_vista_kernel as previous
from vista_cx8_bridge import Code
from pe_stage4 import Overlay,align
import pit_hal_backend4 as clock

DEST=PLAN/'candidatos-etapa4'
WINLOAD=next(p for p in source_paths() if p.name=='Windows_System32_winload.exe')
WINLOAD_SHA='4ac91d4633328da0da24c5c944f74132a9d882e013917c49e197b64a3a4bdee3'


def cpuid_body(c,_):
    # Preserve EFLAGS and non-CPUID registers. Never execute CPUID if ID is fixed.
    suffix=str(len(c.data))
    c.emit('9c 56 57 55 89c5 9c5e 89f7 81f700002000 579d 9c5f 31f7 569d f7c700002000')
    c.branch('0f84','no_cpuid_'+suffix);c.emit('0fa2 85ed');c.branch('0f85','cpuid_leaf1_'+suffix)
    c.emit('83f801');c.branch('0f86','cpuid_done_'+suffix);c.emit('b801000000');c.branch('e9','cpuid_done_'+suffix)
    c.label('cpuid_leaf1_'+suffix);c.emit('83fd01');c.branch('0f85','no_cpuid_'+suffix)
    # Specialized 486/no-CR4 profile: preserve signature and actual FPU only.
    # Do not advertise TSC, CX8, PAE/PGE/VME/MSR/APIC or SIMD/extended features.
    c.emit('31db 31c9 83e201');c.branch('e9','cpuid_done_'+suffix)
    c.label('no_cpuid_'+suffix);c.emit('31c0 31db 31c9 31d2')
    c.label('cpuid_done_'+suffix);c.emit('5d5f5e9d')


def build_component(name,raw):
    overlay=Overlay(raw);c=Code(overlay.rva);state=overlay.rva+0xf000
    patches=[];deferred=[]
    if name!='kernel':clock.emit(c,state)
    if name=='hal':
        for site,label in [(0xb516,'qpc'),(0xb58a,'stall')]:
            old=overlay.pe.get_data(site,5);target=c.labels[label]
            overlay.edit(site,old,b'\xe9'+struct.pack('<i',target-site-5),'replace_'+label)
        # IRQ0 trampoline, prior to the original register-save prolog.
        site=0x124ec;rows=overlay.displaced(site);start=c.rva+len(c.data)
        c.emit('9c60');c.branch('e8','clock_update');c.emit('619d')
        overlay.replay(c,rows);c.branch('e9',site+sum(i.size for i in rows))
        overlay.edit(site,overlay.pe.get_data(site,5),b'\xe9'+struct.pack('<i',start-site-5),'irq0_checkpoint')
        patches.append({'site':hex(site),'trampoline':hex(start),'length':5,'label':'irq0_checkpoint'})
    if name=='kernel':
        for rva,old in [(0x2be8d0,'0f8996000000'),(0x2be8d8,'0f848e000000')]:
            overlay.edit(rva,bytes.fromhex(old),b'\x90'*6,'486_specialization_remove_cx8_tsc_minimum')
    def tsc_body(code,ins):
        code.emit('9c51')
        if name=='kernel':code.address(0x1128);code.emit('6a00 ff10')
        else:code.emit('6a00');code.branch('e8','qpc')
        code.emit('599d')
    all_sites=list(overlay.instructions.values())
    for ins in all_sites:
        kind=ins.mnemonic
        if kind not in ['rdtsc','cpuid'] and 'cr4' not in ins.op_str:continue
        site=ins.address
        if name=='winload' and site==0x7abd:
            start=c.rva+len(c.data);c.emit('6a00');c.branch('e8','qpc');c.emit('c3')
            overlay.edit(0x7a9f,bytes.fromhex('8bff558bec'),b'\xe9'+struct.pack('<i',start-0x7a9f-5),'replace_loader_counter_function')
            patches.append({'site':hex(site),'hook_site':'0x7a9f','trampoline':hex(start),
                'length':5,'label':'rdtsc_whole_function','unreachable_original_body':True});continue
        if name=='kernel' and site==0x6f253:
            overlay.edit(0x6f248,bytes.fromhex('7509'),bytes.fromhex('9090'),'force_existing_qpc_path')
            patches.append({'site':hex(site),'hook_site':'0x6f248','length':2,'label':'rdtsc_existing_qpc_path',
                'unreachable_original_body':True});continue
        if kind=='mov' and ins.op_str.endswith(', cr4'):
            reg=ins.bytes[-1]&7
            overlay.edit(site,bytes(ins.bytes),b'\x6a\x00'+bytes([0x58+reg]),'no_cr4_read_zero')
            patches.append({'site':hex(site),'label':'no_cr4_read_zero','length':3});continue
        # Writes require runtime value==0. Unsupported nonzero writes deliberately #UD.
        if kind=='mov' and ins.op_str.startswith('cr4, '):
            reg=ins.bytes[-1]&7
            def body(code,first,reg=reg):
                label='cr4_zero_'+str(len(code.data));code.emit('9c85');code.data.append(0xc0|(reg<<3)|reg)
                code.branch('0f84',label);code.emit('0f0b');code.label(label);code.emit('9d')
        else:body=tsc_body if kind=='rdtsc' else cpuid_body
        saved=(len(c.data),dict(c.labels),list(c.fixups),len(overlay.relocations),set(overlay.removed_relocations))
        try:patches.append(overlay.detour(c,site,body,kind if kind in ['rdtsc','cpuid'] else 'no_cr4_write_guard'))
        except ValueError as error:
            length,labels,fixups,reloc_length,removed=saved
            del c.data[length:];c.labels=labels;c.fixups=fixups;del overlay.relocations[reloc_length:]
            overlay.removed_relocations=removed
            fallback_error=str(error)
            try:patches.append(overlay.short_detour(c,site,body,kind if kind in ['rdtsc','cpuid'] else 'no_cr4_write_guard'));continue
            except ValueError as short_error:fallback_error+='; '+str(short_error)
            try:patches.append(overlay.backward_detour(c,site,body,kind if kind in ['rdtsc','cpuid'] else 'no_cr4_write_guard'));continue
            except ValueError as backward_error:fallback_error+='; '+str(backward_error)
            deferred.append({'site':hex(site),'bytes':ins.bytes.hex(),'asm':kind+' '+ins.op_str,'reason':fallback_error})
    code=c.finish()
    if name!='kernel':
        if len(code)>0xf000:raise ValueError('Clock state overlap')
        code+=bytes(0xf000-len(code))+bytes(16)
    result=overlay.finish(code,name=b'.v486b',writable=name!='kernel')
    return result,{'source_sha256':sha256(raw),'candidate_sha256':sha256(result),'bytes':len(result),
        'section_rva':hex(overlay.rva),'clock_state_rva':hex(state) if name!='kernel' else None,
        'clock_labels':{k:hex(v) for k,v in c.labels.items()} if name!='kernel' else {},
        'patches':patches,'edits':overlay.edits,'deferred_sites':deferred,
        'copied_relocations':overlay.relocations,'removed_hook_relocations':sorted(overlay.removed_relocations),
        'new_section_writable_executable':name!='kernel','complete_component_486_support':False}


def main():
    if sha256(vs.KERNEL.read_bytes())!=vs.KERNEL_SHA or sha256(hal.SOURCE.read_bytes())!=hal.SOURCE_SHA:
        raise ValueError('Original component mismatch')
    if sha256(WINLOAD.read_bytes())!=WINLOAD_SHA:raise ValueError('Winload identity mismatch')
    kernel,_=previous.build()
    sources={'kernel':kernel,'hal':hal.SOURCE.read_bytes(),'winload':WINLOAD.read_bytes()}
    DEST.mkdir(exist_ok=True);reports={}
    for name,raw in sources.items():
        result,report=build_component(name,raw)
        path=DEST/({'kernel':'ntoskrnl','hal':'halacpi','winload':'winload'}[name]+'.486-stage4.experimental'+('.dll' if name=='hal' else '.exe'))
        path.write_bytes(result);report['path']=str(path);reports[name]=report
        print(json.dumps({'component':name,'patches':len(report['patches']),'deferred':report['deferred_sites']}),flush=True)
    write_json('etapa4-candidatos.json',{'generated_utc':utc_now(),'status':'experimental_candidates',
        'profile':'UP, no CPUID required, no CR4, non-PAE/non-PGE, no TSC; PIT2 exclusively reserved',
        'components':reports,'bootable_release':False,'clock_epoch_requires_subperiod_sampling':True,
        'remaining':['Deferred hooks and MSR/feature/paging paths need reachability proof.',
            'TSC-derived accounting consumers now receive PIT ticks; frequency/unit assumptions require audit.',
            'PIT2 ownership conflicts, hardware validation and long-gap exact epoch recovery are unresolved.',
            'Signature/loader acceptance and clean installation are untested.']})


if __name__=='__main__':main()
