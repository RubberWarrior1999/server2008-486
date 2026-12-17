"""Layer stage-5 clock/unit fixes over immutable stage-4 PE candidates."""
import struct
from common import *
from pe_stage4 import Overlay,align
from vista_cx8_bridge import Code
import cycle_scale5 as scale
import pit_hal_backend5 as clock
import pefile
import lfh_candidate

DEST=PLAN/'candidatos-etapa5'


def ensure_header_slots(raw,count):
    p=pefile.PE(data=raw);first=min(s.PointerToRawData for s in p.sections if s.PointerToRawData)
    needed=p.sections[-1].get_file_offset()+40+count*40
    if needed<=first:return raw
    extra=align(needed-first,p.OPTIONAL_HEADER.FileAlignment);data=bytearray(raw[:first])+bytes(extra)+raw[first:]
    for section in p.sections:
        for field in ['PointerToRawData','PointerToRelocations','PointerToLinenumbers']:
            value=getattr(section,field)
            if value>=first:struct.pack_into('<I',data,section.get_field_absolute_offset(field),value+extra)
    for debug in getattr(p,'DIRECTORY_ENTRY_DEBUG',[]):
        pos=debug.struct.get_field_absolute_offset('PointerToRawData')
        if pos>=first:pos+=extra
        if debug.struct.PointerToRawData>=first:struct.pack_into('<I',data,pos,debug.struct.PointerToRawData+extra)
    if p.FILE_HEADER.PointerToSymbolTable>=first:
        struct.pack_into('<I',data,p.FILE_HEADER.get_field_absolute_offset('PointerToSymbolTable'),p.FILE_HEADER.PointerToSymbolTable+extra)
    struct.pack_into('<I',data,p.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfHeaders'),p.OPTIONAL_HEADER.SizeOfHeaders+extra)
    q=pefile.PE(data=bytes(data))
    for s,t in zip(p.sections,q.sections):
        before=bytearray(s.get_data());after=bytearray(t.get_data())
        for debug in getattr(p,'DIRECTORY_ENTRY_DEBUG',[]):
            off=debug.struct.get_field_absolute_offset('PointerToRawData')-s.PointerToRawData
            if 0<=off<len(before)-3:before[off:off+4]=after[off:off+4]
        assert before==after
    return bytes(data)


def append_state(raw,rva):
    pe=pefile.PE(data=raw);data=bytearray(raw);slot=pe.sections[-1].get_file_offset()+40
    assert slot+40<=min(s.PointerToRawData for s in pe.sections if s.PointerToRawData)
    assert not any(data[slot:slot+40])
    offset=align(len(data),pe.OPTIONAL_HEADER.FileAlignment);size=pe.OPTIONAL_HEADER.FileAlignment
    data.extend(bytes(offset-len(data))+bytes(size))
    data[slot:slot+40]=struct.pack('<8sIIIIIIHHI',b'.v486d\0\0',40,rva,size,offset,0,0,0,0,0xc8000040)
    struct.pack_into('<H',data,pe.FILE_HEADER.get_field_absolute_offset('NumberOfSections'),len(pe.sections)+1)
    struct.pack_into('<I',data,pe.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfImage'),align(rva+40,0x1000))
    struct.pack_into('<I',data,pe.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfInitializedData'),pe.OPTIONAL_HEADER.SizeOfInitializedData+size)
    # Old clock state is no longer used; its code section can become RX.
    old=next((s for s in pe.sections if s.Name.rstrip(b'\0')==b'.v486b'),None)
    if old is not None:
        struct.pack_into('<I',data,old.get_field_absolute_offset('Characteristics'),old.Characteristics&~0x80000000)
    off=pe.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum');struct.pack_into('<I',data,off,0)
    struct.pack_into('<I',data,off,pefile.PE(data=bytes(data)).generate_checksum())
    return bytes(data)


def component(name,raw,meta):
    original_sha=sha256(raw);raw=ensure_header_slots(raw,2 if name!='kernel' else 1)
    o=Overlay(raw);c=Code(o.rva);state=o.rva+0x2000
    if name!='kernel':clock.emit(c,state)
    c.label('virtual_cycles');c.emit('9c51')
    if name=='kernel':c.address(0x1128);c.emit('6a00ff10')
    else:c.emit('6a00');c.branch('e8','qpc')
    c.branch('e8','scale_cycles');c.emit('599d c20400');scale.emit(c)
    if name=='hal':
        # The old MHz calibration waits for a whole RTC second with IF=0.
        # Our synthetic rate is defined, so it must not be re-measured from a
        # short-period counter across an unobserved second.
        c.label('synthetic_mhz');c.emit('51 648b0d20000000 c781c4030000')
        c.data.extend(struct.pack('<I',scale.CYCLE_HZ//1000000));c.emit('59 31c0 c3')
        c.label('up_calibrate');c.emit('9c fa 8b4c2408 833901');c.branch('0f84','up_calibrate_ok')
        c.emit('0f0b');c.label('up_calibrate_ok');c.emit('ff09 9d c20c00')
    rewritten=[]
    for item in meta['patches']:
        label=item['label']
        if label not in ['rdtsc','rdtsc_whole_function']:continue
        start=int(item['trampoline'],16);window=o.pe.get_data(start,100)
        if label=='rdtsc_whole_function':
            assert window[:3]==bytes.fromhex('6a00e8');site=start+2;old=o.pe.get_data(site,5)
            new=b'\xe8'
            o.edit(site,old,new+struct.pack('<i',c.labels['virtual_cycles']-site-5),'counter_call_100mhz')
        elif name=='kernel':
            prefix=bytes.fromhex('9c51e8000000005805');index=window.index(prefix);site=start+index
            old=o.pe.get_data(site,19);assert old[13:17]==bytes.fromhex('6a00ff10')
            new=bytearray(old);struct.pack_into('<i',new,9,c.labels['virtual_cycles']-(site+7));new[16]=0xd0
            o.edit(site,old,bytes(new),'counter_call_100mhz')
        else:
            prefix=bytes.fromhex('9c516a00e8');index=window.index(prefix);site=start+index+4
            old=o.pe.get_data(site,5);o.edit(site,old,b'\xe8'+struct.pack('<i',c.labels['virtual_cycles']-site-5),'counter_call_100mhz')
        rewritten.append(item['site'])
    if name=='kernel':
        # Restore the TSC-selected branch's own units while preserving the QPC alternative.
        start=c.rva+len(c.data);c.emit('3bc2');c.branch('0f84','counter_existing_qpc')
        c.emit('9c516a00');c.branch('e8','virtual_cycles');c.emit('599d');c.branch('e9',0x6f255)
        c.label('counter_existing_qpc');c.emit('52');c.branch('e9',0x6f24b)
        o.edit(0x6f246,bytes.fromhex('3bc2909052'),b'\xe9'+struct.pack('<i',start-0x6f246-5),'preserve_qpc_vs_virtual_cycle_units')
        rewritten.append('0x6f253')
    else:
        for label in ['clock_update','qpc','stall']:
            site=int(meta['clock_labels'][label],16)
            o.edit(site,o.pe.get_data(site,5),b'\xe9'+struct.pack('<i',c.labels[label]-site-5),'new_'+label)
        if name=='hal':
            o.edit(0x11e48,bytes.fromhex('558bece8e8'),bytes.fromhex('31c0c20400'),'reserve_pit2_disable_hal_beep')
            for site,label in [(0xbca2,'synthetic_mhz'),(0xb4c2,'up_calibrate')]:
                old=bytes.fromhex('8bff558bec')
                o.edit(site,old,b'\xe9'+struct.pack('<i',c.labels[label]-site-5),'replace_'+label)
    payload=c.finish();assert len(payload)<0x2000
    result=o.finish(payload,name=b'.v486c',writable=False)
    if name!='kernel':result=append_state(result,state)
    p=pefile.PE(data=result);assert p.OPTIONAL_HEADER.CheckSum==p.generate_checksum()
    new_sections=[s for s in p.sections if s.Name.rstrip(b'\0') in [b'.v486b',b'.v486c',b'.v486d']]
    assert all(not(s.Characteristics&0x80000000 and s.Characteristics&0x20000000) for s in new_sections)
    return result,{'source_sha256':original_sha,'header_expansion_intermediate_sha256':sha256(raw),
        'candidate_sha256':sha256(result),'bytes':len(result),
        'rewritten_cycle_sites':rewritten,'labels':{k:hex(v) for k,v in c.labels.items()},
        'state_rva':hex(state) if name!='kernel' else None,'code_rva':hex(o.rva),
        'cycle_hz':scale.CYCLE_HZ,'qpc_hz':scale.PIT_HZ,'edits':o.edits,'new_clock_sections_wx_separated':True}


def ntdll_component():
    raw=lfh_candidate.original_paths()[0].read_bytes()
    if sha256(raw)!=lfh_candidate.SOURCE_SHA256:raise ValueError('ntdll source mismatch')
    o=Overlay(raw);c=Code(o.rva);pe=o.pe
    syscall=next(s.address for s in pe.DIRECTORY_ENTRY_EXPORT.symbols if s.name==b'NtQueryPerformanceCounter')
    c.label('user_cycles');c.emit('9c51 83ec08 8d0424 6a00 50');c.branch('e8',syscall)
    c.emit('85c0');c.branch('0f89','user_counter_ok');c.emit('0f0b')
    c.label('user_counter_ok');c.emit('8b0424 8b542404');c.branch('e8','scale_cycles')
    c.emit('83c408 599d c3');scale.emit(c)
    sites=[]
    def read(code,ins):code.branch('e8','user_cycles')
    for ins in list(o.instructions.values()):
        if ins.mnemonic!='rdtsc':continue
        failures=[]
        for method in [o.detour,o.short_detour,o.backward_detour]:
            saved=(bytes(c.data),dict(c.labels),list(c.fixups),list(o.edits),list(o.relocations),set(o.removed_relocations))
            try:sites.append(method(c,ins.address,read,'user_rdtsc_syscall'));break
            except ValueError as error:
                data,labels,fixups,edits,relocations,removed=saved
                c.data=bytearray(data);c.labels=labels;c.fixups=fixups;o.edits=edits;o.relocations=relocations;o.removed_relocations=removed
                failures.append(str(error))
        else:raise ValueError((hex(ins.address),failures))
    assert len(sites)==5
    result=o.finish(c.finish(),name=b'.v486c',writable=False);candidate=pefile.PE(data=result)
    # LFH admission is intentionally unchanged; its clean-install A/B is separate.
    assert candidate.get_data(0x31251,6)==pe.get_data(0x31251,6)==bytes.fromhex('0f856d99fdff')
    import cx8_sites
    for site,item in cx8_sites.sites().items():
        assert candidate.get_data(site,item['length'])==pe.get_data(site,item['length'])
    return result,{'source_sha256':sha256(raw),'candidate_sha256':sha256(result),'bytes':len(result),
        'code_rva':hex(o.rva),'state_rva':None,'labels':{k:hex(v) for k,v in c.labels.items()},
        'sites':sites,'edits':o.edits,'syscall_rva':hex(syscall),'rewritten_cycle_sites':[s['site'] for s in sites],
        'lfh_admission_branch_unchanged':True,'original_cx8_sites_unchanged':42,'new_clock_sections_wx_separated':True}


def main():
    old=json.loads((REPORTS/'etapa4-candidatos.json').read_text())['components'];DEST.mkdir(exist_ok=True)
    results={}
    for name,meta in old.items():
        source=Path(meta['path']).read_bytes()
        if sha256(source)!=meta['candidate_sha256']:raise ValueError('Stage-4 source mismatch')
        result,report=component(name,source,meta);path=DEST/Path(meta['path']).name.replace('stage4','stage5')
        path.write_bytes(result);report['path']=str(path);results[name]=report
        print(json.dumps({'component':name,'bytes':len(result),'cycle_sites':len(report['rewritten_cycle_sites'])}),flush=True)
    mcu_path=next(p for p in source_paths() if p.name=='mcupdate_GenuineIntel.dll')
    mcu=mcu_path.read_bytes();expected='582c8264dba6a2324b2d47bbf726adae52a3a45ae0bb2371b72209bb52331f23'
    if sha256(mcu)!=expected:raise ValueError('Microcode component mismatch')
    pe=pefile.PE(data=mcu);offset=pe.get_offset_from_rva(0x4008)
    if mcu[offset:offset+5]!=bytes.fromhex('5756539c58'):raise ValueError('Microcode probe mismatch')
    changed=bytearray(mcu);changed[offset:offset+5]=bytes.fromhex('6a0058c390')
    directory=pe.OPTIONAL_HEADER.DATA_DIRECTORY[4].get_file_offset();changed[directory:directory+8]=bytes(8)
    check=pe.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum');struct.pack_into('<I',changed,check,0)
    struct.pack_into('<I',changed,check,pefile.PE(data=bytes(changed)).generate_checksum())
    mcu_result=bytes(changed);path=DEST/'mcupdate_GenuineIntel.486-stage5.experimental.dll';path.write_bytes(mcu_result)
    allowed=set(range(offset,offset+5))|set(range(directory,directory+8))|set(range(check,check+4))
    assert all(a==b or i in allowed for i,(a,b) in enumerate(zip(mcu,mcu_result)))
    results['mcupdate']={'path':str(path),'source_sha256':expected,'candidate_sha256':sha256(mcu_result),
        'bytes':len(mcu_result),'labels':{},'code_rva':None,'state_rva':None,
        'cpu_probe_rva':'0x4008','probe_result':0,'profile_specific':'486 only; suppress microcode admission',
        'new_clock_sections_wx_separated':True,'rewritten_cycle_sites':[]}
    ntdll,report=ntdll_component();path=DEST/'ntdll.486-stage5.experimental.dll';path.write_bytes(ntdll)
    report['path']=str(path);results['ntdll']=report
    write_json('etapa5-candidatos.json',{'generated_utc':utc_now(),'status':'experimental_candidates',
        'components':results,'full_boot_validated':False,'exact_multiwrap_recovery':False})


if __name__=='__main__':main()
