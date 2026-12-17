"""r6 direct driver CAS64: pinned code only, UP non-PAE RAM admission.

Native instructions remain in the family>=5 DVD profile. These trampolines
also select native CX8 at runtime, preserving a fallback to the #UD backend.
"""
from stage2lib import *
import cpu
import cx8_primitive_v2 as primitive

ACCEPTED={'f00fc70e','f00fc70f','f00fc74d00','0fc70e','0fc70f','0fc74d00'}

def dispatch(c,state):
    c.label('dispatch');c.emit('9cfa60');c.address(state);c.emit('89c6803e00')
    c.branch('0f85','known')
    # EFLAGS.ID before CPUID; effective family and actual CX8, not stepping.
    c.emit('9c5889c13500002000509d9c5831c8519da900002000')
    c.branch('0f84','software_mode')
    c.emit('31c00fa283f801');c.branch('0f82','software_mode')
    c.emit('b8010000000fa289c1c1e90883e10f83f90f')
    c.branch('0f85','family_ready')
    c.emit('89c3c1eb1481e3ff00000001d9')
    c.label('family_ready');c.emit('83f905');c.branch('0f82','software_mode')
    c.emit('f7c200010000');c.branch('0f84','software_mode')
    c.emit('c60601');c.branch('e9','known')
    c.label('software_mode');c.emit('c60602')
    c.label('known');c.emit('803e01');c.branch('0f84','native')
    c.address(state+0x108);c.emit('8b00803801');c.branch('0f85','fallback')
    c.emit('f7c703000000');c.branch('0f85','fallback')
    c.emit('81ff00000080');c.branch('0f82','fallback')
    c.emit('89f825ff0f00003df80f0000');c.branch('0f87','fallback')
    # Fixed Win7 x86 non-PAE self-map. Reject large/cache-disabled/user mappings.
    c.emit('89f8c1e81425fc0f000005000030c08b00a901000000');c.branch('0f84','fallback')
    c.emit('a998000000');c.branch('0f85','fallback')
    c.emit('89f8c1e80a25fcff3f0005000000c08b00a91c000000');c.branch('0f85','fallback')
    c.emit('83e00383f803');c.branch('0f85','fallback')
    c.emit('ff460461');c.branch('e8','atomic')
    # Only ZF is changed by CMPXCHG8B. Restore original IF and other flags.
    c.emit('509c5883e04083642404bf09442404589dc3')
    c.label('native');c.emit('ff4608619d');c.label('native_opcode');c.emit('f00fc70fc3')
    c.label('fallback');c.emit('ff460c619d');c.label('fallback_opcode');c.emit('f00fc70fc3')
    c.label('atomic');c.data.extend(primitive.build()[0])

def validate_site(o,row,syms):
    site=row['rva'];old=bytes.fromhex(row['bytes'])
    if row['bytes'] not in ACCEPTED:raise ValueError('Unsupported encoding')
    if o.pe.get_data(site,len(old))!=old:raise ValueError('Pinned bytes mismatch')
    functions=[(k,v) for k,v in syms.items() if v['tag']==5 and v.get('size',0)>0 and v['rva']<=site< v['rva']+v['size']]
    if not functions:
        section=next(s for s in o.pe.sections if s.VirtualAddress<=site<s.VirtualAddress+s.Misc_VirtualSize and s.Characteristics&0x20000000)
        # Public Microsoft PDBs often expose function entry labels without sizes.
        # Bound by the next public label and prove a reachable instruction path.
        entries=sorted(set(v['rva'] for v in syms.values() if v['tag'] in (5,10) and section.VirtualAddress<=v['rva']<section.VirtualAddress+section.Misc_VirtualSize))
        starts=[r for r in entries if r<=site]
        if not starts:raise ValueError('No matched public code entry')
        start=max(starts);end=next((r for r in entries if r>start),section.VirtualAddress+section.Misc_VirtualSize)
        if end-start>65536:raise ValueError('Unbounded public code range')
        name=next(k for k,v in syms.items() if v['rva']==start)
        f={'rva':start,'size':end-start,'tag':10}
        pending=[start];seen={}
        while pending:
            cursor=pending.pop()
            if cursor in seen or not start<=cursor<end:continue
            ins=next(o.decoder.disasm(o.pe.get_data(cursor,min(15,end-cursor)),cursor,count=1),None)
            if ins is None or ins.mnemonic=='.byte':raise ValueError('Invalid reachable instruction')
            seen[cursor]=ins
            if ins.mnemonic.startswith(('ret','iret')) or ins.mnemonic in ('int3','ud2'):continue
            if ins.mnemonic.startswith(('j','loop')):
                if ins.op_str.startswith('0x'):pending.append(int(ins.op_str,16))
                if ins.mnemonic=='jmp':continue
            pending.append(cursor+ins.size)
        decoded=sorted(seen.values(),key=lambda i:i.address)
        if any(a.address+a.size>b.address for a,b in zip(decoded,decoded[1:])):
            raise ValueError('Overlapping reachable instruction streams')
        if not any(i.address==site for i in decoded):raise ValueError('CAS not reachable from matched public entry')
        functions=[(name,f)]
    else:
        name,f=min(functions,key=lambda p:p[1]['size'])
        decoded=list(o.decoder.disasm(o.pe.get_data(f['rva'],f['size']),f['rva']))
    name,f=min(functions,key=lambda p:p[1]['size'])
    hit=next((i for i in decoded if i.address==site),None)
    if hit is None or bytes(hit.bytes)!=old:raise ValueError('Not a PDB-function instruction boundary')
    # Do not borrow instructions/padding from another function.
    o.instructions={i.address:i for i in decoded}
    o.preceding[site]=[i for i in decoded if i.address<site][-3:]
    o.caves=[]
    return name,f

def build_driver(raw,sites,symbol_report):
    if symbol_report['source_sha256']!=sha(raw) or not symbol_report['pdb_identity_verified']:
        raise ValueError('Matched PDB identity required')
    p=pefile.PE(data=raw);security=p.OPTIONAL_HEADER.DATA_DIRECTORY[4]
    imports={i.name for d in getattr(p,'DIRECTORY_ENTRY_IMPORT',[]) for i in d.imports}
    if b'MmPageEntireDriver' in imports:
        return None,{'changes':[],'deferred':[dict(s,reason='MmPageEntireDriver can page the new dispatcher/state: retain resident-kernel #UD backend') for s in sites]}
    if p.OPTIONAL_HEADER.SectionAlignment<0x1000:
        return None,{'changes':[],'deferred':[dict(s,reason='Low-alignment PE: retained original layout and #UD path') for s in sites]}
    if security.Size:
        if security.VirtualAddress+security.Size!=len(raw):raise ValueError('Unexpected certificate layout')
        raw=raw[:security.VirtualAddress]
        data=bytearray(raw);data[security.get_file_offset():security.get_file_offset()+8]=bytes(8);raw=bytes(data)
    o=Overlay(ensure_slots(raw,2));syms=symbol_report['symbols']
    o.targets.update(v['rva'] for v in syms.values() if v['tag'] in (5,10))
    base=o.pe.OPTIONAL_HEADER.ImageBase
    for r in o.old_relocs:
        target=struct.unpack('<I',o.pe.get_data(r,4))[0]-base
        if 0<=target<o.pe.OPTIONAL_HEADER.SizeOfImage:o.targets.add(target)
    # Keep code/relocations and mutable state on distinct nonpageable sections.
    reloc_count=sum(len(b.entries) for b in getattr(o.pe,'DIRECTORY_ENTRY_BASERELOC',[]))
    state=o.rva+align(0x3000+len(sites)*128+reloc_count*8,0x1000)
    c=Code(o.rva);dispatch(c,state);changes=[];deferred=[]
    for row in sites:
        saved=cpu.save_state(o,c)
        try:
            function,f=validate_site(o,row,syms)
            def body(code,ins):
                reg=ins.bytes[-1]&7
                code.emit('57'+{6:'89f7',7:'89ff',0:'89ef'}[reg])
                # Current admitted driver forms are LOCK. Keep unprefixed forms
                # on the existing decoder until a separate dispatcher is added.
                if not bytes(ins.bytes).startswith(b'\xf0'):raise ValueError('Unprefixed CAS retained in #UD fallback')
                code.branch('e8','dispatch');code.emit('5f')
            try:change=o.detour(c,row['rva'],body,'direct_driver_cas')
            except ValueError:
                cpu.restore(o,c,saved);change=o.backward_detour(c,row['rva'],body,'direct_driver_cas')
            hook_start=int(change.get('hook_site',change['site']),16)
            if hook_start<f['rva'] or hook_start+change['length']>f['rva']+f['size']:
                raise ValueError('Hook crosses matched function boundary')
            changes.append({**change,'function':function,'source_bytes':row['bytes']})
        except (ValueError,KeyError) as e:
            cpu.restore(o,c,saved);deferred.append({**row,'reason':str(e)})
    if not changes:return None,{'changes':[],'deferred':deferred}
    # Existing import descriptors continue to point at their original IATs.
    while len(c.data)%4:c.data.append(0)
    c.label('imports')
    for entry in getattr(o.pe,'DIRECTORY_ENTRY_IMPORT',[]):
        c.data.extend(entry.struct.__pack__())
    added_desc=len(c.data)
    c.data.extend(bytes(40));c.label('import_int');int_pos=len(c.data);c.data.extend(bytes(8))
    c.label('import_hint');c.data.extend(b'\0\0KeNumberProcessors\0')
    c.label('import_dll');c.data.extend(b'ntoskrnl.exe\0')
    payload=bytearray(c.finish())
    struct.pack_into('<IIIII',payload,added_desc,c.labels['import_int'],0,0,c.labels['import_dll'],state+0x108)
    struct.pack_into('<I',payload,int_pos,c.labels['import_hint'])
    result=o.finish(bytes(payload),name=b'.w7dcas',writable=False)
    if pefile.PE(data=result).OPTIONAL_HEADER.SizeOfImage>state:raise ValueError('State overlaps code/relocations')
    result=append_state(result,state,0x200)
    q=pefile.PE(data=result);data=bytearray(result)
    struct.pack_into('<I',data,q.get_offset_from_rva(state+0x108),c.labels['import_hint'])
    struct.pack_into('<II',data,q.OPTIONAL_HEADER.DATA_DIRECTORY[1].get_file_offset(),c.labels['imports'],(len(getattr(o.pe,'DIRECTORY_ENTRY_IMPORT',[]))+2)*20)
    # Bound-import cache is invalid after appending a descriptor.
    data[q.OPTIONAL_HEADER.DATA_DIRECTORY[11].get_file_offset():q.OPTIONAL_HEADER.DATA_DIRECTORY[11].get_file_offset()+8]=bytes(8)
    result=checksum(bytes(data));result,gaps=normalize(result)
    q=pefile.PE(data=result)
    if not any(i.name==b'KeNumberProcessors' for d in getattr(q,'DIRECTORY_ENTRY_IMPORT',[]) for i in d.imports):
        raise ValueError('New import validation failed: '+str(q.get_warnings())+' directory='+str(q.OPTIONAL_HEADER.DATA_DIRECTORY[1]))
    return result,{'changes':changes,'deferred':deferred,'labels':c.labels,'state_rva':state,
        'counter_offsets':{'software':4,'native':8,'fallback':12},'new_import':'ntoskrnl.exe!KeNumberProcessors',
        'state_iat_rva':state+0x108,'normalization':gaps,'section_rva':o.rva,
        'contract':'CPL0, one processor, non-PAE self-map, ordinary same-page present writable kernel RAM; original instruction fallback otherwise',
        'native_selector':'EFLAGS.ID, CPUID maximum>=1, effective family>=5, CPUID.1.EDX.CX8; cached per loaded driver',
        'user_mode_components_changed':False}

def main():
    if REVISION!='r6':raise ValueError('Select new revision r6')
    from wim_read import Wim
    import symbols as sy
    import argparse
    parser=argparse.ArgumentParser();parser.add_argument('--prepare-only',action='store_true');args=parser.parse_args()
    audit=json.loads((ROOT/'r4/all-components-cas-audit.json').read_text())
    drivers=[r for r in audit['components'] if r.get('mode')=='driver' and r['sites']]
    inputs=R2/'driver-inputs';outputs=R2/'drivers-rc2';inputs.mkdir(exist_ok=True);outputs.mkdir(exist_ok=True)
    source_wims={r['wim']:r for r in json.loads((ROOT/'r4/wim-build.json').read_text())['wims']}
    results=[]
    for row in drivers:
        location=row['locations'][0];name=Path(location['path'].replace('\\','/')).name
        key=name.lower()+'-'+row['sha256'][:12];source=inputs/key
        if not source.exists():
            with Wim(source_wims[location['wim']]['path']) as w:raw=w.read(w.image(location['index']),location['path'])
            if sha(raw)!=row['sha256']:raise ValueError('Audited source identity mismatch')
            source.write_bytes(raw)
        raw=source.read_bytes();assert sha(raw)==row['sha256']
        report_path=REPORTS/('symbols-r6-'+key+'.json')
        symbol_error=None
        if not report_path.exists():
            try:sy.collect('r6-'+key,source)
            except Exception as e:symbol_error=str(e)
        if args.prepare_only:continue
        if report_path.exists():
            result,meta=build_driver(raw,row['sites'],json.loads(report_path.read_text()))
        else:result=None;meta={'changes':[],'deferred':[dict(s,reason='No matched PDB: '+str(symbol_error)) for s in row['sites']]}
        dest=outputs/key
        if result is not None:dest.write_bytes(result)
        results.append({'name':name,'source':str(source),'source_sha256':sha(raw),'path':str(dest) if result else None,
            'sha256':sha(result) if result else None,'bytes':len(result) if result else 0,'locations':row['locations'],
            'symbol_report':str(report_path) if report_path.exists() else None,**meta})
        record('direct-driver-components.json',{'status':'building','components':results})
        print(json.dumps({'driver':name,'direct_sites':len(meta['changes']),'retained_fallback_sites':len(meta['deferred'])}),flush=True)
    if not args.prepare_only:
        record('direct-driver-components.json',{'status':'built','candidate':'rc2','generated_utc':now(),'components':results,
            'total_direct_sites':sum(len(r['changes']) for r in results),'total_fallback_sites':sum(len(r['deferred']) for r in results),
            'source_revision':'r4 audited RC3 driver payloads, byte-identity checked again against RC4 before integration',
            'boot_validated':False,'clean_install_validated':False})

if __name__=='__main__':main()
