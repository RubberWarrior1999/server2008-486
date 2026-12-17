"""All unique PE streams from the original WIMs, verified and decoded in RAM."""
import time,bisect
from collections import Counter
from common import *
from wim_read7 import Wim
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from inventory_media7 import PE_EXT
DIRECT=frozenset(['cpuid','cmpxchg8b','rdtsc','rdtscp','rdmsr','wrmsr','sysenter','sysexit','rdpmc','xgetbv','xsetbv','fxsave','fxrstor','xsave','xrstor','clflush'])

def category(mnemonic,operands):
    m=mnemonic.removeprefix('lock ')
    if m in DIRECT:return m
    if m=='mov' and 'cr4' in operands:return 'cr4'
    if m.startswith('cmov'):return 'cmov'
    if 'mm' in operands:return 'simd_or_mmx'
    return None

def main():
    inventory=json.loads((REPORTS/'etapa7-inventario-medios.json').read_text())
    mount=json.loads((PLAN/'evidencias/etapa7-iso-mount.json').read_text(encoding='utf-8-sig'));root=Path(mount['volume_path'])
    seen={};rows=[];errors=[];paths=0;total=0;counts=Counter();decoder=Cs(CS_ARCH_X86,CS_MODE_32);decoder.skipdata=True
    output=PLAN/'evidencias/etapa7-isa-medios.jsonl';started=time.monotonic()
    cached=[];cache_path=PLAN/'evidencias/etapa7-isa-medios-cache-original.jsonl'
    if cache_path.exists():
        lines=cache_path.read_text(encoding='utf-8').splitlines()
        for number,line in enumerate(lines):
            try:row=json.loads(line)
            except json.JSONDecodeError:
                if number==len(lines)-1:break
                raise
            assert len(row['sha1'])==40 and len(row['sha256'])==64
            cached.append(row);seen[row['sha1']]=row['sha256'];total+=row['bytes']
            counts.update(x['category'] for x in row['sites'])
            if row['sites']:rows.append({'sha256':row['sha256'],'path':row['path'],'sites':len(row['sites']),
                'categories':dict(Counter(x['category'] for x in row['sites']))})
    with output.open('w',encoding='utf-8') as result:
        for row in cached:result.write(json.dumps(row,ensure_ascii=False)+'\n')
        print(json.dumps({'resumed_verified_streams':len(cached)}),flush=True)
        for kind,wm in inventory['wims'].items():
            with Wim(root/'sources'/f'{kind}.wim') as w:
                for im in wm['images']:
                    index=im['index'];h=w.image(index)
                    for line in Path(im['catalog']).open(encoding='utf-8'):
                        item=json.loads(line)
                        if item['attrs']&0x410 or Path(item['name']).suffix.lower() not in PE_EXT:continue
                        paths+=1;identity=item['sha1']
                        if identity in seen:continue
                        data=w.read(h,item['path'],limit=64*1024*1024);total+=len(data);digest=sha256(data)
                        row={'wim':kind,'index':index,'path':item['path'],'bytes':len(data),'sha1':identity,'sha256':digest,'sites':[]}
                        try:p=pefile.PE(data=data,fast_load=True)
                        except pefile.PEFormatError:
                            row['status']='not_pe';seen[identity]=digest;result.write(json.dumps(row)+'\n');continue
                        row['machine']=hex(p.FILE_HEADER.Machine)
                        if p.FILE_HEADER.Machine==0x14c:
                            for section in p.sections:
                                if not section.Characteristics&0x20000000:continue
                                previous=[]
                                for address,size,mnemonic,operands in decoder.disasm_lite(section.get_data()[:section.Misc_VirtualSize],section.VirtualAddress):
                                    tag=category(mnemonic,operands)
                                    if tag:
                                        row['sites'].append({'rva':hex(address),'bytes':p.get_data(address,size).hex(),
                                            'category':tag,'asm':mnemonic+' '+operands,
                                            'preceding':[f'{a:x}: {m} {o}' for a,m,o in previous]})
                                        counts[tag]+=1
                                    previous=(previous+[(address,mnemonic,operands)])[-2:]
                            row['status']='linear_isa_inventory'
                        else:row['status']='not_x86_bios_target'
                        seen[identity]=digest;result.write(json.dumps(row,ensure_ascii=False)+'\n');result.flush()
                        if row['sites']:rows.append({'sha256':digest,'path':item['path'],'sites':len(row['sites']),
                            'categories':dict(Counter(x['category'] for x in row['sites']))})
                        if len(seen)%100==0:print(json.dumps({'unique_streams':len(seen),'read_mb':round(total/1048576,1),
                            'seconds':round(time.monotonic()-started,1)}),flush=True)
                    w.api.WIMCloseHandle(h);w.handles.remove(h)
    report={'generated_utc':utc_now(),'status':'verified_pe_stream_inventory_complete','pe_paths':paths,
        'unique_streams':len(seen),'bytes_verified_and_read_in_ram':total,'seconds':round(time.monotonic()-started,1),
        'category_counts':dict(counts),'components_with_findings':rows,'details':str(output),
        'resumed_verified_streams':len(cached),'cache_provenance':'etapa7-audit-cache-provenance.json',
        'full_non_pe_wim_integrity_verified':False,'linear_disassembly_is_reachability_proof':False,
        'source_files_modified':False,'wims_copied':False,'all_findings_resolved':False}
    write_json('etapa7-auditoria-isa-medios.json',report)
    print(json.dumps({k:report[k] for k in ['status','unique_streams','pe_paths','bytes_verified_and_read_in_ram','seconds','category_counts']}),flush=True)

if __name__=='__main__':main()
