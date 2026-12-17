"""Read every PE from r12 WIMs: CAS, CPUID and driver candidates, no mounts."""
from common import *
from wim_read import Wim
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from collections import Counter

def main():
    original=json.loads((PLAN/'ejecuciones/20261128-I486-advanced-first/media-r12-integration.json').read_text())
    cache={};images=[];counts=Counter();decoder=Cs(CS_ARCH_X86,CS_MODE_32);decoder.skipdata=True
    selected={'.exe','.dll','.sys','.drv','.ocx','.cpl','.ax','.acm','.tsp'}
    for wim in original['wims']:
        path=Path(wim['path']);before=(path.stat().st_size,path.stat().st_mtime_ns)
        for index in ([1,2] if wim['wim']=='boot' else [1]):
            with Wim(path) as w:
                handle=w.image(index);image={'wim':wim['wim'],'index':index,'selected':0};images.append(image)
                for item in w.walk(handle):
                    if item['attrs']&16 or Path(item['path']).suffix.lower() not in selected:continue
                    image['selected']+=1;counts['paths']+=1;location={'wim':wim['wim'],'index':index,'path':item['path']}
                    key=item['sha1']+':'+str(item['bytes'])
                    if key in cache:cache[key]['locations'].append(location);continue
                    raw=w.read(handle,item['path'],limit=256*1024*1024)
                    row={'sha1':item['sha1'],'sha256':sha(raw),'bytes':len(raw),'locations':[location],'sites':[]};cache[key]=row
                    if raw[:2]!=b'MZ':continue
                    try:pe=pefile.PE(data=raw,fast_load=True)
                    except pefile.PEFormatError:continue
                    if pe.FILE_HEADER.Machine!=0x14c:continue
                    counts['unique_x86_PE']+=1
                    row['mode']='driver' if Path(item['path']).suffix.lower() in ('.sys','.drv') else 'user_or_boot'
                    for section in pe.sections:
                        if not section.Characteristics&0x20000000:continue
                        code=section.get_data()[:section.Misc_VirtualSize]
                        if not any(s in code for s in (b'\x0f\xc7',b'\x0f\xa2',b'\x0f\x31',b'\x0f\x20',b'\x0f\x22')):continue
                        for address,size,mnemonic,operand in decoder.disasm_lite(code,section.VirtualAddress):
                            category='cmpxchg8b' if mnemonic.endswith('cmpxchg8b') else 'cpuid' if mnemonic=='cpuid' else 'rdtsc' if mnemonic=='rdtsc' else 'cr4' if 'cr4' in operand else None
                            if category:
                                row['sites'].append({'rva':address,'bytes':pe.get_data(address,size).hex(),'asm':mnemonic+' '+operand,'category':category})
                                counts[category]+=1
                    if row['mode']=='driver' and any(s['category']=='cmpxchg8b' for s in row['sites']):
                        folder=SOURCES/'drivers';folder.mkdir(exist_ok=True);name=Path(item['path'].replace('\\','/')).name
                        target=folder/(name.lower()+'-'+row['sha256'][:12]);target.write_bytes(raw);row['extracted_source']=str(target)
                    if counts['unique_x86_PE']%250==0:print(json.dumps({'wim':wim['wim'],'index':index,**dict(counts)}),flush=True)
            assert before==(path.stat().st_size,path.stat().st_mtime_ns)
    report('r12-all-PE-audit.json',{'status':'complete','source_wims':original['wims'],'counts':dict(counts),'images':images,'components':list(cache.values()),
        'linear_candidates_not_proof_of_reachability':True,'sources_modified':False})
    print(json.dumps({'status':'complete','counts':dict(counts)}))

if __name__=='__main__':main()
