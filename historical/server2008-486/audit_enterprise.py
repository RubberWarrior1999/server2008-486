"""Inventory Enterprise/WinPE files and x86 ISA candidates before integration."""
from audit_source import *
from collections import Counter
import re
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

def main():
    cache, images, counts = {}, [], Counter()
    decoder = Cs(CS_ARCH_X86, CS_MODE_32)
    decoder.skipdata = True
    selected = {'.exe','.dll','.sys','.drv','.ocx','.cpl','.ax','.acm','.tsp'}
    for kind, indices in [('boot',[1,2]),('install',[2])]:
        path = SOURCE/'sources'/f'{kind}.wim'
        with wim_read.Wim(path) as wim:
            for index in indices:
                handle = wim.image(index)
                tree = list(wim.walk(handle))
                save(f'tree-{kind}-{index}.json', {'wim':kind,'index':index,'files':tree})
                image = {'wim':kind,'index':index,'files':len(tree),'selected':0}
                images.append(image)
                for item in tree:
                    if item['attrs'] & 16 or Path(item['path']).suffix.lower() not in selected: continue
                    counts['paths'] += 1
                    image['selected'] += 1
                    location = {'wim':kind,'index':index,'path':item['path']}
                    key = item['sha1']+':'+str(item['bytes'])
                    if key in cache:
                        cache[key]['locations'].append(location)
                        continue
                    raw = wim.read(handle,item['path'],limit=256*1024*1024)
                    row = {'sha1':item['sha1'],'sha256':hashlib.sha256(raw).hexdigest(),
                           'bytes':len(raw),'locations':[location],'sites':[]}
                    cache[key] = row
                    if not raw.startswith(b'MZ'): continue
                    try: pe = pefile.PE(data=raw,fast_load=True)
                    except pefile.PEFormatError: continue
                    if pe.FILE_HEADER.Machine != 0x14c: continue
                    counts['unique_x86_PE'] += 1
                    row['mode'] = 'driver' if Path(item['path']).suffix.lower() in ('.sys','.drv') else 'user_or_boot'
                    for section in pe.sections:
                        if not section.Characteristics & 0x20000000: continue
                        code = section.get_data()[:section.Misc_VirtualSize]
                        if not any(s in code for s in (b'\x0f\xc7',b'\x0f\xa2',b'\x0f\x31',b'\x0f\x20',b'\x0f\x22',b'\x0f\x32',b'\x0f\x30')): continue
                        # Screening only: decode individual opcode signatures.
                        # Whole-section linear decoding is slow and still cannot
                        # prove instruction boundaries or runtime reachability.
                        for match in re.finditer(b'\x0f[\xc7\xa2\x31\x20\x22\x32\x30]',code):
                            offset = match.start()
                            if offset and code[offset-1] == 0xf0: offset -= 1
                            decoded = list(decoder.disasm_lite(code[offset:offset+15],section.VirtualAddress+offset,count=1))
                            if not decoded: continue
                            address,size,mnemonic,operand = decoded[0]
                            category = ('cmpxchg8b' if mnemonic.endswith('cmpxchg8b') else
                                        mnemonic if mnemonic in ('cpuid','rdtsc','rdmsr','wrmsr') else
                                        'cr4' if 'cr4' in operand else None)
                            if category:
                                row['sites'].append({'rva':address,'bytes':pe.get_data(address,size).hex(),
                                                     'asm':mnemonic+' '+operand,'category':category})
                                counts[category] += 1
                    if row['mode'] == 'driver' and row['sites']:
                        folder = ROOT/'inputs/driver-audit'
                        folder.mkdir(exist_ok=True)
                        leaf = item['path'].replace('\\','/').rsplit('/',1)[-1]
                        target = folder/(leaf.lower()+'-'+row['sha256'][:12])
                        target.write_bytes(raw)
                        row['extracted_source'] = str(target)
                    pe.close()
                    if counts['unique_x86_PE'] % 250 == 0:
                        print(json.dumps({'stage':'ISA audit','image':f'{kind}:{index}',**dict(counts)}),flush=True)
                save('enterprise-audit-progress.json', {'images':images,'counts':dict(counts)})
    save('enterprise-ISA-audit.json',{'status':'complete','images':images,'counts':dict(counts),
         'components':list(cache.values()),'linear_candidates_not_proof_of_reachability':True,
         'candidate_method':'Opcode-signature screening with one-instruction decoding; boundaries and reachability unproven',
         'source_files_modified':False})
    print(json.dumps({'status':'complete','counts':dict(counts)}),flush=True)

if __name__ == '__main__': main()
