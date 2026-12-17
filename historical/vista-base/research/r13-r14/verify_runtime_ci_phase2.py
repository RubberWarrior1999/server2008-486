"""Verify RC3's live hook and native crypto initialization through guest page tables."""
from common import *
from kernel_progress import snapshot
import pefile

ram,proof=snapshot('r13');progress=json.loads((ROOT/'r13-progress.json').read_text());assert progress['pid']==proof['pid']
dtb=int(progress['page_directory'],16);ci=next(m for m in progress['modules'] if m['name'].lower()=='ci.dll');base=ci['base']
def pd(a):
    assert 0<=a<=len(ram)-4
    return struct.unpack_from('<I',ram,a)[0]
def physical(a):
    de=pd(dtb+(a>>22)*4)
    if not de&1:raise ValueError('PDE not resident')
    if de&128:return (de&0xffc00000)+(a&0x3fffff)
    te=pd((de&0xfffff000)+((a>>12)&1023)*4)
    if not te&1:raise ValueError('PTE not resident')
    return (te&0xfffff000)+(a&4095)
def read(a,n):
    result=bytearray()
    while n:
        count=min(n,4096-(a&4095));at=physical(a);assert at+count<=len(ram)
        result.extend(ram[at:at+count]);a+=count;n-=count
    return bytes(result)
def word(a):return struct.unpack('<I',read(a,4))[0]
meta=json.loads((REPORTS/('ci-catalog-init-component.json' if proof.get('ISO_revision')=='r13-rc5' else 'ci-phase2-component.json')).read_text());raw=Path(meta['path']).read_bytes();assert sha(raw)==meta['sha256'];pe=pefile.PE(data=raw)
pe.relocate_image(base)
symbols=json.loads((REPORTS/'symbols-v13-Vista-CI.dll.json').read_text())['symbols']
assert ci['bytes']==pe.OPTIONAL_HEADER.SizeOfImage
checks=[]
sites=[(meta['hook_rva'],meta.get('hook_length',5)),(meta['trampoline_rva'],64)]
if proof.get('ISO_revision')=='r13-rc5':
    old=json.loads((REPORTS/'ci-phase2-component.json').read_text());sites.extend([(old['hook_rva'],5),(old['trampoline_rva'],64)])
for rva,n in sites:
    try:
        assert read(base+rva,n)==pe.get_data(rva,n);checks.append({'rva':hex(rva),'matched':True})
    except ValueError as e:checks.append({'rva':hex(rva),'deferred':str(e)})
values={}
for name,count in [('g_MincrypkCallbacks',1),('g_EtwEventHandle',2),('g_CiOptions',1),('g_CiInitLock',1),('g_PERunOnce',1),('g_PEBootDriverList',2)]:
    try:values[name]=[hex(word(base+symbols[name]['rva']+4*n)) for n in range(count)]
    except ValueError as e:values[name]={'deferred':str(e)}
ready=isinstance(values['g_MincrypkCallbacks'],list) and int(values['g_MincrypkCallbacks'][0],16)==base+symbols['MinCrypKCallbacks']['rva']
report('runtime-ci-phase2.json',{'utc':now(),'pid':proof['pid'],'CI_base':hex(base),'CI_image_bytes':ci['bytes'],'candidate_sha256':meta['sha256'],'resident_patch_checks':checks,'native_globals':values,'native_callback_table_initialized':ready,'bugcheck':progress['bugcheck_data'],'read_only':True,'snapshot_atomic':False,'installation_complete':False})
print(json.dumps({'pid':proof['pid'],'resident_patch_checks':checks,'native_globals':values,'native_callback_table_initialized':ready,'bugcheck':progress['bugcheck_data']}))
