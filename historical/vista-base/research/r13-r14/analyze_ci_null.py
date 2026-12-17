"""Trace the actual failing CI callback state from the saved guest RAM."""
from analyze_bugcheck import *
import bisect

ci=next(m for m in progress['modules'] if m['name'].lower()=='ci.dll');ci_base=ci['base']
ci_public=json.loads((REPORTS/'symbols-v13-Vista-CI.dll.json').read_text())['symbols']
kernel_public=json.loads((REPORTS/'symbols-ntoskrnl.exe.json').read_text())['symbols']
def describe(a):
    m=module(a)
    if not m:return hex(a)
    public=ci_public if m['name'].lower()=='ci.dll' else kernel_public if m['name'].lower()=='ntoskrnl.exe' else None
    if not public:return m['name']+'+'+m['rva']
    entries=sorted((v['rva'],k) for k,v in public.items());rva=int(m['rva'],16)
    at=bisect.bisect_right(entries,(rva,chr(0x10ffff)))-1
    return m['name']+'!'+entries[at][1]+'+'+hex(rva-entries[at][0]) if at>=0 else hex(a)
globals={}
for name in ['g_MincrypkCallbacks','g_EtwEventHandle','g_CiOptions','g_CiInitLock','g_BootCacheDelay','g_CatalogListLock','g_BootDriverList','g_PERunOnce']:
    if name in ci_public:
        at=ci_base+ci_public[name]['rva']
        try:globals[name]={'address':hex(at),'values':[hex(u32(at+4*n)) for n in range(4)]}
        except AssertionError:globals[name]={'not_resident':True}
table=ci_base+ci_public['MinCrypKCallbacks']['rva'];callbacks=[{'offset':hex(4*n),'value':hex(u32(table+4*n)),'symbol':describe(u32(table+4*n))} for n in range(9)]
frames=[];frame=int(context['Ebp'],16);seen=set()
while frame not in seen and len(seen)<32:
    seen.add(frame)
    try:
        nxt,ret,*args=struct.unpack('<8I',read(frame,32))
        frames.append({'frame':hex(frame),'return':hex(ret),'symbol':describe(ret),'arguments':[hex(v) for v in args]})
        if not frame<nxt<frame+0x10000:break
        frame=nxt
    except AssertionError:break
stack_symbols=[{'stack':r['stack'],'return':r['value'],'symbol':describe(int(r['value'],16))} for r in result['stack_code_candidates']]
out={'utc':now(),'fault':describe(eip),'globals':globals,'callback_table':callbacks,'frame_chain':frames,'stack_candidates':stack_symbols,'read_saved_guest_RAM_only':True}
(folder/'ci-null-analysis.json').write_text(json.dumps(out,indent=2),encoding='utf-8')
report('ci-null-analysis.json',out);print(json.dumps(out,indent=2))
