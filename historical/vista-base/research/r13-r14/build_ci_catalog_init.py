"""Initialize native CI before catalog access, including callers before PEWorker."""
from stage2lib import *

source=BIN/'CI.phase2-r13rc3.dll';raw=source.read_bytes()
assert sha(raw)=='4b017967acb9050079a14a250497d968329b2f75ebfa0947103e0ee7a87ebfdc'
public=json.loads((REPORTS/'symbols-v13-Vista-CI.dll.json').read_text())['symbols']
site=public['I_FindFileOrHeaderHashInCatalogs']['rva'];assert site==0xcdf9e
o=Overlay(ensure_slots(raw,1));o.targets.update(v['rva'] for v in public.values())
old=o.pe.get_data(site,7);assert old==bytes.fromhex('6a206898feb828')
rows=list(o.decoder.disasm(old,site));assert sum(i.size for i in rows)==7
c=Code(o.rva);c.emit('9c60')
c.address(public['g_CiOptions']['rva']);c.emit('f70006000000');c.branch('0f85','native')
c.address(public['g_MincrypkCallbacks']['rva']);c.emit('833800');c.branch('0f85','native')
c.branch('e8',public['CiInitializePhase2']['rva']);c.emit('85c0');c.branch('0f88','failed')
c.address(public['g_MincrypkCallbacks']['rva']);c.emit('833800');c.branch('0f85','native')
c.emit('b8010000c0')
c.label('failed');c.emit('8944241c619dc22000')
c.label('native');c.emit('619d');o.replay(c,rows);c.branch('e9',site+7)
hook(o,site,c.rva,'Native_CI_phase2_before_catalog_resource_acquisition',length=7)
result=o.finish(c.finish(),name=b'.v13cat',writable=False)
dest=BIN/'CI.catalog-init-r13rc5.dll'
if dest.exists():assert dest.read_bytes()==result
else:dest.write_bytes(result)
report('ci-catalog-init-component.json',{'utc':now(),'source':str(source),'source_sha256':sha(raw),'path':str(dest),'sha256':sha(result),'bytes':len(result),
    'hook_rva':site,'hook_length':7,'before':old.hex(),'after':pefile.PE(data=result).get_data(site,7).hex(),
    'trampoline_rva':c.rva,'native_continuation_rva':site+7,'labels':c.labels,
    'phase2_rva':public['CiInitializePhase2']['rva'],'native_SEH_prologue_preserved':True,
    'RC3_PE_worker_repair_preserved':True,'runtime_validated':False,'integrated_into_ISO':False,
    'scope':'CI-off only, null MinCrypK callbacks: call native CiInitializePhase2 before entering the catalog critical region or acquiring its ERESOURCE. Initialization failure returns its real negative NTSTATUS; successful initialization with null callbacks returns STATUS_UNSUCCESSFUL. Native enabled/already-ready code retains original instructions and SEH. No license result, APC counter or catalog verification is bypassed.'})
print(json.dumps({'candidate':str(dest),'sha256':sha(result),'trampoline':hex(c.rva),'hook':hex(site)}))
