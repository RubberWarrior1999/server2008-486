"""Initialize native CI phase 2 before the PE worker under explicit CI-off policy."""
from stage2lib import *

def main():
    source=SOURCES/'Vista-CI.r13.dll';raw=source.read_bytes()
    assert sha(raw)=='a4473ddbe7cfdb603178a25dc2eeb1f47ca16e97024911dfe63c30380d866e2c'
    meta=json.loads((REPORTS/'symbols-v13-Vista-CI.dll.json').read_text());assert meta['source_sha256']==sha(raw) and meta['pdb_identity_verified']
    syms=meta['symbols'];site=0x4027;continuation=0x402c;failure_epilog=0x4524
    assert syms['I_PEVerifyBootDrivers']['rva']==0x3fe9 and syms['CiInitializePhase2']['rva']==0xca5d2
    o=Overlay(ensure_slots(raw,1));o.targets.update(v['rva'] for v in syms.values())
    old=o.pe.get_data(site,5);assert old==bytes.fromhex('e832feffff')
    assert o.pe.get_data(failure_epilog,5)==bytes.fromhex('e8bfe8ffff')
    c=Code(o.rva);c.label('entry');c.emit('9c60')
    c.address(syms['g_CiOptions']['rva']);c.emit('f70006000000');c.branch('0f85','native')
    c.address(syms['g_MincrypkCallbacks']['rva']);c.emit('833800');c.branch('0f85','native')
    c.branch('e8',syms['CiInitializePhase2']['rva']);c.emit('85c0');c.branch('0f88','failed')
    c.address(syms['g_MincrypkCallbacks']['rva']);c.emit('833800');c.branch('0f84','failed')
    c.label('native');c.emit('619d');c.branch('e8',syms['I_PELoadGRL']['rva']);c.branch('e9',continuation)
    c.label('failed');c.emit('619d6a006a01');c.branch('e8',syms['PEAuthStoreParameter']['rva'])
    c.address(syms['g_PEAuthStateVariables']['rva']);c.emit('c7000000000031c0');c.branch('e9',failure_epilog)
    hook(o,site,c.rva,'Initialize_native_CI_phase2_before_CI_off_PE_worker')
    result=o.finish(c.finish(),name=b'.v13cip2',writable=False)
    dest=BIN/'CI.phase2-r13rc3.dll';assert not dest.exists();dest.write_bytes(result)
    report('ci-phase2-component.json',{'utc':now(),'path':str(dest),'sha256':sha(result),'bytes':len(result),'source':str(source),'source_sha256':sha(raw),'hook_rva':site,'before':old.hex(),'after':pefile.PE(data=result).get_data(site,5).hex(),'trampoline_rva':c.rva,'labels':c.labels,'native_continuation_rva':continuation,'native_failure_epilog_rva':failure_epilog,'native_phase2_rva':syms['CiInitializePhase2']['rva'],'symbols_report':'symbols-v13-Vista-CI.dll.json','scope':'Only when CI enforcement mask 6 is zero and MinCrypK callbacks are null. Execute native CiInitializePhase2 before GRL/catalog work. Native enabled and already initialized paths unchanged. Failed initialization marks PEAuth untrusted and returns FALSE through the native callback epilog.','native_CPUID_guards_preserved':True,'kernel_CI_policy_changed':False,'runtime_validated':False})
    print(json.dumps({'CI_candidate':str(dest),'sha256':sha(result),'hook_rva':hex(site),'bytes':len(result)}))

if __name__=='__main__':main()
