"""Explicit Vista guest CI-off marker; preserve native context allocation."""
from stage2lib import *

SITE=0x1359b6
TOKEN=0x1359d2
MARKER=b'VISTA_486_CI_OFF\0'

def main():
    parent=json.loads((REPORTS/'kernel-cas4.json').read_text());raw=Path(parent['path']).read_bytes();assert sha(raw)==parent['sha256']
    public=symbols('ntoskrnl.exe');assert public['SepInitializeCodeIntegrity']['rva']==0x135951
    o=Overlay(ensure_slots(raw,1));o.targets.update(v['rva'] for v in public.values())
    assert o.pe.get_data(SITE,5)==bytes.fromhex('8bc883c010')
    assert o.pe.get_data(0x13598a,3)==bytes.fromhex('ff7044')
    c=Code(o.rva);c.label('ci_policy');c.emit('9c6085c0');c.branch('0f84','restore_registers')
    c.emit('8b504485d2');c.branch('0f84','restore_registers')
    c.address('marker');c.emit('5052');c.branch('e8',TOKEN)
    c.emit('85c0');c.branch('0f85','marker_found')
    c.emit('8b44241c8b5044');c.address('marker_slash');c.emit('5052');c.branch('e8',TOKEN)
    c.emit('85c0');c.branch('0f84','restore_registers')
    c.label('marker_found');c.emit('83642410f9')
    c.label('restore_registers');c.emit('61f7c306000000');c.branch('0f85','original')
    c.emit('50');c.address(public['g_CiEnabled']['rva']);c.emit('c6000058')
    c.label('original');c.emit('9d8bc883c010');c.branch('e9',SITE+5)
    c.label('marker');c.data.extend(MARKER)
    c.label('marker_slash');c.data.extend(b'/'+MARKER)
    hook(o,SITE,c.labels['ci_policy'],'Vista_explicit_guest_CI_policy')
    result=o.finish(c.finish(),name=b'.v13ci',writable=False);path=BIN/'nt486krn.exe';path.write_bytes(result)
    meta={**parent,'path':str(path),'sha256':sha(result),'bytes':len(result),'CAS4_parent_sha256':sha(raw),
        'ci_policy':{'site_rva':SITE,'trampoline_rva':c.rva,'ci_enabled_rva':public['g_CiEnabled']['rva'],'labels':c.labels,
            'marker':MARKER[:-1].decode(),'native_token_parser_rva':TOKEN,'load_options_offset':0x44,'native_context_offset':0x10,
            'enforcement_mask':6,'before':'8bc883c010','after':pefile.PE(data=result).get_data(SITE,5).hex(),
            'scope':'Guest only. Explicit marker clears enforcement bits; g_CiEnabled cleared only if enforcement bits are zero. Native CiInitialize/context path retained.',
            'no_forged_status_success':True,'host_security_settings_modified':False},'boot_validated':False}
    record('components.json',{'components':{'ntoskrnl.exe':meta}});record('ci-policy-correction.json',meta['ci_policy'])
    print(json.dumps({'kernel':str(path),'sha256':sha(result),'CI_marker':MARKER[:-1].decode()}))

if __name__=='__main__':main()
