"""Port the tested central user CAS4/AC rule while retaining Vista clocks."""
from stage2lib import *
import global_ud

def main():
    parent=json.loads((PLAN/'ejecuciones/20261128-I486-advanced-first/media-r12-integration.json').read_text())
    oldmeta=json.loads((PLAN/'implementacion/informes/etapa7-puente-ud.json').read_text())
    row=next(r for r in parent['replacements'] if 'nt486krn.direct-cx8' in r['destination'])
    source=Path(row['destination']);raw=source.read_bytes();assert sha(raw)==row['sha256']
    o=Overlay(ensure_slots(raw,1));code,meta=global_ud.build(o.rva,oldmeta['cycle_helper_rva'],user_alignment=4)
    assert o.pe.get_data(0x5957e,6)==bytes.fromhex(oldmeta['hook_detour'])
    o.edit(0x5957e,bytes.fromhex(oldmeta['hook_detour']),bytes.fromhex(meta['hook_detour']),'Vista_CAS4_user_AC_guard')
    result=o.finish(code,name=b'.v13ud4',writable=False);path=BIN/'nt486krn-cas4.exe';path.write_bytes(result)
    direct=json.loads((PLAN/'ejecuciones/20261128-I486-advanced-first/direct-cx8-r6.json').read_text())
    before=pefile.PE(data=raw);after=pefile.PE(data=result)
    for change in direct['changes']:
        site=int(change['site'],16);assert before.get_data(site,change['length'])==after.get_data(site,change['length'])
    assert before.get_data(0x486cb,0x21c)==after.get_data(0x486cb,0x21c)
    report('kernel-cas4.json',{'source':str(source),'source_sha256':sha(raw),'path':str(path),'sha256':sha(result),'bytes':len(result),
        'global_ud':meta,'55_direct_kernel_sites_preserved':True,'copied_interrupt_template_preserved':True,
        'Vista_PIT_helpers_preserved':True,'clock_helper_rva':oldmeta['cycle_helper_rva'],'user_alignment':4,
        'user_misaligned8_requires_AC_clear':True,'kernel_same_page_alignment':4,'boot_validated':False})
    print(json.dumps({'kernel':str(path),'sha256':sha(result),'user_alignment':4}))

if __name__=='__main__':main()
