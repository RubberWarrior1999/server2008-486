"""Append a separate global missing-ISA bridge to the existing kernel candidate."""
from common import *
import struct
from build_stage5 import ensure_header_slots
from pe_stage4 import Overlay
import vista_cx8_bridge as old
import vista_ud7 as new
import build_ci7

def main():
    meta=json.loads((REPORTS/'etapa7-candidatos.json').read_text())
    parent=json.loads((REPORTS/'etapa6-candidatos.json').read_text())['components']['kernel']
    raw=Path(parent['path']).read_bytes();assert sha256(raw)==parent['candidate_sha256']
    o=Overlay(ensure_header_slots(raw,1));code,record=new.build(o.rva,int(parent['labels']['virtual_cycles'],16))
    _,previous=new.ORIGINAL_BUILD();assert o.pe.get_data(old.HOOK,6)==bytes.fromhex(previous['hook_detour'])
    o.edit(old.HOOK,bytes.fromhex(previous['hook_detour']),bytes.fromhex(record['hook_detour']),'global_ud_bridge')
    result=o.finish(code,name=b'.v486ud',writable=False)
    path=build_ci7.DEST/'ntoskrnl.global-ud-stage7.experimental.exe';path.write_bytes(result)
    meta['components']['kernel']={**parent,'path':str(path),'candidate_sha256':sha256(result),'bytes':len(result),
        'stage7_parent_sha256':parent['candidate_sha256'],'ud_bridge7':record}
    write_json('etapa7-candidatos.json',meta)
    write_json('etapa7-puente-ud.json',{'generated_utc':utc_now(),'status':'experimental_candidate','code_bytes':len(code),**record})
    print(json.dumps({'kernel_bytes':len(result),'bridge_bytes':len(code),'bridge_rva':hex(o.rva)}))

if __name__=='__main__':main()
