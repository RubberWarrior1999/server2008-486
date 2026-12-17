"""Guard the two native SHA CPUID probes in exact Vista CI.dll."""
from common import *
import build_stage4 as old
from build_stage5 import ensure_header_slots
from pe_stage4 import Overlay
from vista_cx8_bridge import Code

SOURCE=PLAN/'fuentes-etapa7/bootset/CI.dll'
SOURCE_SHA='0f6c82603b20fd118dc70040809294e6695df9a16bfe5016de2cff9f07d7c215'
DEST=PLAN/'candidatos-etapa7'

def main():
    raw=SOURCE.read_bytes()
    if sha256(raw)!=SOURCE_SHA:raise ValueError('Unexpected CI source')
    o=Overlay(ensure_header_slots(raw,1));c=Code(o.rva);patches=[]
    for site in [0xd22c8,0xd22f7]:
        assert o.instructions[site].mnemonic=='cpuid'
        errors=[]
        for method in [o.detour,o.short_detour,o.backward_detour]:
            saved=(bytes(c.data),dict(c.labels),list(c.fixups),list(o.edits),list(o.relocations),set(o.removed_relocations))
            try:patches.append(method(c,site,old.cpuid_body,'sha_cpuid_id_guard'));break
            except ValueError as exc:
                data,labels,fixups,edits,relocations,removed=saved
                c.data=bytearray(data);c.labels=labels;c.fixups=fixups;o.edits=edits;o.relocations=relocations;o.removed_relocations=removed
                errors.append(str(exc))
        else:raise ValueError((hex(site),errors))
    result=o.finish(c.finish(),name=b'.v486ci',writable=False);DEST.mkdir(exist_ok=True)
    path=DEST/'CI.486-stage7.experimental.dll';path.write_bytes(result)
    meta=json.loads((REPORTS/'etapa6-candidatos.json').read_text());meta['components']['ci']={
        'path':str(path),'source_sha256':SOURCE_SHA,'candidate_sha256':sha256(result),'bytes':len(result),
        'source_path':str(SOURCE),'patches':patches,'edits':o.edits,'image_authentication_validated':False}
    acpi=json.loads((REPORTS/'etapa7-acpi-recuperado.json').read_text())
    meta['components']['acpi']={'path':acpi['path'],'source_sha256':acpi['sha256'],'candidate_sha256':acpi['sha256'],
        'bytes':acpi['bytes'],'binary_modified':False,'tested_native_paths_only':True}
    meta['generated_utc']=utc_now();meta['status']='experimental_candidates'
    write_json('etapa7-candidatos.json',meta)
    print(json.dumps({'component':'ci','bytes':len(result),'cpuid_guards':len(patches)}))

if __name__=='__main__':main()
