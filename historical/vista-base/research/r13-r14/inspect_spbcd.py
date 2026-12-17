"""Inspect the exact Vista specialization module without modifying it."""
from common import *
from wim_read import Wim
import pefile

parent=json.loads((PLAN/'ejecuciones/20261128-I486-advanced-first/media-r12-integration.json').read_text())
source=next(r for r in parent['wims'] if r['wim']=='install')['path']
with Wim(source) as w:raw=w.read(w.image(1),'Windows/System32/spbcd.dll')
dest=SOURCES/'Vista-spbcd.dll'
if dest.exists():assert dest.read_bytes()==raw
else:dest.write_bytes(raw)
pe=pefile.PE(data=raw)
exports={e.name.decode():e.address for e in pe.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
imports={d.dll.decode():[{ 'name':i.name.decode() if i.name else i.ordinal,'iat_rva':i.address-pe.OPTIONAL_HEADER.ImageBase} for i in d.imports] for d in pe.DIRECTORY_ENTRY_IMPORT}
report('spbcd-module.json',{'source':str(dest),'sha256':sha(raw),'image_base':pe.OPTIONAL_HEADER.ImageBase,'exports':exports,'imports':imports,'modified':False})
print(json.dumps({'path':str(dest),'sha256':sha(raw),'exports':exports,'bcd_imports':{k:v for k,v in imports.items() if 'bcd' in k.lower()}}))
