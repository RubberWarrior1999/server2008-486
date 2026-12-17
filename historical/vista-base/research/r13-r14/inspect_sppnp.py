"""Locate Vista's native PnP specialization module for reboot diagnosis."""
from common import *
from wim_read import Wim
import pefile

parent=json.loads((PLAN/'ejecuciones/20261128-I486-advanced-first/media-r12-integration.json').read_text())
source=next(r for r in parent['wims'] if r['wim']=='install')['path'];results=[]
with Wim(source) as w:
    h=w.image(1)
    for path in ['Windows/System32/sppnp.dll','Windows/System32/ndis.dll']:
        try:raw=w.read(h,path)
        except OSError as e:results.append({'path':path,'error':str(e)});continue
        dest=SOURCES/('Vista-'+path.rsplit('/',1)[-1])
        if dest.exists():assert dest.read_bytes()==raw
        else:dest.write_bytes(raw)
        pe=pefile.PE(data=raw)
        exports={e.name.decode():e.address for e in getattr(pe,'DIRECTORY_ENTRY_EXPORT',[]).symbols if e.name} if hasattr(pe,'DIRECTORY_ENTRY_EXPORT') else {}
        results.append({'path':path,'source':str(dest),'sha256':sha(raw),'exports':exports,'modified':False})
report('sppnp-module.json',{'components':results});print(json.dumps(results))
