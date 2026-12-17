"""Extract immutable Vista shell binaries from RC5 and resolve exact public symbols."""
from prepare_media import *
import symbols

build=json.loads((ROOT/'wim-build-rc5.json').read_text());source=next(r for r in build['wims'] if r['wim']=='install')
assert digest(source['path'])==source['sha256']
with Wim(source['path']) as w:
    handle=w.image(1)
    for leaf,image_path in [('shell32.dll','Windows/System32/shell32.dll'),('shlwapi.dll','Windows/System32/shlwapi.dll'),('explorer.exe','Windows/explorer.exe')]:
        raw=w.read(handle,image_path);target=ROOT/'inputs/originals'/('Vista-'+leaf)
        if target.exists():assert target.read_bytes()==raw
        else:target.write_bytes(raw)
        try:symbols.collect('v13-shell-'+leaf,target)
        except Exception as error:print(json.dumps({'component':leaf,'symbol_collection_deferred':str(error)}),flush=True)
