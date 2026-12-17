from common import *
from wim_read import Wim
parent=json.loads((PLAN/'ejecuciones/20261128-I486-advanced-first/media-r12-integration.json').read_text())
source=next(r for r in parent['wims'] if r['wim']=='install')['path'];results=[]
with Wim(source) as w:
    h=w.image(1)
    for path in ['Windows/System32/oobe/setup.exe','Windows/System32/oobe/windeploy.exe','Windows/System32/sysprep/sppnp.dll','Windows/System32/spwizeng.dll']:
        try:raw=w.read(h,path)
        except OSError as error:results.append({'path':path,'error':str(error)});continue
        dest=SOURCES/('Vista-'+path.rsplit('/',1)[-1]);dest.write_bytes(raw)
        keys=[]
        for word in ['ChildCompletion','setup.exe','Status','restarted unexpectedly']:
            for encoding in ('ascii','utf-16le'):
                if word.encode(encoding).lower() in raw.lower():keys.append(word+':'+encoding)
        results.append({'path':path,'source':str(dest),'sha256':sha(raw),'strings':keys})
report('setup-components.json',{'components':results});print(json.dumps(results))
