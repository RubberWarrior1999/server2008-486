"""Capture a tiny original Setup launch configuration from the read-only source."""
from common import *
from wim_read7 import Wim

def main():
    mount=json.loads((PLAN/'evidencias/etapa7-iso-mount.json').read_text(encoding='utf-8-sig'))
    root=Path(mount['volume_path']);rows=[]
    for index in [1,2]:
        with Wim(root/'sources/boot.wim') as w:
            h=w.image(index)
            for path in ['Windows\\System32\\winpeshl.ini','Windows\\System32\\startnet.cmd']:
                try:data=w.read(h,path,limit=65536)
                except OSError as error:
                    if error.winerror not in [2,3]:raise
                    rows.append({'index':index,'path':path,'present':False});continue
                target=PLAN/'fuentes-medios-etapa7'/('boot-'+str(index)+'-'+Path(path).name)
                target.write_bytes(data);rows.append({'index':index,'path':path,'present':True,'source_path':str(target),
                    'sha256':sha256(data),'text':data.decode('utf-16' if data.startswith(b'\xff\xfe') else 'ascii')})
    write_json('etapa7-configuracion-setup-original.json',{'generated_utc':utc_now(),'status':'read_only_capture_pass','files':rows})
    print(json.dumps(rows))

if __name__=='__main__':main()
