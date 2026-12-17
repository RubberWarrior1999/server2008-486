"""Retry unfinished Setup, without setting any completion flag to success."""
from prepare_media import *
from guest_hive import Hive
import shutil

def main():
    source=ROOT/'retry/readback/p1-0-SYSTEM';target=ROOT/'hives/retry-SYSTEM';assert not target.exists()
    edits=[]
    with Hive(source) as h:
        def edit(key,name,old,new):
            kind,data=h.get(key,name);assert kind==4 and int.from_bytes(data,'little')==old
            h.put(key,name,4,new.to_bytes(4,'little'));edits.append({'key':key,'value':name,'before':old,'after':new})
        edit('Setup\\Status\\ChildCompletion','setup.exe',1,0)
        for control in h.children(''):
            if control.startswith('ControlSet'):
                key=control+'\\Control\\CrashControl'
                try:kind,data=h.get(key,'AutoReboot')
                except OSError:continue
                if kind==4 and int.from_bytes(data,'little')==1:edit(key,'AutoReboot',1,0)
        for key,name,value in [('Setup','SystemSetupInProgress',1),('Setup','OOBEInProgress',1),('Setup\\Status\\SysprepStatus','GeneralizationState',4)]:
            kind,data=h.get(key,name);assert kind==4 and int.from_bytes(data,'little')==value
        h.save(target)
    with Hive(target) as h:
        for e in edits:assert int.from_bytes(h.get(e['key'],e['value'])[1],'little')==e['after']
    report('retry-hive.json',{'source':str(source),'source_sha256':digest(source),'path':str(target),'sha256':digest(target),'edits':edits,'setup_completion_forced':False,'setup_phase_unchanged':True,'accounts_and_credentials_unchanged':True})
    (ROOT/'retry-plan.json').write_text(json.dumps({'writes':[{'guest_path':'/Windows/System32/config/SYSTEM','source':str(target),'sha256':digest(target),'expected_old_sha256':digest(source)}]},indent=2))
    src=ROOT/'checkpoint';dest=ROOT/'retry';shutil.copytree(src/'nvr',dest/'nvr')
    for name in ('86box.cfg','86box_global.cfg'):shutil.copyfile(src/name,dest/name)
    print(json.dumps({'retry_marker':'setup.exe:1->0','completion_not_forced':True,'AutoReboot':0}))

if __name__=='__main__':main()
