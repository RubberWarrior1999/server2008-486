from prepare_media import *
from guest_hive import Hive

source=ROOT/'retry/readback-mapped-helper/p1-0-SYSTEM'
assert digest(source)=='67b6599ac8e31f7223857c461935891b29190f5d433cb320b06f682886e62889'
with Hive(source) as h:
    checks=[('Setup\\Status\\ChildCompletion','setup.exe',0),('Setup\\Status\\SysprepStatus','GeneralizationState',4),('Setup','SetupPhase',4),('Setup','SetupType',2)]
    for key,name,expected in checks:
        kind,data=h.get(key,name);assert kind==4 and int.from_bytes(data,'little')==expected
report('retry-mapped-state.json',{'utc':now(),'hive_sha256':digest(source),'native_specialization_pending':True,'guest_hive_not_modified':True,'completion_forced':False,'checks':[{'key':k,'value':n,'expected':v} for k,n,v in checks]})
print(json.dumps({'native_specialization_pending':True,'guest_hive_not_modified':True}))
