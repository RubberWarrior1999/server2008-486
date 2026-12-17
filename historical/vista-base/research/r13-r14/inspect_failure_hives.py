from common import *
from guest_hive import Hive

folder=ROOT/'checkpoint/failure-logs-20261130-2337';result={}
with Hive(folder/'p1-4-SYSTEM') as h:
    targets={'Setup':['CmdLine','OOBEInProgress','SystemSetupInProgress','SetupPhase','SetupType','SetupSupported'],'Setup\\Status\\ChildCompletion':['setup.exe'],'Setup\\Status\\SysprepStatus':['CleanupState','GeneralizationState'],'Select':['Current','Default','LastKnownGood','Failed'],'ControlSet001\\Control\\CrashControl':['AutoReboot','CrashDumpEnabled','LogEvent','MinidumpDir','DumpFile']}
    for key,names in targets.items():
        result[key]={}
        for name in names:
            try:
                kind,data=h.get(key,name);result[key][name]={'type':kind,'value':int.from_bytes(data,'little') if kind==4 else data.decode('utf-16le',errors='replace').rstrip('\0') if kind in (1,2,7) else data.hex()}
            except OSError as error:result[key][name]={'error':error.winerror}
with Hive(folder/'p1-5-SOFTWARE') as h:
    for key,name in [('Microsoft\\Windows\\CurrentVersion\\Setup\\State','ImageState')]:
        try:kind,data=h.get(key,name);result[key]={name:data.decode('utf-16le').rstrip('\0')}
        except OSError as error:result[key]={'error':error.winerror}
report('setup-failure-hives.json',result);print(json.dumps(result))
