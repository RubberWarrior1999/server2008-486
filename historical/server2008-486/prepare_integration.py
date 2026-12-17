"""Plan exact-input Enterprise integration without copying Vista registry hives."""
from build_support import *

def main():
    payloads = json.loads((REPORTS/'r1-payloads.json').read_text())
    launchers = json.loads((REPORTS/'r1-launchers.json').read_text())
    assert launchers['status'] == 'pass'
    plans, embedded, preserved = [], [], []
    for profile in ('486','native'):
        mapping = {}
        for name,row in payloads[profile].items():
            pinned_file(row['source'],row['sha256'])
            if row.get('source_sha1'):
                mapping[row['source_sha1']] = {**row,'component':row['component']}
        if profile == '486':
            for driver in payloads['drivers']:
                pinned_file(driver['source'],driver['sha256'])
                mapping[driver['source_sha1']] = {**driver,'component':'direct_driver'}
        launch = next(r for r in launchers['profiles'] if r['profile'] == profile)
        for kind,index in [('boot',1),('boot',2),('install',2)]:
            tree = json.loads((REPORTS/f'tree-{kind}-{index}.json').read_text())['files']
            files = [r for r in tree if not r['attrs'] & 16]
            by_path = {r['path'].replace('\\','/').lower():r for r in files}
            operations, originals, bcds = [], [], []
            def add(path,source,kind,before=None):
                row = payload_row(source,image_path=path,kind=kind)
                if before: row['before_sha1'] = before['sha1']
                operations.append(row)
            with wim_read.Wim(SOURCE/'sources'/f'{kind}.wim') as wim:
                handle = wim.image(index)
                for entry in files:
                    path = entry['path']
                    leaf = path.replace('\\','/').rsplit('/',1)[-1].lower()
                    if leaf in ('bcd','bcd-template'):
                        raw = wim.read(handle,path)
                        candidate = edit_bcd(raw,f'{profile}-{kind}-{index}-{len(bcds)}',profile)
                        bcds.append(path)
                        add(path,candidate,'Server_BCD',entry)
                    elif entry['sha1'] in mapping:
                        candidate = mapping[entry['sha1']]
                        raw = wim.read(handle,path)
                        assert hashlib.sha256(raw).hexdigest() == candidate['source_sha256'],path
                        add(path,candidate['source'],candidate['component'],entry)
                    elif leaf.endswith('.wim'):
                        embedded.append({'profile':profile,'wim':kind,'index':index,**entry})
                kernel = wim.read(handle,'Windows/System32/ntoskrnl.exe')
                hal = wim.read(handle,'Windows/System32/halacpi.dll')
                assert hashlib.sha256(kernel).hexdigest() == payloads['originals']['kernel']['sha256']
                assert hashlib.sha256(hal).hexdigest() == payloads['originals']['hal']['sha256']
                for name in (('nt486krn.exe','hal486.dll') if profile=='486' else ('halnat.dll',)):
                    add('Windows/System32/'+name,payloads[profile][name]['source'],'private_alias')
                if kind == 'boot' and index == 2:
                    add('Windows/System32/'+Path(launch['executable']['source']).name,launch['executable']['source'],'profile_launcher')
                    add('Windows/System32/winpeshl.ini',launch['winpeshl']['source'],'profile_launcher',by_path.get('windows/system32/winpeshl.ini'))
                # Keep every original Server registry hive/account/license setting.
                # Only CrashControl AutoReboot is changed in a copy for diagnosis.
                system_path = 'Windows/System32/config/SYSTEM'
                raw = wim.read(handle,system_path)
                original_system = write_once(HIVES/f'{profile}-{kind}-{index}-SYSTEM-source',raw)
                changed_system = HIVES/f'{profile}-{kind}-{index}-SYSTEM-diagnostic'
                checks = []
                with Hive(original_system) as hive:
                    for control in hive.children(''):
                        if not control.lower().startswith('controlset'): continue
                        aliases = {}
                        for name in ('lsass','ntsvcs'):
                            try:
                                typ,data = hive.get(control+'\\services\\Npfs\\Aliases',name)
                                aliases[name] = {'type':typ,'strings':data.decode('utf-16le').rstrip('\0').split('\0')}
                            except OSError as error:
                                if error.winerror not in (2,3): raise
                        checks.append({'controlset':control,'Npfs_aliases':aliases})
                        if 'lsass' in aliases:
                            assert 'samr' in aliases['lsass']['strings'] and 'lsarpc' in aliases['lsass']['strings']
                        hive.put(control+'\\Control\\CrashControl','AutoReboot',4,(0).to_bytes(4,'little'))
                    if not changed_system.exists(): hive.save(changed_system)
                with Hive(changed_system) as check:
                    for row in checks:
                        assert check.get(row['controlset']+'\\Control\\CrashControl','AutoReboot') == (4,bytes(4))
                        for name,expected in row['Npfs_aliases'].items():
                            typ,data = check.get(row['controlset']+'\\services\\Npfs\\Aliases',name)
                            assert typ==expected['type'] and data.decode('utf-16le').rstrip('\0').split('\0')==expected['strings']
                add(system_path,changed_system,'Server_SYSTEM_AutoReboot_only',by_path[system_path.lower()])
                sam_path = 'Windows/System32/config/SAM'
                sam_raw = wim.read(handle,sam_path)
                sam_file = write_once(HIVES/f'{profile}-{kind}-{index}-SAM-readonly',sam_raw)
                names = {}
                with Hive(sam_file) as hive:
                    key = 'SAM\\Domains\\Account\\Users\\Names'
                    try: account_names = hive.children(key)
                    except OSError as error:
                        if error.winerror != 2 or kind != 'boot': raise
                        account_names = []  # WinPE has an unpopulated SAM template.
                    for name in account_names:
                        typ,data = hive.get(key+'\\'+name,'')
                        assert data == b''
                        names[name] = typ
                assert names == {'Administrator':500,'Guest':501} or (kind=='boot' and not names),names
                for path in (sam_path,'Windows/System32/config/SOFTWARE','Windows/System32/config/SECURITY'):
                    originals.append({'image_path':path,'sha256':hashlib.sha256(wim.read(handle,path,limit=64*1024*1024)).hexdigest()})
                save(f'{profile}-{kind}-{index}-registry-invariants.json',{'status':'pass','native_account_defaults':names,
                     'user_accounts_added':False,'Npfs_defaults':checks,'hives_not_copied_from_other_OS':True,
                     'SOFTWARE_SAM_SECURITY_unchanged':True,'only_SYSTEM_value_changed':'ControlSet*/Control/CrashControl/AutoReboot=0'})
            assert bcds
            assert len({o['image_path'].replace('\\','/').lower() for o in operations}) == len(operations)
            plans.append({'profile':profile,'wim':kind,'source_index':index,'output_index':index if kind=='boot' else 1,
                          'operations':operations,'preserve':originals,'BCD_templates':bcds})
            print(json.dumps({'profile':profile,'image':f'{kind}:{index}','operations':len(operations),'BCD_templates':len(bcds)}),flush=True)
    assert not embedded,'Nested WIMs require a recursive plan before releasing this ISO: '+str(embedded)
    raw = (SOURCE/'boot/bcd').read_bytes()
    dvd = {profile:payload_row(edit_bcd(raw,'DVD',profile,dvd=True)) for profile in ('486','native')}
    save('r1-integration-plan.json',{'status':'prepared','target':'Server 2008 Enterprise Full','source_install_index':2,
         'output_install_index':1,'profiles':['486','native'],'images':plans,'DVD_BCD':dvd,'embedded_WIMs':embedded,
         'all_component_aliases_selected_by_original_SHA1_and_confirmed_SHA256':True,'source_WIMs_modified':False})
    print(json.dumps({'status':'prepared','images':len(plans)}),flush=True)

if __name__ == '__main__': main()
