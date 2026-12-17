"""Prepare guest BCD copies using Offreg; no live registry/BCD APIs are used."""
from common import *
from offline_hive7 import Hive
import copy

DEST=PLAN/'candidatos-etapa7/bcd'
POLICY={'16000048':(3,b'\1'),'16000049':(3,b'\0')}
LOADER={**POLICY,'25000020':(3,(2).to_bytes(8,'little')),
        '25000021':(3,(2).to_bytes(8,'little')),'25000061':(3,(1).to_bytes(8,'little')),
        '22000011':(1,'ntoskrnl.exe\0'.encode('utf-16le')),
        '22000012':(1,'halacpi.dll\0'.encode('utf-16le')),'26000010':(3,b'\0')}

def main():
    DEST.mkdir(exist_ok=True);inventory=json.loads((REPORTS/'etapa7-inventario-medios.json').read_text())
    sources={}
    for row in inventory['core_copies']:
        if Path(row['image_path']).name.lower() in ['bcd','bcd-template']:
            sources.setdefault(row['sha256'],{'source':row['path'],'targets':[]})['targets'].append(
                {k:row[k] for k in ['wim','index','image_path']})
    results=[]
    for digest,row in sources.items():
        source=Path(row['source']);assert sha256(source.read_bytes())==digest
        output=DEST/(digest[:16]+'.BCD');temporary=output.with_suffix('.BCD.tmp')
        if temporary.exists():temporary.unlink()
        with Hive(source) as hive:
            before=hive.snapshot();expected=copy.deepcopy(before);changes=[]
            for guid,obj in before.items():
                kind=int.from_bytes(obj['type'][1],'little')
                policy=LOADER if kind in [0x10200003,0x20200003] else POLICY if kind==0x10100002 else {}
                for element,(typ,data) in policy.items():
                    hive.put('Objects\\'+guid+'\\Elements\\'+element,'Element',typ,data)
                    expected[guid]['elements'][element]=(typ,data)
                if policy:changes.append({'object':guid,'object_type':hex(kind),'elements':list(policy)})
            assert changes and any(len(c['elements'])==len(LOADER) for c in changes)
            hive.save(temporary)
        with Hive(temporary) as check:assert check.snapshot()==expected
        temporary.replace(output)
        assert sha256(source.read_bytes())==digest
        results.append({**row,'source_sha256':digest,'candidate_path':str(output),'candidate_sha256':sha256(output.read_bytes()),
            'bytes':output.stat().st_size,'changes':changes,'only_expected_object_values_changed':True,
            'preserved_devices_paths_defaults_and_inheritance':True,'offline_hive_reopened_and_validated':True})
    write_json('etapa7-bcd-invitado.json',{'generated_utc':utc_now(),'status':'offline_candidates_verified',
        'sources':results,'host_bcd_or_registry_modified':False,'offline_library':'C:\\Windows\\System32\\offreg.dll',
        'target_hive_os_version':'6.0','testsigning':False,'nointegritychecks':True,'nx':'AlwaysOff','pae':'ForceDisable',
        'numproc':1,'hal':'halacpi.dll','kernel':'ntoskrnl.exe','detecthal':False,
        'policy_scope':'Diagnostic guest only; modified core binaries do not carry valid Microsoft signatures.',
        'actual_boot_library_hive_parse_and_installed_entry_generation_validated':False,
        'limitations':['Template options are prepared, but Setup propagation to its final BCD still requires a real installation.',
            'No successful signature-policy or full Windows boot is inferred from an offline hive round trip.']})
    print(json.dumps({'status':'offline_candidates_verified','unique_guest_hives':len(results),'mapped_source_copies':sum(len(x['targets']) for x in results)}))

if __name__=='__main__':main()
