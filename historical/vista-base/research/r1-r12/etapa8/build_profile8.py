"""Build a fixed-SP2 integration policy; preserve legacy backups and signed metadata."""
from pathlib import Path
import sys,copy,base64
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from common import *
from offline_hive7 import Hive
import build_bcd7

DEST=PLAN/'candidatos-etapa8'
ALIASES={'kernel':'nt486krn.exe','hal':'hal486.dll'}

def main():
    inventory=json.loads((REPORTS/'etapa7-inventario-medios.json').read_text())
    parent=json.loads((REPORTS/'etapa7-plan-integracion-medios.json').read_text())
    metadata=json.loads((REPORTS/'etapa8-fuentes-servicing.json').read_text())
    components=json.loads((REPORTS/'etapa7-candidatos.json').read_text())['components']
    DEST.mkdir(exist_ok=True);(DEST/'bcd').mkdir(exist_ok=True)
    source_by_hash={r['sha256']:r['path'] for r in inventory['core_copies']}
    # Guard against corrupt or mismatched manifest/payload identities.
    manifest_matches=[];manifest_covered=set()
    for doc in metadata['xml_metadata']:
        for payload in doc.get('target_files',[]):
            name=payload['attributes']['name'];digests=[x['text'] for x in payload['nested_hashes'] if x['tag']=='DigestValue']
            for value in digests:
                binary=base64.b64decode(value,validate=True)
                if len(binary)!=32:raise ValueError('Unexpected component digest format')
                digest=binary.hex()
                if digest in source_by_hash:
                    assert sha256(Path(source_by_hash[digest]).read_bytes())==digest
                    manifest_covered.add(digest)
                    manifest_matches.append({'manifest':doc['image_path'],'file':name,'payload_sha256':digest})
    decisions=[]
    for row in metadata['backup_paths']:
        inf_parent=str(Path(row['image_path']).parent).lower()
        inf=[x for x in metadata['driver_inf_metadata'] if str(Path(x['image_path']).parent).lower()==inf_parent]
        assert row['sha256'] in manifest_covered or inf,(row['image_path'],'No matching source manifest/INF')
        decisions.append({**row,'disposition':'preserve_original_bytes',
            'evidence':'exact component-manifest digest' if row['sha256'] in manifest_covered else 'same-package INF DriverVer and exact PE hash',
            'driver_version':inf[0]['driverver'] if inf else None,
            'eligible_as_486_runtime':False,'activation_policy':'Reject promotion into an active path; this profile is fixed to SP2.',
            'rollback_policy':'An RTM/SP1 rollback needs its own separately implemented and tested port; no cross-version substitution.'})
    manifest_mismatches=[]
    for match in manifest_matches:
        replacements=[x for x in parent['operations'] if x['wim']=='install' and x['index']==1
            and x['sha256']==match['payload_sha256'] and x['component'] not in ALIASES
            and x['candidate_sha256']!=x['sha256']]
        if replacements:manifest_mismatches.append({**match,'candidate_sha256':replacements[0]['candidate_sha256'],
            'consequence':'The original signed manifest describes the original bytes; SFC/CBS may report or restore this experimental canonical file.'})
    policy=dict(build_bcd7.LOADER)
    policy['22000011']=(1,(ALIASES['kernel']+'\0').encode('utf-16le'))
    policy['22000012']=(1,(ALIASES['hal']+'\0').encode('utf-16le'))
    bcd_sources=json.loads((REPORTS/'etapa7-bcd-invitado.json').read_text())['sources'];bcd={}
    for row in bcd_sources:
        source=Path(row['source']);assert sha256(source.read_bytes())==row['source_sha256']
        output=DEST/'bcd'/(row['source_sha256'][:16]+'.BCD');tmp=output.with_suffix('.BCD.tmp')
        if tmp.exists():tmp.unlink()
        with Hive(source) as hive:
            before=hive.snapshot();expected=copy.deepcopy(before)
            for guid,obj in before.items():
                typ=int.from_bytes(obj['type'][1],'little')
                edits=policy if typ in [0x10200003,0x20200003] else build_bcd7.POLICY if typ==0x10100002 else {}
                for element,(kind,data) in edits.items():
                    hive.put('Objects\\'+guid+'\\Elements\\'+element,'Element',kind,data)
                    expected[guid]['elements'][element]=(kind,data)
            hive.check(hive.api.ORSaveHive(hive.h,str(tmp),6,0))
        with Hive(tmp) as hive:assert hive.snapshot()==expected
        tmp.replace(output);bcd[row['source_sha256']]={'path':str(output),'sha256':sha256(output.read_bytes())}
    aliases={}
    for component,name in ALIASES.items():
        source=components[component];data=Path(source['path']).read_bytes();assert sha256(data)==source['candidate_sha256']
        target=DEST/name;target.write_bytes(data)
        aliases[component]={'path':str(target),'sha256':sha256(data),'bytes':len(data),'name':name,
            'identical_to_stage7_candidate':True}
    originals={(r['wim'],r['index'],r['image_path']):r for r in inventory['core_copies']}
    operations=[]
    for row in parent['operations']:
        source=originals[(row['wim'],row['index'],row['image_path'])]
        current={'profile':f"{row['wim']}:{row['index'] or 0}",'image_path':row['image_path'],
            'component':row['component'],'source_path':source['path'],'source_sha256':source['sha256'],
            'admitted_sha256':[source['sha256'],row['candidate_sha256']]}
        if row['component'] in ALIASES:
            current.update(action='preserve_canonical_source',desired_path=source['path'],desired_sha256=source['sha256'])
        elif row['component']=='bcd':
            current.update(action='replace_exact_source',desired_path=bcd[row['sha256']]['path'],desired_sha256=bcd[row['sha256']]['sha256'])
        else:current.update(action=row['action'],desired_path=row['candidate'],desired_sha256=row['candidate_sha256'])
        current['admitted_sha256']=sorted(set(current['admitted_sha256']+[current['desired_sha256']]))
        operations.append(current)
    for profile in ['boot:1','boot:2','install:1']:
        for component,item in aliases.items():
            operations.append({'profile':profile,'image_path':'Windows\\System32\\'+item['name'],'component':component+'_private',
                'action':'add_private_alias','desired_path':item['path'],'desired_sha256':item['sha256'],
                'admitted_sha256':[item['sha256']],'absent_allowed':True})
    preserve=[]
    for row in metadata['backup_paths']:
        preserve.append({'profile':'install:1','image_path':row['image_path'],'source_path':row['source_path'],
            'sha256':row['sha256'],'reason':'legacy_payload_not_ported_or_activated'})
    for row in parent['review_required']:
        if row['component']=='unselected_hal':
            source=originals[(row['wim'],row['index'],row['image_path'])]
            preserve.append({'profile':f"{row['wim']}:{row['index']}",'image_path':row['image_path'],
                'source_path':source['path'],'sha256':source['sha256'],'reason':'unselected_hal_private_override_required'})
    for row in metadata['files']:
        preserve.append({'profile':'install:1','image_path':row['image_path'],'source_path':row['path'],'sha256':row['sha256'],
            'reason':'unmodified_component_package_or_inf_metadata'})
    # The launch file is a separate required addition on the Setup image.
    for row in parent['setup_launch_operations']:
        operations.append({'profile':f"{row['wim']}:{row['index']}",'image_path':row['image_path'],'component':'setup_launch',
            'action':'add_setup_launch','desired_path':row['candidate'],'desired_sha256':row['candidate_sha256'],
            'admitted_sha256':[row['candidate_sha256']],'absent_allowed':True})
    known_legacy={r['sha256']:{'component':r['component'],'version':r['pe_file_version'] or r['component_version_from_path']} for r in decisions}
    assert len(decisions)==10 and sum(x['reason']=='unselected_hal_private_override_required' for x in preserve)==11
    report={'generated_utc':utc_now(),'status':'fixed_sp2_profile_prepared','schema':1,'baseline':'Vista SP2 x86 6.0.6002.18005',
        'source_iso_sha256':inventory['iso_sha256'],'aliases':aliases,'operations':operations,'preserve':preserve,
        'legacy_decisions':decisions,'known_legacy_hashes':known_legacy,'manifest_payload_matches':manifest_matches,
        'remaining_experimental_manifest_mismatches':manifest_mismatches,
        'bcd_candidates':bcd,'legacy_rollback_supported':False,'unselected_hal_decision':'Preserve; never select instead of private hal486.dll.',
        'kernel_hal_canonical_files_and_stores_preserved':True,
        'remaining_canonical_patched_components':['winload','ntdll','ci','mcupdate','packed_bootmgr'],
        'servicing_contract':['Preserve RTM/SP1 backups, INF files, manifests and catalogs byte-for-byte.',
            'Do not write an SP2 candidate under an older version identity or modify signed metadata to hide a mismatch.',
            'Default guard is read-only; optional reapply admits only exact known SP2/stage7/stage8 bytes in a registered research tree.',
            'Reject legacy/unknown active files, changed preservation files and pending CBS work before any reapply.',
            'Private names avoid the enumerated INF destination collisions; they do not prevent BCD repair/reset or prove boot acceptance.',
            'Remaining modified canonical files may be detected/restored by SFC/CBS; offline guard is not an automatic guest repair hook.'],
        'all_21_previous_review_entries_have_explicit_disposition':len(decisions)==10,
        'legacy_runtime_compatibility_claimed':False,'windows_servicing_engine_executed':False,
        'applied_to_iso_wim_or_disk':False,'platform_boot_acceptance':False}
    write_json('etapa8-perfil-servicing.json',report)
    print(json.dumps({'status':report['status'],'legacy_paths':len(decisions),'unique_legacy_streams':len(known_legacy),
        'operations':len(operations),'preservation_paths':len(preserve),'manifest_payload_matches':len(manifest_matches)}))

if __name__=='__main__':main()
