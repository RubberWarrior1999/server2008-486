"""Exact-source integration operations and a small low-memory Setup launch file.

Only writes local metadata and INI. Never modifies ISO/WIM contents.
"""
from common import *
from build_bcd7 import DEST as BCD_DEST

SOURCES={
 'kernel':'45c9cb0604b9da7ba15e8824ff4b446064ab40ffa8412679a49ec16eaf36f7fc',
 'hal':'84ea2181d16c1d971d7c719603bab2f003ad611305ba9029eddd6bbd1aea275d',
 'winload':'4ac91d4633328da0da24c5c944f74132a9d882e013917c49e197b64a3a4bdee3',
 'ntdll':'e461850e92402912f022817ad66d715ed37b1ac6badf915316a761f0bcb2c7d8',
 'ci':'0f6c82603b20fd118dc70040809294e6695df9a16bfe5016de2cff9f07d7c215',
 'acpi':'54b22ba63e1da616b546992141b0c3117ba057283b8f60cb9bece203661febf3',
 'mcupdate':'582c8264dba6a2324b2d47bbf726adae52a3a45ae0bb2371b72209bb52331f23'}
BOOTMGR='2ade4419f61ebcfe6e5ebc74516fab76ffdeed1419d36f9c0744414aa32bf412'
NAMES={'ntoskrnl.exe':'kernel','halacpi.dll':'hal','winload.exe':'winload','ntdll.dll':'ntdll',
       'ci.dll':'ci','acpi.sys':'acpi','mcupdate_genuineintel.dll':'mcupdate'}

def main():
    inventory=json.loads((REPORTS/'etapa7-inventario-medios.json').read_text())
    components=json.loads((REPORTS/'etapa7-candidatos.json').read_text())['components']
    bcd=json.loads((REPORTS/'etapa7-bcd-invitado.json').read_text())
    by_bcd={r['source_sha256']:r for r in bcd['sources']};operations=[];review=[];counts={}
    for row in inventory['core_copies']:
        assert sha256(Path(row['path']).read_bytes())==row['sha256']
        target={k:row[k] for k in ['wim','index','image_path','sha256']};name=Path(row['image_path']).name.lower()
        component=NAMES.get(name)
        if component:
            if row['sha256']!=SOURCES[component]:
                review.append({**target,'component':component,'reason':'Different source version; offsets are not transferable.',
                    'servicing_or_rollback_copy': 'winsxs' in row['image_path'].lower()});continue
            candidate=components[component];assert sha256(Path(candidate['path']).read_bytes())==candidate['candidate_sha256']
            operations.append({**target,'component':component,'action':'preserve_verified' if component=='acpi' else 'replace_exact_source',
                'candidate':candidate['path'],'candidate_sha256':candidate['candidate_sha256']})
            counts[component]=counts.get(component,0)+1
        elif name=='bootmgr':
            if row['sha256']!=BOOTMGR:
                review.append({**target,'component':'packed_bootmgr','reason':'Different-version boot manager backup; do not apply SP2 offsets.'});continue
            p=components['bootmgr']['packed_bootmgr']
            operations.append({**target,'component':'packed_bootmgr','action':'replace_exact_source','candidate':p['path'],'candidate_sha256':p['sha256']})
        elif name in ['bcd','bcd-template']:
            p=by_bcd[row['sha256']]
            operations.append({**target,'component':'bcd','action':'replace_exact_source','candidate':p['candidate_path'],'candidate_sha256':p['candidate_sha256']})
        elif name in ['hal.dll','halmacpi.dll','halmps.dll','halapic.dll']:
            review.append({**target,'component':'unselected_hal','reason':'Use explicit halacpi.dll override; this HAL variant was not patched.'})
    for kind,index in [('boot',1),('boot',2),('install',1)]:
        for name in ['kernel','hal','winload','ntdll','ci','acpi','mcupdate']:
            matches=[r for r in operations if r['wim']==kind and r['index']==index and r['component']==name]
            assert matches,(kind,index,name)
    ini=PLAN/'candidatos-etapa7/winpeshl.ini'
    ini.write_bytes(b'[LaunchApps]\r\n%SYSTEMDRIVE%\\sources\\setup.exe, /nosyscheck\r\n')
    # Confirm the referenced executable exists in each WinPE index; do not launch Setup on the host.
    setup_presence=[]
    for index in [1,2]:
        rows=[json.loads(s) for s in (PLAN/f'evidencias/etapa7-boot-{index}-inventario.jsonl').read_text().splitlines()]
        found=[r for r in rows if r['path'].lower()=='sources\\setup.exe']
        if found:setup_presence.append(index)
    assert 2 in setup_presence
    launch=[{'wim':'boot','index':i,'image_path':'Windows\\System32\\winpeshl.ini','action':'add',
        'candidate':str(ini),'candidate_sha256':sha256(ini.read_bytes())} for i in setup_presence]
    write_json('etapa7-plan-integracion-medios.json',{'generated_utc':utc_now(),'status':'exact_source_operations_prepared',
        'source_iso_sha256':inventory['iso_sha256'],'audited_core_paths':len(inventory['core_copies']),
        'operations':operations,'component_copy_counts':counts,'review_required':review,'setup_launch_operations':launch,
        'setup_launch_policy':'One sources\\setup.exe /nosyscheck; no second Setup, RecEnv or parallel shell launched.',
        'setup_startup_configuration_format_source':'https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/winpeshlini-reference-launching-an-app-when-winpe-starts',
        'setup_command_previously_used_in_overdrive_experiment':True,'setup_256mb_or_real_ini_execution_validated':False,
        'lfh_policy':'No IFEO repair is injected. The existing ntdll ISA candidate leaves LFH admission unchanged; clean A/B still required.',
        'autounattend_policy':'Do not reuse the source answer file/product key automatically; create a separate audited answer file if needed.',
        'applied_to_media':False,'disk_vm_iso_or_wim_created':False,
        'servicing_policy':'Different-version backup components remain explicitly unresolved; disable neither WRP nor servicing silently.',
        'platform_gates':['Confirm final installed BCD and HAL selection survive Setup and restart.',
            'Validate early boot, real MM/MDLs, hardware IRQs, CI policy and missing-ISA paths on the target CPU.',
            'Prove blank disk -> Setup -> OOBE -> login -> desktop -> restart without manual repairs.',
            'Perform clean LFH A/B before deciding whether a heap runtime modification is necessary.']})
    print(json.dumps({'status':'exact_source_operations_prepared','operations':len(operations),'launch_indices':setup_presence,
        'review_required':len(review),'component_counts':counts}))

if __name__=='__main__':main()
