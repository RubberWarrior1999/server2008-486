"""Record verified r11 media separately from the still-open failed r10 trial."""
import json
from pathlib import Path
import build_media_r8 as builder
from common import PLAN,utc_now

RUN=builder.RUN

def main():
    media=json.loads((RUN/'media-r11-integration.json').read_text())
    assert media['status']=='candidate_r11_integrated_and_verified'
    assert builder.previous.digest(media['output_iso'])==media['output_sha256']
    assert [(w['wim'],[i['changed_paths'] for i in w['images']]) for w in media['wims']]==[('boot',[1,1]),('install',[2])]
    tests=json.loads((RUN/'bootmgr-envelope-r11-tests.json').read_text())
    logs=json.loads((RUN/'r10-overnight-panther/logs-report.json').read_text())
    path=RUN/'ejecucion.json';record=json.loads(path.read_text())
    assert record['active_revision']=='r10'
    record['status']='setup_failed_vm_preserved'
    record['phase']='r10_first_stage_boot_file_servicing_failed'
    record['notes']='r10 applied the Windows image and processed components/drivers, then Setup failed to service boot files with GLE193 before the first reboot. Stale packed BOOTMGR resource-envelope checksum reproduced with real bfsvc validator; corrected r11 ISO verified separately. No r11 VM started or guest/disk repair performed.'
    evidence=['r10-overnight-boot-next-phase-error.png','r10-overnight-panther/logs-report.json',
        'r10-overnight-panther/2-setuperr.log','r10-overnight-panther/3-setupact.log',
        'bootmgr-envelope-r11-tests.json','bootmgr-r11-components.json','media-r11-integration.json']
    record['evidence_paths']=list(dict.fromkeys(record['evidence_paths']+evidence))
    failure={'revision':'r10','kind':'Setup dialog; not a bugcheck',
        'observed_by_utc':logs['observed_utc'],'stage':'End of first stage; before first reboot',
        'code':193,'functions':['Callback_MoveBootFiles','Callback_CopyBootFiles'],
        'guest_log_time':'1980-01-01 04:24:18; guest RTC time, not host wall clock',
        'cause':'Packed BOOTMGR resource-envelope PE checksum stale after recompression',
        'candidate_fix':'bootmgr-envelope-r11-tests.json','runtime_fix_validated':False,
        'evidence':evidence[:5],'vm_preserved_open':True}
    record['later_failures']=[f for f in record['later_failures'] if f.get('revision')!='r10']+[failure]
    record['runtime_evidence_r10'].update({'image_application_completed_logs':True,
        'component_driver_processing_completed_logs':True,'boot_file_servicing_error':193,
        'first_reboot_reached':False,'second_stage_started':False,'clean_install_pass':False})
    record['prepared_next_media']={'revision':'r11','path':media['output_iso'],
        'sha256':media['output_sha256'],'integration_report':'media-r11-integration.json',
        'isolated_validator_pass':True,'runtime_boot_validated':False,'clean_install_validated':False}
    path.write_text(json.dumps(record,indent=2),encoding='utf-8')
    (RUN/'ejecucion-r10-result.json').write_text(json.dumps(record,indent=2),encoding='utf-8')
    texts={
        'README.md':'**Estado actual, 29 de noviembre, Caracas:** r10 terminó de aplicar la imagen, pero Setup falló al preparar el arranque (GLE 193), antes del primer reinicio. Se reprodujo el rechazo del checksum del contenedor BOOTMGR con el verificador original de Vista y se corrigió. La ISO r11 está integrada y verificada en Descargas; instalación limpia, segunda etapa, OOBE, escritorio y reinicio siguen pendientes. VM y disco r10 conservados sin reparación. [Diagnóstico y corrección ES/EN](implementacion/BOOTMGR-R11-20261129.md).',
        'README-EN.md':'**Current status, November 29, Caracas:** r10 completed image application but Setup failed to service boot files (GLE 193), before the first reboot. The stale BOOTMGR resource-envelope checksum rejection was reproduced with Vista\'s original validator and corrected. The r11 ISO is integrated and verified in Downloads; clean installation, second stage, OOBE, desktop and restart remain pending. The r10 VM and disk are preserved without repair. [ES/EN diagnosis and fix](implementacion/BOOTMGR-R11-20261129.md).'}
    for name,line in texts.items():
        p=PLAN/name;text=p.read_text(encoding='utf-8');parts=text.split('\n\n',2)
        assert parts[1].startswith('**')
        p.write_text(parts[0]+'\n\n'+line+'\n\n'+parts[2],encoding='utf-8')
    marker='### r11: checksum del contenedor BOOTMGR / BOOTMGR envelope checksum'
    stage=PLAN/'implementacion/ETAPA11-20261128.md';text=stage.read_text(encoding='utf-8')
    if marker not in text:
        text+='\n\n'+marker+'\n\n[Diagnóstico completo ES/EN](BOOTMGR-R11-20261129.md). r10 aplicó la imagen, pero falló con GLE193 al servir archivos de arranque antes del primer reinicio. El verificador original bfsvc rechaza r10 y acepta r11; diez casos aislados pasan. Se cambian solo dos bytes del checksum del PE de recursos; aplicación y flujo comprimido intactos. / r10 applied the image, then failed to service boot files before the first reboot. Real bfsvc validation rejects r10 and accepts r11. Only two envelope-checksum bytes change; inner runtime is unchanged.\n\n'
        text+=f'ISO r11: `{media["output_iso"]}`, {media["output_bytes"]} bytes, SHA-256 `{media["output_sha256"]}`. Ambos WIM e índices, copias seleccionadas/preservadas, 729 archivos en ambos espacios de nombres y catálogo El Torito verificados. / Both WIMs, image indices, selected/preserved paths, 729 files in both namespaces and El Torito catalog verified.\n\n'
        text+='No se arrancó r11 ni se reparó el disco r10. La validación de instalación limpia completa sigue pendiente. / r11 has not been booted; the r10 disk was not repaired. Complete clean-install validation remains pending.\n'
        stage.write_text(text,encoding='utf-8')
    csv=RUN/'hitos.csv';text=csv.read_text(encoding='utf-8')
    rows=[('r10_boot_file_servicing_error193',logs['observed_utc'],'r10-overnight-panther/logs-report.json','logs_recovered_readonly','Image applied; boot servicing failed; before first reboot; guest timestamps not host time'),
          ('r11_bootmgr_validator_pass',tests['generated_utc'],'bootmgr-envelope-r11-tests.json','isolated_real_validator','Original accepted; r10 rejected; r11 accepted; four negative controls rejected'),
          ('r11_media_verified',utc_now(),'media-r11-integration.json','media_integrity','Five selected BOOTMGR copies fixed; runtime and clean installation pending')]
    for event,stamp,ev,kind,note in rows:
        if ','+event+',' not in text:text+=f'20261128-I486-advanced-first,{event},{stamp},,{ev},{kind},,{note}\n'
    csv.write_text(text,encoding='utf-8')
    print(json.dumps({'status':'r11_documented','iso':media['output_iso'],'sha256':media['output_sha256']}),flush=True)

if __name__=='__main__':main()
