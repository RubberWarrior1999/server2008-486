"""Record r11 clean-target launch without claiming Setup completion."""
import json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from common import PLAN

RUN=PLAN/'ejecuciones/20261128-I486-advanced-first'

def main():
    proof=json.loads((RUN/'r11-process-identity.json').read_text(encoding='utf-8-sig'))
    empty=json.loads((RUN/'r11-empty-disk.json').read_text())
    media=json.loads((RUN/'media-r11-integration.json').read_text())
    assert empty['status']=='empty_disk_fully_verified' and empty['all_zero_bytes_checked']==empty['bytes']==21474754560
    assert media['status']=='candidate_r11_integrated_and_verified'
    config=(RUN/'86box.cfg').read_text(encoding='utf-8-sig')
    for line in ['machine = hot433a','cpu_family = idx4','cpu_multi = 3','cpu_speed = 100000000',
        'cpu_use_dynarec = 0','mem_size = 262144','hdd_01_fn = disk.img','cdrom_01_type = 86dvd',
        'cdrom_01_image_path = '+media['output_iso'].replace('\\','/')]:
        assert line in config.splitlines(),line
    p=RUN/'ejecucion.json';record=json.loads(p.read_text(encoding='utf-8-sig'))
    assert record['active_revision']=='r11' and record['current_trial_pid']==proof['pid']
    record['phase']='r11_clean_target_dvd_boot_started'
    record['notes']='User closed failed r10. Its disk and stopped platform snapshot were retained. Fresh r11 disk fully checked zero; r11 ISO verified and selected in ATAPI DVD. One new DX4-100 interpreter/256MiB process launched. GRUB installer DVD chainloader observed. Setup completion, OOBE, desktop and normal restart remain pending.'
    record['evidence_paths']=list(dict.fromkeys(record['evidence_paths']+[
        'r11-empty-disk.json','r11-process-identity.json','r10-stopped-platform-before-r11',
        'media-r11-integration.json','setup-r11-86box.log']))
    record['runtime_evidence_r11'].update({'process_identity_recorded':True,
        'process_started_utc':proof['created_utc'],'emulator_sha256':proof['executable_sha256'],
        'dvd_installer_chainloader_observed':True,'clean_install_pass':False})
    boot_path=RUN/'r11-bootmgr-state.json'
    if boot_path.exists():
        boot=json.loads(boot_path.read_text())
        assert boot['pid']==proof['pid'] and boot['image_identity_checked'] and boot['initialized']
        record['phase']='r11_bootmgr_loaded_timer_initialized'
        record['runtime_evidence_r11'].update({'bootmgr_identity_checked':True,
            'bootmgr_timer_initialized':True,'bootmgr_observed_utc':boot['observed_utc'],
            'bootmgr_ticks_at_observation':boot['total_ticks']})
        record['evidence_paths']=list(dict.fromkeys(record['evidence_paths']+[
            'r11-loaded-images.json','r11-bootmgr-state.json']))
    p.write_text(json.dumps(record,indent=2),encoding='utf-8')
    (RUN/'ejecucion-r11-start.json').write_text(json.dumps(record,indent=2),encoding='utf-8')
    csv=RUN/'hitos.csv';text=csv.read_text(encoding='utf-8')
    if ',r11_process_start,' not in text:
        text+=f'20261128-I486-advanced-first,r11_process_start,{proof["created_utc"]},,r11-process-identity.json,exact,,Fresh disk fully zero verified; failed r10 disk preserved; r11 DVD; same DX4 interpreter platform\n'
        csv.write_text(text,encoding='utf-8')
    for name,line in {
        'README.md':'**Estado actual, 29 de noviembre, Caracas:** prueba limpia r11 iniciada con disco nuevo de 20 GB verificado íntegramente a cero, DX4-100, intérprete y 256 MiB. Se observó el arranque del instalador desde el DVD r11. El disco fallido r10 y su configuración se conservan. La ISO incorpora el checksum corregido de BOOTMGR y pasó las comprobaciones del medio. Superar el fallo anterior, completar Setup, OOBE, escritorio y reinicio siguen pendientes. [Registro ES/EN](implementacion/BOOTMGR-R11-20261129.md).',
        'README-EN.md':'**Current status, November 29, Caracas:** clean r11 trial started on a fresh 20 GB target verified entirely zero, with DX4-100, interpreter and 256 MiB. The r11 DVD installer chainloader was observed. Failed r10 disk and platform settings were retained. The ISO includes the BOOTMGR envelope-checksum correction and passed media verification. Passing the previous failure point, completed Setup, OOBE, desktop and restart remain pending. [ES/EN record](implementacion/BOOTMGR-R11-20261129.md).'
    }.items():
        p=PLAN/name;parts=p.read_text(encoding='utf-8').split('\n\n',2)
        p.write_text(parts[0]+'\n\n'+line+'\n\n'+parts[2],encoding='utf-8')
    p=PLAN/'implementacion/BOOTMGR-R11-20261129.md';text=p.read_text(encoding='utf-8')
    marker='## Inicio de prueba limpia r11 / Clean r11 trial started'
    if marker not in text:
        text+='\n\n'+marker+'\n\n'
        text+=f'Proceso / Process PID {proof["pid"]}, inicio / start `{proof["created_utc"]}` (29nov08:29:44 Caracas). El usuario cerró r10 antes de los cambios. / The user closed r10 before disk/configuration changes.\n\n'
        text+=f'Disco r10 conservado / retained: `disk-r10-boot-servicing-failed.img`, SHA-256 `{empty["failed_r10_disk_sha256"]}`. Nuevo disco / new target: {empty["bytes"]} bytes, todos leídos y verificados a cero / every byte read and checked zero, SHA-256 `{empty["new_disk_sha256"]}`. Evidencia / evidence: `r11-empty-disk.json`.\n\n'
        text+='Se conservó además una copia de la configuración/NVRAM r10 antes del arranque. La nueva VM mantiene HOT-433A, DX4-100, intérprete, 256 MiB y DVD ATAPI. GRUB inició la entrada de instalación del DVD. No hubo parches de RAM ni reparación del sistema instalado. Aún no se acredita superar el fallo de r10 ni completar la instalación. / The stopped r10 configuration/NVRAM was also retained. The new VM keeps the same platform and selects r11 in its ATAPI DVD. GRUB started the installer entry. No RAM patches or installed-system repairs were made. Passing the r10 failure point and completed installation remain unvalidated.\n'
        p.write_text(text,encoding='utf-8')
    if boot_path.exists() and '### BOOTMGR r11 cargado / loaded' not in text:
        text+='\n\n### BOOTMGR r11 cargado / loaded\n\n'
        text+=f'Lectura sin modificar la VM / read-only observation: `{boot["observed_utc"]}`. Identidad de aplicación y hooks r10 heredados comprobados, reloj inicializado con {boot["total_ticks"]} ticks. / Loaded application identity and inherited r10 hooks match; paired clock initialized. Evidencia / evidence: `r11-bootmgr-state.json`. Esto no acredita todavía Setup ni superar el error193. / Setup and passing error193 remain unvalidated.\n'
        p.write_text(text,encoding='utf-8')
    print(json.dumps({'status':'r11_clean_trial_launch_recorded','pid':proof['pid'],'start_utc':proof['created_utc']}))

if __name__=='__main__':main()
