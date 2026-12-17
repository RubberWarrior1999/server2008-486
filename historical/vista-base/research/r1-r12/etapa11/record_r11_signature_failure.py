"""Record the verified first-stage success and subsequent installed-loader failure."""
import json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from common import PLAN

RUN=PLAN/'ejecuciones/20261128-I486-advanced-first'
def main():
    audit=json.loads((RUN/'r11-first-reboot/audit.json').read_text())
    assert audit['setuperr_bytes']==0 and all(v['expected_candidate_match'] for v in audit['hashes'].values())
    assert any('Callback_CopyBootFiles:Successfully moved windows boot files.' in s for s in audit['selected_log_lines'])
    loaders=audit['hives'][0]['loaders']
    actual=next(o for o in loaders if o['selected']['12000002'] is not None)
    assert actual['selected']['16000048']['hex']=='01' and actual['selected']['16000049']['hex']=='00'
    assert actual['selected']['22000011']['text']=='nt486krn.exe'
    p=RUN/'ejecucion.json';r=json.loads(p.read_text(encoding='utf-8-sig'))
    assert r['active_revision']=='r11'
    r['status']='first_reboot_loader_error_vm_preserved';r['phase']='r11_installed_kernel_signature_error0428'
    r['notes']='r11 completed first-stage boot-file servicing (Panther success; empty setuperr), rebooted automatically as reported by user, and reached installed-kernel signature failure 0xc0000428 for nt486krn.exe. Five installed boot-component hashes match. Installed BCD retains nointegritychecks=on, testsigning=off and private kernel/HAL selectors. Runtime reason for enforcement despite the option remains under investigation. VM and disk unmodified and open; clean-install acceptance remains false.'
    evidence=['r11-first-reboot-signature-error.png','r11-first-reboot/read-report.json',
        'r11-first-reboot/audit.json','r11-first-reboot/loader-signature-disassembly.json',
        'r11-loaded-images-before-first-reboot.json','r11-loaded-images.json','r11-cpu-signature-error.json']
    r['evidence_paths']=list(dict.fromkeys(r['evidence_paths']+evidence))
    failure={'revision':'r11','observed_by_utc':audit['generated_utc'],
        'stage':'First reboot: installed OS loader, before kernel start','status':'0xc0000428',
        'file':'\\Windows\\System32\\nt486krn.exe','kind':'Windows Boot Manager error; not a bugcheck',
        'installed_binary_hashes_match':True,'installed_nointegritychecks':True,'installed_testsigning':False,
        'exact_enforcement_path_resolved':False,'vm_preserved_open':True,'evidence':evidence}
    r['later_failures']=[f for f in r['later_failures'] if f.get('revision')!='r11']+[failure]
    for f in r['later_failures']:
        if f.get('revision')=='r10':f['vm_preserved_open']=False;f['closed_by_user_after_evidence']=True
    r['runtime_evidence_r11'].update({'expanding_files_completed_user_reported':True,
        'installing_features_completed_user_reported':True,'installing_updates_entered_user_reported':True,
        'boot_file_servicing_succeeded_logs':True,'first_stage_completed':True,
        'automatic_first_reboot_user_reported':True,'installed_kernel_started':False,
        'installed_loader_error':'0xc0000428','bootmgr_envelope_fix_runtime_validated':True,
        'installed_candidate_hashes_match':True,'installed_bcd_policy_preserved':True,'clean_install_pass':False})
    p.write_text(json.dumps(r,indent=2),encoding='utf-8')
    (RUN/'ejecucion-r11-first-reboot-result.json').write_text(json.dumps(r,indent=2),encoding='utf-8')
    csv=RUN/'hitos.csv';text=csv.read_text(encoding='utf-8')
    if ',r11_first_reboot_signature_error,' not in text:
        text+=f'20261128-I486-advanced-first,r11_first_reboot_signature_error,{audit["generated_utc"]},,r11-first-reboot/audit.json,observed_later_bound,,Boot-file servicing passed; user reports automatic reboot; installed nt486krn signature error0428; BCD options preserved\n'
        csv.write_text(text,encoding='utf-8')
    for name,line in {
        'README.md':'**Estado actual, 29 de noviembre, Caracas:** r11 completó la primera etapa sobre el disco nuevo y pasó el error193: Panther confirma copia correcta de los archivos de arranque y setuperr está vacío. Tras el reinicio automático, el cargador rechaza la firma del kernel privado nt486krn.exe con 0xc0000428. Los cinco binarios comprobados coinciden y el BCD conserva nointegritychecks=on/testsigning=off. La ruta exacta que impone el rechazo sigue por resolver; no se reparó el invitado. OOBE, escritorio, reinicio normal e instalación limpia completa siguen pendientes. [Registro ES/EN](implementacion/BOOTMGR-R11-20261129.md).',
        'README-EN.md':'**Current status, November 29, Caracas:** r11 completed the first stage on the fresh target and passed error193: Panther confirms successful boot-file servicing and setuperr is empty. After the user-reported automatic reboot, the loader rejects the private nt486krn.exe kernel signature with 0xc0000428. Five checked binaries match and BCD retains nointegritychecks=on/testsigning=off. The exact enforcement path remains unresolved; the guest has not been repaired. OOBE, desktop, normal restart and full clean-install acceptance remain pending. [ES/EN record](implementacion/BOOTMGR-R11-20261129.md).'
    }.items():
        p=PLAN/name;parts=p.read_text(encoding='utf-8').split('\n\n',2)
        p.write_text(parts[0]+'\n\n'+line+'\n\n'+parts[2],encoding='utf-8')
    p=PLAN/'implementacion/BOOTMGR-R11-20261129.md';text=p.read_text(encoding='utf-8')
    marker='## Primera etapa superada; firma del kernel / First stage passed; kernel signature'
    if marker not in text:
        text+='\n\n'+marker+'\n\n'
        text+='Panther confirma `Callback_CopyBootFiles:Successfully moved windows boot files.` a las11:31:32 del reloj invitado de1980. setuperr tiene0bytes. El usuario informó fin de expansión/características/actualizaciones y reinicio automático, y seleccionó la primera opción de GRUB. La pantalla muestra `0xc0000428` para `\\Windows\\System32\\nt486krn.exe`, antes de iniciar el kernel. La corrección del contenedor BOOTMGR supera así su fallo real de servicing, pero no valida el arranque completo.\n\n'
        text+='Se extrajeron BCD, BCD-Template, registros y cinco componentes desde un loop NTFS propio de solo lectura, sin montar el volumen; el loop se retiró al terminar. BOOTMGR raíz/PCAT, Winload, nt486krn y hal486 coinciden con los SHA previstos. El BCD instalado conserva explícitamente nointegritychecks=on, testsigning=off, kernel=nt486krn.exe y hal=hal486.dll. Por tanto no hay evidencia de pérdida de opciones ni de sustitución/corrupción de esos cinco archivos. El motivo interno de la imposición de firma pese a la opción todavía no está resuelto. La VM permanece abierta y no se modificaron RAM, BCD ni disco invitado.\n\n'
        text+='`nt486krn.exe` y `hal486.dll` son nombres privados elegidos en etapa8 para conservar los originales y evitar colisiones con las copias estándar de Setup/INF. El BCD los selecciona expresamente. Cambiar el nombre al canónico no restaura una firma invalidada por cambios en el contenido.\n\n'
        text+='English: Panther records successful boot-file servicing and an empty setuperr. Following the user-reported automatic reboot, Windows Boot Manager shows0xc0000428 for the private kernel before kernel start. The BOOTMGR envelope fix has passed its real servicing failure point. Read-only extraction confirms five installed component hashes and retained BCD options (nointegritychecks on; testsigning off; private kernel/HAL names). The exact loader enforcement path remains unresolved. No guest repair, memory patch, BCD edit or disk write was performed. The private filenames preserve originals and avoid Setup/INF collisions; renaming modified contents would not restore a valid signature. Full clean-install acceptance remains false.\n\n'
        text+='Evidencia / Evidence: `r11-first-reboot-signature-error.png`, `r11-first-reboot/read-report.json`, `r11-first-reboot/audit.json` y / and `r11-first-reboot/loader-signature-disassembly.json`.\n'
        p.write_text(text,encoding='utf-8')
    print(json.dumps({'status':'r11_first_stage_success_and_signature_failure_recorded','guest_modified':False}))

if __name__=='__main__':main()
