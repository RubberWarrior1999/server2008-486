"""Record verified r12 media and repaired-clone evidence without clean-install claims."""
import json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from common import PLAN,utc_now
from build_media_r2 import digest
RUN=PLAN/'ejecuciones/20261128-I486-advanced-first';PROBE=RUN.parent/'20261129-r12-signature-probe'

def main():
    fix=json.loads((RUN/'loader-signature-r12-components.json').read_text())
    media=json.loads((RUN/'media-r12-integration.json').read_text())
    clone=json.loads((PROBE/'clone-preparation.json').read_text())
    runtime=json.loads((PROBE/'runtime-state.json').read_text())
    history=[json.loads(line) for line in (PROBE/'runtime-state-history.jsonl').read_text().splitlines()]
    policy=next(r for r in history if r.get('native_boot_options_offline_replay',{}).get('completed'))
    assert fix['status']=='loader_r12_signature_filter_tested' and fix['total_pe_executions']==1440
    assert media['status']=='candidate_r12_integrated_and_verified'
    assert digest(media['output_iso'])==media['output_sha256']
    assert sum(i['changed_paths'] for w in media['wims'] for i in w['images'])==8
    assert runtime['kernel']['bugcheck_data']==[0]*5 and runtime['kernel']['MmNumberOfPhysicalPages']>0
    assert runtime['kernel']['cached_software_cx8_mode']==2 and runtime['hal']['paired_clock_state_dwords'][0]==1
    assert policy['winload']['LoadIntegrityCheckPolicy']==2
    request=next(q for q in policy['native_boot_options_offline_replay']['requests'] if q['type']=='0x16000048')
    assert request['status']=='0xc0000225' and policy['native_boot_options_offline_replay']['native_outputs']==[0,0]
    source=Path(clone['source']);assert source.stat().st_size==clone['bytes'] and source.stat().st_mtime_ns==clone['source_mtime_ns']
    (PROBE/'native-policy-replay-verified.json').write_text(json.dumps(policy,indent=2),encoding='utf-8')
    result={'generated_utc':utc_now(),'status':'r12_isolated_and_repaired_clone_validated_media_verified',
        'iso':media['output_iso'],'iso_sha256':media['output_sha256'],'iso_bytes':media['output_bytes'],
        'isolated_pe_executions':1440,'wim_winload_paths_updated':8,
        'effective_nointegritychecks_missing_status':'0xc0000225','loader_integrity_policy':2,
        'kernel_initialization_on_repaired_clone':True,'kernel_bugcheck_data':runtime['kernel']['bugcheck_data'],
        'original_r11_disk_unchanged_stat_verified':True,'diagnostic_guest_ram_patched':False,
        'testsigning_enabled':False,'clean_install_validated':False,
        'scope':fix['scope'],'runtime_evidence':str(PROBE/'runtime-state-history.jsonl')}
    (RUN/'r12-summary.json').write_text(json.dumps(result,indent=2),encoding='utf-8')
    p=RUN/'ejecucion.json';r=json.loads(p.read_text(encoding='utf-8-sig'))
    assert r['active_revision']=='r11'
    r['status']='r11_failed_preserved_r12_media_verified';r['phase']='r12_clean_install_pending'
    r['prepared_next_media']={'revision':'r12','path':media['output_iso'],'sha256':media['output_sha256'],
        'integration_report':'media-r12-integration.json','isolated_validator_pass':True,
        'runtime_on_repaired_clone_validated':True,'clean_install_validated':False}
    r['active_diagnostic_run']=str(PROBE);r['runtime_evidence_r12']=result
    r['notes']='r12 Winload filters INVALID_IMAGE_HASH status. Native option replay on captured boot state confirms nointegritychecks not found despite its presence in the disk BCD; loader policy2. 1440 paired native PE executions passed. A separately repaired clone loaded kernel/HAL and initialized MM with zero bugcheck. All eight selected Winload source copies and r12 ISO verified. Original r11 disk retained unchanged. Full clean installation from r12 remains unvalidated.'
    r['evidence_paths']=list(dict.fromkeys(r['evidence_paths']+['loader-signature-r12-components.json',
        'media-r12-integration.json','r12-summary.json',str(PROBE/'runtime-state-history.jsonl')]))
    for f in r['later_failures']:
        if f.get('revision')=='r11':f['vm_preserved_open']=False;f['closed_by_user_after_evidence']=True
    p.write_text(json.dumps(r,indent=2),encoding='utf-8')
    doc=PLAN/'implementacion/LOADER-R12-20261129.md'
    row=fix['replacements'][0]
    text=f'''# Winload r12: rechazo de firma / signature rejection

## Español

La instalación limpia r11 completó la primera etapa, sirvió correctamente los archivos de arranque y reinició, pero Winload devolvió `0xc0000428` para `nt486krn.exe`. La extracción de solo lectura confirmó los SHA de BOOTMGR/Winload/kernel/HAL y el BCD instalado con nointegritychecks=on, testsigning=off y los nombres privados de kernel/HAL. No fue una pérdida de archivos ni del BCD en disco.

Se reprodujo la lectura nativa de opciones con el código y los datos capturados de la copia de diagnóstico, totalmente fuera de la VM, sin getters ficticios: `BlImgQueryCodeIntegrityBootOptions` devolvió [0,0]. La consulta 0x16000048 devolvió `0xc0000225` (no encontrado), mientras testsigning devolvió éxito y cero. `LoadIntegrityCheckPolicy` valía2. Por tanto, el nointegritychecks del BCD en disco no estaba disponible como opción efectiva para Winload en ese arranque. No se ha localizado todavía el punto exacto que la omite durante la preparación/transferencia de opciones.

El cargador experimental r12 modifica la rama original `ImgpFilterValidationFailure`: RVA0x21D42, offset0x21342, `F6 45 0C 20` pasa a `33 C9 EB 21`. La comparación anterior exige exactamente `STATUS_INVALID_IMAGE_HASH` (0xc0000428); en ese caso se pone el estado a cero y se salta al epílogo original. Se recalcula el checksum PE. Solo cambian esos cuatro bytes de código y dos bytes efectivos del checksum. Tamaño, RVAs y parches anteriores de CPU/reloj quedan iguales.

**Alcance:** es un bypass de firma/hash del cargador experimental para cualquier nombre de imagen que pase por esa rutina, no una firma Microsoft ni una lista de confianza por archivo. Otros estados y las rutas originales de formato/checksum se conservan. No se modifica el BCD, registro, confianza ni seguridad del anfitrión. No se activa Test Mode. No se afirma que Windows vuelva a considerar firmados los binarios modificados.

Pasaron1440 ejecuciones PE con Unicorn486:480 combinaciones del filtro ejecutadas antes/después y240 combinaciones de la rama llamadora antes/después, en bases0x400000/0x88000000, doce estados, diez combinaciones de flags y ambos estados de depurador donde corresponde. Los estados distintos de0xc0000428 conservan el comportamiento anterior; pila y registros no volátiles pasan. ImageHlp, pefile y el checksum ejecutado de BOOTMGR coinciden.

Se preservó el disco original r11. La copia independiente en `{PROBE}` coincidió antes de repararla con SHA-256 `{clone['copy_sha256']}`. Solo se sustituyó Winload en esa copia, con lectura de comprobación y BCD idéntico. PID{runtime['pid']} arrancó con la misma HOT-433A/DX4-100/intérprete/256MiB. Se verificó el parche cargado, se cargaron kernel/HAL y se inicializaron MM y el reloj HAL. En la muestra `{runtime['observed_utc']}`, KiBugCheckData tenía cinco ceros, la caché CX8 era2 y el reloj estaba inicializado. No hubo parches de RAM. Es una prueba de **copia reparada**, no una instalación limpia de r12 ni una validación de OOBE/escritorio/reinicio.

ISO: `{media['output_iso']}`; {media['output_bytes']} bytes; SHA-256 `{media['output_sha256']}`. Se actualizaron ocho copias seleccionadas de Winload: dos por índice de boot.wim y cuatro en install.wim. Ambos WIM pasaron integridad completa y verificación de rutas seleccionadas/preservadas. Se comprobaron729 archivos en ISO9660/Joliet y el catálogo El Torito. BootIndex2 y ambos índices se conservan. BOOTMGR r11, kernel, HAL, NTDLL y los demás contenidos anteriores se mantienen. Las ISO previas no se borraron.

Winload r12: SHA-256 `{row['sha256']}`, {row['bytes']} bytes. Herramientas: `etapa11/fix_loader_signature12.py`, `build_media_r12.py`, `prepare_signature_probe12.py`, `patch_signature_probe12_wsl.py`, `Start-SignatureProbe12.ps1`, `observe_signature_probe12.py`. El ensamblado ISO se reanudó desde los WIM ya verificados tras corregir la consulta de metadatos de BOOTMGR en el constructor; las comprobaciones finales del medio se ejecutaron completas.

**Pendiente imprescindible:** disco vacío → instalación nativa r12 → primer reinicio → segunda etapa → OOBE → primer login → escritorio → reinicio normal, sin reparar el invitado. `clean_install_validated=false` permanece explícito.

## English

r11 passed first-stage boot-file servicing and rebooted, then the installed loader rejected the modified private kernel with0xc0000428. Read-only extraction confirmed the installed files and retained disk BCD policy. An offline replay using the captured native option reader and data returned [0,0]: option0x16000048 was not found (0xc0000225), while testsigning was present and false. Loader integrity policy remained2. Thus the disk setting was not available as an effective Winload option in that boot. The precise point that omits it during option preparation/transfer is not yet identified.

r12 changes four bytes at Winload RVA0x21D42 (file0x21342), from `F6 45 0C 20` to `33 C9 EB 21`, and updates its PE checksum. The preceding comparison limits the new behavior to INVALID_IMAGE_HASH: clear that status and use the original epilogue. Other status handling, image-format/checksum paths, layout and previous CPU/timer patches are retained. This is a lab loader signature/hash bypass for all image names reaching that filter, not Microsoft signing or a per-file trust allowlist. No host policy/trust is changed and Test Mode is not enabled.

All1440 native PE executions passed:480 filter cases and240 calling-branch cases, each before/after, using the486 model, two bases, twelve statuses, ten flag combinations and debugger states where applicable. Stack/nonvolatile-register ABI and unrelated-status behavior are preserved. ImageHlp, pefile and actual BOOTMGR checksum calculations agree.

The original r11 disk was retained. A separately verified clone was repaired only by replacing Winload; BCD remained identical. The probe passed the previous rejection, loaded kernel/HAL, initialized memory management and the HAL clock, selected software CX8 mode2 and recorded zero bugcheck data. No RAM patch was used. This proves the repaired-copy boot path, not a clean r12 installation or completed OOBE/desktop/restart.

The ISO and SHA-256 above are verified. Eight selected Winload copies were replaced across both boot images and the installed image. Both WIMs, selected/preserved paths,729 files in both namespaces and the boot catalog passed. Both boot images, boot index2 and the previous BOOTMGR-envelope repair are preserved. Previous ISOs remain. Full empty-disk installation acceptance is still required and explicitly false.
'''
    doc.write_text(text,encoding='utf-8')
    for name,line in {
        'README.md':'**Estado actual, 29 de noviembre, Caracas:** ISO r12 integrada y verificada en Descargas. El cargador experimental filtra el rechazo0xc0000428 sin activar Test Mode; pasaron1440 ejecuciones PE y la copia diagnóstica ya inicializa kernel/MM/HAL sin bugcheck. La lectura nativa de opciones no encuentra nointegritychecks pese a existir en el BCD del disco. El disco original r11 está conservado. La instalación limpia completa con r12 sigue pendiente. [Diagnóstico, alcance y pruebas ES/EN](implementacion/LOADER-R12-20261129.md).',
        'README-EN.md':'**Current status, November29, Caracas:** r12 ISO integrated and verified in Downloads. Its experimental loader filters0xc0000428 without enabling Test Mode;1440 native PE executions passed and a diagnostic repaired clone initialized kernel/MM/HAL with zero bugcheck. Native option replay cannot find nointegritychecks although it exists in the disk BCD. Original r11 disk retained. Full clean r12 installation remains pending. [ES/EN diagnosis, scope and evidence](implementacion/LOADER-R12-20261129.md).'
    }.items():
        p=PLAN/name;parts=p.read_text(encoding='utf-8').split('\n\n',2)
        p.write_text(parts[0]+'\n\n'+line+'\n\n'+parts[2],encoding='utf-8')
    stage=PLAN/'implementacion/ETAPA11-20261128.md';text=stage.read_text(encoding='utf-8')
    marker='### r12: rechazo de firma / signature failure'
    if marker not in text:
        text+='\n\n'+marker+'\n\n[Diagnóstico, cambios, pruebas y límites ES/EN](LOADER-R12-20261129.md). ISO r12 verificada;1440 pruebas PE y arranque de kernel/MM/HAL en copia reparada aprobados. Instalación limpia completa pendiente. / Verified r12 ISO;1440 PE executions and kernel/MM/HAL initialization on a repaired clone passed. Full clean installation remains pending.\n'
        stage.write_text(text,encoding='utf-8')
    print(json.dumps(result),flush=True)

if __name__=='__main__':main()
