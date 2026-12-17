"""Preserve the proven APC leak and document the CI catalog-entry correction."""
from common import *
import shutil

trace=json.loads((REPORTS/'apc-trace-latest.json').read_text());assert trace['VM_pid']==7712
events=[r for r in trace['selected_events'] if r['caller_module']=='CI.dll+0xcdfc7']
assert len(events)==16 and all(r['event']=='enter' for r in events)
runtime=json.loads((REPORTS/'runtime-ci-phase2.json').read_text());assert runtime['pid']==7712
assert runtime['native_globals']['g_MincrypkCallbacks']==['0x0'] and runtime['native_globals']['g_PERunOnce']==['0x0']
candidate=json.loads((REPORTS/'ci-catalog-init-component.json').read_text());tests=json.loads((REPORTS/'ci-catalog-init-tests.json').read_text());assert tests['status']=='pass'
capture=json.loads((REPORTS/'bugcheck-captured.json').read_text());assert capture['pid']==7712
root={'utc':now(),'root_cause_confirmed':True,'bugcheck':capture['bugcheck'],'capture':capture['folder'],
    'CI_calls_with_missing_cleanup':len(events),'entry_return_RVA':'0xcdfc7','lookup_entry_RVA':'0xcdf9e',
    'native_callbacks_null':True,'PE_worker_run_once_state':0,'unbalanced_APC_delta':-16,
    'explanation':'CI-off skipped the normal lazy initialization; the RC3 PE-worker guard had not run. SLsvc catalog verification entered I_FindFileOrHeaderHashInCatalogs with MinCrypK uninitialized. The null callback exception escaped before native resource/critical-region release; 16 catalog calls left KernelApcDisable=-16.',
    'correction':'Call native CiInitializePhase2 at common catalog lookup entry before acquiring either lock. Return real initialization failure statuses before any catalog lock.',
    'candidate_sha256':candidate['sha256'],'SPSYS_or_licensing_logic_modified':False,'APC_counter_reset_or_bugcheck_suppression':False,
    'runtime_fix_validation_pending':True}
report('ci-catalog-root-cause.json',root)
folder=Path(capture['folder'])
for name in ['runtime-ci-phase2.json','ci-catalog-root-cause.json']:
    shutil.copyfile(REPORTS/name,folder/name)
path=ROOT/'README.md';text=path.read_text(encoding='utf-8');heading='\n## RC5: inicialización antes de consultar catálogos\n'
text=text.split(heading)[0]+heading+f'''
El ensayo con registro reprodujo 0x1 en el hilo 1044 de SLsvc.exe. El registro contiene 16 llamadas de entrada de región crítica desde CI.dll+0xCDFC7 sin la salida de CI. La RAM confirma `g_MincrypkCallbacks=0`, `g_EtwEventHandle=0` y `g_PERunOnce=0`: el worker PE cubierto por RC3 todavía no había ejecutado su inicialización. La llamada de catálogo desde el servicio de licencias llegó antes.

`I_FindFileOrHeaderHashInCatalogs`, entrada RVA 0xCDF9E, llama a KeEnterCriticalRegion y adquiere el recurso de catálogos antes de `I_LoadCatalogCache`. Sin MinCrypK, la lectura de callbacks nulos produce la excepción ya observada en 0xCD6F0. El retorno por excepción omite la liberación normal en 0xCE021/0xCE02B. Dieciséis consultas dejan KernelApcDisable=-16 y el retorno a usuario detecta APC_INDEX_MISMATCH. Evidencias: `reports/ci-catalog-root-cause.json`, `reports/apc-stream-7712`, `reports/bugcheck-1796127119`.

`build_ci_catalog_init.py` parte del CI RC3, SHA256 `4b017967acb9050079a14a250497d968329b2f75ebfa0947103e0ee7a87ebfdc`. Sustituye siete bytes en 0xCDF9E, `6A 20 68 98 FE B8 28`, por un salto al trampolín RVA **0xE2000**. Bajo CI-off y con callbacks nulos llama a **CiInitializePhase2, RVA 0xCA5D2**, antes de crear el marco SEH y antes de los bloqueos. Si falla devuelve el NTSTATUS negativo real con `ret 32`; si informa éxito sin publicar callbacks devuelve STATUS_UNSUCCESSFUL. Con estado listo o política CI activa reproduce los pushes originales, con la relocación de la tabla SEH, y continúa en 0xCDFA5.

Se conserva el hook RC3 del worker PE y los guards CPUID anteriores. No se modifica spsys, la activación ni la lógica de licencia; tampoco se resetea el contador APC ni se suprime el bugcheck. El candidato `bin/CI.catalog-init-r13rc5.dll` mide {candidate['bytes']} bytes, SHA256 **`{candidate['sha256']}`**. `test_ci_catalog_init.py` pasa 128 casos del guard, cuatro regresiones de carga/limpieza de catálogos y ocho ejecuciones de la fase 2 nativa con dependencias de E/S modeladas. Reproduce el acceso nulo original con recurso retenido y APC=-1; con la corrección, el mismo fallo de catálogo devuelve su error real, libera el recurso y deja APC=0. La prueba dentro del invitado sigue pendiente.

`build_rc5_wims.py` parte de copias de RC4 y actualiza las cuatro rutas CI de boot/install. Conserva los 15 drivers con formato corregido y WinSAT con selector MMX. Reconstrucción: `python master_iso.py --rc5`; reproducción: `python master_iso.py --rc5 --verify-reproduction`. El disco de ensayo RC5 restaura el núcleo normal r13 y reemplaza solo las dos copias CI; el núcleo con registro permanece exclusivamente en el ensayo de diagnóstico conservado.
'''
path.write_text(text,encoding='utf-8',newline='\n')
state=json.loads((REPORTS/'continuation-state.json').read_text());state.update({'generated_utc':now(),'root_cause_of_APC_mismatch_confirmed':True,
    'APC_root_cause':'ci-catalog-root-cause.json','APC_fix_candidate':'ci-catalog-init-component.json','APC_fix_tests':'ci-catalog-init-tests.json',
    'stage':'CI catalog-entry initialization correction tested; preparing RC5 resume','APC_mismatch_fixed':False})
report('continuation-state.json',state);print('Root cause and RC5 correction documented')
