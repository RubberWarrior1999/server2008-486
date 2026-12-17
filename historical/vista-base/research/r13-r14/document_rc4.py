"""Reconcile new runtime evidence into the existing r13 document."""
from common import *

path=ROOT/'README.md';text=path.read_text(encoding='utf-8')
start=text.index('Estado:');end=text.index('\n## Cambios integrados',start)
text=text[:start]+'''Estado: RC3 completó SPPNP, Specialize y el primer arranque con salida nativa 0 en Intel DX2 sin CPUID. Se alcanzó OOBE y el usuario completó las pantallas de creación de cuenta. Las tareas obligatorias de OOBE terminaron con 0; WinSAT falló después en una instrucción MMX del codificador WMV. RC4 corrige el formato de los 15 drivers directos y protege las pruebas multimedia sin MMX. La ISO RC4 y su reconstrucción son idénticas. Sigue pendiente validar RC4 en el invitado y completar el primer inicio de sesión.

El ensayo recupera un checkpoint; no acredita todavía una instalación RC4 desde cero ni hardware físico. Las secciones siguientes conservan la cronología y el alcance de cada prueba.
'''+text[end:]
heading='\n## Primer arranque y OOBE confirmados en RC3\n'
if heading in text:text=text[:text.index(heading)]
admission=json.loads((REPORTS/'driver-image-admission.json').read_text())
guard=json.loads((REPORTS/'winsat-guard-component.json').read_text())
iso=json.loads((REPORTS/'iso-rc4.json').read_text())
repro=json.loads((REPORTS/'iso-rc4-reproducibility.json').read_text());assert repro['status']=='pass'
rows=[]
for row in admission['components']:
    for change in row['changes']:
        rows.append(f"| {row['driver']} | 0x{change['old']:X} | 0x{change['new']:X} | {change['gap_bytes']} |")
text+=heading+'''
SPPNP completó la reinstalación de dispositivos y Specialize devolvió 0. Después de CBS, Windows completó la fase 4, terminó Setup/WinDeploy con 0 y solicitó su reinicio. Windows estableció por sí mismo ChildCompletion/setup.exe=3 y GeneralizationState=7, con SystemSetupInProgress=0. No se forzaron estos valores de finalización. Evidencias: `reports/rc3-specialize-success.json`, `reports/rc3-normal-reboot.json` y `retry/post-firstboot-rc3-11152`.

El checkpoint privado `checkpoints/rc3-firstboot-complete/disk.img` mide 21.474.754.560 bytes y tiene SHA256 `2ce13bf705f5db86ed36d66b7d81fd73d664d10f2d8a1b058054f25f661fd2c6`. Se verificaron los bytes de origen y copia. El emulador de aquel arranque se cerró después de la captura con el depurador; no se demostró la causa de ese cierre. La muestra del instante del reinicio no contiene un BSOD.

Al reiniciar ese estado se llegó a OOBE. El usuario creó su cuenta y contraseña manualmente y pasó Thank you. `UnattendGC/setupact.log` registra `Exiting mandatory tasks... [0x0]`. Esto confirma esas tareas; todavía no confirma el escritorio. `observe_oobe.py` consulta hives copiados sin cambiarlos y conserva los estados en `reports/oobe-history.jsonl`.

## RC4: WinSAT y formato de controladores

### Fallo multimedia observado

Application Error 1000 identifica WinSAT.exe PID invitado 560, excepción `0xC000001D`, módulo `wmvencod.dll` 11.0.6002.18005, RVA **0xBA458**. El módulo estaba en base 0x710C0000, dirección de fallo 0x7117A458. La RAM contiene `0F 6F 4D 14`: `movq mm1,qword ptr [ebp+0x14]`, dentro de `CWMVideoObjectEncoder::initDZoneThresCoreMMX`, entrada RVA 0xBA443. El DX2 no implementa MMX. El log de WinSAT acababa de iniciar `media -input {winsatencode.wmv} -encode {winsat.prx}`. WerFault se abrió para ese mismo PID; todos los hilos de WinSAT quedaron en espera.

Binario original del codec SHA256 `e32ff0b52d59cc492231452edfe5054b66a8cfde5cf7b1df75d2768234cd00d8`. El codec no se modifica en RC4 ni se añade emulación MMX. Las funciones de códecs que exigen MMX siguen fuera de la compatibilidad acreditada del 486. Análisis: `reports/winsat-fault-analysis.json`; scripts: `audit_winsat.py`, `disassemble_winsat_audit.py`, `analyze_winsat_fault.py`.

`build_winsat_guard.py` modifica exclusivamente las entradas Vista de `WinSAT::MediaOp::Start`, RVA **0x101D3B**, y `WinSAT::MFMediaOp::Start`, RVA **0x1098F2**. La instrucción desplazada es `68 24 04 00 00`, `push 0x424`. Los trampolines comienzan en RVA **0x323000** y **0x323057**. Se prueba EFLAGS.ID, se restauran los flags y solo entonces se consulta CPUID máximo y CPUID.1.EDX.MMX. En un CPU sin CPUID nunca se ejecuta CPUID. Con MMX real se restaura el contexto y se reproduce el prólogo original. Sin MMX se fija el estado de error nativo del objeto `[ecx+0x18]=5`, se retorna AL=1 y se limpia la pila con `ret 12`. No se inventa una puntuación ni se marca Setup como completo.

La ranura de nueva sección estaba ocupada por el caché opcional de importaciones enlazadas, directorio 11 en RVA de cabecera 0x2A0, tamaño 0x190. Se retiran ese caché y su directorio; se mantienen todas las importaciones originales y sus IAT. `test_winsat_guard.py` ejecuta 48 casos en dos bases, con CPU sin CPUID, sin hoja 1, sin MMX y con MMX. Comprueba rutas, pila, flags, registros, importaciones y estado de objeto. La integración OOBE sigue pendiente.

'''+f"WinSAT original SHA256 `{guard['source_sha256']}`; candidato `bin/WinSAT.mmx-guard-r13rc4.exe`, {guard['bytes']:,} bytes, SHA256 `{guard['sha256']}`. Detalles y bytes de cada hook: `reports/winsat-guard-component.json`.\n"+'''
### Error de formato en los drivers generados

El System.evtx del invitado registra error Win32 193 para HTTP, srvnet y SMB 2.0 MiniRedirector, con fallos de dependencias posteriores. El constructor había reservado la sección de estado `.w7time` lejos de la sección de código `.w7dcas`, dejando un hueco de RVA sin sección. El formato PE requiere secciones adyacentes y alineadas ([especificación Microsoft](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)).

`audit_driver_image_sections.py` reproduce el rechazo `STATUS_INVALID_IMAGE_FORMAT`, `0xC000007B`, para los 15 drivers RC3 mediante NtCreateSection con **SEC_IMAGE_NO_EXECUTE** del anfitrión. Los originales y los 15 candidatos corregidos devuelven 0. No se cargan ni ejecutan drivers en el anfitrión. Es una prueba de admisión de formato, no una validación de funcionamiento en Vista.

La corrección extiende solo VirtualSize de `.w7dcas` hasta el inicio de `.w7time`, incluyendo el relleno virtual de ceros, y recalcula el checksum. No cambia instrucciones, relocaciones, importaciones ni direcciones de estado. Los bytes de todas las secciones se comparan con RC3 y coinciden. SizeOfImage no aumenta respecto a RC3. Se conservan los 180 sitios CAS y su selector. Los hashes completos y cambios por campo están en `reports/driver-image-admission.json`.

| Driver | VirtualSize RC3 | VirtualSize RC4 | Hueco virtual cubierto, bytes |
|---|---:|---:|---:|
'''+ '\n'.join(rows)+'''

También se observaron expiraciones SCM 7011 de 30.000 ms en BITS, ehstart y wuauserv. Se conserva esa evidencia para comprobarla después de corregir la carga de los drivers. RC4 no deshabilita servicios ni cambia ServicesPipeTimeout. La espera de Winlogon se auditó con el PDB de Vista: WluiiWaitForServer tiene `push 30000` en RVA 0x2BADA, inmediato 0x2BADB. No se modificó: `reports/vista-winlogon-wait-audit.json`.

### Medios y reproducción RC4

`build_rc4_wims.py` parte de copias de los WIM RC3, verifica hashes previos y actualiza las rutas de los 15 drivers en boot/install y las dos copias System32/WinSxS de WinSAT en install. Retiene CI fase 2 de RC3 y el arranque óptico ACPI no-CR4. Los WIM pasan verificación íntegra y 408 comprobaciones de rutas. Informe: `wim-build-rc4.json`.

Secuencia adicional a RC3:

```text
python audit_driver_image_sections.py
python audit_winsat.py
python build_winsat_guard.py
python test_winsat_guard.py
python build_rc4_wims.py
python master_iso.py --rc4
python master_iso.py --rc4 --verify-reproduction
```

'''+f"ISO `{Path(iso['path']).name}`, {iso['bytes']:,} bytes, SHA256 **`{iso['sha256']}`**. Sus 732 archivos se comprueban en ISO9660 y Joliet; se verifica el catálogo de arranque único. Una segunda construcción produce exactamente los mismos bytes: `reports/iso-rc4-reproducibility.json`.\n"+'''
El reintento RC4 usa una copia independiente `trial-rc4/disk.img` del disco OOBE detenido. `retry/disk.img`, el checkpoint pre-OOBE y los discos originales permanecen conservados. Solo se preparan reemplazos de archivos .sys/.exe; no se editan SAM, contraseñas, hives ni marcadores de finalización de Setup. Scripts: `prepare_rc4_trial.py`, `prepare_rc4_disk_writer.py`, `apply_rc4_trial_wsl.py`, `launch_trial.py --rc4`.

Los discos, hives y capturas de RAM posteriores a la creación de cuenta son evidencia privada y no forman parte de la ISO ni de los archivos para compartir. La documentación y los manifiestos de offsets permiten publicar el procedimiento sin esos datos.
'''
path.write_text(text,encoding='utf-8',newline='\n')
print('Updated the existing r13 README with RC3/OOBE evidence and RC4 changes')
