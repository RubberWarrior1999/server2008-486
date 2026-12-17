# Server 2008 Enterprise SP2 x86 para 486: r1

Primera candidata creada el 1 de diciembre de 2026. Se construyeron y verificaron
los medios. El arranque hasta Setup se comprobó en DX2 sin CPUID y P24T con
intérprete; el control P24T con dynarec falló en LSASS. La instalación completa
sigue pendiente. Véanse las [pruebas de arranque](PRUEBAS-ARRANQUE-R1.md).

## Medio entregado

- ISO: `Windows-Server-2008-SP2-x86-Enterprise-486-Pentium-ACPI-r1.iso`.
- Tamaño: 3,475,226,624 bytes (3.24 GiB).
- SHA-256: `a4b1df962ca18e11197bdfff6ff3654f3c6f405cb774255ae56f84b4d86c3ee9`.
- Auxiliar opcional: `Server2008-486-swap-256MB.img`, 256 MiB.
- Edición: Enterprise con interfaz completa; índice original 2 exportado como 1.
- Dos perfiles independientes de WinPE/instalación: `/sources` y `/NATIVEX`.
- Una entrada BIOS El Torito de emulación HDD, con ACPI óptico sin CR4 temprano.
- Los 787 archivos originales del DVD conservan sus rutas largas en Joliet;
  el contenedor original era UDF-only. Se añadieron alias ISO9660 para BIOS.

## Selector de CPU

| Detección previa a Windows | Perfil |
| --- | --- |
| Sin CPUID, sin hoja 1 utilizable, familia efectiva <=4 | 486 parcheado |
| Familia efectiva >=5 | Rutas nativas en WIM separados |
| GenuineIntel familia 5/modelo 3, todos los steppings | Nativo, adaptador HAL P24T |

El perfil nativo conserva kernel, NTDLL, CI y drivers CAS originales. Incluye
Winload/BOOTMGR con los filtros mínimos de admisión del HAL modificado, el
adaptador HAL que solo el P24T utiliza y la guarda del detector de microcódigo
que evita WRMSR 0x8B en Pentium; la ejecución de P6+ conserva el código original.
No se afirma que CI esté activado en ejecución solo por usar componentes originales.

Este primer medio usa un procesador, modo no PAE y ACPI-PIC en ambos perfiles.
Las tablas ACPI son específicas de HOT-433A; la detección de CPU no identifica
la placa. El perfil 486 presupone FPU y no acredita soporte de 386.
Cambiar la CPU después no reemplaza los componentes de un Windows instalado.

## Correcciones integradas

- Kernel privado con 55 sitios CX8 directos, backend #UD y CAS de usuario
  alineado a cuatro bytes, conservando MDL, SEH y guardas de memoria.
- HAL con PIT pareado, lecturas acotadas y reloj sintético del perfil 486.
- NTDLL, Winload y BOOTMGR de la revisión final compatible de Vista.
- CI con inicialización de fase 2 antes del worker PE y antes de los bloqueos
  de catálogos; se conservan los estados de error y no se alteran los contadores APC.
- 14 drivers presentes en Server y 150 sitios directos,
  con el selector CPUID/CX8 y los tamaños virtuales PE corregidos.
- MSRPC y los módulos con MmPageEntireDriver conservan el backend residente;
  no reciben un dispatcher con estado susceptible de paginación.
- Plantillas BCD propias de Server modificadas por valores comprobados y
  alias privados `nt486krn.exe`/`hal486.dll`; se preservan dispositivos e herencia.
- Los lanzadores i486 exigen la imagen de instalación del perfil elegido
  mediante `/installfrom` y el marcador exclusivo `S08DVD.TAG`.
- SAM, SECURITY y SOFTWARE de Server permanecen intactos, incluidas las
  cuentas predeterminadas y las políticas de producto/licencia/roles.
  Se verificaron los alias NPFS y no se copiaron reparaciones de cuentas de otra VM.
- SYSTEM cambia únicamente CrashControl/AutoReboot a 0 para conservar futuros BSOD.
  No se fuerza Setup completo ni se precrean cuentas o contraseñas.

Se reutilizan transformaciones solo sobre originales comprobados por SHA-256.
El marcador interno `/VISTA_486_CI_OFF` conserva su nombre porque el mismo código
CI verificado lo reconoce; es una opción del Windows invitado.
Las modificaciones de archivos canónicos siguen expuestas a reparaciones SFC/CBS.

WinSAT no está en System32 en estas imágenes de Server: no se añadió un
ejecutable de Vista ni un guard de evaluación que Server no instala allí.

## Comprobaciones realizadas

- WIM originales y cuatro WIM de salida: verificación de integridad completa.
- Cada archivo de las seis imágenes de salida: SHA-1 de recurso esperado,
  con SHA-256 adicional de todos los reemplazos y hives preservados.
- Selector real de GRUB: 18 casos de código máquina.
- Drivers finales con tamaños PE corregidos: 518 casos ejecutados
  con modelos de CPU/PTE, dos bases, flags, registros y rechazo de memoria/SMP.
- ISO: 795 archivos releídos por ISO9660 y Joliet,
  catálogo y destino de arranque comprobados.
- Dos masterizados completos con WIM y fuentes congelados: idénticos por SHA-256.

La auditoría de todas las imágenes seleccionadas examinó
5378 PE x86 únicos. Su método detecta firmas de
opcodes y decodifica una instrucción por candidato; **no prueba límites de
instrucción, alcanzabilidad o ejecución segura de todos los roles**.
Permanecen 102 candidatos CAS
en 15 identidades de drivers sin transformación directa.
El manejador residente conserva sus propias condiciones de admisión y rechaza
contextos o formas no admitidos; no se garantiza cobertura universal del inventario.

## Uso y validación pendiente

Usar primero una VM separada de HOT-433A, con FPU y 256 MiB, un disco vacío
como primer HDD BIOS y el DVD como arranque inicial. Para el auxiliar opcional,
conectarlo como segundo HDD; el lanzador solo crea 96 MiB de pagefile en el
volumen marcado y nunca particiona ni formatea un destino.
Mantener la ruta óptica ACPI durante los reinicios de Setup.

El arranque sin CPUID y el control P24T con intérprete alcanzaron Setup.
La aceptación pendiente es: instalación desde disco vacío → configuración de
Server → acceso al escritorio → reinicio. El ensayo con dynarec se documenta
como fallo independiente; no se ha determinado su causa.
Se usarán las políticas nativas de credenciales de Server; no se fijó una
contraseña vacía ni un usuario universal. Hardware real y rendimiento global
de Server siguen sin probarse.

## Reproducción local

El proyecto conserva los scripts, las operaciones exactas y los hashes en
`reports/`. La ISO incluye `S08-BUILD-SOURCES.ZIP`. El constructor necesita el
workspace de investigación conservado de Vista/Windows 7, sus payloads fijados,
Python, pycdlib/pefile/Unicorn/Capstone, Offreg y wimlib. El lanzador se compila
con el toolchain i486 de WSL ya conservado. Las imágenes originales y finales
de Vista y Windows 7 no se modifican.

Desde el directorio padre del proyecto, para otra ISO con los WIM congelados:

```powershell
python .\server2008-486\master_iso.py --output C:\W7-486\Server2008-r1-copia.iso --verify-reproduction
```

La salida debe ser nueva. La reproducción es del masterizado; no afirma dos
recompilaciones independientes de todos los parches o de los WIM.

Evidencias principales: `reports/r1-ISO.json`, `r1-reproducibility.json`,
`r1-wim-build.json`, `r1-integration-plan.json`, `r1-payloads.json`,
`r1-direct-driver-tests.json`, `r1-grub-selector-tests.json`,
`r1-driver-coverage.json` y `enterprise-ISA-audit.json`.
