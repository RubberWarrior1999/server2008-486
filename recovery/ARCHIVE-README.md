# Windows Server 2008 Enterprise SP2 x86 en 486 y Pentium OverDrive

Paquete de recuperación del trabajo realizado hasta el 3 de diciembre de 2026.
Este documento consolida el resultado final de la investigación; las notas
anteriores se archivaron como antecedentes y pueden describir estados ya superados.

La última revisión fue **r2 RC1**, con selector de CPU, corrección de búsqueda del
medio nativo y 86Box corregido. **No se validó una instalación completa**. El
OverDrive con intérprete completó la primera etapa y arrancó la segunda; no llegó
a comprobarse OOBE, escritorio, reinicio final ni roles de Server. La prueba DX2
sin CPUID llegó a la selección de discos, pero solo tenía conectado el auxiliar
de 256 MiB: no hay evidencia de segunda fase en DX2.

## Qué se conserva y cómo retomarlo

- [Regenerar la ISO y preparar otra prueba](documentacion/REGENERACION.md).
- [Fallos, soluciones, revisiones y offsets](documentacion/INVESTIGACION.md).
- `recovery.json`: manifiesto de las seis imágenes WIM y los 795 archivos del DVD.
- `patches/`: deltas XOR comprimidos, con hashes de entrada/salida, y recursos
  propios de arranque. Permiten recuperar los componentes exactos sin guardar
  copias completas de los ejecutables Windows.
- `scripts/regenerar_iso.py`: constructor independiente del antiguo workspace.
- `tools/wimlib`, `vendor/pycdlib`: herramientas para reconstruir el medio.
- `tools/86Box-corregido`: ejecutable legacy probado y sus dependencias.
- `fuentes-historicas/86Box-CMPXCHG8B-source.zip`: fuente upstream completa,
  cuatro sustituciones verificadas, licencia y procedimiento de compilación.
- `fuentes-historicas/Investigacion-y-evidencias.zip`: scripts históricos de
  Server y Vista, informes de pruebas, mapas y configuraciones de referencia.
  Sus rutas locales antiguas necesitan adaptación; no son el constructor portable.
- `documentacion/offsets-heredados`: tablas de bytes/RVA/offsets de los parches
  heredados de Vista; el inventario de Server determina cuáles se integraron.
- `evidencias`: selección de informes y captura de la segunda fase.

Se autorizó eliminar todos los discos, volcados, ISO y archivos de trabajo de
Server 2008, incluida su ISO Microsoft de entrada, después de comprobar esta
recuperación. **No se conserva un checkpoint instalable**: al retomarlo se crea
un disco vacío y se empieza la instalación de nuevo. El resultado efectivo de
la limpieza se registra en `LIMPIEZA.json`, cuando existe.

Para reconstruir hace falta volver a disponer de este original exacto:

| Entrada | Valor |
| --- | --- |
| Archivo | `en_windows_server_2008_with_sp2_x86_dvd_342333.iso` |
| Contenido | Server 2008 SP2 x86, inglés, 6.0.6002.18005 |
| Tamaño | 2 032 248 832 bytes |
| SHA-256 | `9fa2bc8eeb4e8d0d594ba6a199709db2cc79da37cdec549b047516999ff15bed` |
| SHA-1 | `49d0d6917c1256fe81048d414fa473bbc76a8724` |

La edición seleccionada es **Enterprise Full**, índice 2 original exportado como
índice 1 de cada `install.wim`. La ISO Microsoft y los discos instalados no están
en este paquete. Las políticas de cuenta, producto, licencia y roles de Server
se conservaron; no se añadió un usuario universal ni una contraseña vacía.

## Revisiones e identidades históricas

| Revisión | Bytes de ISO | SHA-256 histórico |
| --- | ---: | --- |
| r1 | 3 475 226 624 | `a4b1df962ca18e11197bdfff6ff3654f3c6f405cb774255ae56f84b4d86c3ee9` |
| r2 RC1 | 3 475 220 480 | `bc2add6dcfc5c461eb62cd9fc6dbac1f7d2bbd84fc5c87bd389649713c69a27c` |

La r2 modificó únicamente el payload `/NATIVEX/boot.wim` frente a r1, corrigiendo
`sources/winsetup.dll` en su imagen 2. El arreglo de CMPXCHG8B pertenece al
**emulador anfitrión**; se entrega por separado de la ISO.

El constructor de recuperación comprueba los recursos de las seis imágenes,
los componentes sustituidos y preservados, la edición, los cuatro WIM y los
795 payloads de la ISO. Los contenedores WIM reconstruidos pueden tener otros
GUID, fechas o disposición de recursos; **no se promete el SHA histórico de la
ISO completa**. El informe de la reconstrucción probada está en
`evidencias/recuperacion-verificacion.json`, si ya se completó.

## Plataforma y estado de las pruebas

Se utilizó Shuttle HOT-433A, BIOS `hot433a_v451pg`, FPU interna, 256 MiB, S3
Trio64 PCI y discos IDE. El P24T fue 83,333 MHz. Las tablas ACPI son específicas
de esta placa. El perfil 486 presupone FPU y no acredita soporte de 386.

| Control | Último resultado comprobado |
| --- | --- |
| Intel DX2 sin CPUID | Setup y selección de discos; sin destino de Windows |
| P24T, intérprete | Primera etapa completa, primer reinicio, arranque de segunda etapa |
| P24T, dynarec original | Caída de LSASS; regresión de reinicio tras #PF reproducida |
| P24T, legacy corregido | LSASS activo, validación, EULA, discos e inicio de instalación |
| P24T, nuevo dynarec y UMC corregidos | Validación, EULA, discos e inicio de instalación |

No se modificó PIDGENX ni se omitió la validación de producto. La espera después
de Next terminó en ambos motores corregidos. No hay una comparación completa
de tiempos de instalación frente a Vista o Windows 7.

Las fuentes propias y la documentación pueden estudiarse sin los discos. Las
licencias de 86Box y wimlib se incluyen con sus herramientas; pycdlib conserva
su metadata de licencia. No se publicaron estos archivos automáticamente.
