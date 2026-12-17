# Investigación, cambios, fallos y offsets

Estado consolidado al 3 de diciembre de 2026. Las rutas `reports/`, `r1/`, `r2/`
y `dynarec-investigation/` citadas aquí pertenecían al proyecto antiguo y se
conservan dentro de `fuentes-historicas/Investigacion-y-evidencias.zip`.

## 1. Portar los resultados de Vista y Windows 7

Se auditó la edición Enterprise Full de Server 2008 SP2 x86. La identidad de los
componentes se comprobó con SHA-256 antes de reutilizar las transformaciones de
Vista; compartir versión de Windows por sí solo no bastaba. Los scripts
`prepare_payloads.py`, `prepare_integration.py`, `build_wims.py` y `master_iso.py`
conservan el proceso original. Los informes `r1-payloads.json` y
`r1-integration-plan.json` enumeran fuentes, destinos, hashes y operaciones.

Se generaron cuatro WIM: boot e install para perfil 486 y perfil nativo. Cada
boot conserva índices 1 y 2; cada install contiene solo Enterprise Full en
índice 1, procedente del índice 2 Microsoft. La comprobación abarcó todos los
recursos de las seis imágenes, no solo los binarios sustituidos.

El perfil 486 recibió:

- Kernel privado `nt486krn.exe`, 55 sitios CX8 directos y backend residente #UD;
  CAS de usuario alineado a cuatro bytes conservando admisión de memoria, MDL y SEH.
- HAL privado `hal486.dll`, PIT pareado, lecturas acotadas y reloj sintético.
- Cuatro sitios CAS de heap en NTDLL y los ajustes heredados de carga/CPU.
- CI con inicialización de fase 2 antes del worker PE y antes de los bloqueos
  de catálogos. Conserva errores reales; no resetea contadores APC.
- **14 drivers presentes, 150 sitios directos**, con selector CPUID/CX8 y
  extensión virtual PE corregida. La preparación de Vista cubría 15/180;
  `ecache.sys` no estaba presente en las imágenes seleccionadas de Server.
- Exclusión del dispatcher directo para MSRPC y otros módulos que paginan la
  imagen completa con MmPageEntireDriver. Se conserva el backend residente.

El caso anterior de PE admission/IRQL se tuvo en cuenta: añadir una sección sin
extender correctamente su VirtualSize no era suficiente. Se importaron las
versiones finales con corrección de extensión y pruebas de admisión aprobadas.
No se atribuye un BSOD nuevo de Server a ese fallo sin evidencia.

Las plantillas BCD propias de Server se editaron por valores verificados, con
alias privados, preservando dispositivos e herencia. SYSTEM cambió solamente
CrashControl/AutoReboot a cero. SAM, SECURITY, SOFTWARE, políticas de producto,
cuentas y roles permanecieron originales. Se comprobaron los alias NPFS.
No se copiaron cuentas recuperadas de Vista/7 ni se forzó Setup completo.
WinSAT no estaba en System32 de estas imágenes de Server y no se importó.

La ISO utiliza ACPI óptico, El Torito HDD-emulation y el núcleo de arranque sin
acceso temprano a CR4. El ajuste heredado del relocator está documentado en las
tablas: offset de archivo `0x406`, `0F20E083E0DF0F22E0` sustituido por nueve NOP.
Esto corresponde a ese módulo preciso, no a un offset universal de otra versión.

## 2. Selector de CPU y tratamiento del P24T

El selector corre antes de Windows, en GRUB4DOS 0.4.4, con el builtin adaptado
`checktype` y parser real `checkrange` probado. Decisiones:

| Detección | Perfil y recursos |
| --- | --- |
| No CPUID, hoja 1 no utilizable o familia efectiva <=4 | `/sources/boot.wim` y `/sources/install.wim` parcheados |
| Familia efectiva >=5 | `/NATIVEX/boot.wim` y `/NATIVEX/install.wim` |
| GenuineIntel familia 5, modelo 3, cualquier stepping | Perfil nativo con adaptador especial P24T |

El P24T se distingue por proveedor/familia/modelo, no por una lista arbitraria
de steppings. El perfil nativo conserva kernel, NTDLL, CAS de drivers y recursos
CI originales. Incluye las modificaciones de admisión de Winload/BOOTMGR, el
HAL `halnat.dll` con cinco llamadas al adaptador PIT/TSC para P24T y guarda de
microcódigo para evitar WRMSR 0x8B antes de P6. La ruta P24T calibrada se observó
como valor 2 en RAM. CI se observó desactivado: no se afirma que la política de
firmas predeterminada esté activa por usar algunos componentes originales.

Ambos perfiles usan UP/no PAE/ACPI-PIC. Las tablas HOT-433A no convierten el medio
en ACPI universal; detectar la CPU no detecta la placa. Cambiar la CPU después
de instalar no cambia automáticamente todos los componentes instalados.

El lanzador i486 exige el install.wim del perfil mediante `/installfrom` y el
marcador `S08DVD.TAG`. El auxiliar de paginación usa el marcador
`VISTA-486-SWAP-R13-7C795F9B-6FCE-40E2` en `O7SWAP.TAG`; solo crea un pagefile de
96 MiB allí. No particiona ni formatea el disco de destino.

## 3. Error de medio después de Next: búsqueda nativa corregida en r2

El aviso inicial de cargar drivers se interpretó primero como ausencia de HDD.
La investigación posterior mostró otro problema en el perfil nativo:
`DetermineSetupSourcesPath` comparaba el XML de `Sources\Boot.wim` con
`X:\$WimDesc`, aunque el arranque había usado `NATIVEX\boot.wim`. Los XML eran
distintos. El arreglo se limitó a `sources/winsetup.dll` de **native boot índice 2**.

| Elemento | Valor exacto |
| --- | --- |
| Original SHA-256 | `36211bdb05d787231c47a9bb823055ede7fa34450389c790fdecbf89d1acaa9d` |
| PDB GUID/age | `389BFBD9B3E64E88A7432D5CACF2EB6E1` |
| DetermineSetupSourcesPath RVA | `0xABBA1` |
| DeserializeWIMDescXML RVA | `0xAA922` |
| FindSetupMedia RVA | `0xAB3B9` |
| DeserializeBootWIMXML RVA | `0xAA69F` |
| Sitio RVA / offset de archivo | `0xAB545` / `0xAAB45` |
| Bytes originales | `68 90 CC E9 2E` |
| Bytes nuevos | `68 00 10 FF 2E` |
| RVA de nueva cadena Unicode | `0x171000` |
| Nueva ruta relativa | `..\NATIVEX\boot.wim` |
| Resultado SHA-256 | `bc553a0ace2e434f312afd1813d3bf356b3ff3543c6534f0d1c904782e12c9e0` |

El directorio retornado a Setup sigue siendo `D:\Sources`. La tabla bound import
ocupaba el espacio necesario para la nueva cabecera de sección: se reubicó sin
cambiar su contenido. Se conservó la relocación del operando, se verificó ASLR
en tres bases y se compararon los demás bytes de las secciones originales.

Fuentes: `fix_native_source_lookup.py`, `build_media_fix_test.py`,
`media-fix/source-lookup-patch.json`, `source-fix-wim.json`, `media-fix-ISO.json`.
La ISO de ensayo fue promovida a r2 RC1 mediante hardlink: no eran dos copias
físicas distintas. Se borran ambas rutas al cerrar el proyecto.

## 4. LSASS con dynarec: diagnóstico y corrección del emulador

En el P24T nativo el emulador anterior produjo dos caídas de LSASS C0000005.
Un kernel con una sección adicional alteró el heap/disposición: un ensayo dio
C0000374 y otro no falló. Eso no se tomó como solución. La instrumentación se
redujo a una cueva no paginable INT3 y retención de NtTerminateProcess.

| Punto de diagnóstico | RVA |
| --- | --- |
| NtTerminateProcess | `0x218F5F` |
| NtTerminateThread | `0x1C8091` |
| KiDispatchException | `0x31DCD` |
| Cueva mínima | `0xE2D50` |
| Retención de terminación | `0xE2D6D` |

La cueva ocupó 43 bytes, manteniendo ImageSize `0x3AB000` y tamaño de archivo
3 549 672. La retención capturó LSASS en RPCRT4 base `0x77BE0000`, RVA `0x13F55`,
`ContextCollection::Find+0x2C`, instrucción `F3 A6` (REPE CMPSB). EAX era
`0xD1D10202`, ESI `0xD1D1022A`: puntero inválido de una lista de contextos RPC.
Ese punto detectaba el daño; no identificaba por sí mismo la escritura inicial.
Se conservaron informes de símbolos y diagnóstico; los volcados RAM se eliminan.
PIDGENX no devolvió PDB útil en el intento registrado y no se inventaron nombres
privados para sus funciones.

La prueba arquitectónica aislada, sin Windows, encontró un error de reinicio tras
page fault en **ambos dynarecs** de 86Box. En `src/cpu/x86_ops_atomic.h`, las
funciones `opCMPXCHG8B_a16` y `opCMPXCHG8B_a32` devolvían cero en cuatro ramas
`abrt` de lectura/escritura. Se cambiaron esas cuatro devoluciones a uno para
que el dispatcher abandone el bloque generado al fallar el acceso.

| Fuente | SHA-256 |
| --- | --- |
| Header original | `bcb07f5e5f8ca1e099c6c1abe7c559b8527e23547f759d076ec1440cf5f6a3f7` |
| Header corregido | `8a175fd159fb9f1e752bbdbbfa39708ea18a4816c54e558874c36151322414d9` |

La ruta normal de éxito o comparación fallida no se cambió. La prueba calienta
un bloque CMPXCHG8B 2000 veces con operando mapeado; después desmapea el operando
sin vaciar JIT. La instrucción siguiente `mov eax,DEADBEEF` no debe ejecutarse.

| Control | Estado al #PF |
| --- | --- |
| Legacy original / nuevo original | FAIL: EAX `DEADBEEF`, EIP `7D4F` (a16 nuevo `7D50`) |
| Intérprete / legacy corregido / nuevo corregido | PASS: EAX `11223344`, EIP `7D46` en CMPXCHG8B |

Se registraron 11 casos, incluyendo direccionamiento de 16 bits dentro de modo
protegido de 32 bits y prueba portable del ejecutable. El alcance es reinicio
tras #PF de lectura; no es certificación exhaustiva de atomismo de escritura,
cruces de página ni todas las flags posibles. Los dos dynarecs corregidos
mantuvieron LSASS activo y posteriormente pasaron Next/validación/EULA/discos.
La evidencia atribuye el defecto arquitectónico al emulador; no establece una
traza completa de cada escritura que corrompió el heap de LSASS en los primeros
ensayos. No se añadió un emulador CX8 de Windows al perfil nativo P5.

Fuentes: `cmpxchg8b-pagefault.asm`, `build_pagefault_probe.py`,
`run_atomic_probe.py`, `fix_cmpxchg8b_abort.py`, `atomic-regression/results.json`
y `engine-comparison/cmpxchg8b-abort.patch`.

## 5. UMC y compilaciones privadas

Al portar el ajuste binario del IDE UMC se confundieron offsets de estructura
con índices del array PCI. Los offsets del parche antiguo eran `0x12` y `0x10D`,
pero `pci_conf_sb` empieza cuatro bytes después de la estructura. Los índices
correctos son **[0][0x0E] = 0x80** (HeaderType multifunction) y
**[1][0x09] = 0x00** (IDE ProgIF compatible/PIO), solo en BF (`ide_id=0x673A`).
El primer port de fuente usó [0][0x12]/[1][0x0D]: LSASS seguía vivo, pero no
aparecían IDE/DVD. Se corrigió y probó el reset compilado con Unicorn.
AF/F permanecen sin cambios; los helpers del dispositivo se sustituyeron por
stubs en esta prueba aislada, que no acredita todo el hardware.

Fuente UMC original SHA-256:
`fa9353d3d2c8ce48825b4b58b7c23f4e325ff99d8e2f887c530b5148bc094c13`.
Corregida: `008e34819d7d0e41e83ab8ad557b3e5995d3a13883c53eb0a90fd24ddbffb42d`.
También se renombró el helper local 808x `access` a `i808x_bus_access` para evitar
colisión con el CRT MinGW y se enlazaron SetupAPI/WinMM explícitamente.

| Ejecutable | SHA-256 |
| --- | --- |
| Anterior 6.0 build 9001 | `c0c07afc0a175bf6b192113b46d22e978c65362ececd9d3563ee83fe1d173af8` |
| Legacy corregido y portable conservado | `0d2b78eca5bde637655d8b326f1a176d3d8590023c68f08dc30c7f9b2bcd68df` |
| Nuevo dynarec, UMC corregido | `de916e99ffb43745a73bc2e0bd26f2131442d8ae8cea5b37d93cbadd6318aa3e` |
| Upstream fuente 86Box 6.0 tar.gz | `9c3c52b8587dac6adbfeab566d9543d37fec554ef00c147e39deebc418fab07c` |

Para leer RAM desde el host se obtuvieron offsets de **cada compilación**:
legacy cpu_state de 416 bytes (CR0 396, flags 400, CS 262, FS_base 348); nuevo
de 424 (CR0 404, flags 408, CS 270, FS_base 356). No son offsets intercambiables.
El reset UMC compilado fue RVA `0x3201F0` legacy, `0x325030` nuevo. Los manifiestos
COFF conservan los demás RVAs y bytes de verificación. Las lecturas de RAM no
son snapshots atómicos; se verificaban las auto-referencias y el contexto kernel
antes de interpretar procesos. Un contexto cacheado viejo no prueba progreso.

## 6. Next lento, PIDGENX y medición

Server y Vista SP2 tenían el mismo `sources/pidgenx.dll`: 1 107 968 bytes,
SHA-256 `a4a1054ff7335a55d8e05b8122fca8e7d9cf9029ad5c05a4fab81c1a0431de7f`.
La copia Server en boot índice 2 también coincide. El de Windows 7 SP1 era
1 234 944 bytes, SHA-256
`a5dd38fc5342933b4588785253f227d0a38b788fa4308e123f7d1a807b77aa6a`.
Server traía `sources/PID.TXT` y Setup registró su validación por volumen.
Los DVD locales Vista/7 no tenían ese archivo en Sources a nivel DVD; no se
extrapoló su ausencia al interior de todos los WIM. No se incluye ninguna clave.

Se muestrearon bucles aritméticos PIDGENX en RVAs `0xF66A9`, `0xF6748` y
`0xF8517`, con carry/resta multiword y MUL/ADC. No se demostró que sean cálculos
exclusivos de Server: un DLL idéntico puede seguir rutas distintas por sus inputs.
No se modificó el validador ni su resultado. Ambos motores corregidos terminaron
la espera y aceptaron instalar. Horas de logs del **reloj invitado**:

| Motor | Clave válida | EULA | Selección discos | Progress |
| --- | --- | --- | --- | --- |
| Legacy corregido | 03:46:00 | 03:55:27 | 04:09:03 | 06:42:35 |
| Nuevo corregido | 04:15:50 | 04:25:12 | 05:27:30 | 09:31:35 |

Estas horas no son UTC del anfitrión ni un benchmark fiable de tiempo real.
El usuario activó avance rápido y observó aproximadamente 250–260 % en un ensayo.
Hubo carga de CPU del host al 100 % y alrededor de 1041 MiB disponibles sobre
32 GiB; se cerraron probes auxiliares al terminar. Se restauró la prioridad
Normal del ensayo legacy tras haberla reducido temporalmente a BelowNormal.

Un probe independiente comprobó productos 128x128→256 bits: 64 pares, repetidos
256 veces, **16 384 productos por ejecución**, comparados con enteros exactos
de Python. Todos los controles coincidieron. Contabilidad RDTSC emulada:

| Ejecutable / motor | Ciclos |
| --- | ---: |
| Anterior, intérprete | 11 306 536 |
| Legacy corregido, intérprete | 25 171 999 |
| Mismo legacy corregido, dynarec | 20 912 195 |
| Nuevo corregido, dynarec | 21 141 531 |

La comparación con el mismo binario da 83,1 % de ciclos para dynarec frente a
intérprete. Son ciclos emulados, no segundos reales. La comparación con otro
ejecutable mezcla compilaciones y no aísla el motor. No se puede convertir esta
prueba aritmética en un resultado global de rendimiento de Server o PIDGENX.

## 7. Cobertura y límites

Se probaron 18 casos de selector GRUB y 518 casos de código emitido de drivers,
con modelos CPU/PTE, dos bases de carga, flags/registros y rechazos de memoria/SMP.
La auditoría revisó 5378 PE x86 únicos por firmas y decodificación de una
instrucción por candidato. No demuestra límites de instrucción, alcanzabilidad,
seguridad de cada rol ni cobertura universal. Quedaron 102 candidatos CAS en
15 identidades de drivers sin transformación directa; el backend residente
tiene condiciones de admisión propias y rechaza formas no admitidas.

Los cambios de archivos canónicos pueden revertirse por SFC/CBS. No se probaron
hardware real, otras placas, SMP, todos los roles ni instalación completa.
El perfil nativo observado conservó kernel original, 40 sitios de seis drivers,
cinco llamadas HAL y ruta P24T 2. Esa muestra no sustituye el inventario completo.

## 8. Dónde están todos los offsets y cómo interpretarlos

`offsets-heredados/PATCH-BYTES.csv` contiene bytes y direcciones de los cambios
heredados; `KERNEL-CX8-55-SITES.csv` los 55 sitios del núcleo;
`DRIVER-CX8-180-SITES.csv` y `DRIVER-PE-EXTENTS.csv` la preparación completa de
Vista; `NATIVE-PROFILE-PATCHES.csv` el perfil nativo. **Solo 150/180 sitios de
drivers se integraron en Server**: cruzar nombre y SHA originales con
`evidencias/r1-driver-coverage.json` y `r1-payloads.json`.

El archivo histórico incluye `vista-base/manifests/`, los generadores originales
y `server2008-486/reports/` con cada operación real de Server. El cambio nuevo
winsetup está en la tabla de la sección 3 y en `source-lookup-patch.json`.
Los cambios de 86Box están en el diff de fuente y los cuatro reemplazos completos
del ZIP GPL; sus offsets binarios dependen de la compilación.

`SERVER-DELTA-OFFSETS.zip` añade el inventario exacto de cambios de bytes de los
recursos reconstruidos de **Server**, con offset de archivo, RVA del PE de salida
cuando corresponde, bytes resultantes y XOR contra el original extendido con
ceros. Incluye identidades SHA-256 y todos los contextos WIM que reutilizan cada
parche. El ZIP contiene un índice JSON y ventanas de 64 bytes en CSV; los bytes XOR cero no cambian. No enumera assets propios completos ni extensión solo de ceros;
la longitud final y el hash íntegro están en `recovery.json`. Puede volver a
generarse con `scripts/exportar_offsets.py --work-dir CARPETA --output NUEVO.zip`.

**RVA** es relativo a la base de imagen PE; **offset** identifica el byte del
archivo original indicado por SHA; una dirección RAM requiere añadir la base
real de carga. No aplicar números a otro build sin verificar identidad y bytes.
Los deltas de `recovery.json` exigen el SHA-256 original antes de reconstruir.

## 9. Punto exacto para reanudar

La captura `evidencias/Setup-second-stage-boot.png` pertenece a
`p24t-sourcefix-interpreter/blank-target.img`, con P24T e intérprete. Mostró
«Please wait while Windows sets up your computer» después del primer reinicio.
El disco DX2 era únicamente el auxiliar: no se conserva como supuesto checkpoint.
El usuario decidió borrar todo Server 2008 para retomarlo en otro momento.
La continuación parte de una instalación nueva con la r2 regenerada y el
86Box legacy corregido, siguiendo REGENERACION.md. Los discos y RAM borrados no
se pueden recuperar de este paquete; sí los componentes, el medio y el método.

La reconstrucción de recuperación se verificó el 3 de diciembre de 2026:
cuatro WIM íntegros, seis árboles de recursos coincidentes, 795 payloads y sus
alias ISO9660/Joliet, catálogo de arranque y destino El Torito válidos. La ISO
de comprobación tuvo SHA-256
`f149d4c0715f340d854afee2811e96e2e463a6d163d13561f0ceb165cebf1c1b`.
También se comprobó la creación de una VM aislada y un HDD sparse vacío con
`preparar_vm.py`; no se inició una instalación nueva durante esta recuperación.
La lectura inicial del catálogo por pycdlib falló porque su registro es sintético;
el verificador final lee su sector directamente y pasó la comprobación repetida.
