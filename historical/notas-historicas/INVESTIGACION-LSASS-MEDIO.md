# Server 2008: LSASS con dynarec y detección del medio

Estado de investigación del 1 de diciembre de 2026. No constituye validación de una
instalación completa. Las ISO y discos definitivos de Vista y Windows 7 se conservan.

## Detección del medio del perfil nativo

El `winsetup.dll` de la fuente tiene SHA-256
`36211bdb05d787231c47a9bb823055ede7fa34450389c790fdecbf89d1acaa9d`.
Se analizaron símbolos de Microsoft del PDB `389BFBD9B3E64E88A7432D5CACF2EB6E1`.

| Función | RVA |
| --- | --- |
| `DetermineSetupSourcesPath` | `0xABBA1` |
| `DeserializeWIMDescXML` | `0xAA922` |
| `FindSetupMedia` | `0xAB3B9` |
| `DeserializeBootWIMXML` | `0xAA69F` |
| `Callback_WinPE_SetSourceMediaInfo` | `0xABC65` |

El código lee `X:\$WimDesc`, enumera unidades, busca `Sources\Boot.wim`, obtiene su XML
y compara ambos árboles. El arranque nativo desde `NATIVEX\boot.wim` no corresponde al
WIM 486 de `Sources`, aunque `/installfrom` seleccione correctamente la imagen nativa.
El DX2 sí registró la identificación correcta del medio; el fallo no es común a ambos perfiles.

El candidato cambia el operando de `push` en RVA `0xAB545`, offset de archivo `0xAAB45`:

```
Antes: 68 90 CC E9 2E     ; L"Boot.wim"
Después: 68 00 10 FF 2E   ; L"..\NATIVEX\boot.wim", RVA 0x171000
```

La nueva sección es de datos de solo lectura. La tabla de importaciones enlazadas que
ocupaba la cabecera se trasladó íntegra, con actualización de su directorio PE. La
reubicación existente del operando se conserva. Tres bases ASLR y la igualdad de todos
los demás bytes de las secciones originales se verificaron en el script.
No se modifican la validación de claves, la elección de licencia ni la lógica de activación.

Binario candidato: SHA-256 `bc553a0ace2e434f312afd1813d3bf356b3ff3543c6534f0d1c904782e12c9e0`.
Se sustituye solamente `sources\winsetup.dll` del índice 2 del WIM de arranque nativo.

ISO de ensayo: `dynarec-investigation/media-fix/Server2008-native-source-test.iso`.
SHA-256 `bc2add6dcfc5c461eb62cd9fc6dbac1f7d2bbd84fc5c87bd389649713c69a27c`.
Sus 795 archivos se verificaron tras el masterizado; el único payload distinto de r1
es `/NATIVEX/boot.wim`. La ISO r1 queda intacta.

Resultado ya observado en registros de la nueva VM P24T con intérprete:
`Install source path is [D:\Sources]` y bandera temprana F6 `Hide`.
El usuario pulsó Next manualmente; Setup registró `Accepting Next. Exiting Page Install Windows`
y entró en `Callback_Productkey_Validate`. La clave procede del `pid.txt` original del DVD.
Quedan pendientes la finalización de esa validación y la selección del disco vacío de prueba.

Reproducción del candidato desde las entradas r1 conservadas:

```powershell
python .\server2008-486\dynarec-investigation\fix_native_source_lookup.py
python .\server2008-486\dynarec-investigation\build_media_fix_test.py
python .\server2008-486\r1\boot_tests.py --profile p24t --p24t-interpreter --source-fix-test
```

Los scripts rechazan sobrescribir una ISO o prueba existente. El disco de destino de
esta prueba es disperso, vacío, de CHS 63/16/41610; se añade el auxiliar separado de 256 MiB.

## LSASS con el recompilador dinámico

Emulador fijado por SHA-256 `c0c07afc0a175bf6b192113b46d22e978c65362ececd9d3563ee83fe1d173af8`.
CPU P24T de 83 MHz, 256 MiB, un procesador, HOT-433A. Los ensayos guardan configuración,
PID y fecha de creación para que los lectores no accedan a otro proceso reutilizado.

| Ensayo | Resultado |
| --- | --- |
| r1 sin traza, primer control | LSASS terminó con `0xC0000005` |
| r1 sin traza, repetición | LSASS terminó con `0xC0000005` |
| Traza de AV con sección añadida | LSASS terminó con `0xC0000374`; filtro inicial no capturaba este código |
| Traza ampliada v2, sección añadida | Llegó a idioma con LSASS activo; no prueba que el fallo esté corregido |
| Captura mínima, mismo tamaño y secciones del kernel | LSASS salió con `0xC0000005`; no retuvo excepción de usuario en el punto filtrado |
| Captura mínima de `NtTerminateProcess`, sin filtro por proceso | En prueba para conservar el contexto antes de la liberación |

Las muestras de RAM de los controles fallidos quedan en sus subdirectorios de
`r1/boot-tests/`; los lectores no escriben memoria del emulador ni del invitado.
Una muestra en ejecución no es una instantánea atómica.

El kernel fuente tiene SHA-256 `45c9cb0604b9da7ba15e8824ff4b446064ab40ffa8412679a49ec16eaf36f7fc`.
Los hooks de la traza con sección añadida son `KiDispatchException` RVA `0x31DCD`,
`NtTerminateProcess` RVA `0x218F5F`, `NtTerminateThread` RVA `0x1C8091`.
La revisión v2 registra errores de LSASS de severidad error y conserva su espacio
antes de la terminación. Sus 50 casos de código máquina pasaron.

La captura mínima cambia el salto de `KiDispatchException` y usa 72 bytes de relleno
INT3 de `.text` no paginable en RVA `0xE2D50`. La retención está en RVA `0xE2D8A`.
El archivo conserva 3.549.672 bytes y `SizeOfImage=0x3AB000`; no añade secciones.
Se admitió el relleno por su transferencia anterior y por ausencia de destinos
directos/exportados conocidos y reubicaciones; no se probó toda alcanzabilidad indirecta.
Detiene solo el diagnóstico al despachar una excepción de usuario de LSASS de severidad
error, antes de destruir el contexto. Una primera excepción todavía podría ser manejada
por el programa: capturarla no basta para atribuir la causa final.
Doce casos ejecutados en Unicorn comprobaron filtro, pila, registros y banderas.
SHA-256 del kernel mínimo: `10a29b1b2fbee58e685d994a18fe242c6e521c7e42262b38f1ed78f366a513d4`.

El lector comprueba en RAM todos los saltos de diagnóstico y el trampoline mínimo;
se verificó que estaban cargados. La ausencia de captura de excepción de usuario no
demuestra todavía si el estado viene de una excepción en kernel o de otra ruta de salida.
La prueba siguiente cambia únicamente `NtTerminateProcess` en RVA `0x218F5F`, utilizando
43 bytes del mismo relleno no paginable; retención en RVA `0xE2D6D`. No filtra por nombre
de proceso y retiene estados de severidad error, para identificar también otro llamante.
Usa el proceso actual del estado APC, offset `0x48`, comprobado contra la implementación
original de `PsGetCurrentProcess`; el filtro anterior usaba el proceso propietario del
hilo, offset `0x144`, como `PsGetThreadProcess`. Esta distinción puede importar si existe
un attach de proceso y todavía debe contrastarse con la captura.
SHA-256 del kernel de terminación:
`3d923aa3928cdf7baff0263c6a9920ec11bc2670ca070d28a842850c10cd737f`.
Tampoco modifica tamaño o disposición del kernel. Su ISO exclusivamente diagnóstica
tiene SHA-256 `77c6a6629536c7e5b5d5b155ad1438240cba6e4ef283c3f8a185e8a40b347f65`.

Scripts: `build_trace_kernel.py`, `test_trace_kernel.py`, `build_minimal_hold_kernel.py`,
`build_diagnostic_media.py` y `read_trace.py`, dentro de `dynarec-investigation/`.
`S08_TRACE_DIR` elige el directorio de una revisión sin reemplazar las anteriores;
`S08_BOOT_TRIAL` elige el control verificado. Ningún kernel de diagnóstico forma parte
del candidato de corrección del medio ni de la ISO r1.
