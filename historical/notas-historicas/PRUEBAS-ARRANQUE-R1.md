# Pruebas de arranque de Server 2008 Enterprise r1

Pruebas del 1 de diciembre de 2026 en VM separadas de HOT-433A con 256 MiB.
Los discos de Windows instalados permanecieron desconectados de los controles.
Los controles iniciales solo recibieron su propia copia del auxiliar de paginación de 256 MiB.
La prueba posterior del arreglo del medio añade un disco vacío independiente, sin conectar los definitivos.

| Control | Resultado |
| --- | --- |
| DX2 66 MHz, intérprete, sin CPUID | Selección de idioma de Setup observada |
| P24T 83 MHz, dynarec | LSASS terminó con 0xC0000005; Setup espera al servicio de discos |
| P24T 83 MHz, intérprete | Selección de idioma de Setup observada |

## Evidencia del DX2

La compuerta CPUID del emulador valía cero y su código coincidía con el ejecutable fijado por hash.
Se verificaron 55 posiciones del kernel y 40 sitios en seis drivers cargados del perfil 486.
Setup ejecutó `/installfrom:"D:\sources\install.wim"`; la página de idioma se observó y se guardó.
El registro de bugcheck permaneció a cero. El DX2 se pausó tras esta comprobación y el usuario lo reanudó después.
Se aceptó Next y Setup reconoció `D:\Sources`; una muestra posterior muestra un hilo ejecutando
`pidgenx.dll` (RVA `0xF8517`) durante la validación de la clave del medio. No debe describirse como pausado.

![Server 2008 en DX2 sin CPUID](r1/boot-tests/dx2/Setup-language.jpg)

## Control nativo P24T

La firma CPUID real fue 0x1532. Se verificaron las rutas originales del kernel y de seis drivers,
las cinco llamadas del HAL P24T, ruta cacheada 2 y factor de TSC calibrado 184431899.
La guarda de microcódigo residente se comprobó en RVA 0x70000; se superó la inicialización de fase 0.
Setup seleccionó `/installfrom:"D:\NATIVEX\install.wim"` en el control dynarec.
Ese control no llegó a la selección de idioma: LSASS salió con 0xC0000005, sin BSOD.
Se conservó una muestra de RAM de 256 MiB y la configuración exacta del ensayo.

La repetición con intérprete está separada. Un resultado diferente por motor no demuestra
por sí solo la causa: los tiempos y ASLR no están controlados. No se cambió la ISO ni se
atribuyó sin evidencia la violación de acceso a un componente concreto.

## Alcance del primer control r1

Se comprueba el arranque del DVD y WinPE/Setup. No se inició una instalación en un disco de sistema,
no se creó una cuenta y no se validaron OOBE/escritorio, reinicios o hardware físico.
Los registros completos están en `reports/r1-boot-validation.json` y `r1/boot-tests/`.

## Repetición P24T con intérprete

La repetición alcanzó la selección de idioma con LSASS activo y el WIM nativo correcto.
Se conserva la ISO r1 sin modificaciones. Para reproducir el control exitoso se usó `cpu_use_dynarec=0`.
Esto registra una configuración que funcionó; el fallo previo con dynarec continúa pendiente de atribución.

![P24T con intérprete en Setup](r1/boot-tests/p24t-interpreter/Setup-language.jpg)

## Investigación posterior al pulsar Next

El control P24T con intérprete entró en la página de selección de drivers porque no pudo
identificar el medio de origen. El usuario cerró esa VM. La explicación inicial de que el
aviso era normal por no tener un disco de sistema no estaba demostrada y queda corregida.

Setup busca `Sources\boot.wim` y compara su XML con `X:\$WimDesc`. El perfil P24T había
arrancado `NATIVEX\boot.wim`, cuyo XML difiere del perfil 486 ubicado en `Sources`.
El candidato de `dynarec-investigation/media-fix/` cambia únicamente esa ruta de comparación
en el `winsetup.dll` del WinPE nativo; conserva `Sources` como directorio devuelto para Setup.
La VM nueva con ese candidato registró `Install source path is [D:\Sources]` y la bandera
de la página temprana F6 pasó a `Hide`. El clic manual en Next se aceptó y Setup entró
en la validación de la clave original del medio. Posteriormente se superaron los
términos de licencia y la selección de discos. El usuario inició la instalación;
se observó «Expanding files (0%)». Los registros confirman `WIMApplyImage` sobre
el destino de prueba de 20 GB, partición a offset `0x100000`, letra `E:` en WinPE.
El auxiliar de 256 MiB está separado. La instalación completa sigue pendiente.

LSASS con dynarec falló con `0xC0000005` en dos controles sin instrumentación. Un kernel
de diagnóstico con sección añadida terminó con `0xC0000374`; otra revisión con trazas llegó
a la página de idioma sin reproducir el fallo. Esa diferencia no constituye una corrección.
Se preparó una captura mínima que mantiene tamaño y distribución del kernel originales.
Los kernels de diagnóstico no se incluyen en la ISO de distribución.

Los offsets, hashes y scripts de estos ensayos están en `INVESTIGACION-LSASS-MEDIO.md`.

## DX2: selección de discos comprobada

El 1 de diciembre se observó la página «Where do you want to install Windows?»
en la VM DX2 sin CPUID. Mostraba «Disk 0 Unallocated Space» de 0,0 MB y
«Disk 0 Partition 1» de 255,0 MB, con 158,0 MB libres. Esa partición pertenece
al disco auxiliar de 256 MiB; no había un disco de destino conectado. La entrada
de 0 MB es espacio sin asignar, no una capacidad de cero para todo el dispositivo.
Setup advertía que la selección requería al menos 5461 MB libres. No se formateó
el auxiliar ni se inició la instalación.


## Resultado del seguimiento r2

Los dos dynarec corregidos completaron PIDGENX y superaron EULA y la selección
de discos; el usuario inició sus instalaciones. El control con intérprete
completó la primera etapa y arrancó desde el disco instalado. Se guardó la
captura `r1/boot-tests/p24t-sourcefix-interpreter/Setup-second-stage-boot.png`,
con el texto «Please wait while Windows sets up your computer».
La instalación completa y el escritorio siguen pendientes de validación.
