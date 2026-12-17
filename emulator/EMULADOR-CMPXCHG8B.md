# Corrección de CMPXCHG8B en el dynarec de 86Box

El ensayo de Server 2008 en Pentium OverDrive reveló una corrupción de memoria con
dynarec que no aparecía con el intérprete. Se conservó LSASS antes de terminar y
se obtuvo una pista en RPC. Posteriormente se reprodujo un defecto arquitectónico
sin Windows. La validación de LSASS con la corrección se registra por separado.

## Fallo reproducible sin Windows

El programa de 512 bytes de `dynarec-investigation/cmpxchg8b-pagefault.asm` configura
paginación, calienta 2000 veces el mismo bloque de código y cambia el operando de
`CMPXCHG8B` a una página que estaba ausente desde el principio. No vacía el código
compilado antes de la prueba. El manejador de fallo verifica el estado y mapea esa
página para poder reintentar la instrucción.

```asm
cmp8b_fault:
    lock cmpxchg8b [esi]
    mov eax, 0xdeadbeef
    ret
```

Al entrar en el manejador de página, EAX debe seguir siendo `0x11223344` y el EIP
debe apuntar a `CMPXCHG8B`. En el dynarec sin corregir se observó `EAX=0xDEADBEEF`
y `EIP=0x7D4F` —el RET posterior— frente al EIP esperado `0x7D46`.
Se ejecutaron instrucciones después del fallo antes de notificarlo al invitado.
El intérprete conservó EAX y EIP correctamente.

La variante de direccionamiento de 16 bits, dentro del mismo modo protegido de
32 bits, también distingue el defecto: EIP erróneo `0x7D50`, esperado `0x7D46`.
Los datos se leyeron de un marcador en RAM física `0x500`, con identidad de PID,
fecha de creación y SHA-256 del emulador comprobadas. No se conectaron discos duros.

| Ejecución | Direcciones de 16 bits | Direcciones de 32 bits |
| --- | --- | --- |
| Intérprete original | Pasa | Pasa |
| Dynarec original de la prueba r1 | No ensayado | Falla |
| Dynarec alternativo sin corregir | Falla | Falla |
| Dynarec alternativo con la corrección | Pasa | Pasa |
| Dynarec habitual recompilado con la corrección | Pasa | Pasa |

## Causa y parche

Ambos emisores de llamadas a instrucciones interpretadas salen del bloque cuando
el manejador devuelve un valor distinto de cero. En `src/cpu/x86_ops_atomic.h`,
los manejadores `opCMPXCHG8B_a16` y `opCMPXCHG8B_a32` devolvían cero cuando
`cpu_state.abrt` indicaba un fallo de lectura o escritura. El bloque continuaba.

El parche cambia exclusivamente esos cuatro retornos de `0` a `1`. Los caminos
normales de éxito y de comparación desigual permanecen iguales en el fuente.
No desactiva el dynarec ni añade un manejador de instrucciones a Windows.

- Fuente original de `x86_ops_atomic.h`: SHA-256
  `bcb07f5e5f8ca1e099c6c1abe7c559b8527e23547f759d076ec1440cf5f6a3f7`.
- Fuente corregido: SHA-256
  `8a175fd159fb9f1e752bbdbbfa39708ea18a4816c54e558874c36151322414d9`.
- Ejecutable original usado en las pruebas r1:
  `c0c07afc0a175bf6b192113b46d22e978c65362ececd9d3563ee83fe1d173af8`.
- Compilación alternativa sin corregir:
  `c54c4e86e9e9db0337ee452f9832806eed019fbc31bdca60c4590fde7e3e1de3`.
- Compilación alternativa corregida:
  `f1284cedc0e64b38533d9827f29053d0f09ee6864f91d3ecdff3c7a1f0cfe8a1`.

El diff está en `dynarec-investigation/engine-comparison/cmpxchg8b-abort.patch`.
Los once resultados ejecutados están en `dynarec-investigation/atomic-regression/results.json`.
El ensayo cubre el reinicio tras un fallo de página de lectura; no es una certificación
exhaustiva de toda la instrucción ni de todos los sistemas invitados.

## Compilación y reproducción

Se usa una copia separada del tar de 86Box 6.0, SHA-256
`9c3c52b8587dac6adbfeab566d9543d37fec554ef00c147e39deebc418fab07c`.
Se conserva la corrección UMC BF de enumeración IDE utilizada previamente.
Para el compilador MinGW disponible se renombró un helper local `access()` del
808x y se enlazaron explícitamente SetupAPI y WinMM. Los otros proyectos no se editaron.

```powershell
python .\server2008-486\dynarec-investigation\prepare_engine_comparison.py
python .\server2008-486\dynarec-investigation\fix_cmpxchg8b_abort.py
& .\server2008-486\dynarec-investigation\build_new_engine.ps1
python .\server2008-486\dynarec-investigation\record_engine_build.py
python .\server2008-486\dynarec-investigation\build_pagefault_probe.py
python .\server2008-486\dynarec-investigation\build_pagefault_probe.py --address-bits 16
```

`run_atomic_probe.py launch/read --engine fixed` ejecuta y lee el control de 32 bits;
`--address-bits 16` selecciona el otro. Los controles existentes no se sobrescriben.
Las compilaciones e imágenes quedan identificadas por hash en sus manifiestos.

## Relación con LSASS y con la ISO

La retención anterior a `NtTerminateProcess` preservó un registro de acceso inválido
y un contexto coherente en la pila de LSASS: `RPCRT4!ContextCollection::Find+0x2C`,
RVA `0x13F55`, con ESI `0xD1D1022A`. La llamada venía del unmarshalling de un
contexto RPC. Es el sitio donde se detectó daño; la prueba aislada demuestra el
defecto de reinicio de CMPXCHG8B, pero la atribución final a esta caída requiere
que la instalación funcione con la corrección.

La ISO corrige por separado la detección de `NATIVEX\boot.wim` frente a `Sources`.
Los kernels de diagnóstico no se incluyen en ese candidato y los componentes
nativos de CPU del perfil Pentium se conservan. Véase `INVESTIGACION-LSASS-MEDIO.md`.

## Comprobación posterior y corrección de compilación

El primer candidato del motor alternativo corregido (`f1284ced...`) mantuvo
LSASS activo con ocho hilos, sin BSOD, pero el lanzador no detectó el DVD.
Tampoco se había creado el log en el auxiliar. No se considera un arranque
satisfactorio de Setup ni una compilación para distribuir.

Se encontró un error al trasladar el parche binario UMC al fuente: la matriz
`pci_conf_sb` comienza cuatro bytes después del principio de `umc_8886_t`.
Los desplazamientos de estructura `0x12` y `0x10D` corresponden a los índices
PCI `0x0E` (HeaderType de función 0 = `0x80`) y `0x09` (ProgIF de función 1 = `0`).
La primera compilación había usado equivocadamente índices `0x12` y `0x0D`.
`prepare_engine_comparison.py` ya corrige esa traducción; los manifiestos anteriores
conservan la identidad de los ejecutables realmente ensayados. El parche original
sobre el ejecutable y los otros proyectos no se modificaron.

Se está preparando también el motor legacy con las dos correcciones, para
validarlo con el motor habitual antes de sustituirlo en la distribución.

La compilación legacy con UMC corregido tiene SHA-256
`0d2b78eca5bde637655d8b326f1a176d3d8590023c68f08dc30c7f9b2bcd68df`.
Pasó ambos ensayos aislados de CMPXCHG8B. `test_compiled_umc.py` ejecutó
el reset real compilado (RVA `0x3201F0`) con stubs para las llamadas a dispositivos:
BF anunció HeaderType `0x80` y ProgIF `0x00`; AF y F conservaron sus valores.
Esto comprueba los registros inicializados, no todos los efectos de la controladora.

El paquete `r2/emulator-legacy/` pasó además el ensayo de 32 bits con PATH
limitado a System32 y Windows, sin el directorio del compilador. Los registros
están en `r2/emulator-package-legacy.json` y `atomic-regression/v2/portable-legacy/`.
La comprobación de Windows/Setup sigue separada de estas pruebas de CPU.

En el ensayo Windows con el motor legacy corregido, LSASS permaneció activo
(hasta la última lectura, diez hilos, estado `0x103`) y arrancaron el lanzador
nativo y los dos procesos de Setup con `D:\NATIVEX\install.wim`.
El auxiliar se detectó y `CreatePageFile` terminó con código cero. No hubo BSOD.
La verificación en RAM confirmó los sitios nativos de CPU, seis drivers,
las cinco llamadas del HAL P24T, la ruta calibrada 2 y la guarda de microcódigo.
Se observó después la pantalla de idioma y el usuario pulsó Next. Setup registró
«Accepting Next» y entró en `Callback_Productkey_Validate`. La página siguiente
aún está en comprobación. Véase `r2/followup-validation.json`.


## Seguimiento de PIDGENX y control alternativo

El motor habitual corregido conservó LSASS activo y aceptó Next, pero la validación
PIDGENX permanece prolongada. La prueba de avance no se considera superada.
Dos controles aritméticos independientes, con 64 pares de operandos de 128 bits
repetidos 256 veces, compararon 16 384 productos por motor con el resultado exacto
de Python. Pasaron tanto el intérprete como el motor habitual corregido.
Esto cubre esa secuencia MUL/ADD/ADC, no todas las operaciones del validador.
Fuentes: `mul-adc-bigint.s`, `build_arithmetic_probe.py`; resultados:
`r2/arithmetic-validation.json`.

Se compiló también el motor alternativo con los registros UMC correctos, en
`engine-comparison/fixed-new-umc/86Box.exe`, SHA-256
`de916e99ffb43745a73bc2e0bd26f2131442d8ae8cea5b37d93cbadd6318aa3e`.
Conserva la corrección de los cuatro retornos y pasó ambos ensayos de CMPXCHG8B,
así como el reset UMC compilado. La compilación anterior `f1284ced...` quedó
preservada en su ruta original. El nuevo control de Windows es
`p24t-newumc-sourcefix`, con la misma ISO y discos de destino vacíos propios.
Su validación Windows está en curso.


## Resultado posterior comprobado

Los dos motores corregidos, legacy (`0d2b78ec...`) y alternativo con UMC
corregido (`de916e99...`), completaron la validación de la clave original del
medio. Sus registros muestran `Entering Page EULA`, `Entering Page Drive Selection`
y `Entering Page Progress`. El usuario inició la instalación en ambos. LSASS
permaneció activo; no se reprodujo la caída inicial de los controles originales.
La espera de PIDGENX no se omitió ni se modificó el validador.

El control con intérprete completó la aplicación de la imagen y el primer
reinicio. Se observó el arranque de la segunda etapa con el texto «Please wait
while Windows sets up your computer». Esto todavía no valida OOBE, escritorio,
roles de Server ni una instalación completa. La evidencia actual está en
`r2/followup-validation.json` y `r2/RENDIMIENTO-SETUP.md`.
