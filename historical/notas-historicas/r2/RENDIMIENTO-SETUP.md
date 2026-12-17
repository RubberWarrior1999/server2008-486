# Observaciones de rendimiento durante Setup

La comparación actual no demuestra que Server 2008 use aritmética exclusiva ni
que sea intrínsecamente más lento que Vista o Windows 7.

## Validador e inputs del medio

El `sources/pidgenx.dll` de las ISO locales de Vista SP2 y Server 2008 SP2 es
idéntico, SHA-256 `a4a1054ff7335a55d8e05b8122fca8e7d9cf9029ad5c05a4fab81c1a0431de7f`.
El archivo de Windows 7 SP1 tiene otro hash. En Server también se confirmó que
la copia del boot.wim 2 coincide con la del DVD.

El medio de Server contiene `sources/pid.txt` con un valor precargado. Los
registros del control con intérprete dicen que se encontró la clave en ese
archivo, se validó y correspondía a licencia por volumen. Los directorios Sources de los DVD locales de
Vista y Windows 7 no contienen PID.TXT a nivel de archivos del DVD. No se imprimió ninguna clave en el
informe. Un archivo idéntico puede recorrer rutas diferentes según sus inputs;
la presencia de PID.TXT no demuestra por sí sola la causa exacta de la duración.

## Aritmética y ciclos emulados

La prueba aislada calcula productos de 128 por 128 bits mediante MUL/ADD/ADC.
Python genera 64 pares de operandos y sus resultados exactos de 256 bits.
Se repiten 256 veces: 16 384 productos por ejecución. Todos los resultados
coincidieron con Python en los cuatro controles de temporización.

| Ejecutable y modo | Ciclos de TSC emulados |
| --- | ---: |
| Emulador anterior, intérprete | 11 306 536 |
| Compilación corregida legacy, intérprete | 25 171 999 |
| Misma compilación corregida legacy, dynarec | 20 912 195 |
| Compilación corregida con nuevo dynarec | 21 141 531 |

El control con el mismo ejecutable evita atribuir la diferencia de compilación
al motor. En ese control, dynarec contabilizó aproximadamente el 83,1 % de los
ciclos del intérprete. TSC mide ciclos emulados; estos datos no son tiempos de
pared del anfitrión ni un benchmark de una instalación completa. La prueba no
certifica todas las operaciones de PIDGENX ni demuestra que vaya a terminar.

Fuentes y datos: `../dynarec-investigation/mul-adc-bigint.s`,
`../dynarec-investigation/build_arithmetic_probe.py --timing`,
`arithmetic-cycle-comparison.json`, `arithmetic-validation.json`,
`setup-validator-comparison.json` y `performance-observations.json`.

## Carga del equipo y estado de las VM

Durante una muestra, el anfitrión tenía 100 % de carga de CPU y unos 1041 MiB
de RAM disponibles sobre unos 32 GiB. Las pruebas auxiliares sin disco se cerraron
al guardar sus resultados. Se redujo a BelowNormal la prioridad de la prueba
legacy de validación prolongada para favorecer la instalación y la comparación
nueva. El estado del invitado se conservó; el valor anterior era Normal.

La instalación con intérprete recibe escrituras: en dos muestras su imagen
sparse aumentó 53 346 304 bytes en unos 73 segundos. La asignación física del
archivo anfitrión no equivale al porcentaje de archivos expandido en Setup.

Ambos motores corregidos conservaron LSASS activo, completaron la validación
PIDGENX y pasaron EULA y selección de discos. Los registros muestran entrada en
la página Progress en ambos. La espera prolongada terminó sin omitir la validación
ni modificar PIDGENX. La prioridad de legacy se restauró de BelowNormal a Normal
al confirmar el resultado y el inicio de la instalación por el usuario.
La instalación completa continúa pendiente de validación.
