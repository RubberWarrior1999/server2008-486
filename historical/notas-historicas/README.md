# Windows Server 2008 SP2 x86 para 486 y Pentium OverDrive

**Estado actual:** el P24T con intérprete completó la primera etapa y arrancó la segunda desde el disco instalado. Ambos motores dynarec corregidos mantuvieron LSASS activo, validaron la clave del medio, superaron la licencia y la selección de discos; el usuario inició la instalación en ambos. El DX2 sin CPUID llegó a la selección de discos. La instalación completa sigue pendiente.

La corrección del medio está en el [candidato de seguimiento r2](r2/README.md). El defecto de reinicio de CMPXCHG8B y su arreglo en 86Box se explican en [EMULADOR-CMPXCHG8B.md](EMULADOR-CMPXCHG8B.md). La [investigación de LSASS y del medio](INVESTIGACION-LSASS-MEDIO.md) conserva offsets y muestras, y las [pruebas de arranque](PRUEBAS-ARRANQUE-R1.md) distinguen los controles. La instalación completa sigue pendiente.

La [revisión r1 y su reproducción](REVISION-R1.md) documentan la primera ISO y sus transformaciones. El control original con dynarec fallaba en LSASS; ese ejecutable queda como referencia histórica.


Revisión del 1 de diciembre de 2026. Medio: `en_windows_server_2008_with_sp2_x86_dvd_342333.iso`.
Se inspeccionó el original sin montarlo, aplicarlo ni modificarlo.

## Identidad e integridad

- Tamaño: 2,032,248,832 bytes.
- Etiqueta: `KRTMSVOL_EN_DVD`; idioma de las imágenes: en-US.
- SHA-1: `49d0d6917c1256fe81048d414fa473bbc76a8724`.
- SHA-256: `9fa2bc8eeb4e8d0d594ba6a199709db2cc79da37cdec549b047516999ff15bed`.
- Ambos WIM pasaron `wimlib-imagex verify`, incluidos todos sus recursos.
- Los hashes identifican esta descarga; no se contrastaron con un catálogo del editor.
- Compilación: 6.0.6002.18005, arquitectura x86 en las ocho imágenes WIM.
- boot.wim: dos imágenes; install.wim: seis ediciones/opciones.

| Índice de install.wim | Edición |
| --- | --- |
| 1 | Standard, instalación completa |
| 2 | Enterprise, instalación completa |
| 3 | Datacenter, instalación completa |
| 4 | Standard, Server Core |
| 5 | Enterprise, Server Core |
| 6 | Datacenter, Server Core |

## Coincidencias con Vista

Se confirmaron 30 rutas de componentes coincidentes por SHA-256
con los originales conservados de Vista; representan 30
identidades binarias distintas entre los índices. Incluyen kernel no PAE,
HAL ACPI, NTDLL, CI, Winload, microcódigo Intel, Winlogon, componentes de
Setup y los drivers que constan en la tabla JSON. BOOTMGR empaquetado
coincide con el original de Vista: **True**.

La identidad completa del archivo permite reutilizar los offsets y las
transformaciones de ese original exacto. La integración de registro, BCD,
políticas de arranque y Setup debe adaptarse a Server; no se sustituyen
esas configuraciones por las de una edición cliente.

La instalación Enterprise contiene 253 archivos en
System32/drivers: 10 nombres adicionales
frente al perfil nativo de Vista retenido y
16 recursos distintos entre nombres comunes.
Estos archivos requieren revisión adicional antes de declarar cobertura
del parche. `reports/review-summary.json` enumera los nombres por edición.
La coincidencia de archivos seleccionados no prueba compatibilidad de todos
los roles de Server ni de todos los drivers del medio.

## Objetivo de la adaptación original

Primer objetivo: Enterprise con interfaz completa, índice 2, un procesador y
kernel no PAE. Reutilizar las transformaciones de Vista verificando sus
entradas exactas, el backend CX8/alineación de cuatro bytes y la admisión
de drivers residentes. Integrar las mismas reglas de selección por CPUID y
el caso P24T; después comprobar Setup y los servicios propios de Server.
Revisar también WinRE y las copias de componentes de WinSxS/DriverStore.

En esta revisión inicial todavía no se había creado una ISO parcheada ni
validado el arranque o la instalación; el resultado posterior está en REVISION-R1.md. Las ISO y discos definitivos anteriores no se modificaron.

## Evidencias y herramientas

- `audit_source.py`: extrae entradas de investigación y compara todos los índices.
- `summarize_audit.py`: resume coincidencias y diferencias de drivers.
- `reports/source-audit.json` y `reports/iso-inventory.json`: identidad y metadatos.
- `reports/component-comparison.json`: tamaños, versiones y SHA-256 por componente.
- `reports/review-summary.json`: candidatos para reutilización y trabajo pendiente.
- `reports/boot-integrity.txt` y `reports/install-integrity.txt`: verificación WIM.

`source/` e `inputs/` contienen copias privadas del medio y sus componentes;
no forman parte de un futuro paquete público de fuentes.
