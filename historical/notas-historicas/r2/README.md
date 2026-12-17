# Server 2008 Enterprise: r2 RC1

Estado: arranque y avance de Next comprobados con ambos dynarec corregidos. El intérprete ya arrancó la segunda etapa. La instalación completa sigue pendiente.

- ISO r2 RC1: `../../Windows-Server-2008-SP2-x86-Enterprise-486-Pentium-ACPI-r2-rc1.iso`.
  SHA-256: `bc2add6dcfc5c461eb62cd9fc6dbac1f7d2bbd84fc5c87bd389649713c69a27c`.
- Emulador corregido para el ensayo actual: `emulator-legacy/86Box.exe`.
  SHA-256: `0d2b78eca5bde637655d8b326f1a176d3d8590023c68f08dc30c7f9b2bcd68df`.
- Fuente original y cuatro archivos modificados: `86Box-CMPXCHG8B-source.zip`.
  El aplicador verifica los cuatro archivos originales antes de escribir y permite repetirlo.

La ISO corrige la búsqueda del WIM nativo por Setup. La corrección de reinicio
ante fallos de página de CMPXCHG8B se ejecuta en el host, dentro de 86Box;
para ese ensayo deben usarse juntos la ISO y el emulador indicado.
Se conservan los componentes nativos del invitado para el perfil P24T.

Verificado hasta ahora:

- DX2 sin CPUID: página de selección de discos. La entrada de 0 MB era espacio
  sin asignar del auxiliar; su partición de 255 MB se detectó correctamente.
- P24T con intérprete y medio corregido: selección de discos superada; el usuario
  inició la instalación en el destino de prueba de 20 GB. Completó la primera etapa
  y se observó «Please wait while Windows sets up your computer» tras el reinicio.
- CPU: ambos motores corregidos pasan el reinicio de CMPXCHG8B con direccionamiento
  de 16 y 32 bits. El motor habitual original y el alternativo original fallaban.
- El paquete portátil legacy pasa el ensayo de 32 bits sin las DLL del compilador en PATH.
- El reset UMC compilado anuncia los registros PCI correctos para BF y conserva AF/F.
- Ensayo actual `p24t-legacyfix-sourcefix`: pantalla de idioma alcanzada, LSASS activo y Next registrado.
  La validación PIDGENX terminó correctamente. Se superaron EULA y selección
  de discos, y el usuario inició la instalación.
- El control `p24t-newumc-sourcefix` con el motor alternativo y UMC corregido
  también completó esos pasos y está instalando en su propio disco de prueba.

La carpeta `emulator/` conserva el primer candidato del motor alternativo con
la traducción UMC errónea, como evidencia de diagnóstico. Su aviso de medio ausente
está documentado; el candidato del ensayo actual está en `emulator-legacy/`.

Los discos definitivos de Vista y Windows 7 no están conectados a estos controles.
El usuario inició la instalación en los tres controles P24T; el auxiliar no se formateó. Cada control incluye
un destino vacío de 20 GB, separado del auxiliar de paginación.

Detalles, offsets y límites: `../EMULADOR-CMPXCHG8B.md`,
`../INVESTIGACION-LSASS-MEDIO.md`, `../PRUEBAS-ARRANQUE-R1.md`.

La comparación de validadores, aritmética y ciclos está en [RENDIMIENTO-SETUP.md](RENDIMIENTO-SETUP.md).

`rc-release.json` identifica la ISO como el mismo archivo probado, mediante un enlace NTFS que evita duplicar sus datos. La instalación completa sigue pendiente.
