# Regeneración y continuación del trabajo

## Requisitos

Anfitrión Windows 11 x64 (plataforma comprobada), Python **3.11 o posterior de 64 bits**, la ISO original identificada
en README y aproximadamente **15 GiB libres** para originales extraídos, cuatro
WIM de salida, archivos temporales y la ISO. Tener más margen facilita la prueba
con un disco virtual de 20 GiB. No necesita montar imágenes, instalar Windows en
el anfitrión, compilador ni los antiguos proyectos Vista/Windows 7.

El código usa WIMGAPI de Windows para lectura y el wimlib incluido para exportar,
actualizar y verificar. pycdlib está incluido. No descarga paquetes ni ISO.

## Comando recomendado

En PowerShell, ajustar las tres rutas de salida/entrada a carpetas propias:

```powershell
python "C:\ruta\Server2008-486-Recuperacion-20261203\scripts\verificar_paquete.py"
python "C:\ruta\Server2008-486-Recuperacion-20261203\scripts\regenerar_iso.py" `
  --original "D:\ISO\en_windows_server_2008_with_sp2_x86_dvd_342333.iso" `
  --output "D:\Pruebas\Server2008-r2.iso" `
  --work-dir "D:\Pruebas\construccion-r2" `
  --revision r2
```

La ISO de salida y la carpeta de trabajo deben ser nuevas. El constructor se
niega a sobrescribirlas y exige ubicarlas fuera del paquete de recuperación.
La carpeta de trabajo conserva los registros wimlib y `verification.json` para
resolver cualquier fallo. No borrar el paquete para liberar esa carpeta.

`--revision r1` recupera el perfil previo a la corrección de búsqueda del medio.
Para una comprobación de todos los deltas sin producir WIM finales ni ISO se
puede añadir `--check-only`; todavía extrae los WIM originales y ocupa varios GB.

## Qué hace el constructor

1. Comprueba el SHA-256 de la ISO Microsoft y sus dos WIM originales.
2. Extrae la entrada UDF, preservando sus rutas originales.
3. Reconstruye cada archivo cambiado desde el original exacto y un delta XOR
   comprimido; verifica SHA-256 de entrada, delta comprimido y resultado.
4. Copia las dos imágenes de `boot.wim` para cada perfil y exporta únicamente
   Enterprise Full desde `install.wim` índice 2 a índice 1.
5. Integra las operaciones en las seis imágenes y comprueba todos los nombres
   y hashes SHA-1 de recursos, más SHA-256 de cada sustitución y recurso preservado.
6. Optimiza y verifica los cuatro WIM; valida la edición Enterprise.
7. Genera la ISO BIOS con los mismos alias ISO9660/Joliet, selector y ACPI
   óptico, fecha fija 2009-05-19 y catálogo El Torito HDD-emulation.
8. Relee los 795 payloads, comprueba el catálogo y emite SHA-256 de la nueva ISO.

Conserva una imagen auxiliar nueva de 256 MiB en la carpeta de trabajo,
`Server2008-486-swap-256MB.img`. Su SHA-256 esperado es
`8030abd6a21df66512a7a889a9c5173e9c87992ef73c399631adc88fb2872df4`.
No es una copia de la RAM ni contiene el Windows instalado. El lanzador solo
crea 96 MiB de paginación en ese volumen, si está conectado y marcado.

Los hashes de recursos se reproducen exactamente. La nueva estructura interna
de los WIM puede cambiar el hash de sus contenedores y de la ISO. Los dos
masterizados históricos idénticos usaban WIM congelados: esa comprobación no
equivale a regenerar los WIM desde una ISO limpia.

## Preparar otra instalación

Usar `tools/86Box-corregido/86Box.exe` para el P24T con dynarec. El ejecutable
legacy probado tiene SHA-256
`0d2b78eca5bde637655d8b326f1a176d3d8590023c68f08dc30c7f9b2bcd68df`.
Sus dependencias están junto a él; no requiere el directorio del compilador.
Las ROM/BIOS de 86Box se obtienen/configuran aparte: no se incluyen aquí.

Para crear automáticamente una configuración nueva y sus dos discos, sin
arrancarla, se puede usar:

```powershell
python "C:\ruta\Server2008-486-Recuperacion-20261203\scripts\preparar_vm.py" `
  --iso "D:\Pruebas\Server2008-r2.iso" --roms "D:\86Box\roms" `
  --directory "D:\Pruebas\VM-Server2008-P24T" --cpu p24t
```

El directorio debe ser nuevo y estar en NTFS con soporte de archivos sparse.
Genera `Iniciar.ps1` para abrir la VM cuando se decida continuar. Con
`--cpu dx2` crea el control sin CPUID; `--interpreter` desactiva dynarec en P24T.
La creación de este perfil no equivale a una prueba completa de instalación.

Crear una VM HOT-433A nueva, con `hot433a_v451pg`, FPU interna, 256 MiB, S3
Trio64 PCI y un HDD IDE vacío de unos 20 GiB como primer disco BIOS. Conectar
el auxiliar de 256 MiB como segundo HDD, si se desea. Adjuntar la ISO a un CD
ATAPI y conservar el arranque óptico ACPI en los reinicios de Setup.

El primer disco debe ser el destino real de Windows. El auxiliar de 256 MiB
no sirve como destino. El hueco de 0 MB mostrado en la prueba DX2 no era un
disco de Windows funcional ni prueba de segunda fase.

En `fuentes-historicas/Investigacion-y-evidencias.zip`, las carpetas
`configuraciones-historicas/` conservan los ajustes exactos de cada ensayo.
Antes de reutilizar un CFG hay que sustituir sus rutas de ISO/disco y crear un
destino vacío propio; no existe ninguno de los discos antiguos referenciados.

Para repetir el control sin CPUID elegir Intel 486DX2. Para el P24T elegir
Pentium OverDrive a 83,333 MHz y dynarec con el emulador corregido. No cambiar
de familia después de instalar como sustituto de probar el selector: los
componentes se eligen durante el arranque y la instalación.

Próxima aceptación pendiente: instalar desde cero, observar el segundo reinicio,
completar OOBE con las políticas nativas de Server, entrar al escritorio y
reiniciar de nuevo; después repetir en DX2. Guardar captura y logs de cada fallo.
La reconstrucción verificada del medio no acredita estas pruebas de instalación.

## Recompilar el arreglo de 86Box

Extraer `fuentes-historicas/86Box-CMPXCHG8B-source.zip`, extraer su tar upstream
y ejecutar `python Apply-Patches.py --source RUTA\86Box-6.0`. El aplicador
comprueba las cuatro identidades originales antes de escribir. El README del
ZIP registra CMake, Ninja, MinGW/Qt5 y las opciones usadas; las dependencias de
compilación se preparan aparte. Se conserva la licencia y el fuente completo.

La compilación probada usó `NEW_DYNAREC=OFF`; el otro motor corregido también
pasó Setup, pero aquí se conserva como binario portable el legacy de referencia.
Los scripts de pruebas arquitectónicas y de UMC están en el archivo histórico.
