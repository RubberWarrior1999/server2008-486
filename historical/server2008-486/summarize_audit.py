"""Record exact reuse candidates and the remaining Server-specific audit scope."""
from audit_source import *

def main():
    comparison = json.loads((REPORTS/'component-comparison.json').read_text())
    source = json.loads((REPORTS/'iso-inventory.json').read_text())
    images = json.loads((REPORTS/'driver-directory-inventory.json').read_text())['images']
    native = WORK/'vista-486-r13/native/rc2/install.wim'
    manifest = json.loads((WORK/'Vista-486-documentation-and-reproduction/reproduction.json').read_text())
    assert digest(native) == manifest['inputs']['native_install_wim']['sha256']
    with wim_read.Wim(native) as vista:
        handle = vista.image(1)
        vista_drivers = {r['name'].lower():r for r in vista.children(handle,'Windows\\System32\\drivers') if not r['attrs'] & 16}
    differences = []
    for image in images:
        if image['wim'] != 'install': continue
        rows = [r for r in image['drivers'] if not r['attrs'] & 16]
        added = [r['name'] for r in rows if r['name'].lower() not in vista_drivers]
        changed = [r['name'] for r in rows if r['name'].lower() in vista_drivers and r['sha1'] != vista_drivers[r['name'].lower()]['sha1']]
        differences.append({'index':image['index'],'driver_files':len(rows),'Server_only_names':sorted(added),
                            'different_resource_SHA1':sorted(changed),
                            'note':'Directory/resource identity comparison only; extra drivers have not been audited for unsupported instructions.'})
    names = sorted({r['path'] for r in comparison['components'] if r.get('identical_to_Vista_original')})
    distinct_hashes = {r['sha256'] for r in comparison['components'] if r.get('identical_to_Vista_original')}
    packed_reference = json.loads((WORK/'Vista-486-documentation-and-reproduction/manifests/original-input-identities.json').read_text())['packed_bootmgr']
    bootmgr_matches = source['extracted']['bootmgr']['sha256'] == packed_reference['sha256']
    result = {'status':'source_review_complete', 'SHA256':source['hashes']['sha256'],
              'boot_WIM_integrity':'pass', 'install_WIM_integrity':'pass',
              'matching_component_paths':names,'matching_distinct_SHA256_count':len(distinct_hashes),
              'packed_bootmgr_identical_to_Vista':bootmgr_matches,
              'driver_directory_comparison':differences,
              'next_initial_target':'Windows Server 2008 Enterprise Full, install index 2; one CPU, non-PAE',
              'target_install_index':2,
              'source_ISO_modified':False, 'patched_ISO_created':False,
              'kernel_driver_registry_setup_integration_pending':True,
              'boot_and_full_installation_not_yet_tested':True}
    save('review-summary.json',result)
    first = next(row for row in differences if row['index'] == 2)
    doc = f'''# Windows Server 2008 SP2 x86: revisión inicial para 486

Revisión del 1 de diciembre de 2026. Medio: `{ISO.name}`.
Se inspeccionó el original sin montarlo, aplicarlo ni modificarlo.

## Identidad e integridad

- Tamaño: {source['bytes']:,} bytes.
- Etiqueta: `{source['volume_label']}`; idioma de las imágenes: en-US.
- SHA-1: `{source['hashes']['sha1']}`.
- SHA-256: `{source['hashes']['sha256']}`.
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

Se confirmaron {len(names)} rutas de componentes coincidentes por SHA-256
con los originales conservados de Vista; representan {len(distinct_hashes)}
identidades binarias distintas entre los índices. Incluyen kernel no PAE,
HAL ACPI, NTDLL, CI, Winload, microcódigo Intel, Winlogon, componentes de
Setup y los drivers que constan en la tabla JSON. BOOTMGR empaquetado
coincide con el original de Vista: **{bootmgr_matches}**.

La identidad completa del archivo permite reutilizar los offsets y las
transformaciones de ese original exacto. La integración de registro, BCD,
políticas de arranque y Setup debe adaptarse a Server; no se sustituyen
esas configuraciones por las de una edición cliente.

La instalación Enterprise contiene {first['driver_files']} archivos en
System32/drivers: {len(first['Server_only_names'])} nombres adicionales
frente al perfil nativo de Vista retenido y
{len(first['different_resource_SHA1'])} recursos distintos entre nombres comunes.
Estos archivos requieren revisión adicional antes de declarar cobertura
del parche. `reports/review-summary.json` enumera los nombres por edición.
La coincidencia de archivos seleccionados no prueba compatibilidad de todos
los roles de Server ni de todos los drivers del medio.

## Siguiente adaptación

Primer objetivo: Enterprise con interfaz completa, índice 2, un procesador y
kernel no PAE. Reutilizar las transformaciones de Vista verificando sus
entradas exactas, el backend CX8/alineación de cuatro bytes y la admisión
de drivers residentes. Integrar las mismas reglas de selección por CPUID y
el caso P24T; después comprobar Setup y los servicios propios de Server.
Revisar también WinRE y las copias de componentes de WinSxS/DriverStore.

Todavía no se ha creado una ISO parcheada, arrancado una VM ni validado
la instalación. Las ISO y discos definitivos anteriores no se modificaron.

## Evidencias y herramientas

- `audit_source.py`: extrae entradas de investigación y compara todos los índices.
- `summarize_audit.py`: resume coincidencias y diferencias de drivers.
- `reports/source-audit.json` y `reports/iso-inventory.json`: identidad y metadatos.
- `reports/component-comparison.json`: tamaños, versiones y SHA-256 por componente.
- `reports/review-summary.json`: candidatos para reutilización y trabajo pendiente.
- `reports/boot-integrity.txt` y `reports/install-integrity.txt`: verificación WIM.

`source/` e `inputs/` contienen copias privadas del medio y sus componentes;
no forman parte de un futuro paquete público de fuentes.
'''
    (ROOT/'README.md').write_text(doc,encoding='utf-8')
    (ROOT/'.gitignore').write_text('source/\ninputs/\nreader/\n__pycache__/\n*.iso\n*.wim\n*.img\n',encoding='ascii')
    print(json.dumps({'status':'pass','distinct_matching_paths':len(names),
                      'packed_bootmgr_identical':bootmgr_matches,
                      'Enterprise_Server_only_driver_names':len(first['Server_only_names']),
                      'Enterprise_changed_shared_drivers':len(first['different_resource_SHA1'])}))

if __name__ == '__main__': main()
