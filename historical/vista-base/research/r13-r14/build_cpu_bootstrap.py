"""Install the tested CPU builtin into a copied Vista no-CR4 optical bootstrap."""
from common import *
from inspect_grub_selector import FatImage
from grub_cpu_selector import patch_grub
from cpu_route import build_router

folder=ROOT/'native';tests=json.loads((folder/'selector-native-tests.json').read_text())
assert tests['status']=='pass' and tests['router_sha256']==sha(build_router()[0])
origin=ROOT/'bin/ACPIBOOT-no-cr4.img';fat=FatImage(origin)
print(json.dumps({'original_menu':fat.read('/MENU.LST').decode(errors='replace'),
                  'FAT_files':[e['path'] for e in fat.list()]}),flush=True)
menu=b'''timeout 5
default 0
title Automatic start or install - Vista CPU profile
errorcheck off
find --ignore-floppies --ignore-cd --set-root /BOOTMGR && chainloader /BOOTMGR && boot
errorcheck on
cdrom --init
map --hook
root (cd0)
checkrange 2:6 checktype && chainloader /BOOTNAT && boot
checkrange 1 checktype && chainloader /BOOTMGR && boot

title Install Windows Vista - automatic CPU profile
cdrom --init
map --hook
root (cd0)
checkrange 2:6 checktype && chainloader /BOOTNAT && boot
checkrange 1 checktype && chainloader /BOOTMGR && boot

title Start an installed Windows only
find --ignore-floppies --ignore-cd --set-root /BOOTMGR
chainloader /BOOTMGR
boot
'''
grub,metadata=patch_grub(fat.read('/GRLDR'))
fat.replace('/GRLDR',grub);fat.replace('/MENU.LST',menu)
target=folder/'ACPIBOOT.IMG';assert not target.exists();target.write_bytes(fat.data)
check=FatImage(target);assert check.read('/GRLDR')==grub and check.read('/MENU.LST')==menu
for entry in FatImage(origin).list():
    if entry['path'] not in ('/GRLDR','/MENU.LST'):assert check.read(entry['path'])==FatImage(origin).read(entry['path'])
assert target.read_bytes()[:1048576]==origin.read_bytes()[:1048576]
report('cpu-bootstrap.json',{'utc':now(),'path':str(target),'sha256':sha(target.read_bytes()),
    'source_sha256':sha(origin.read_bytes()),'GRUB':metadata,'menu':menu.decode(),
    'no_CR4_boot_core_preserved':True,'ACPI_tables_unchanged':True,'runtime_boot_validated':False})
source=(WORKSPACE/'windows7-486/test_grub_cpu_selector.py').read_text()
source=source.replace("ROOT/'r2/media/ACPIBOOT.IMG'","ROOT/'bin/ACPIBOOT-no-cr4.img'")
source=source.replace("ROOT/'r5/grub-selector-tests.json'","ROOT/'native/grub-selector-tests.json'")
(ROOT/'test_grub_cpu_selector.py').write_text(source,encoding='utf-8',newline='\n')
print('CPU bootstrap built; all other FAT files and no-CR4 boot core preserved')
