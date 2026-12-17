"""Prepare, but do not activate, a two-disk BIOS mapping diagnostic."""
from prepare_media import *
sys.path.insert(0,str(WORKSPACE/'windows7-overdrive-acpi'))
from fat_image import FatImage

source=ROOT/'retry/boot-acpi-inactive.img'
expected=json.loads((REPORTS/'inactive-helper.json').read_text());assert digest(source)==expected['sha256']
f=FatImage(source);before={e['path']:f.read(e['path']) for e in f.list()}
old=before['/MENU.LST']
needle=b'title Start installed Vista 486\nfind --ignore-floppies --ignore-cd --set-root /BOOTMGR\nchainloader /BOOTMGR\nboot'
assert old.count(needle)==1
new=b'''title Start installed Vista 486 - OS as BIOS hd0
map (hd1) (hd0)
map (hd0) (hd1)
map --hook
root (hd0,0)
chainloader /BOOTMGR
boot'''
f.replace('/MENU.LST',old.replace(needle,new))
assert f.data[:1048576]==source.read_bytes()[:1048576]
target=ROOT/'retry/boot-acpi-mapped.img';f.save_new(target)
check=FatImage(target)
for path,data in before.items():
    assert check.read(path)==(old.replace(needle,new) if path=='/MENU.LST' else data)
report('mapped-helper.json',{'path':str(target),'sha256':digest(target),'source_sha256':digest(source),'changed_file':'/MENU.LST','menu':check.read('/MENU.LST').decode(),'MBR_and_GRUB_core_unchanged':True,'other_FAT_payloads_unchanged':True,'configuration_changed':False,'runtime_validated':False,'profile':'Exactly two HDDs: helper physical BIOS hd0, Vista NTFS on physical BIOS hd1 partition 0','reason':'Vista SiGetBiosSystemDisk opens ArcName multi(0)disk(0)rdisk(0); loader must describe OS disk as BIOS disk 0','primary_reference':'https://github.com/chenall/grub4dos/blob/0.4.6a/README_GRUB4DOS.txt'})
print(json.dumps({'prepared':str(target),'active_VM_configuration_unchanged':True}))
