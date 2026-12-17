"""Create a fresh isolated HOT-433A profile; never starts 86Box automatically."""
from recovery_common import *
import argparse, ctypes, msvcrt, uuid

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--iso',type=Path,required=True)
    ap.add_argument('--roms',type=Path,required=True)
    ap.add_argument('--directory',type=Path,required=True)
    ap.add_argument('--cpu',choices=('dx2','p24t'),default='p24t')
    ap.add_argument('--interpreter',action='store_true')
    a=ap.parse_args();dest=a.directory.resolve();iso=a.iso.resolve();roms=a.roms.resolve()
    if not iso.is_file() or not roms.is_dir():raise ValueError('ISO and ROM directory must exist')
    if dest.exists() or dest.is_relative_to(ROOT):raise ValueError('Use a fresh directory outside the package')
    manifest=load_manifest();helper=apply_patch(manifest['swap_helper'])
    exe=ROOT/'tools/86Box-corregido/86Box.exe'
    if file_sha(exe)!='0d2b78eca5bde637655d8b326f1a176d3d8590023c68f08dc30c7f9b2bcd68df':raise ValueError('Wrong emulator')
    dest.mkdir(parents=True)
    # Sparse, empty IDE disk with exactly the tested CHS geometry. No host drive access.
    api=ctypes.WinDLL('kernel32',use_last_error=True)
    api.DeviceIoControl.argtypes=[ctypes.c_void_p,ctypes.c_uint32,ctypes.c_void_p,ctypes.c_uint32,
        ctypes.c_void_p,ctypes.c_uint32,ctypes.POINTER(ctypes.c_uint32),ctypes.c_void_p]
    api.DeviceIoControl.restype=ctypes.c_int
    with (dest/'disk.img').open('xb') as stream:
        returned=ctypes.c_uint32()
        if not api.DeviceIoControl(msvcrt.get_osfhandle(stream.fileno()),0x900c4,None,0,None,0,ctypes.byref(returned),None):
            raise ctypes.WinError(ctypes.get_last_error())
        stream.truncate(41610*16*63*512)
    (dest/'swap.img').write_bytes(helper)
    is_dx2=a.cpu=='dx2'
    cfg=f'''[General]
confirm_exit = 1
emu_build_num = 9001
sound_gain = -100
uuid = {uuid.uuid4()}
vid_renderer = qt_software

[Machine]
cpu_family = {'i486dx2' if is_dx2 else 'pentium_p24t'}
cpu_multi = {'2' if is_dx2 else '2.5'}
cpu_speed = {'66666666' if is_dx2 else '83333333'}
cpu_use_dynarec = {0 if a.interpreter or is_dx2 else 1}
fpu_type = internal
machine = hot433a
mem_size = 262144
time_sync = disabled

[Video]
gfxcard = s3_trio64_pci

[Input devices]
keyboard_type = keyboard_ps2
mouse_type = ps2

[Floppy and CD-ROM drives]
cdrom_01_ide_channel = 1:0
cdrom_01_image_path = {iso.as_posix()}
cdrom_01_parameters = 0, atapi
cdrom_01_speed = 24
cdrom_01_type = 86dvd
fdd_01_type = 35_2hd
fdd_02_type = none

[Shuttle HOT-433A]
bios = hot433a_v451pg

[Hard disks]
hdd_01_fn = disk.img
hdd_01_ide_channel = 0:0
hdd_01_parameters = 63, 16, 41610, 0, ide
hdd_01_speed = ramdisk
hdd_02_fn = swap.img
hdd_02_ide_channel = 0:1
hdd_02_parameters = 32, 16, 1024, 0, ide
hdd_02_speed = ramdisk
'''
    (dest/'86box.cfg').write_text(cfg,encoding='utf-8',newline='\n')
    (dest/'86box_global.cfg').write_text('[General]\nlanguage = en-US\n',encoding='utf-8')
    def q(value):return "'"+str(value).replace("'","''")+"'"
    command='& '+q(exe)+' -P '+q(dest)+' -R '+q(roms)+' -O '+q(dest/'86box_global.cfg')+' -L '+q(dest/'86box.log')+' -V '+q('Server 2008 recovery - '+a.cpu)
    (dest/'Iniciar.ps1').write_text(command+'\n',encoding='utf-8-sig')
    print('Created fresh profile:',dest)
    print('Review BIOS boot order, then run:',dest/'Iniciar.ps1')

if __name__=='__main__':main()
