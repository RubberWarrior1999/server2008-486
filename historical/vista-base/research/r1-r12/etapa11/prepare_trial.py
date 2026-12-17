"""Create the first full-emulator Vista 486 trial without changing older VMs."""
import hashlib
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

PLAN = Path(__file__).resolve().parents[2]
DOWNLOADS = PLAN.parent
RUN = PLAN / 'ejecuciones' / '20261128-I486-advanced-first'
EMULATOR = DOWNLOADS / 'vista-overdrive-acpi' / 'emulator-86box60-idefix'
ISO = DOWNLOADS / 'Windows-Vista-SP2-x86-486-ACPI-experimental.iso'
EXPECTED_ISO = 'b8e96a648f35c4706a69b89a0fbcbb51f324527701b6178cf8a8fb29d85c96d5'


def sha256(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def main():
    iso_hash = sha256(ISO)
    if iso_hash != EXPECTED_ISO:
        raise ValueError('Downloaded ISO does not match the verified October medium')
    probe = Path(__file__).with_name('cpu-probe.bin').read_bytes()
    if len(probe) != 512 or probe[-2:] != b'\x55\xaa':
        raise ValueError('Invalid probe boot sector')
    RUN.mkdir(parents=True, exist_ok=False)
    disk = RUN / 'disk.img'
    disk_bytes = 41610 * 16 * 63 * 512
    with disk.open('xb') as stream:
        stream.truncate(disk_bytes)
    with disk.open('rb') as stream:
        for pos in (0, disk_bytes // 2, disk_bytes - 1024 * 1024):
            stream.seek(pos)
            if any(stream.read(1024 * 1024)):
                raise ValueError('New disk zero sample failed')
    with (RUN / 'cpu-probe.img').open('xb') as stream:
        stream.write(probe)
        stream.truncate(1474560)
    configuration = f'''[General]
confirm_exit = 1
emu_build_num = 9001
sound_gain = -100
uuid = {uuid.uuid4()}
vid_renderer = qt_software

[Machine]
cpu_family = idx4
cpu_multi = 3
cpu_speed = 100000000
cpu_use_dynarec = 0
fpu_type = internal
machine = hot433a
mem_size = 262144
time_sync = disabled

[Video]
gfxcard = s3_trio64_pci

[Input devices]
keyboard_type = keyboard_ps2
mouse_type = ps2

[Hard disks]
hdd_01_fn = disk.img
hdd_01_ide_channel = 0:0
hdd_01_parameters = 63, 16, 41610, 0, ide
hdd_01_speed = ramdisk

[Floppy and CD-ROM drives]
cdrom_01_ide_channel = 1:0
cdrom_01_parameters = 0, atapi
cdrom_01_speed = 24
cdrom_01_type = 86dvd
fdd_01_type = 35_2hd
fdd_02_type = none

[Shuttle HOT-433A]
bios = hot433a_v451pg
'''
    probe_cfg = configuration.replace('fdd_01_type = 35_2hd', 'fdd_01_type = 35_2hd\nfdd_01_fn = cpu-probe.img')
    setup_cfg = configuration.replace('cdrom_01_parameters', f'cdrom_01_image_path = {ISO.as_posix()}\ncdrom_01_parameters')
    for name, content in [('86box.cfg', probe_cfg), ('probe.cfg', probe_cfg), ('setup.cfg', setup_cfg)]:
        (RUN / name).write_text(content, encoding='utf-8')
    (RUN / '86box_global.cfg').write_text('[Emulator]\nconfirm_exit = 1\nconfirm_reset = 1\nconfirm_save = 1\n', encoding='utf-8')
    record = json.loads((PLAN / 'plantillas' / 'ejecucion.json').read_text(encoding='utf-8-sig'))
    record.update({
        'run_id': RUN.name, 'profile_id': 'I486-advanced', 'phase': 'cpu_probe',
        'status': 'prepared', 'prepared_utc': datetime.now(timezone.utc).isoformat(),
        'candidate_iso_sha256': iso_hash,
        'emulator_sha256': sha256(EMULATOR / '86Box.exe'),
        'rom_sha256': sha256(EMULATOR / 'roms' / 'machines' / 'hot433' / '2A4X5H21.BIN'),
        'config_sha256': sha256(RUN / '86box.cfg'),
        'ram_mib': 256, 'cpu_engine': 'interpreter',
        'emulator': str(EMULATOR / '86Box.exe'),
        'cpu_requested': {'family': 'idx4', 'mhz': 100, 'multiplier': 3},
        'disk': {'path': str(disk), 'logical_bytes': disk_bytes, 'signature': '00000000',
                 'empty_at_start_verified': True,
                 'evidence': 'Exclusive create, zero initialized file, three 1 MiB zero samples; no partition table'},
        'notes': 'First full-emulator trial. CPU probe precedes unchanged October ISO boot. No guest RAM repairs.'
    })
    (RUN / 'ejecucion.json').write_text(json.dumps(record, indent=2), encoding='utf-8')
    (RUN / 'hitos.csv').write_bytes((PLAN / 'plantillas' / 'hitos.csv').read_bytes())
    print(json.dumps({'run': str(RUN), 'iso_sha256': iso_hash, 'disk_bytes': disk_bytes,
                      'emulator_sha256': record['emulator_sha256'], 'rom_sha256': record['rom_sha256']}))


if __name__ == '__main__':
    main()
