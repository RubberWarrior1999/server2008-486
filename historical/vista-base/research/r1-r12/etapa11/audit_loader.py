"""Inspect the actual ISO/WIM loader bytes after the first boot failure."""
from pathlib import Path
import ctypes as C
import hashlib
import json
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common import PLAN, WORKSPACE, REPORTS, utc_now
from wim_read7 import Wim
import pefile
import pycdlib

RUN = PLAN / 'ejecuciones/20261128-I486-advanced-first'
ISO = WORKSPACE / 'Windows-Vista-SP2-x86-486-ACPI-experimental.iso'


def inspect(data):
    pe = pefile.PE(data=data)
    api = C.WinDLL('imagehlp.dll')
    api.CheckSumMappedFile.argtypes = [C.c_void_p, C.c_uint32, C.POINTER(C.c_uint32), C.POINTER(C.c_uint32)]
    api.CheckSumMappedFile.restype = C.c_void_p
    buffer = C.create_string_buffer(data)
    stored, computed = C.c_uint32(), C.c_uint32()
    if not api.CheckSumMappedFile(buffer, len(data), C.byref(stored), C.byref(computed)):
        raise RuntimeError('CheckSumMappedFile failed')
    return {
        'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest(),
        'checksum_stored': stored.value, 'checksum_native_computed': computed.value,
        'checksum_pefile_computed': pe.generate_checksum(),
        'checksum_pass': stored.value == computed.value == pe.generate_checksum(),
        'image_size': pe.OPTIONAL_HEADER.SizeOfImage,
        'file_alignment': pe.OPTIONAL_HEADER.FileAlignment,
        'sections': [{'name': s.Name.rstrip(b'\0').decode(), 'va': s.VirtualAddress,
                      'virtual_bytes': s.Misc_VirtualSize, 'raw': s.PointerToRawData,
                      'raw_bytes': s.SizeOfRawData} for s in pe.sections],
        'security_offset': pe.OPTIONAL_HEADER.DATA_DIRECTORY[4].VirtualAddress,
        'security_bytes': pe.OPTIONAL_HEADER.DATA_DIRECTORY[4].Size,
        'warnings': pe.get_warnings()
    }


def main():
    optical = pycdlib.PyCdlib()
    optical.open(str(ISO))
    wim = RUN / 'audit-boot.wim'
    if not wim.exists():
        optical.get_file_from_iso(str(wim), joliet_path='/sources/boot.wim')
    optical.close()
    results = []
    profile = json.loads((REPORTS / 'etapa8-perfil-servicing.json').read_text())
    with Wim(wim) as reader:
        for index in [1, 2]:
            image = reader.image(index)
            for path in ['Windows\\System32\\winload.exe', 'Windows\\System32\\Boot\\winload.exe']:
                data = reader.read(image, path)
                row = {'index': index, 'path': path, **inspect(data)}
                desired = next(r for r in profile['operations'] if r['profile'] == f'boot:{index}' and r['image_path'] == path)
                row['matches_profile'] = row['sha256'] == desired['desired_sha256']
                results.append(row)
                print(json.dumps({k: v for k, v in row.items() if k not in ['sections', 'warnings']}), flush=True)
    report = {'generated_utc': utc_now(), 'iso': str(ISO), 'results': results,
              'wim_sha256': hashlib.file_digest(wim.open('rb'), 'sha256').hexdigest()}
    (RUN / 'loader-checksum-audit.json').write_text(json.dumps(report, indent=2), encoding='utf-8')


if __name__ == '__main__':
    main()
