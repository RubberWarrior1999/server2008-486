"""Guarded reconstruction of the historical classic-heap experiment.

Only emits an unsigned experimental copy. It is NOT integrated into any medium,
does not prove LFH causality, and deliberately preserves the existing SEH prolog.
"""
import struct
from common import *
import pefile

SOURCE_SHA256 = 'e461850e92402912f022817ad66d715ed37b1ac6badf915316a761f0bcb2c7d8'
SOURCE_SIZE = 1202168
ENTRY_RVA = 0x3122b
TEST_RVA = 0x31249
GATE_RVA = 0x31251
REJECT_RVA = 0xabc4
REJECT_CONTINUATION = 0x3132b
AFTER_GATE = 0x3125f
GATE_BYTES = bytes.fromhex('0f 85 6d 99 fd ff')


def original_paths():
    return [p for p in ORIGINALS.rglob('ntdll.dll')]


def patch_bytes(source):
    if len(source) != SOURCE_SIZE or sha256(source) != SOURCE_SHA256:
        raise ValueError('Unsupported ntdll input: exact original hash and size required')
    pe = pefile.PE(data=source)
    if pe.FILE_HEADER.Machine != 0x14c:
        raise ValueError('Only pinned x86 input supported')
    if pe.get_data(GATE_RVA, 6) != GATE_BYTES:
        raise ValueError('Unexpected branch bytes')
    if pe.get_data(REJECT_RVA, 7) != bytes.fromhex('c7 45 e0 0d 00 00 c0'):
        raise ValueError('Unexpected existing rejection path')
    entry = pe.get_data(ENTRY_RVA, 12)
    if not entry.startswith(bytes.fromhex('6a 10 68')):
        raise ValueError('SEH prologue identity mismatch')
    result = bytearray(source)
    gate_offset = pe.get_offset_from_rva(GATE_RVA)
    result[gate_offset:gate_offset+2] = bytes.fromhex('90 e9')
    # Both the old JNE and new NOP/JMP end at RVA 0x31257; displacement stays valid.
    security = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
    security_offset = security.get_file_offset()
    result[security_offset:security_offset+8] = bytes(8)
    # Original certificate bytes remain unreferenced; this output is unsigned.
    checksum_offset = pe.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum')
    result[checksum_offset:checksum_offset+4] = bytes(4)
    checksum = pefile.PE(data=bytes(result)).generate_checksum()
    struct.pack_into('<I', result, checksum_offset, checksum)
    patched = pefile.PE(data=bytes(result))
    if patched.get_data(ENTRY_RVA, 12) != entry:
        raise AssertionError('SEH prologue changed')
    reloc = pe.OPTIONAL_HEADER.DATA_DIRECTORY[5]
    if pe.get_data(reloc.VirtualAddress, reloc.Size) != patched.get_data(reloc.VirtualAddress, reloc.Size):
        raise AssertionError('Relocation table changed')
    allowed = set(range(gate_offset, gate_offset+2)) | set(range(security_offset, security_offset+8)) | set(range(checksum_offset, checksum_offset+4))
    changed = [i for i, (a, b) in enumerate(zip(source, result)) if a != b]
    if any(i not in allowed for i in changed):
        raise AssertionError('Change outside permitted code/header bytes')
    return bytes(result), {'gate_rva': hex(GATE_RVA), 'gate_file_offset': hex(gate_offset),
        'original_gate': GATE_BYTES.hex(), 'patched_gate': patched.get_data(GATE_RVA, 6).hex(),
        'destination_rva': hex(REJECT_RVA), 'changed_file_offsets': [hex(x) for x in changed],
        'seh_prologue_preserved': True, 'relocation_table_preserved': True,
        'security_directory_cleared': True, 'old_certificate_bytes_retained_but_unreferenced': True,
        'signature_status': 'unsigned; original signature invalidated', 'pe_checksum': checksum}


def main():
    paths = original_paths()
    if len(paths) != 4:
        raise ValueError(f'Expected four retained original ntdll sources, got {len(paths)}')
    for p in paths:
        if sha256(p.read_bytes()) != SOURCE_SHA256:
            raise ValueError(f'Input not pinned: {p}')
    source = paths[0].read_bytes()
    candidate, details = patch_bytes(source)
    CANDIDATES.mkdir(exist_ok=True)
    out = CANDIDATES / 'ntdll-classic-heap.experimental.dll'
    out.write_bytes(candidate)
    if sha256(out.read_bytes()) != sha256(candidate):
        raise AssertionError('Candidate readback mismatch')
    report = {'generated_utc': utc_now(), 'status': 'isolated_candidate_not_integrated',
        'component': 'Vista ntdll.dll', 'file_version': '6.0.6002.18005',
        'input_sha256': SOURCE_SHA256, 'output_sha256': sha256(candidate), 'bytes': len(candidate),
        'candidate': str(out.relative_to(PLAN)), 'details': details,
        'identical_source_paths_covered_by_single_candidate': [str(p.relative_to(WORKSPACE)) for p in paths],
        'original_sources_modified': False, 'runtime_necessity_proven': False,
        'whole_function_tested': False, 'windows_loader_acceptance_tested': False,
        'limitations': ['Forces the existing LFH-activation rejection path; not a repair of corrupted heaps.',
            'API callers, real heap behavior, loader signatures and servicing remain untested.',
            'No WIM, installed file, disk, BCD or VM was changed.',
            'Copy is shared only because all four retained sources match the same full hash.']}
    write_json('candidato-lfh.json', report)
    print(json.dumps({'candidate_bytes': len(candidate), 'sha256': sha256(candidate), 'source_paths': len(paths)}))


if __name__ == '__main__':
    main()
