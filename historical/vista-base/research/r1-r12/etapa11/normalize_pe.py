"""Remove unmapped file gaps from patched PE images, preserving section RVAs."""
import ctypes as C
import hashlib
import json
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common import PLAN, REPORTS, utc_now
import pefile
from unicorn import Uc, UC_ARCH_X86, UC_MODE_32
from unicorn.x86_const import UC_X86_REG_EAX, UC_X86_REG_ECX, UC_X86_REG_ESP, UC_X86_REG_EIP

RUN = PLAN / 'ejecuciones/20261128-I486-advanced-first'
OUTPUT = RUN / 'pe-normalized'


def native_file_checksum(data):
    api = C.WinDLL('imagehlp.dll')
    api.CheckSumMappedFile.argtypes = [C.c_void_p, C.c_uint32, C.POINTER(C.c_uint32), C.POINTER(C.c_uint32)]
    api.CheckSumMappedFile.restype = C.c_void_p
    buffer = C.create_string_buffer(data)
    stored, computed = C.c_uint32(), C.c_uint32()
    if not api.CheckSumMappedFile(buffer, len(data), C.byref(stored), C.byref(computed)):
        raise RuntimeError('CheckSumMappedFile failed')
    return stored.value, computed.value


def normalize(data):
    pe = pefile.PE(data=data)
    sections = sorted((s for s in pe.sections if s.SizeOfRawData), key=lambda s: s.PointerToRawData)
    if not any(s.Name.startswith(b'.v486') for s in sections):
        return data, []
    if pe.OPTIONAL_HEADER.DATA_DIRECTORY[4].Size:
        raise ValueError('Expected the already unsigned experimental payload')
    result = bytearray(data[:sections[0].PointerToRawData])
    ranges, gaps = [], []
    old_end = len(result)
    for section in sections:
        old = section.PointerToRawData
        end = old + section.SizeOfRawData
        if old < old_end or end > len(data):
            raise ValueError('Invalid or overlapping raw ranges')
        if old > old_end:
            gap = data[old_end:old]
            gaps.append({'offset': old_end, 'bytes': len(gap), 'nonzero_bytes': sum(bool(x) for x in gap),
                         'sha256': hashlib.sha256(gap).hexdigest()})
        new = len(result)
        if new % pe.OPTIONAL_HEADER.FileAlignment:
            raise ValueError('Unexpected unaligned section')
        result.extend(data[old:end])
        ranges.append((old, end, new))
        struct.pack_into('<I', result, section.get_field_absolute_offset('PointerToRawData'), new)
        old_end = end
    if old_end != len(data):
        raise ValueError('Unexpected trailing overlay requires separate review')

    def translate(offset):
        if offset < sections[0].PointerToRawData:
            return offset
        for old, end, new in ranges:
            if old <= offset < end:
                return new + offset - old
        raise ValueError(f'File-offset reference into removed gap: {offset:x}')

    for section in sections:
        for field in ['PointerToRelocations', 'PointerToLinenumbers']:
            value = getattr(section, field)
            if value:
                struct.pack_into('<I', result, section.get_field_absolute_offset(field), translate(value))
    if pe.FILE_HEADER.PointerToSymbolTable:
        struct.pack_into('<I', result, pe.FILE_HEADER.get_field_absolute_offset('PointerToSymbolTable'),
                         translate(pe.FILE_HEADER.PointerToSymbolTable))
    permitted_section_changes = set()
    for debug in getattr(pe, 'DIRECTORY_ENTRY_DEBUG', []):
        value = debug.struct.PointerToRawData
        if value:
            old_field = debug.struct.get_field_absolute_offset('PointerToRawData')
            new_field = translate(old_field)
            struct.pack_into('<I', result, new_field, translate(value))
            permitted_section_changes.update(range(old_field, old_field + 4))
    checksum = pe.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum')
    struct.pack_into('<I', result, checksum, 0)
    struct.pack_into('<I', result, checksum, native_file_checksum(bytes(result))[1])
    normalized = bytes(result)
    after = pefile.PE(data=normalized)
    assert len(after.sections) == len(pe.sections)
    assert after.OPTIONAL_HEADER.SizeOfImage == pe.OPTIONAL_HEADER.SizeOfImage
    assert after.OPTIONAL_HEADER.AddressOfEntryPoint == pe.OPTIONAL_HEADER.AddressOfEntryPoint
    for before_section, after_section in zip(pe.sections, after.sections):
        assert before_section.VirtualAddress == after_section.VirtualAddress
        assert before_section.Misc_VirtualSize == after_section.Misc_VirtualSize
        assert before_section.SizeOfRawData == after_section.SizeOfRawData
        before_data, after_data = before_section.get_data(), after_section.get_data()
        assert len(before_data) == len(after_data)
        for index, (a, b) in enumerate(zip(before_data, after_data)):
            assert a == b or before_section.PointerToRawData + index in permitted_section_changes
    assert native_file_checksum(normalized)[0] == native_file_checksum(normalized)[1]
    return normalized, gaps


def bootmgr_checksum(data):
    """Execute Vista BOOTMGR's real BlUtlCheckSum on its actual loader ranges.

    The ranges follow BlImgLoadPEImageEx at RVA 1f7d1, 1f9a5 and 1fa48.
    Internal raw gaps are skipped. Trailing data after the final read is included.
    """
    pe = pefile.PE(data=data)
    bootmgr = pefile.PE(str(PLAN / 'candidatos-etapa7/bootmgr.paired-pit-stage7.experimental.exe'))
    base, buffer, stack, stop = 0x400000, 0x1000000, 0x1800000, 0x1900000
    machine = Uc(UC_ARCH_X86, UC_MODE_32)
    machine.mem_map(base, 0x200000)
    machine.mem_write(base, bootmgr.get_memory_mapped_image())
    machine.mem_map(buffer, (len(data) + 4095) & ~4095)
    machine.mem_write(buffer, data)
    machine.mem_map(stack, 0x10000)
    machine.mem_map(stop, 0x1000)
    ranges = [(0, pe.OPTIONAL_HEADER.SizeOfHeaders)]
    last_end = ranges[0][1]
    for section in pe.sections:
        length = section.SizeOfRawData
        if section.PointerToRawData and length:
            length = (length + 1) & ~1
            ranges.append((section.PointerToRawData, length))
            last_end = section.PointerToRawData + length
    if last_end < len(data):
        ranges.append((last_end, len(data) - last_end))
    accumulator = 0
    for offset, length in ranges:
        sp = stack + 0x8000
        machine.mem_write(sp, struct.pack('<III', stop, buffer + offset, length))
        machine.reg_write(UC_X86_REG_ESP, sp)
        machine.reg_write(UC_X86_REG_ECX, accumulator)
        machine.reg_write(UC_X86_REG_EAX, 0x10002)
        machine.emu_start(base + 0x21c25, stop, count=150000000)
        if machine.reg_read(UC_X86_REG_EIP) != stop:
            raise RuntimeError('Checksum routine did not return')
        accumulator = machine.reg_read(UC_X86_REG_EAX) & 65535
    stored = pe.OPTIONAL_HEADER.CheckSum
    # BOOTMGR subtracts the two checksum words using end-around borrow.
    for word in [stored & 65535, stored >> 16]:
        accumulator = (accumulator - word - int(accumulator < word)) & 65535
    return accumulator + len(data)


def main():
    OUTPUT.mkdir(exist_ok=True)
    profile = json.loads((REPORTS / 'etapa8-perfil-servicing.json').read_text())
    rows, seen = [], set()
    for operation in profile['operations']:
        source = Path(operation['desired_path'])
        if source in seen:
            continue
        seen.add(source)
        data = source.read_bytes()
        assert hashlib.sha256(data).hexdigest() == operation['desired_sha256']
        if not data.startswith(b'MZ'):
            continue
        fixed, gaps = normalize(data)
        if fixed == data:
            continue
        destination = OUTPUT / source.name
        destination.write_bytes(fixed)
        row = {'source': str(source), 'destination': str(destination), 'source_sha256': hashlib.sha256(data).hexdigest(),
               'sha256': hashlib.sha256(fixed).hexdigest(), 'before_bytes': len(data), 'after_bytes': len(fixed), 'gaps_removed': gaps}
        if 'winload' in source.name.lower():
            row['loader_checksum_before'] = bootmgr_checksum(data)
            row['stored_checksum_before'] = native_file_checksum(data)[0]
            row['loader_checksum_after'] = bootmgr_checksum(fixed)
            row['stored_checksum_after'] = native_file_checksum(fixed)[0]
            assert row['loader_checksum_before'] != row['stored_checksum_before']
            assert row['loader_checksum_after'] == row['stored_checksum_after']
            damaged = bytearray(fixed)
            damaged[pefile.PE(data=fixed).sections[0].PointerToRawData + 128] ^= 1
            assert bootmgr_checksum(bytes(damaged)) != row['stored_checksum_after']
            row['negative_corruption_test'] = 'rejected'
        rows.append(row)
        print(json.dumps(row), flush=True)
    report = {'generated_utc': utc_now(), 'status': 'pe_gaps_normalized', 'results': rows,
              'runtime_validation': False, 'native_loader_checksum_regression': True}
    (RUN / 'pe-normalization.json').write_text(json.dumps(report, indent=2), encoding='utf-8')


if __name__ == '__main__':
    main()
