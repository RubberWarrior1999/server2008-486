"""Read-only PE inventory and linear-sweep ISA candidates; no reachability claim."""
from collections import Counter, deque
from bisect import bisect_right
import struct
from common import *
import pefile
import capstone


def category(ins):
    mnemonic = ins.mnemonic.removeprefix('lock ')
    if mnemonic in {'cpuid', 'cmpxchg8b', 'rdtsc', 'rdtscp', 'rdmsr', 'wrmsr',
                    'sysenter', 'sysexit', 'rdpmc', 'xgetbv', 'xsetbv',
                    'fxsave', 'fxrstor', 'xsave', 'xrstor', 'clflush', 'wbinvd', 'invlpg'}:
        return mnemonic
    if mnemonic == 'mov' and 'cr4' in ins.op_str:
        return 'cr4'
    if mnemonic.startswith('cmov'):
        return 'cmov'
    if 'xmm' in ins.op_str or any(f'mm{i}' in ins.op_str for i in range(8)):
        return 'simd_or_mmx'
    return None


def identity(pe):
    version = None
    if hasattr(pe, 'VS_FIXEDFILEINFO'):
        fixed = pe.VS_FIXEDFILEINFO[0]
        version = '.'.join(map(str, [fixed.FileVersionMS >> 16, fixed.FileVersionMS & 65535,
                                     fixed.FileVersionLS >> 16, fixed.FileVersionLS & 65535]))
    pdb = []
    for debug in getattr(pe, 'DIRECTORY_ENTRY_DEBUG', []):
        if debug.struct.Type == 2:
            raw = pe.__data__[debug.struct.PointerToRawData:
                              debug.struct.PointerToRawData + debug.struct.SizeOfData]
            if raw[:4] == b'RSDS' and len(raw) >= 24:
                import uuid
                pdb.append({'guid': str(uuid.UUID(bytes_le=raw[4:20])),
                            'age': struct.unpack_from('<I', raw, 20)[0],
                            'name': raw[24:].rstrip(b'\0').decode('utf-8', 'replace')})
    return {'file_version': version, 'image_base': hex(pe.OPTIONAL_HEADER.ImageBase),
            'machine': hex(pe.FILE_HEADER.Machine), 'pdb': pdb,
            'security_directory_bytes': pe.OPTIONAL_HEADER.DATA_DIRECTORY[4].Size}


def inspect(data):
    pe = pefile.PE(data=data)
    if pe.FILE_HEADER.Machine != 0x14c:
        raise ValueError('Expected x86 PE')
    exports = sorted((e.address, e.name.decode('ascii', 'replace'))
                     for e in getattr(getattr(pe, 'DIRECTORY_ENTRY_EXPORT', None), 'symbols', []) if e.name)
    addresses = [x[0] for x in exports]
    hits, counts = [], Counter()
    for section in pe.sections:
        if not section.Characteristics & 0x20000000:
            continue
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
        md.skipdata = True
        previous = deque(maxlen=4)
        # File padding is excluded, but embedded data may still be disassembled as code.
        for ins in md.disasm(section.get_data()[:section.Misc_VirtualSize], section.VirtualAddress):
            kind = category(ins)
            if kind:
                counts[kind] += 1
                n = bisect_right(addresses, ins.address) - 1
                nearest = None if n < 0 else {'name': exports[n][1],
                    'rva': hex(exports[n][0]), 'distance_bytes': ins.address - exports[n][0],
                    'warning': 'Nearest preceding export, NOT a resolved function boundary.'}
                hits.append({'rva': hex(ins.address), 'file_offset': hex(pe.get_offset_from_rva(ins.address)),
                    'section': section.Name.rstrip(b'\0').decode('ascii', 'replace'), 'category': kind,
                    'bytes': ins.bytes.hex(), 'asm': ins.mnemonic + ' ' + ins.op_str,
                    'preceding_linear_instructions': list(previous), 'nearest_preceding_export': nearest,
                    'reachability': 'unresolved'})
            previous.append({'rva': hex(ins.address), 'asm': ins.mnemonic + ' ' + ins.op_str})
    return {'identity': identity(pe), 'counts': dict(counts), 'candidates': hits}


def main():
    inventory = json.loads((ORIGINALS / 'inventory.json').read_text(encoding='utf-8-sig'))
    expected = {(ORIGINALS / s['wim'] / str(s['index']) / s['path'].lstrip('/')).resolve(): s['sha256']
                for s in inventory['sources']}
    unique, sources = {}, []
    for path in source_paths():
        raw = path.read_bytes()
        digest = sha256(raw)
        old_hash = expected.get(path.resolve())
        if old_hash is not None and old_hash != digest:
            raise ValueError(f'Historical original input mismatch: {path}')
        sources.append({'path': str(path.relative_to(WORKSPACE)), 'bytes': len(raw), 'sha256': digest,
                        'matches_historical_inventory': None if old_hash is None else True,
                        'provenance': 'retained_original_components' if path.is_relative_to(ORIGINALS)
                                      else 'historical_installed_snapshot_not_independently_pristine'})
        if digest not in unique:
            unique[digest] = {'example_path': sources[-1]['path'], **inspect(raw)}
    report = {'generated_utc': utc_now(), 'kind': 'read_only_static_linear_sweep',
              'tools': {'pefile': pefile.__version__, 'capstone': capstone.__version__},
              'source_files': sources, 'unique_components': unique,
              'missing_required_audits': ['BOOTMGR original', 'ntoskrnl and selected kernel variants',
                                          'acpi.sys', 'Setup and other user components'],
              'runtime_trace': False, 'reachability_proven': False,
              'notes': ['Counts are static candidate locations, never execution frequency.',
                        'Identical input hashes are audited once.',
                        'Presence of optional instructions does not establish an unconditional CPU requirement.']}
    write_json('auditoria-componentes.json', report)
    print(json.dumps({'audit_sources': len(sources), 'unique_components': len(unique),
                      'summary': {h[:12]: {'file': v['example_path'].split('\\')[-1], 'counts': v['counts']}
                                  for h, v in unique.items()}}))


if __name__ == '__main__':
    main()
