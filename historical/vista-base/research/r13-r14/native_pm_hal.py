"""Vista native HAL with a P24T-only PIT-calibrated TSC PM-port adapter.

Only the five known PM-timer reads are redirected. Native CPUID, CX8, CR4,
RDTSC, QPC, timer calibration, reset/restore and CPU admission remain original.
This is a platform adapter, not the 486 paired-PIT clock backend.
"""
from stage2lib import *

def build_native_hal():
    original = Path(json.loads((REPORTS/'native-profile-audit.json').read_text())['native_sources']['hal']['path']).read_bytes(); assert sha(original)=='84ea2181d16c1d971d7c719603bab2f003ad611305ba9029eddd6bbd1aea275d'; raw = ensure_slots(original, 1)
    overlay = Overlay(raw); code = Code(overlay.rva)
    code.label('pm_read'); code.emit('9c5351565755'); code.address('factor')
    code.emit('89c6 837e0401'); code.branch('0f84', 'native_port')
    code.emit('837e0402'); code.branch('0f84', 'overdrive')
    code.emit('fa 31c0 0fa2 81fb47656e75'); code.branch('0f85','mark_native')
    code.emit('81fa696e6549'); code.branch('0f85','mark_native')
    code.emit('81f96e74656c'); code.branch('0f85','mark_native')
    code.emit('b801000000 0fa2 25f00f0000 3d30050000'); code.branch('0f85','mark_native')
    code.emit('c7460402000000'); code.branch('e9','overdrive')
    code.label('mark_native'); code.emit('c7460401000000')
    code.label('native_port'); code.emit('5d5f5e595b9d'); code.branch('e9', next(e.address for e in overlay.pe.DIRECTORY_ENTRY_EXPORT.symbols if e.name == b'READ_PORT_ULONG'))
    code.label('overdrive'); code.emit('833e00'); code.branch('0f85', 'ready')
    code.emit('fa 833e00'); code.branch('0f85', 'ready')
    # Reserve channel 2 only during the initial bounded calibration. Keep the
    # speaker off. Native HAL beep can reprogram it later; IRQ0 is not changed.
    code.emit('e461 0fb6f8 24fc e661 b0b0 e643 b0ff e642 e642')
    code.emit('0f31 89c3 89f8 24fc 0c01 e661 bd40420f00')
    code.label('poll'); code.emit('b080 e643 e442 88c4 e442 86c4 0fb7c8 81f900800000')
    code.branch('0f86', 'elapsed'); code.emit('4d'); code.branch('0f85', 'poll')
    code.emit('89f8 e661 0f0b')
    code.label('elapsed'); code.emit('0f31 29d8 89c5 89f8 e661 85ed')
    code.branch('0f84', 'invalid')
    code.emit('b8ffff0000 29c8 bb'+struct.pack('<I',3579545).hex()+' f7e3 bb'+struct.pack('<I',1193182).hex()+' f7f3')
    # multiplier=floor((elapsedPM<<32)/elapsedTSC). No division overflow on
    # supported Pentium clocks. All 64 TSC bits are used by subsequent reads.
    code.emit('39e8'); code.branch('0f83', 'invalid')
    code.emit('89c2 31c0 f7f5 85c0'); code.branch('0f84', 'invalid')
    code.emit('8906')
    code.label('ready'); code.emit('0f31 89c1 89d3 8b06 f7e1 89d1 8b06 f7e3 01c8 25ffffff00 5d5f5e595b9dc20400')
    code.label('invalid'); code.emit('0f0b')
    while len(code.data) % 4: code.emit('90')
    code.label('factor'); code.emit('0000000000000000')
    port = next(e.address for e in overlay.pe.DIRECTORY_ENTRY_EXPORT.symbols if e.name == b'READ_PORT_ULONG')
    edits = []
    for site in (0xabba, 0xac65, 0xac80, 0xaddb, 0xbe24):
        before = overlay.pe.get_data(site, 5)
        if before[0] != 0xe8 or site + 5 + struct.unpack('<i', before[1:])[0] != port:
            raise ValueError('Unexpected native HAL call')
        after = b'\xe8' + struct.pack('<i', code.labels['pm_read'] - site - 5)
        overlay.edit(site, before, after, 'HOT433A_PM_port_adapter')
        edits.append({'rva': hex(site), 'before': before.hex(), 'after': after.hex()})
    result = overlay.finish(code.finish(), name=b'.w7npm', writable=True)
    result, gaps = normalize(result)
    return result, {'source_sha256': sha(original), 'sha256': sha(result), 'bytes': len(result),
        'labels': code.labels, 'changes': edits, 'native_cpu_instructions_preserved': True,
        'stale_certificate_gaps_removed': gaps,
        'fixed_83MHz_multiplier_removed': True, 'calibration_max_polls': 1000000,
        'adapter_only_for': 'GenuineIntel family5/model3, every stepping; other CPUs delegate to original READ_PORT_ULONG',
        'hal_paired_pit_backend_installed': False, 'synthetic_100MHz_scale_installed': False,
        'runtime_boot_validated': False}

if __name__ == '__main__':
    folder = ROOT / 'native'; folder.mkdir(exist_ok=True)
    binary, report = build_native_hal(); (folder / 'halnat.dll').write_bytes(binary)
    (folder / 'native-hal.json').write_text(json.dumps(report, indent=2)+'\n', encoding='utf-8')
    print(json.dumps(report))
