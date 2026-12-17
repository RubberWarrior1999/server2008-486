"""Executes only the original/patched decision block and existing reject block.

Does not execute the full function, heap APIs, loader or Windows processes.
"""
import json
import random
import struct
from common import *
import pefile
import lfh_candidate as p
from unicorn import Uc, UC_ARCH_X86, UC_MODE_32
from unicorn.x86_const import *

HEAP, STACK = 0x30000000, 0x31000000


def mapped(source, base):
    pe = pefile.PE(data=source)
    pe.relocate_image(base)
    image = pe.get_memory_mapped_image()
    u = Uc(UC_ARCH_X86, UC_MODE_32)
    u.ctl_set_cpu_model(UC_CPU_X86_486)
    u.mem_map(base, (len(image) + 4095) & ~4095)
    u.mem_write(base, image)
    u.mem_map(HEAP, 4096)
    u.mem_map(STACK, 4096)
    return u


def replay(u, base, heap_flags):
    u.mem_write(HEAP+0x40, struct.pack('<I', heap_flags))
    frame = STACK+0x800
    u.mem_write(frame-0x20, struct.pack('<I', 0xaaaaaaaa))
    sentinels = {UC_X86_REG_EBX: 0x11112222, UC_X86_REG_ECX: 0x33334444,
                 UC_X86_REG_EDX: 0x55556666, UC_X86_REG_EDI: 0x77778888}
    for r, v in sentinels.items(): u.reg_write(r, v)
    u.reg_write(UC_X86_REG_ESI, HEAP)
    u.reg_write(UC_X86_REG_EBP, frame)
    u.reg_write(UC_X86_REG_ESP, STACK+0x900)
    u.reg_write(UC_X86_REG_EFLAGS, 0x202)
    # First stop before the original call, or on reaching the reject block.
    from unicorn import UC_HOOK_CODE
    def stop(machine, address, size, _):
        if address in {base+p.AFTER_GATE, base+p.REJECT_CONTINUATION}:
            machine.emu_stop()
    handle = u.hook_add(UC_HOOK_CODE, stop)
    try:
        u.emu_start(base+p.TEST_RVA, base+0x10000000, count=30)
    finally:
        u.hook_del(handle)
    where = u.reg_read(UC_X86_REG_EIP)-base
    assert where in {p.AFTER_GATE, p.REJECT_CONTINUATION}
    assert u.reg_read(UC_X86_REG_ESP) == STACK+0x900
    assert u.reg_read(UC_X86_REG_ESI) == HEAP and u.reg_read(UC_X86_REG_EBP) == frame
    for r, v in sentinels.items(): assert u.reg_read(r) == v
    local_status = struct.unpack('<I', u.mem_read(frame-0x20, 4))[0]
    return where, local_status


def main():
    paths = p.original_paths()
    source = paths[0].read_bytes()
    candidate, _ = p.patch_bytes(source)
    rng = random.Random(0x6002f)
    flag_values = [0, 1, 2, 3, 4, 0x10, 0x62, 0x40000002, 0xffffffff]
    flag_values += [rng.getrandbits(32) for _ in range(128)]
    cases, original_accepts = 0, 0
    for base in [0x10000000, 0x50000000]:
        original_vm, patched_vm = mapped(source, base), mapped(candidate, base)
        for flags in flag_values:
            original_result, status = replay(original_vm, base, flags)
            should_reject = bool(flags & 0x75010f61) or not bool(flags & 2)
            assert original_result == (p.REJECT_CONTINUATION if should_reject else p.AFTER_GATE)
            assert status == (0xc000000d if should_reject else 0xaaaaaaaa)
            original_accepts += not should_reject
            patched_result, patched_status = replay(patched_vm, base, flags)
            assert patched_result == p.REJECT_CONTINUATION and patched_status == 0xc000000d
            cases += 2
    assert original_accepts > 0, 'No positive original path control'
    damaged = bytearray(source)
    damaged[0x200] ^= 1
    for value in [bytes(damaged), source[:-1], candidate]:
        try:
            p.patch_bytes(value)
        except ValueError:
            pass
        else:
            raise AssertionError('Input guard accepted a changed/already-patched file')
    assert all(sha256(path.read_bytes()) == p.SOURCE_SHA256 for path in paths)
    report = {'generated_utc': utc_now(), 'status': 'pass', 'kind': 'isolated_original_decision_block',
        'block_execution_cases': cases, 'relocated_bases': ['0x10000000', '0x50000000'],
        'positive_original_path_controls': original_accepts, 'negative_input_guards': 3,
        'original_sources_unchanged': True, 'input_sha256': p.SOURCE_SHA256,
        'candidate_sha256': sha256(candidate),
        'scope': 'RVA 0x31249 through existing rejection/local status or before next original call.',
        'whole_function_executed': False, 'ntdll_loaded_by_windows': False,
        'lfh_runtime_necessity_or_heap_correctness_proven': False}
    write_json('pruebas-candidato-lfh.json', report)
    print(json.dumps({k: report[k] for k in ['status', 'block_execution_cases',
                     'positive_original_path_controls', 'negative_input_guards']}))


if __name__ == '__main__':
    main()
