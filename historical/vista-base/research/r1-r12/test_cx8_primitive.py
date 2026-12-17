"""Differential machine-code tests plus explicitly modeled IRQ observation.

The fallback runs on Unicorn's 486 model; the oracle uses Pentium CMPXCHG8B.
No Vista trap frame, memory API, real IRQ gate, NMI or physical CPU is executed.
"""
import itertools
import json
import random
import struct
from dataclasses import replace
from common import *
import cx8_primitive as p
from unicorn import Uc, UcError, UC_ARCH_X86, UC_MODE_32, UC_HOOK_CODE
from unicorn.x86_const import *
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

CODE, DATA, STACK, STOP = 0x100000, 0x200080, 0x300000, 0x100f00
REGS = [UC_X86_REG_EAX, UC_X86_REG_EBX, UC_X86_REG_ECX, UC_X86_REG_EDX,
        UC_X86_REG_ESI, UC_X86_REG_EDI, UC_X86_REG_EBP]
FALLBACK, LABELS = p.build()
NATIVE = bytes.fromhex('f0 0f c7 0f c3')


def execute(code, model, memory, expected, desired, flags, irq_boundary=None):
    u = Uc(UC_ARCH_X86, UC_MODE_32)
    u.ctl_set_cpu_model(model)
    for a, n in [(CODE, 4096), (DATA & ~4095, 4096), (STACK, 8192)]:
        u.mem_map(a, n)
    u.mem_write(CODE, code)
    u.mem_write(DATA, struct.pack('<Q', memory))
    sp = STACK + 0x1800
    u.mem_write(sp, struct.pack('<I', STOP))
    values = [expected & 0xffffffff, desired & 0xffffffff, desired >> 32, expected >> 32,
              0xa1b2c3d4, DATA, 0x8192a3b4]
    for reg, value in zip(REGS, values):
        u.reg_write(reg, value)
    u.reg_write(UC_X86_REG_ESP, sp)
    u.reg_write(UC_X86_REG_EFLAGS, flags)
    trace, observations = [], []
    pending = False
    def hook(machine, address, size, _):
        nonlocal pending
        if address == STOP:
            return
        boundary = len(trace)
        current_if = bool(machine.reg_read(UC_X86_REG_EFLAGS) & 0x200)
        trace.append({'offset': address - CODE, 'if': current_if})
        if boundary == irq_boundary:
            pending = True
        if pending and current_if:
            observations.append(struct.unpack('<Q', machine.mem_read(DATA, 8))[0])
            pending = False
        if address - CODE in [LABELS['store_low'], LABELS['store_high']] and code == FALLBACK:
            assert not current_if, 'Store with interrupts enabled'
    u.hook_add(UC_HOOK_CODE, hook)
    u.emu_start(CODE, STOP, count=200)
    if u.reg_read(UC_X86_REG_EIP) != STOP:
        raise AssertionError('Routine did not return')
    return {'registers': [u.reg_read(r) for r in REGS],
            'flags': u.reg_read(UC_X86_REG_EFLAGS), 'esp': u.reg_read(UC_X86_REG_ESP),
            'memory': struct.unpack('<Q', u.mem_read(DATA, 8))[0]}, trace, observations


def main():
    rng = random.Random(0x4866002)
    cases = []
    flag_bits = [1, 4, 16, 64, 128, 0x800, 0x200, 0x400]
    for mask in range(256):
        flags = 2 | sum(bit for n, bit in enumerate(flag_bits) if mask & (1 << n))
        for match in [True, False]:
            memory = 0xfedcba9876543210
            cases.append((memory, memory if match else memory ^ 0x100000000,
                          0x123456789abcdef0, flags))
    for value in [0, 1, 0xffffffff, 0x100000000, 0x8000000000000000, 0xffffffffffffffff]:
        for match in [True, False]:
            cases.append((value, value if match else value ^ 1, value ^ 0xffffffffffffffff, 0x202))
    for _ in range(128):
        memory, desired = rng.getrandbits(64), rng.getrandbits(64)
        cases.append((memory, memory if rng.getrandbits(1) else rng.getrandbits(64), desired, 0x246))
    for n, (memory, expected, desired, flags) in enumerate(cases):
        fallback, _, _ = execute(FALLBACK, UC_CPU_X86_486, memory, expected, desired, flags)
        oracle, _, _ = execute(NATIVE, UC_CPU_X86_PENTIUM, memory, expected, desired, flags)
        assert fallback == oracle, (n, fallback, oracle)
        assert fallback['memory'] == (desired if memory == expected else memory)
        assert fallback['flags'] == ((flags | 0x40) if memory == expected else flags & ~0x40)
    irq_cases = 0
    for match in [True, False]:
        memory, desired = 0x1111222233334444, 0xaaaabbbbccccdddd
        expected = memory if match else memory ^ 1
        _, trace, _ = execute(FALLBACK, UC_CPU_X86_486, memory, expected, desired, 0x202)
        for boundary in range(len(trace)):
            result, _, observations = execute(FALLBACK, UC_CPU_X86_486, memory, expected, desired,
                                               0x202, irq_boundary=boundary)
            assert observations, 'Modeled IRQ never observed after IF restored'
            assert all(v in {memory, result['memory']} for v in observations), 'Torn observation'
            irq_cases += 1
    valid = p.Preconditions(DATA)
    assert not p.admit(valid)
    negatives = [replace(valid, pointer=0), replace(valid, pointer=DATA+1), replace(valid, pointer=-8),
                 replace(valid, pointer=0x100000000), replace(valid, cpu_count=2),
                 replace(valid, cpl=3), replace(valid, resident=False), replace(valid, writable=False),
                 replace(valid, ordinary_ram=False), replace(valid, flat_segments=False),
                 replace(valid, cow_resolved=False), replace(valid, nmi_smi_dma_access_excluded=False)]
    for case in negatives:
        assert p.admit(case)
    instructions = list(Cs(CS_ARCH_X86, CS_MODE_32).disasm(FALLBACK, 0))
    allowed = {'pushfd', 'cli', 'push', 'mov', 'cmp', 'jne', 'or', 'jmp', 'and', 'pop', 'popfd', 'ret'}
    assert all(i.mnemonic in allowed for i in instructions)
    CANDIDATES.mkdir(exist_ok=True)
    (CANDIDATES / 'cx8-up-resident-primitive.bin').write_bytes(FALLBACK)
    report = {'generated_utc': utc_now(), 'status': 'pass', 'kind': 'isolated_machine_code',
        'differential_cases': len(cases), 'modeled_irq_boundary_cases': irq_cases,
        'python_precondition_negative_cases': len(negatives),
        'primitive_bytes': len(FALLBACK), 'primitive_sha256': sha256(FALLBACK),
        'fallback_cpu_model': 'UC_CPU_X86_486', 'native_oracle_cpu_model': 'UC_CPU_X86_PENTIUM',
        'seed': hex(0x4866002), 'disassembly': [{'offset': hex(i.address), 'asm': i.mnemonic+' '+i.op_str}
                                            for i in instructions],
        'limitations': ['No Vista kernel or trap handler is patched or executed.',
            'Memory is pre-mapped resident RAM; COW/page-fault preparation not implemented.',
            'IRQ delivery is an IF-aware observer model, not a real interrupt gate.',
            'Admission is expressed in Python only; no guest enforcement backend yet.',
            'NMI/SMI/DMA/SMP are excluded, not emulated or proven safe.',
            'No timing or physical hardware claim.']}
    write_json('pruebas-cx8-primitiva.json', report)
    print(json.dumps({k: report[k] for k in ['status', 'differential_cases',
                    'modeled_irq_boundary_cases', 'python_precondition_negative_cases', 'primitive_bytes']}))


if __name__ == '__main__':
    main()
