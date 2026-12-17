"""Resident-RAM CPL0 UP primitive only. NOT a Vista trap handler or memory backend.

EDI: pinned writable aligned ordinary RAM, expected EDX:EAX, desired ECX:EBX.
IF is restored, only ZF changes. No NMI/SMI/DMA/SMP or fault handling guarantee.
The Python admission function expresses harness preconditions, NOT guest protection.
"""
import struct
from dataclasses import dataclass


def build():
    code = bytearray()
    labels, branches = {}, []
    def emit(s): code.extend(bytes.fromhex(s))
    def jump(opcode, label):
        emit(opcode)
        branches.append((len(code), label))
        code.extend(b'\0' * 4)
    emit('9c fa 56 55')                         # pushfd; cli; push esi; push ebp
    emit('8b 37 8b 6f 04 39 f0')               # load both halves, compare low
    jump('0f 85', 'failed')
    emit('39 ea')                              # compare high
    jump('0f 85', 'failed')
    labels['store_low'] = len(code)
    emit('89 1f')                              # ordinary RAM already admitted
    labels['store_high'] = len(code)
    emit('89 4f 04 83 4c 24 08 40')            # store; set only saved ZF
    jump('e9', 'done')
    labels['failed'] = len(code)
    emit('89 f0 89 ea 83 64 24 08 bf')         # observed pair; clear only saved ZF
    labels['done'] = len(code)
    emit('5d 5e 9d c3')                        # restore ebp/esi/flags; ret
    for offset, label in branches:
        struct.pack_into('<i', code, offset, labels[label] - (offset + 4))
    return bytes(code), labels


@dataclass(frozen=True)
class Preconditions:
    pointer: int
    cpu_count: int = 1
    cpl: int = 0
    resident: bool = True
    writable: bool = True
    ordinary_ram: bool = True
    flat_segments: bool = True
    cow_resolved: bool = True
    nmi_smi_dma_access_excluded: bool = True


def admit(p):
    checks = [
        (0x10000 <= p.pointer <= 0xfffffff8 and p.pointer % 8 == 0, 'aligned_bounded_nonnull_pointer'),
        (p.cpu_count == 1, 'single_cpu_only'), (p.cpl == 0, 'kernel_only'),
        (p.resident, 'memory_must_already_be_resident'), (p.writable, 'writable'),
        (p.ordinary_ram, 'no_mmio'), (p.flat_segments, 'flat_segments'),
        (p.cow_resolved, 'cow_resolved'),
        (p.nmi_smi_dma_access_excluded, 'external_reentrancy_excluded_by_caller_audit')]
    return [reason for passed, reason in checks if not passed]
