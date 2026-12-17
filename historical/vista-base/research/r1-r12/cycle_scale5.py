"""Unsigned 64-bit PIT ticks -> synthetic 100 MHz cycles, modulo 2**64.

No claim that these are physical CPU cycles. Uses 96/32-bit long division.
"""
import struct
from vista_cx8_bridge import Code

PIT_HZ=1193182
CYCLE_HZ=100000000


def emit(c):
    c.label('scale_cycles')
    c.emit('53 51 56 57 55 89c6 89d7 b9');c.data.extend(struct.pack('<I',CYCLE_HZ))
    c.emit('f7e1 89c3 89d5 89f8 f7e1 01e8 83d200 89c7 89d0 31d2 b9')
    c.data.extend(struct.pack('<I',PIT_HZ))
    c.emit('f7f1 89f8 f7f1 89c5 89d8 f7f1 89ea 5d5f5e595b c3')


def build():
    c=Code(0);emit(c);return c.finish()
