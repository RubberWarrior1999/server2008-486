"""Bounded PIT -> PM24 machine-code primitive, not a drop-in HAL clock.

stdcall(state20*, raw16, independent_max_ticks, normalized_reload).
EAX = PM24 on success, EDX = status (0 / C000000D); all other state preserved.
Caller must prove a stable mode-2 interval strictly shorter than one period.
"""
from vista_cx8_bridge import Code
import struct


def build(rva=0):
    c=Code(rva)
    c.emit('9c fa 55 89e5 53 51 56 57 8b750c 8b4d18')
    c.emit('83f902');c.branch('0f82','error')
    c.emit('81f900000100');c.branch('0f87','error')
    c.emit('8b7d10 81ffffff0000');c.branch('0f87','error')
    c.emit('81f900000100');c.branch('0f84','raw_valid')
    c.emit('85ff');c.branch('0f84','error')
    c.emit('39cf');c.branch('0f87','error')
    c.label('raw_valid');c.emit('39cf');c.branch('0f85','normalized')
    c.emit('31ff')
    c.label('normalized');c.emit('8b5d14 39cb');c.branch('0f83','error')
    c.emit('833e01');c.branch('0f87','error');c.branch('0f84','existing')
    c.emit('c70601000000 897e04 c7460800000000 c7460c00000000 894e10 31c0 31d2')
    c.branch('e9','done')
    c.label('existing');c.emit('394e10');c.branch('0f85','error')
    c.emit('817e0800000001');c.branch('0f83','error')
    c.emit('817e0cde341200');c.branch('0f83','error') # pit_hz 1193182
    c.emit('8b4604 39c8');c.branch('0f83','error')
    c.emit('29f8');c.branch('0f83','delta_ready');c.emit('01c8')
    c.label('delta_ready');c.emit('39d8');c.branch('0f87','error')
    c.emit('b9');c.data.extend(struct.pack('<I',3579545))
    c.emit('f7e1 03460c 83d200 b9');c.data.extend(struct.pack('<I',1193182));c.emit('f7f1')
    c.emit('034608 25ffffff00 894608 89560c 897e04 31d2')
    c.branch('e9','done')
    c.label('error');c.emit('31c0 ba0d0000c0')
    c.label('done');c.emit('5f5e595b 5d9d c21000')
    return c.finish(),c.labels
