"""PIT2 backend with NMI-safe cached QPC snapshots.

Exact epoch still requires subperiod sampling. Busy-wait reentry is rejected.
State: init,last,lo,hi,busy,active,buffer0[2],buffer1[2] = 40 bytes.
"""
import struct
from vista_cx8_bridge import Code
from pit_hal_backend4 import HZ


def emit(c,state):
    c.label('clock_update');c.emit('9c fa 53 51 56 57')
    c.address(state);c.emit('89c6 837e1000');c.branch('0f85','clock_cached')
    c.emit('c7461001000000 833e01');c.branch('0f85','clock_init')
    c.branch('e8','pit_read');c.emit('89c7 8b4604 29f8 25ffff0000 014608 83560c00 897e04')
    c.branch('e9','clock_publish')
    c.label('clock_init');c.emit('e461 24fc 0c01 e661 b0b4 e643 31c0 e642 e642 b9a0860100')
    c.label('clock_status');c.emit('b0e8 e643 e442 a840');c.branch('0f84','clock_ready')
    c.emit('49');c.branch('0f85','clock_status');c.emit('0f0b')
    c.label('clock_ready');c.emit('243f 3c34');c.branch('0f84','clock_valid');c.emit('0f0b')
    c.label('clock_valid');c.branch('e8','pit_read')
    c.emit('894604 c7460800000000 c7460c00000000 c70601000000')
    c.label('clock_publish');c.emit('8b7e14 83f708 8b4608 8b560c 89443e18 89543e1c 897e14 c7461000000000')
    c.branch('e9','clock_done')
    c.label('clock_cached');c.emit('8b7e14 8b443e18 8b543e1c')
    c.label('clock_done');c.emit('5f5e595b 9d c3')
    c.label('pit_read');c.emit('9c fa 31c0 b080 e643 e442 88c4 e442 86e0 0fb7c0 9d c3')
    c.label('qpc');c.emit('51');c.branch('e8','clock_update');c.emit('8b4c2408 85c9')
    c.branch('0f84','qpc_done');c.emit('c701');c.data.extend(struct.pack('<I',HZ));c.emit('c7410400000000')
    c.label('qpc_done');c.emit('59 c20400')
    c.label('stall');c.emit('9c 60 89e5')
    c.address(state);c.emit('83781000');c.branch('0f84','stall_admitted');c.emit('0f0b')
    c.label('stall_admitted');c.emit('8b7d28 85ff');c.branch('0f84','stall_done')
    c.label('stall_chunk');c.emit('89f8 3d40420f00');c.branch('0f86','stall_size');c.emit('b840420f00')
    c.label('stall_size');c.emit('29c7 b9');c.data.extend(struct.pack('<I',HZ))
    c.emit('f7e1 053f420f00 83d200 b940420f00 f7f1 40 89c3')
    c.branch('e8','clock_update');c.emit('89c6')
    c.label('stall_poll');c.branch('e8','clock_update');c.emit('89c2 29f2 89c6 39da')
    c.branch('0f83','stall_chunk_done');c.emit('29d3');c.branch('e9','stall_poll')
    c.label('stall_chunk_done');c.emit('85ff');c.branch('0f85','stall_chunk')
    c.label('stall_done');c.emit('61 9d c20400')
