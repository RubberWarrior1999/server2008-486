"""Retry only mode-2 zero/reload+1 boundary samples, with the existing budget."""
import struct
import pit_reload8 as prior
from vista_cx8_bridge import Code

def check_bytes(reg,maximum,site,invalid):
    return (bytes.fromhex('85db' if reg=='ebx' else '85ff')+b'\x0f\x84'+struct.pack('<i',invalid-site-8)
            +bytes.fromhex('81fb' if reg=='ebx' else '81ff')+struct.pack('<I',maximum)
            +b'\x0f\x87'+struct.pack('<i',invalid-site-20))

def find_sites(raw_code,base,labels):
    start=labels['read_pair']-base;end=labels['pair_hal']-base
    candidates=[]
    for at in range(start,end-19):
        if raw_code[at:at+20]==check_bytes('ebx',65521,base+at,labels['clock_invalid']):candidates.append(base+at)
    assert len(candidates)==1,candidates
    hal=labels['pair_hal'];at=hal-base
    assert raw_code[at:at+20]==check_bytes('edi',11949,hal,labels['clock_invalid'])
    return [('pit2',candidates[0],'ebx',65521),('hal_pit0',hal,'edi',11949)]

def emit(c,labels,sites):
    for name,site,reg,maximum in sites:
        c.label(name+'_boundary_retry')
        c.emit('85db' if reg=='ebx' else '85ff');c.branch('0f84',labels['pair_null'])
        c.emit(('81fb' if reg=='ebx' else '81ff')+struct.pack('<I',maximum+1).hex());c.branch('0f84',labels['pair_null'])
        c.emit(('81fb' if reg=='ebx' else '81ff')+struct.pack('<I',maximum).hex());c.branch('0f87',labels['clock_invalid'])
        c.branch('e9',site+20)

def build(state=0x200000,budget=100000):
    raw,labels=prior.build_boundary_test_code(state,budget)
    original={**labels,'clock_invalid':labels['original_clock_invalid']}
    sites=find_sites(raw,0x100000,original)
    c=Code(0x104800);emit(c,original,sites);raw=bytearray(raw)
    for name,site,reg,maximum in sites:
        offset=site-0x100000
        raw[offset:offset+20]=b'\xe9'+struct.pack('<i',c.labels[name+'_boundary_retry']-site-5)+b'\x90'*15
    raw.extend(bytes(0x4800-len(raw)));raw.extend(c.finish())
    return bytes(raw),{**labels,**c.labels}
