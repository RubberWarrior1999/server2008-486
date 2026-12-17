"""Validate PIT0 period over eight edges with bounded endpoint phase error.

Do not weaken a one-edge equality to accept adjacent reloads: integrate phase
drift over eight output transitions/wraps, so wrong neighboring periods diverge.
"""
from pathlib import Path
import struct
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from vista_cx8_bridge import Code
import pit_dual7 as dual

EDGES=8
POLL_BUDGET=100000
PHASE_RADIUS=2


def verifier(c,read_pair,invalid,budget=POLL_BUDGET):
    # Stack: prev P2, prev P0 phase, prev raw P0, prev status P0, tag,
    # signed phase error, edge count, per-edge poll budget, max delta, modulus.
    c.label('period_verify')
    c.emit('83ec28 891c24 897c2404 8b463089442408 8b46348944240c 894c2410')
    c.emit('c744241400000000 c744241800000000 c744241c'+struct.pack('<I',budget).hex())
    c.emit('c744242000400000 c744242400000100 83f904')
    c.branch('0f85','period_poll')
    c.emit('c7442420ab0b0000 c7442424ad2e0000')
    c.label('period_poll');c.branch('e8',read_pair)
    c.emit('3b4c2410');c.branch('0f85',invalid)
    c.emit('89d8 2b0424');c.branch('0f89','period_delta2')
    c.emit('05f1ff0000')
    c.label('period_delta2');c.emit('3b442420');c.branch('0f83',invalid)
    c.emit('89c2 89f8 2b442404');c.branch('0f89','period_delta0')
    c.emit('03442424')
    c.label('period_delta0');c.emit('29d0 01442414 8b442414 83c002 83f804');c.branch('0f87',invalid)
    c.emit('83f903');c.branch('0f85','period_mode2')
    c.emit('8b4634 3344240c a880');c.branch('0f85','period_edge')
    c.branch('e9','period_next')
    c.label('period_mode2');c.emit('8b4630 3b442408');c.branch('0f86','period_next')
    c.label('period_edge');c.emit('ff442418 c744241c'+struct.pack('<I',budget).hex())
    c.emit('837c2418'+bytes([EDGES]).hex());c.branch('0f83','period_check')
    c.label('period_next')
    c.emit('891c24 897c2404 8b463089442408 8b46348944240c ff4c241c')
    c.branch('0f85','period_poll');c.branch('e9',invalid)
    c.label('period_check');c.emit('8b442414 83c002 83f804');c.branch('0f87',invalid)
    c.emit('83c428 c3')


def phase_decoder(c):
    c.label('phase_tolerant_crt')
    c.emit('9c5351565755 83ec14 89042489542404894c2408')
    c.emit('83f904');c.branch('0f84','phase_hal_modulus')
    c.emit('83f902');c.branch('0f84','phase_bios_modulus')
    c.emit('83f903');c.branch('0f85','clock_invalid')
    c.label('phase_bios_modulus');c.emit('c744240c00000100');c.branch('e9','phase_candidates')
    c.label('phase_hal_modulus');c.emit('c744240cad2e0000')
    c.label('phase_candidates');c.emit('8b0424 3b44240c');c.branch('0f83','clock_invalid')
    c.emit('c7442410ffffffff')
    for shift in range(-PHASE_RADIUS,PHASE_RADIUS+1):
        label='phase_ready_'+str(shift+PHASE_RADIUS)
        c.emit('8b0424')
        if shift<0:
            c.emit('83e8'+bytes([-shift]).hex());c.branch('0f89',label);c.emit('0344240c')
        elif shift>0:
            c.emit('83c0'+bytes([shift]).hex()+'3b44240c');c.branch('0f82',label);c.emit('2b44240c')
        c.label(label)
        c.emit('8b5424048b4c2408');c.branch('e8','crt')
        c.emit('3b442410');c.branch('0f83',label+'_keep');c.emit('89442410');c.label(label+'_keep')
    c.emit('8b442410 837c240804');c.branch('0f85','phase_bios_bound')
    c.emit('3d'+struct.pack('<I',80*dual.HZ).hex());c.branch('e9','phase_bound')
    c.label('phase_bios_bound');c.emit('3d'+struct.pack('<I',200*dual.HZ).hex())
    c.label('phase_bound');c.branch('0f83','clock_invalid')
    c.emit('31d2 83c4145d5f5e595b9dc3')
    dual.emit_crt(c)
    c.label('clock_invalid');c.emit('0f0b')


def build_test_code(state=0x200000,budget=POLL_BUDGET):
    base,labels=dual.build(state)
    c=Code(0x102000)
    verifier(c,labels['read_pair'],labels['clock_invalid'],budget)
    phase_decoder(c)
    blob=bytearray(base)
    assert blob[labels['verify_reload']-0x100000:labels['verify_reload']-0x100000+6]==bytes.fromhex('83ec14891c24')
    for site,target,length in [(labels['verify_reload'],c.labels['period_verify'],6),
                               (labels['crt'],c.labels['phase_tolerant_crt'],5)]:
        offset=site-0x100000
        blob[offset:offset+length]=b'\xe9'+struct.pack('<i',target-site-5)+b'\x90'*(length-5)
    blob.extend(bytes(0x2000-len(blob)))
    blob.extend(c.finish())
    return bytes(blob),{**labels,**c.labels,'original_clock_invalid':labels['clock_invalid']}


def zero_boundary_guard(c,labels):
    """Mode-3 zero is ambiguous while OUT changes; use existing bounded retry."""
    c.label('mode3_zero_guard')
    c.emit('837e3800');c.branch('0f85',labels['clock_invalid'])
    c.emit('85ff');c.branch('0f84',labels['pair_null'])
    c.branch('e9',labels['pair_mode3']+10)


def build_boundary_test_code(state=0x200000,budget=POLL_BUDGET):
    raw,labels=build_test_code(state,budget)
    c=Code(0x104000);zero_boundary_guard(c,labels)
    raw=bytearray(raw);site=labels['pair_mode3'];offset=site-0x100000
    assert raw[offset:offset+4]==bytes.fromhex('837e3800')
    assert raw[offset+4:offset+6]==bytes.fromhex('0f85')
    raw[offset:offset+10]=b'\xe9'+struct.pack('<i',c.rva-site-5)+b'\x90'*5
    raw.extend(bytes(0x4000-len(raw)));raw.extend(c.finish())
    return bytes(raw),{**labels,**c.labels}
