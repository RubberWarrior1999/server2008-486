"""8254 paired-counter backend; exact only inside a stated joint-period contract.

PIT2 uses prime reload 65521. PIT0 is observed, not reprogrammed here.
BIOS profile: reload 65536, binary mode 2/3. Owned HAL: reload 11949 mode 2.
State extends stage-5 layout: +40 phase0,+44 tag,+56 HAL-owned,+60 transition.
"""
from vista_cx8_bridge import Code

P2=65521
HAL_RELOAD=11949
HZ=1193182
STATE_BYTES=64

def emit_crt(c):
    # EAX=delta0, EDX=delta2, ECX=tag (4=HAL;2/3=BIOS), result EDX:EAX.
    c.label('crt');c.emit('9c5356575551 89d3 81fbf1ff0000');c.branch('0f83','clock_invalid')
    c.emit('83f904');c.branch('0f84','crt_hal')
    c.emit('83f902');c.branch('0f84','crt_bios');c.emit('83f903');c.branch('0f85','clock_invalid')
    c.label('crt_bios');c.emit('bf00000100 bd11110000');c.branch('e9','crt_mod')
    c.label('crt_hal');c.emit('bfad2e0000 bd561a0000') # inv(65521 mod 11949) = 6742.
    c.label('crt_mod');c.emit('39f8');c.branch('0f83','clock_invalid')
    c.emit('29d8 99 f7ff 85d2');c.branch('0f89','crt_positive');c.emit('01fa')
    c.label('crt_positive');c.emit('89d0 f7e5 f7f7 69c2f1ff0000 01d8 31d2 595d5f5e5b9dc3')

def emit(c,state):
    c.label('clock_update');c.emit('9cfa5351565755');c.address(state);c.emit('89c6 837e1000')
    c.branch('0f85','clock_cached');c.emit('c7461001000000 833e01');c.branch('0f85','clock_init')
    c.branch('e8','read_pair');c.emit('89d8 2b4604');c.branch('0f89','delta2_ok');c.emit('05f1ff0000')
    c.label('delta2_ok');c.emit('895e04 89c3 837e3c00');c.branch('0f85','bounded_transition')
    c.emit('3b4e2c');c.branch('0f85','clock_invalid')
    c.emit('89f8 2b4628 897e28 85c0');c.branch('0f89','delta0_ok')
    c.emit('83f904');c.branch('0f84','delta0_hal');c.emit('0500000100');c.branch('e9','delta0_ok')
    c.label('delta0_hal');c.emit('05ad2e0000')
    c.label('delta0_ok');c.emit('89da');c.branch('e8','crt');c.branch('e9','accumulate')
    c.label('bounded_transition');c.emit('897e28 894e2c 89d8')
    c.label('accumulate');c.emit('014608 83560c00');c.branch('e9','clock_publish')
    c.label('clock_init');c.emit('e46124fc0c01e661 b0b4e643 b0f1e642 b0ffe642')
    c.branch('e8','read_pair');c.branch('e8','verify_reload')
    c.emit('895e04 897e28 894e2c c7460800000000 c7460c00000000 c70601000000')
    c.label('clock_publish');c.emit('8b7e14 83f708 8b4608 8b560c 89443e18 89543e1c 897e14 c7461000000000')
    c.branch('e9','clock_done')
    c.label('clock_cached');c.emit('8b7e14 8b443e18 8b543e1c')
    c.label('clock_done');c.emit('5d5f5e595b9dc3')
    # One read-back command latches count AND status on counters 0 and 2.
    c.label('read_pair');c.emit('ba a0860100')
    c.label('pair_retry');c.emit('b0cae643 e4400fb6c8 e44088c4e44086e00fb7f8')
    c.emit('e4420fb6e8 e44288c4e44286e00fb7d8 89e8 09c8 a840')
    c.branch('0f85','pair_null')
    c.emit('897e30 894e34') # Raw counter0/status for initial reload validation.
    c.emit('89e8 243f 3c34');c.branch('0f85','clock_invalid')
    c.emit('85db');c.branch('0f84','clock_invalid');c.emit('81fbf1ff0000');c.branch('0f87','clock_invalid')
    c.emit('b8f1ff0000 29d8 89c3 89c8 243f 3c36');c.branch('0f84','pair_mode3')
    c.emit('3c34');c.branch('0f85','clock_invalid');c.emit('837e3801');c.branch('0f84','pair_hal')
    c.emit('f7df 81e7ffff0000 b902000000 c3')
    c.label('pair_hal');c.emit('85ff');c.branch('0f84','clock_invalid');c.emit('81ffad2e0000')
    c.branch('0f87','clock_invalid');c.emit('b8ad2e0000 29f8 89c7 b904000000 c3')
    c.label('pair_mode3');c.emit('837e3800');c.branch('0f85','clock_invalid')
    c.emit('f7c701000000');c.branch('0f85','clock_invalid')
    c.emit('f7df 81e7ffff0000 d1ef f6c180');c.branch('0f85','mode3_high');c.emit('81c700800000')
    c.label('mode3_high');c.emit('b903000000 c3')
    c.label('pair_null');c.emit('4a');c.branch('0f85','pair_retry')
    c.label('clock_invalid');c.emit('0f0b')
    # Infer PIT0's reload from an observed edge/wrap and the short intervening
    # PIT2 delta, rather than trusting mode bits as a reload measurement.
    c.label('verify_reload');c.emit('83ec14 891c24 8b4630 89442404 8b4634 89442408 894c240c c7442410a0860100')
    c.label('verify_poll');c.branch('e8','read_pair');c.emit('3b4c240c');c.branch('0f85','clock_invalid')
    c.emit('83f903');c.branch('0f85','verify_mode2')
    c.emit('8b4634 33442408 a880');c.branch('0f85','verify_found');c.branch('e9','verify_again')
    c.label('verify_mode2');c.emit('8b4630 3b442404');c.branch('0f87','verify_found')
    c.label('verify_again');c.emit('891c24 8b4630 89442404 8b4634 89442408 ff4c2410')
    c.branch('0f85','verify_poll');c.branch('e9','clock_invalid')
    c.label('verify_found');c.emit('89d8 2b0424');c.branch('0f89','verify_delta');c.emit('05f1ff0000')
    c.label('verify_delta');c.emit('83f903');c.branch('0f85','verify_sum');c.emit('d1e0')
    c.label('verify_sum');c.emit('8b5630 2b542404 01d0 25ffff0000 83f904');c.branch('0f84','verify_hal')
    c.emit('85c0');c.branch('0f85','clock_invalid');c.branch('e9','verify_done')
    c.label('verify_hal');c.emit('3dad2e0000');c.branch('0f85','clock_invalid')
    c.label('verify_done');c.emit('83c414c3')
    emit_crt(c)

def build(state=0x200000):
    c=Code(0x100000);emit(c,state);return c.finish(),c.labels
