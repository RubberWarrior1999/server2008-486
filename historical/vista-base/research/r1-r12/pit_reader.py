"""CPL0 PIT channel-0 latch reader, not a HAL or a timer initializer.

Preconditions: exclusive access; binary count; stable LSB/MSB read format;
no pending prior latch/read-back status; no concurrent NMI/SMI access.
Only reads an already configured counter. Does not change mode/reload/divisor.
"""


def build():
    # Preserve caller flags, prevent ordinary IRQ interleaving, latch count,
    # read LSB then MSB, combine, zero extend and restore flags.
    return bytes.fromhex('9c fa 31 c0 e6 43 e4 40 88 c4 e4 40 86 e0 0f b7 c0 9d c3')


def normalize_mode2(raw_count, *, reload, mode=2, rw_format=3, binary=True,
                    exclusive_access=True, stable_configuration=True,
                    no_pending_latch_or_status=True):
    """Python reference precondition checker, not runtime guest enforcement.

    For binary mode 2 the loaded reload value has phase zero. Encoded reload=0
    means 65536 at the hardware interface; this API requires normalized 65536.
    Mode 3, read-back status decoding and reprogramming are deliberately absent.
    """
    if type(raw_count) is not int or not 0 <= raw_count <= 65535:
        raise ValueError('Expected raw 16-bit count')
    if type(reload) is not int or not 2 <= reload <= 65536:
        raise ValueError('Normalized mode-2 reload must be in [2, 65536]')
    if mode != 2 or rw_format != 3 or not binary:
        raise ValueError('Only binary mode 2 with LSB/MSB format is normalized')
    if not (exclusive_access and stable_configuration and no_pending_latch_or_status):
        raise ValueError('Caller must establish exclusive stable unlatched access')
    if raw_count == 0 and reload != 65536:
        raise ValueError('Zero count outside the declared stable reload contract')
    if raw_count > reload:
        raise ValueError('Count exceeds declared reload')
    return raw_count % reload
