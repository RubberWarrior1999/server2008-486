"""Deterministic arithmetic/model checks. Not measurements of a working HAL."""
from copy import copy
import json
import random
from fractions import Fraction
from common import *
from pit_clock_model import PitClock, AmbiguousInterval


def main():
    rng = random.Random(0x82546002)
    conversions = 0
    modulus = 1 << 24
    # Independent rational oracle, including boundaries of PM24 and 64-bit time.
    values = [0, 1, 2, 65535, 65536, 65537, (1 << 32)-1, 1 << 32, (1 << 64)-1]
    wrap_tick = ((1 << 24)*1193182)//3579545
    values += [wrap_tick+i for i in range(-3, 4)]
    values += [rng.randrange(1 << 64) for _ in range(512)]
    for ticks in values:
        clock = PitClock(0, total_ticks=ticks)
        expected = int(Fraction(ticks)*Fraction(3579545,1193182)) % modulus
        assert clock.pm24() == expected
        conversions += 1
    samples = 0
    for reload in [2, 17, 65536]:
        clock = PitClock(reload-1, reload=reload)
        absolute = 0
        for _ in range(1000):
            delta = rng.randrange(reload)
            current = (clock.previous-delta) % reload
            bound = rng.randrange(delta, reload)
            value = clock.sample(current, independent_max_ticks=bound)
            absolute += delta
            assert clock.total_ticks == absolute
            assert value == int(Fraction(absolute*3579545,1193182)) % modulus
            samples += 1
    rejects = 0
    for reload in [2, 17, 65536]:
        for bound in [-1, reload, reload*2]:
            clock = PitClock(0, reload=reload)
            before = copy(clock)
            try:
                clock.sample(0, independent_max_ticks=bound)
            except AmbiguousInterval:
                rejects += 1
            else:
                raise AssertionError('Accepted ambiguous full-period interval')
            assert clock == before
        clock = PitClock(0, reload=reload)
        before = copy(clock)
        try:
            clock.sample(reload-1, independent_max_ticks=0)
        except AmbiguousInterval:
            rejects += 1
        else:
            raise AssertionError('Accepted impossible bound')
        assert clock == before
    # Counterexample: same phase after zero, one or two periods. No phase-only
    # implementation can recover elapsed time without extra information.
    phase = 42
    ambiguous_elapsed = [0, 65536, 131072]
    assert len({(phase-t) % 65536 for t in ambiguous_elapsed}) == 1
    report = {'generated_utc': utc_now(), 'status': 'pass', 'kind': 'pure_arithmetic_and_contract_model',
        'conversion_cases': conversions, 'bounded_sample_cases': samples,
        'ambiguity_rejection_cases': rejects, 'counterexample': {'same_phase': phase,
            'indistinguishable_elapsed_ticks': ambiguous_elapsed},
        'frequencies_assumed_hz': {'pit': 1193182, 'pm': 3579545},
        'hardware_io_executed': False, 'hal_implemented': False,
        'limitations': ['Requires an independently proven bound shorter than one PIT period.',
            'No bound provider, PIT latch/mode decoder, IRQ accounting or hardware calibration exists yet.',
            'Rounded frequencies are declared model inputs, not measured hardware constants.',
            'Does not solve long IF=0 intervals; explicitly rejects ambiguity instead.',
            'No native delay/QPC/monotonicity under Windows or timing claim.']}
    write_json('pruebas-reloj-pit-modelo.json', report)
    print(json.dumps({k: report[k] for k in ['status', 'conversion_cases',
                     'bounded_sample_cases', 'ambiguity_rejection_cases']}))


if __name__ == '__main__':
    main()
