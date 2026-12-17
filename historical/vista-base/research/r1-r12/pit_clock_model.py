"""Pure bounded PIT-counter model; no hardware I/O, HAL patch or IRQ emulation.

An independent upper bound strictly shorter than one period is REQUIRED. PIT
phase alone cannot tell one wrap from multiple wraps; no invented time fallback.
"""
from dataclasses import dataclass


class AmbiguousInterval(ValueError):
    pass


@dataclass
class PitClock:
    previous: int
    reload: int = 65536
    pit_hz: int = 1193182
    pm_hz: int = 3579545
    total_ticks: int = 0

    def __post_init__(self):
        if not (1 <= self.reload <= 65536 and 0 <= self.previous < self.reload
                and self.pit_hz > 0 and self.pm_hz > 0 and self.total_ticks >= 0):
            raise ValueError('Invalid clock state')

    def sample(self, current, *, independent_max_ticks):
        """current is a coherent normalized phase, NOT raw bytes read from PIT.

        The caller must latch/normalize mode-specific counter semantics. A raw
        reload value of zero, mode-3 counting and hardware reprogramming are not
        implemented. independent_max_ticks is a proven bound, not an estimate
        derived from this same phase; the model cannot verify its truth.
        """
        if not 0 <= current < self.reload:
            raise ValueError('Counter must be normalized to [0, reload)')
        if not 0 <= independent_max_ticks < self.reload:
            raise AmbiguousInterval('A full PIT period or more is not distinguishable from phase alone')
        delta = (self.previous - current) % self.reload
        if delta > independent_max_ticks:
            raise AmbiguousInterval('Sample violates the independently certified elapsed bound')
        self.total_ticks += delta
        self.previous = current
        return self.pm24()

    def pm24(self):
        return (self.total_ticks * self.pm_hz // self.pit_hz) & 0xffffff
