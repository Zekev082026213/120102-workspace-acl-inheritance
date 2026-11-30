"""可注入的虚拟时钟：演练可重复快进，不必真实等待例外到期。"""


class VirtualClock:
    def __init__(self, start_ms=1_700_000_000_000):
        self._now = int(start_ms)

    def now_ms(self):
        return self._now

    def advance(self, seconds=0, minutes=0):
        self._now += int(seconds) * 1000 + int(minutes) * 60_000
        return self._now

    def set(self, ms):
        self._now = int(ms)
        return self._now
