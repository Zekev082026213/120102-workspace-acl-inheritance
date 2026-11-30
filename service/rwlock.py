"""读多写少的读写锁：移动提交持写锁，读会话持读锁，保证读者不会看到半棵树。"""

import threading


class RWLock:
    def __init__(self):
        self._cond = threading.Condition(threading.Lock())
        self._readers = 0
        self._writer_waiting = 0
        self._writer_active = False

    def acquire_read(self):
        with self._cond:
            while self._writer_active or self._writer_waiting:
                self._cond.wait()
            self._readers += 1

    def release_read(self):
        with self._cond:
            self._readers -= 1
            if self._readers == 0:
                self._cond.notify_all()

    def acquire_write(self):
        with self._cond:
            self._writer_waiting += 1
            try:
                while self._writer_active or self._readers > 0:
                    self._cond.wait()
                self._writer_active = True
            finally:
                self._writer_waiting -= 1

    def release_write(self):
        with self._cond:
            self._writer_active = False
            self._cond.notify_all()

    class ReadCtx:
        def __init__(self, lock):
            self._lock = lock

        def __enter__(self):
            self._lock.acquire_read()
            return self

        def __exit__(self, *exc):
            self._lock.release_read()

    class WriteCtx:
        def __init__(self, lock):
            self._lock = lock

        def __enter__(self):
            self._lock.acquire_write()
            return self

        def __exit__(self, *exc):
            self._lock.release_write()

    def reading(self):
        return RWLock.ReadCtx(self)

    def writing(self):
        return RWLock.WriteCtx(self)
