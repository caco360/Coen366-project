"""A small priority worker pool with FIFO ordering within each priority."""

from itertools import count
from queue import PriorityQueue
from threading import Thread


class PriorityWorkers:
    def __init__(self, workers):
        self.queue = PriorityQueue(maxsize=512)
        self.sequence = count()
        self.threads = [Thread(target=self._run, daemon=True, name=f"udp-{i}")
                        for i in range(workers)]
        for thread in self.threads:
            thread.start()

    def submit(self, fn, *args, priority=1):
        self.queue.put_nowait((priority, next(self.sequence), fn, args))

    def _run(self):
        while True:
            _, _, fn, args = self.queue.get()
            if fn is None:
                return
            try:
                fn(*args)
            except Exception:
                import logging
                logging.getLogger("CENRS").exception("UDP worker failed")

    def shutdown(self, wait=True):
        for _ in self.threads:
            self.queue.put((2, next(self.sequence), None, ()))
        if wait:
            for thread in self.threads:
                thread.join()
