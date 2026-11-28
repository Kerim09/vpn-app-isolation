"""Bounded background work. The worker never sees Qt objects or callbacks."""
from __future__ import annotations

from concurrent.futures import Future
from queue import Empty, Full, Queue
from threading import Thread
from typing import Any, Callable


class Jobs:
    def __init__(self) -> None:
        self.queue: Queue[tuple[Future[Any], Callable[[], Any]] | None] = Queue(4)
        self.thread = Thread(target=self.run, name="vai-io", daemon=True)
        self.thread.start()

    def submit(self, function: Callable[[], Any]) -> Future[Any] | None:
        future: Future[Any] = Future()
        try:
            self.queue.put_nowait((future, function))
        except Full:
            return None
        return future

    def run(self) -> None:
        while (job := self.queue.get()) is not None:
            future, function = job
            if future.set_running_or_notify_cancel():
                try:
                    future.set_result(function())
                except Exception as exc:
                    # Format here so the Future holds no worker traceback or frames.
                    future.set_exception(RuntimeError(str(exc)))

    def close(self) -> None:
        while True:
            try:
                job = self.queue.get_nowait()
            except Empty:
                break
            if job is not None:
                job[0].cancel()
        self.queue.put_nowait(None)
        # Synchronous Polkit/D-Bus calls cannot be cancelled after submission.
        # This worker owns no Qt wrappers and pending jobs are discarded.
        self.thread.join(timeout=0.1)
