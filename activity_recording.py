"""Activity file worker. The collector only updates a bounded in-memory batch."""
from dataclasses import replace
import os
import threading
import time

from activity import History
from activity_archive import Archive


class Recording:
    """One explicit Activity file selection. No disk operations under the session lock."""
    def __init__(self, session, path, create):
        self.session = session
        self.lock = session.lock
        self.wake = threading.Event()
        self.closed = False
        self.state = "Opening"
        self.failure = None
        self.stats = None
        self.pending = None
        self.view = self.result = self.erase = None
        self.watch = int.from_bytes(os.urandom(4), "big") or 1
        self.thread = threading.Thread(target=self.run, args=(path, create), name="activity-file", daemon=True)
        self.thread.start()

    def status(self, request=None):
        with self.lock:
            if self.state == "Review" and request is not None and self.view != request:
                self.view = request
                self.result = None
                self.wake.set()
            return self.state, self.stats, self.result, self.failure

    def start(self):
        with self.lock:
            if self.state != "Review" or self.closed or self.session.code is not None:
                return False
            self.view = self.result = None
            self.session.history = History()
            self.session.history.sink = self.pending = History(wall=True)
            self.state = "Recording"
            self.wake.set()
            return True

    def detach(self):
        if self.session.history and self.session.history.sink is self.pending:
            self.session.history.sink = None

    def stop(self):
        with self.lock:
            if self.state == "Recording":
                self.detach()
                self.state = "Saving"
                self.wake.set()

    def clear(self, app):
        with self.lock:
            if self.state != "Review" or self.closed:
                return
            self.session.history.clear(app)
            self.view = self.result = None
            self.erase = app
            self.state = "Clearing"
            self.wake.set()

    def close(self):
        with self.lock:
            self.closed = True
            self.detach()
            self.view = self.result = None
            self.wake.set()
        self.thread.join(timeout=4)
        return not self.thread.is_alive() and not self.failure

    def run(self, path, create):
        try:
            file = Archive(path, create=create)
            try:
                stats = file.size(), file.used, file.rotated
                with self.lock:
                    self.stats = stats
                    self.state = "Review"
                if create:
                    self.start()
                self.process(file)
            finally:
                file.close()
        except Exception as error:
            with self.lock:
                self.detach()
                self.pending = self.view = self.result = None
                self.state = "Failed"
                self.failure = type(error).__name__

    def process(self, file):
        while True:
            with self.lock:
                self.wake.clear()
                state = self.state
                closing = self.closed
                request = self.view if self.result is None else None
                batch = None
                if self.pending is not None:
                    batch = self.pending
                    self.pending = None
                    if not closing and state == "Recording":
                        self.session.history.sink = self.pending = History(wall=True)
            rotated = file.rotated
            if state == "Clearing":
                file.clear(self.erase)
            if batch is not None:
                if batch.dropped:
                    raise BufferError("activity writer fell behind")
                file.append(replace(row, watch=self.watch) for row in batch.rows.values())
                if state == "Saving":
                    os.fsync(file.file.fileno())
            else:
                file.trim()
            if closing:
                break
            result = file.graph(*request) if request else None
            stats = file.size(), file.used, file.rotated
            with self.lock:
                self.stats = stats
                if state in ("Saving", "Clearing"):
                    self.state = "Review"
                if self.state == "Review" and not self.closed and request == self.view:
                    self.result = result
                if self.result and (self.result[0] <= int(time.time()) - 60 or file.rotated != rotated):
                    self.result = None
                    self.wake.set()
            self.wake.wait(1)
