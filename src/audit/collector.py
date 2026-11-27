"""Background collector polling the local sing-box Clash-compatible API."""

import json
import sqlite3
import threading
import time
from urllib.error import HTTPError, URLError
from urllib.request import ProxyHandler, Request, build_opener

from store import (
    DEFAULT_IDLE_INTERVAL,
    MAX_IDLE_INTERVAL,
    SERVICE_VERSION,
    as_int,
    clamp,
    utc_iso,
)


COLLECTOR_POLL_TIMEOUT = 5
COLLECTOR_RETRY_MAX = 15
COLLECTOR_STATUS_GRACE = 15


class Collector:
    def __init__(self, store, url, secret, interval, resolver=None, idle_interval=None):
        self.store = store
        self.url = url.rstrip("/") + "/connections"
        self.secret = secret
        self.interval = clamp(as_int(interval, 1), 1, 60)
        idle = clamp(as_int(idle_interval, DEFAULT_IDLE_INTERVAL), 0, MAX_IDLE_INTERVAL)
        self.idle_interval = max(idle, self.interval) if idle else 0
        self.idle = False
        self.resolver = resolver
        self.opener = build_opener(ProxyHandler({}))
        self.stop_event = threading.Event()
        self.thread = None
        self.lock = threading.Lock()
        self.last_success = 0
        self.failures = 0
        self.last_error = "等待首次采集"

    def start(self):
        self.thread = threading.Thread(target=self._run, name="audit-collector", daemon=True)
        self.thread.start()

    def stop(self):
        self.stop_event.set()
        if self.thread:
            self.thread.join(timeout=self.interval + 3)

    def status(self):
        with self.lock:
            running = bool(self.thread and self.thread.is_alive() and not self.stop_event.is_set())
            idle = bool(self.idle_interval and self.idle)
            interval = self.idle_interval if idle else self.interval
            grace = max(interval * 3 + 2, COLLECTOR_STATUS_GRACE)
            return {
                "running": running,
                "connected": bool(running and not self.last_error and self.last_success and time.time() - self.last_success <= grace),
                "failures": self.failures,
                "last_success": utc_iso(self.last_success),
                "last_error": self.last_error,
                "source": self.url,
                "interval": interval,
                "active_interval": self.interval,
                "idle_interval": self.idle_interval,
                "idle": idle,
            }

    def _poll(self):
        headers = {"Accept": "application/json", "User-Agent": "sing-box-audit/" + SERVICE_VERSION}
        if self.secret:
            headers["Authorization"] = "Bearer " + self.secret
        request = Request(self.url, headers=headers)
        with self.opener.open(request, timeout=max(COLLECTOR_POLL_TIMEOUT, self.interval * 3)) as response:
            if response.status != 200:
                raise RuntimeError("sing-box API 返回 HTTP {}".format(response.status))
            snapshot = json.loads(response.read())
        if not isinstance(snapshot, dict) or "connections" not in snapshot:
            raise RuntimeError("sing-box API 返回了无效数据")
        captured = self.store.capture(snapshot, self.resolver) or {}
        with self.lock:
            self.last_success = int(time.time())
            self.last_error = ""
            self.failures = 0
            self.idle = bool(self.idle_interval) and not (
                captured.get("connections") or captured.get("upload") or captured.get("download")
            )

    def _run(self):
        failures = 0
        while not self.stop_event.is_set():
            started = time.monotonic()
            try:
                self._poll()
                failures = 0
                with self.lock:
                    self.failures = 0
            except (HTTPError, URLError, OSError, ValueError, RuntimeError, sqlite3.Error) as error:
                failures += 1
                with self.lock:
                    self.failures = failures
                    self.last_error = str(error)
            if failures:
                retry_interval = max(self.interval, min(COLLECTOR_RETRY_MAX, 2 ** min(failures, 6)))
            elif self.idle_interval and self.idle:
                retry_interval = self.idle_interval
            else:
                retry_interval = self.interval
            wait_for = max(0.2, retry_interval - (time.monotonic() - started))
            self.stop_event.wait(wait_for)
