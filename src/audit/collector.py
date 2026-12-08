"""Background collector polling the local sing-box Clash-compatible API."""

import http.client
import json
import sqlite3
import sys
import threading
import time
import traceback
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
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
COLLECTOR_BACKPRESSURE_MAX = 30.0
COLLECTOR_TRACEBACK_INTERVAL = 60.0
MAX_SNAPSHOT_BYTES = 64 * 1024 * 1024
_READ_CHUNK_BYTES = 65536
_RECONNECT_ERRORS = (
    http.client.RemoteDisconnected,
    http.client.BadStatusLine,
    http.client.CannotSendRequest,
    http.client.ResponseNotReady,
    http.client.IncompleteRead,
    ConnectionError,
    OSError,
)
_EXPECTED_POLL_ERRORS = (
    HTTPError,
    URLError,
    http.client.HTTPException,
    OSError,
    ValueError,
    RuntimeError,
    sqlite3.Error,
)


def _read_response_limited(response, limit):
    """分块读取响应体至 limit + 1 字节，超限立即抛 ValueError 防止 OOM。"""
    chunks = []
    total = 0
    while True:
        try:
            chunk = response.read(_READ_CHUNK_BYTES)
        except TypeError:
            # 兼容仅实现无参 read() 的测试桩（如 FakeClashResponse）。
            if chunks:
                raise
            data = response.read()
            if len(data) > limit:
                raise ValueError("sing-box API 响应体超过上限 ({} 字节)".format(limit))
            return data
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            raise ValueError("sing-box API 响应体超过上限 ({} 字节)".format(limit))
        chunks.append(chunk)
    return b"".join(chunks)


def _sanitize_connections(raw_connections):
    """校验并过滤连接快照：跳过非 dict 元素与非 dict 的 metadata。"""
    if raw_connections is None:
        return []
    if not isinstance(raw_connections, list):
        raise RuntimeError("sing-box API 返回了无效连接列表")
    cleaned = []
    for item in raw_connections:
        if not isinstance(item, dict):
            continue
        metadata = item.get("metadata")
        if metadata is not None and not isinstance(metadata, dict):
            continue
        cleaned.append(item)
    return cleaned


class Collector:
    def __init__(self, store, url, secret, interval, resolver=None, idle_interval=None):
        self.store = store
        self.url = url.rstrip("/") + "/connections"
        parts = urlsplit(self.url)
        self._scheme = (parts.scheme or "http").lower()
        self._host = parts.hostname or ""
        self._port = parts.port
        self._target = parts.path or "/connections"
        if parts.query:
            self._target = self._target + "?" + parts.query
        self.secret = secret
        self.interval = clamp(as_int(interval, 1), 1, 60)
        idle = clamp(as_int(idle_interval, DEFAULT_IDLE_INTERVAL), 0, MAX_IDLE_INTERVAL)
        self.idle_interval = max(idle, self.interval) if idle else 0
        self.idle = False
        self.resolver = resolver
        self._default_opener = build_opener(ProxyHandler({}))
        self.opener = self._default_opener
        self._http_conn = None
        self._http_conn_lock = threading.Lock()
        self._traceback_times = {}
        self.stop_event = threading.Event()
        self.thread = None
        self.lock = threading.Lock()
        self.last_success = 0
        self.failures = 0
        self.last_error = "等待首次采集"

    def start(self):
        self.thread = threading.Thread(target=self._run, name="audit-collector", daemon=True)
        self.thread.start()

    def _close_http_conn(self):
        with self._http_conn_lock:
            conn = self._http_conn
            self._http_conn = None
        if conn is None:
            return
        sock = getattr(conn, "sock", None)
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        try:
            conn.close()
        except Exception:
            pass

    def _open_http_conn(self, timeout):
        if self._scheme == "https":
            conn = http.client.HTTPSConnection(self._host, self._port, timeout=timeout)
        elif self._scheme == "http":
            conn = http.client.HTTPConnection(self._host, self._port, timeout=timeout)
        else:
            raise ValueError("不支持的采集协议: {}".format(self._scheme))
        with self._http_conn_lock:
            self._http_conn = conn
        return conn

    def _fetch_via_keepalive(self, headers, timeout):
        """使用持久 HTTP(S)Connection 复用回环 TCP 连接，不跟随重定向。"""
        if not self._host:
            raise ValueError("无效的采集地址: {}".format(self.url))
        reused = False
        with self._http_conn_lock:
            conn = self._http_conn
        if conn is not None:
            conn.timeout = timeout
            if conn.sock is not None:
                try:
                    conn.sock.settimeout(timeout)
                except OSError:
                    self._close_http_conn()
                    conn = None
            reused = conn is not None

        for attempt in range(2 if reused else 1):
            if conn is None:
                conn = self._open_http_conn(timeout)
                reused = False
            try:
                conn.request("GET", self._target, headers=headers)
                response = conn.getresponse()
            except _RECONNECT_ERRORS:
                self._close_http_conn()
                conn = None
                if reused and attempt == 0 and not self.stop_event.is_set():
                    continue
                raise
            try:
                raw_len = response.getheader("Content-Length")
                if raw_len is not None:
                    try:
                        if int(raw_len.strip()) > MAX_SNAPSHOT_BYTES:
                            self._close_http_conn()
                            raise ValueError("sing-box API 响应体超过上限 ({} 字节)".format(MAX_SNAPSHOT_BYTES))
                    except ValueError as err:
                        if "响应体超过上限" in str(err):
                            raise
                if response.status != 200:
                    # 读尽少量错误体或关闭连接，防止残留字节破坏 keep-alive 同步。
                    self._close_http_conn()
                    raise RuntimeError("sing-box API 返回 HTTP {}".format(response.status))
                body = _read_response_limited(response, MAX_SNAPSHOT_BYTES)
                if response.will_close:
                    self._close_http_conn()
                return body
            except Exception:
                self._close_http_conn()
                raise
        raise RuntimeError("sing-box API 请求失败")

    def _fetch_snapshot_bytes(self, headers, timeout):
        # 保留 self.opener 注入兼容（如测试替换 collector.opener = FakeOpener）。
        if self.opener is not self._default_opener:
            request = Request(self.url, headers=headers)
            with self.opener.open(request, timeout=timeout) as response:
                if response.status != 200:
                    raise RuntimeError("sing-box API 返回 HTTP {}".format(response.status))
                return _read_response_limited(response, MAX_SNAPSHOT_BYTES)
        return self._fetch_via_keepalive(headers, timeout)

    def stop(self):
        self.stop_event.set()
        self._close_http_conn()
        if self.thread:
            self.thread.join(timeout=self.interval + 3)
        flush_fn = getattr(self.store, "flush", None)
        if callable(flush_fn):
            try:
                flush_fn()
            except sqlite3.Error as error:
                sys.stderr.write("停止采集前刷盘失败: {}\n".format(error))

    def status(self):
        with self.lock:
            running = bool(self.thread and self.thread.is_alive() and not self.stop_event.is_set())
            idle = bool(self.idle_interval and self.idle)
            interval = self.idle_interval if idle else self.interval
            grace = max(interval * 3 + 2, COLLECTOR_STATUS_GRACE)
            now = time.time()
            # 防止 NTP 时钟回拨（last_success > now 产生负差值）误判为始终 connected。
            fresh = bool(self.last_success and 0 <= now - self.last_success <= grace)
            return {
                "running": running,
                "connected": bool(running and not self.last_error and fresh),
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
        headers = {
            "Accept": "application/json",
            "Connection": "keep-alive",
            "User-Agent": "sing-box-audit/" + SERVICE_VERSION,
        }
        if self.secret:
            headers["Authorization"] = "Bearer " + self.secret
        timeout = max(COLLECTOR_POLL_TIMEOUT, self.interval * 3)
        raw_body = self._fetch_snapshot_bytes(headers, timeout)
        snapshot = json.loads(raw_body)
        if not isinstance(snapshot, dict) or "connections" not in snapshot:
            raise RuntimeError("sing-box API 返回了无效数据")
        cleaned = _sanitize_connections(snapshot.get("connections"))
        if cleaned is not snapshot.get("connections"):
            snapshot = dict(snapshot)
            snapshot["connections"] = cleaned
        captured = self.store.capture(snapshot, self.resolver) or {}
        with self.lock:
            self.last_success = int(time.time())
            self.last_error = ""
            self.failures = 0
            self.idle = bool(self.idle_interval) and not (
                captured.get("connections") or captured.get("upload") or captured.get("download")
            )

    def _log_unexpected_error(self, error):
        key = type(error).__name__
        now = time.monotonic()
        last = self._traceback_times.get(key)
        if last is not None and now - last < COLLECTOR_TRACEBACK_INTERVAL:
            return
        self._traceback_times[key] = now
        sys.stderr.write("采集线程发生未预期异常: {}: {}\n".format(key, error))
        traceback.print_exc()

    def _run(self):
        failures = 0
        while not self.stop_event.is_set():
            started = time.monotonic()
            try:
                self._poll()
                failures = 0
                with self.lock:
                    self.failures = 0
            except _EXPECTED_POLL_ERRORS as error:
                failures += 1
                with self.lock:
                    self.failures = failures
                    self.last_error = str(error)
            except Exception as error:
                failures += 1
                with self.lock:
                    self.failures = failures
                    self.last_error = "{}: {}".format(type(error).__name__, error)
                self._log_unexpected_error(error)
            elapsed = max(0.0, time.monotonic() - started)
            if failures:
                # 保持既有指数退避序列 [2, 4, 8, 15, ...]。
                retry_interval = max(self.interval, min(COLLECTOR_RETRY_MAX, 2 ** min(failures, 6)))
                wait_for = max(0.2, retry_interval - elapsed)
            elif elapsed > 0.5 * self.interval:
                # 慢轮询背压：单次采集耗时超过周期一半时拉长间隔，避免持续打满 CPU/锁。
                wait_for = max(self.interval, min(COLLECTOR_BACKPRESSURE_MAX, elapsed * 2.0))
            elif self.idle_interval and self.idle:
                wait_for = max(0.2, self.idle_interval - elapsed)
            else:
                wait_for = max(0.2, self.interval - elapsed)
            self.stop_event.wait(wait_for)
