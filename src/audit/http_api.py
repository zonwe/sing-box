"""HTTP API server, response cache, auth rate limiter, and static asset serving."""

import collections
import datetime
import gzip
import hashlib
import hmac
import ipaddress
import json
import math
import os
import select
import socket
import sys
import threading
import time
import traceback
import zlib
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from urllib.parse import parse_qs, urlparse

from store import RANGES, SERVICE_VERSION, StoreBusy


REQUEST_QUEUE_SIZE = 128
MAX_CONCURRENT_CONNECTIONS = 64
CLIENT_IDLE_TIMEOUT = 30
REQUEST_READ_DEADLINE = 10.0
POST_BODY_LIMIT = 4096
SLOW_REQUEST_SECONDS = 1.0
CACHE_MAX_ENTRIES = 64
CACHE_MAX_BYTES = 16 * 1024 * 1024
SINGLE_FLIGHT_WAIT = 15.0
# 超过此字节数且客户端声明支持 gzip 时启用压缩，减少弱网与 SSH 转发传输体积。
GZIP_MIN_BYTES = 1024
GZIP_COMPRESS_LEVEL = 3
# /api/auth 与 /api/* 按 IP 的默认失败限流：60 秒窗口内失败 10 次后锁定 60 秒。
AUTH_RATE_LIMIT_MAX_FAILURES = 10
AUTH_RATE_LIMIT_WINDOW = 60.0
AUTH_RATE_LIMIT_LOCKOUT = 60.0
AUTH_RATE_LIMIT_MAX_CLIENTS = 4096
AUTH_RATE_LIMIT_PRUNE_INTERVAL = 5.0
STORE_BUSY_RETRY_AFTER = 3
OVERLOAD_RETRY_AFTER = 2
HISTORICAL_CUSTOM_MARGIN = 300
HISTORICAL_CUSTOM_TTL = 300.0
TIERED_CACHE_TTLS = {
    "6h": 5.0,
    "24h": 10.0,
    "7d": 30.0,
    "30d": 60.0,
    "all": 60.0,
}

CACHEABLE_API_PATHS = frozenset({
    "/api/summary", "/api/timeseries", "/api/activity", "/api/top-destinations",
    "/api/traffic-flow", "/api/options", "/api/client-usage", "/api/config-usage",
    "/api/connections",
})

_OVERLOAD_BODY = json.dumps(
    {"error": "overloaded", "message": "审计服务连接数已达上限，请稍后重试"},
    ensure_ascii=False,
    separators=(",", ":"),
).encode("utf-8")
_OVERLOAD_RESPONSE = (
    b"HTTP/1.1 503 Service Unavailable\r\n"
    b"Content-Type: application/json; charset=utf-8\r\n"
    b"Cache-Control: no-store\r\n"
    b"Retry-After: " + str(OVERLOAD_RETRY_AFTER).encode("ascii") + b"\r\n"
    b"Connection: close\r\n"
    b"Content-Length: " + str(len(_OVERLOAD_BODY)).encode("ascii") + b"\r\n\r\n"
    + _OVERLOAD_BODY
)


def parse_trusted_proxies(raw_proxies):
    """解析受信任代理 IP / CIDR 列表，忽略无效项。"""
    networks = []
    if not isinstance(raw_proxies, (list, tuple, set)):
        return tuple(networks)
    for item in raw_proxies:
        text = str(item or "").strip()
        if not text:
            continue
        try:
            networks.append(ipaddress.ip_network(text, strict=False))
        except ValueError:
            continue
    return tuple(networks)


def _ip_in_networks(addr, networks):
    for network in networks:
        if addr.version == network.version and addr in network:
            return True
    return False


def resolve_client_ip(remote_ip, xff_header, trusted_networks=()):
    """仅当直连来源属于 trusted_proxies 时，从 X-Forwarded-For 取右起首个非可信 IP。"""
    remote_ip = str(remote_ip or "").strip()
    if not remote_ip or not trusted_networks or not xff_header:
        return remote_ip
    try:
        remote_addr = ipaddress.ip_address(remote_ip)
    except ValueError:
        return remote_ip
    if not _ip_in_networks(remote_addr, trusted_networks):
        return remote_ip
    for raw_hop in reversed(xff_header.split(",")):
        hop = raw_hop.strip()
        if not hop:
            continue
        try:
            hop_addr = ipaddress.ip_address(hop)
        except ValueError:
            return remote_ip
        if not _ip_in_networks(hop_addr, trusted_networks):
            return str(hop_addr)
    return remote_ip


def _make_weak_etag(body):
    return 'W/"{}"'.format(hashlib.sha256(body).hexdigest()[:16])


def _compress_if_needed(body):
    if len(body) >= GZIP_MIN_BYTES:
        return gzip.compress(body, compresslevel=GZIP_COMPRESS_LEVEL)
    return None


def _canonical_cache_key(path, params, range_name):
    items = []
    for key in sorted(params.keys()):
        if key == "range":
            items.append(("range", (range_name,)))
        else:
            items.append((key, tuple(params[key])))
    return (path, tuple(items))


def _tiered_ttl(base_ttl, range_name, start, end, until, now):
    if base_ttl <= 0:
        return 0.0
    if start or end:
        if until < now - HISTORICAL_CUSTOM_MARGIN:
            return max(base_ttl, HISTORICAL_CUSTOM_TTL)
        return base_ttl
    return max(base_ttl, TIERED_CACHE_TTLS.get(range_name, base_ttl))


def _compare_token(supplied, expected):
    """按 UTF-8 字节做恒定时间比对，避免非 ASCII 字符触发 hmac.compare_digest TypeError。"""
    if not expected:
        return False
    return hmac.compare_digest(supplied.encode("utf-8"), expected.encode("utf-8"))


class ResponseCache:
    """Keep recent serialized API answers with pre-compressed gzip, ETag and single-flight."""

    def __init__(self, ttl, max_entries=CACHE_MAX_ENTRIES, max_bytes=CACHE_MAX_BYTES):
        self.ttl = max(0.0, float(ttl))
        self.max_entries = max(1, int(max_entries))
        self.max_bytes = max(1024, int(max_bytes))
        self.lock = threading.Lock()
        # {key: (stored_mono, entry_ttl, data_version, body, gzip_body, etag, size_bytes)}
        self.entries = collections.OrderedDict()
        self._total_bytes = 0
        self._purge_version = None
        self._inflight = {}

    def _sync_purge_version_locked(self, purge_version):
        if purge_version is None:
            return
        if self._purge_version is not None and purge_version != self._purge_version:
            self.entries.clear()
            self._total_bytes = 0
        self._purge_version = purge_version

    def _remove_locked(self, key):
        entry = self.entries.pop(key, None)
        if entry is not None:
            self._total_bytes -= entry[6]

    def _put_entry_locked(self, key, body, gzip_body, etag, entry_ttl, data_version):
        size_bytes = len(body) + (len(gzip_body) if gzip_body is not None else 0)
        self._remove_locked(key)
        if size_bytes > self.max_bytes:
            return
        self.entries[key] = (time.monotonic(), entry_ttl, data_version, body, gzip_body, etag, size_bytes)
        self._total_bytes += size_bytes
        self.entries.move_to_end(key)
        while len(self.entries) > self.max_entries or (len(self.entries) > 1 and self._total_bytes > self.max_bytes):
            _old_key, old_entry = self.entries.popitem(last=False)
            self._total_bytes -= old_entry[6]

    def get_entry(self, key, purge_version=None):
        """返回 (body, gzip_body, etag, data_version)，未命中或过期返回 None。"""
        if self.ttl <= 0:
            return None
        now = time.monotonic()
        with self.lock:
            self._sync_purge_version_locked(purge_version)
            entry = self.entries.get(key)
            if entry is None:
                return None
            stored, entry_ttl, data_version, body, gzip_body, etag, _size = entry
            if now - stored >= entry_ttl:
                self._remove_locked(key)
                return None
            self.entries.move_to_end(key)
            return body, gzip_body, etag, data_version

    def get(self, key):
        """保留原有 bytes | None 契约。"""
        entry = self.get_entry(key)
        return entry[0] if entry is not None else None

    def put(self, key, body, ttl=None, data_version=None, purge_version=None, gzip_body=None, etag=None):
        if self.ttl <= 0:
            return
        entry_ttl = self.ttl if ttl is None else max(0.0, float(ttl))
        if entry_ttl <= 0:
            return
        if etag is None:
            etag = _make_weak_etag(body)
        if gzip_body is None and len(body) >= GZIP_MIN_BYTES:
            gzip_body = _compress_if_needed(body)
        with self.lock:
            self._sync_purge_version_locked(purge_version)
            self._put_entry_locked(key, body, gzip_body, etag, entry_ttl, data_version)

    # 兼容 set(key, bytes) 调用契约。
    set = put

    def get_or_compute(self, key, compute_fn, ttl=None, data_version_fn=None, purge_version_fn=None):
        """命中缓存直接返回；未命中时按 key 做 single-flight 合并，防止惊群。"""
        if self.ttl <= 0:
            body = compute_fn()
            if body is None:
                return None
            return body, _compress_if_needed(body), _make_weak_etag(body)

        purge_ver = purge_version_fn() if purge_version_fn else None
        entry_ttl = self.ttl if ttl is None else max(0.0, float(ttl))
        waiter = None
        is_leader = False
        now = time.monotonic()
        with self.lock:
            self._sync_purge_version_locked(purge_ver)
            entry = self.entries.get(key)
            if entry is not None:
                stored, cached_ttl, _dv, body, gzip_body, etag, _size = entry
                if now - stored < cached_ttl:
                    self.entries.move_to_end(key)
                    return body, gzip_body, etag
                self._remove_locked(key)
            waiter = self._inflight.get(key)
            if waiter is None:
                waiter = threading.Event()
                self._inflight[key] = waiter
                is_leader = True

        if not is_leader:
            waiter.wait(timeout=SINGLE_FLIGHT_WAIT)
            cached = self.get_entry(key, purge_version=purge_version_fn() if purge_version_fn else None)
            if cached is not None:
                return cached[0], cached[1], cached[2]
            body = compute_fn()
            if body is None:
                return None
            return body, _compress_if_needed(body), _make_weak_etag(body)

        try:
            body = compute_fn()
            if body is None:
                return None
            etag = _make_weak_etag(body)
            gzip_body = _compress_if_needed(body)
            data_ver = data_version_fn() if data_version_fn else None
            post_purge_ver = purge_version_fn() if purge_version_fn else purge_ver
            if entry_ttl > 0:
                with self.lock:
                    self._sync_purge_version_locked(post_purge_ver)
                    self._put_entry_locked(key, body, gzip_body, etag, entry_ttl, data_ver)
            return body, gzip_body, etag
        finally:
            with self.lock:
                self._inflight.pop(key, None)
            waiter.set()


class AuthRateLimiter:
    """按客户端 IP 限制鉴权失败次数，防范令牌暴力破解。"""

    def __init__(
        self,
        max_failures=AUTH_RATE_LIMIT_MAX_FAILURES,
        window_seconds=AUTH_RATE_LIMIT_WINDOW,
        lockout_seconds=AUTH_RATE_LIMIT_LOCKOUT,
        max_clients=AUTH_RATE_LIMIT_MAX_CLIENTS,
    ):
        self.max_failures = max(1, int(max_failures))
        self.window_seconds = max(1.0, float(window_seconds))
        self.lockout_seconds = max(1.0, float(lockout_seconds))
        self.max_clients = max(16, int(max_clients))
        self.lock = threading.Lock()
        # {ip: {"failures": deque[monotonic_ts], "blocked_until": float}}
        self.clients = collections.OrderedDict()
        self._last_prune = 0.0

    def _prune(self, now, target_size=None, force_sweep=False):
        if target_size is None:
            target_size = self.max_clients
        if force_sweep or (now - self._last_prune >= AUTH_RATE_LIMIT_PRUNE_INTERVAL):
            self._last_prune = now
            expired = []
            for ip, state in self.clients.items():
                failures = state["failures"]
                while failures and now - failures[0] > self.window_seconds:
                    failures.popleft()
                if not failures and state["blocked_until"] <= now:
                    expired.append(ip)
            for ip in expired:
                del self.clients[ip]
        if len(self.clients) > target_size:
            # 优先淘汰最旧的未封禁条目，防止攻击者用新 IP 挤掉自己的封禁记录。
            unblocked = []
            need = len(self.clients) - target_size
            for ip, state in self.clients.items():
                if state["blocked_until"] <= now:
                    unblocked.append(ip)
                    if len(unblocked) >= need:
                        break
            for ip in unblocked:
                del self.clients[ip]
        while len(self.clients) > target_size:
            self.clients.popitem(last=False)

    def retry_after(self, client_ip):
        now = time.monotonic()
        with self.lock:
            state = self.clients.get(client_ip)
            if not state:
                return 0.0
            remaining = state["blocked_until"] - now
            if remaining > 0:
                return remaining
            failures = state["failures"]
            while failures and now - failures[0] > self.window_seconds:
                failures.popleft()
            if not failures:
                del self.clients[client_ip]
            return 0.0

    def record_failure(self, client_ip):
        now = time.monotonic()
        with self.lock:
            state = self.clients.get(client_ip)
            if state is None:
                if len(self.clients) >= self.max_clients:
                    # 淘汰至 max_clients - 1，保证插入新 IP 后严格不超过 max_clients。
                    self._prune(now, target_size=self.max_clients - 1)
                state = {"failures": collections.deque(), "blocked_until": 0.0}
                self.clients[client_ip] = state
            else:
                self.clients.move_to_end(client_ip)
            failures = state["failures"]
            while failures and now - failures[0] > self.window_seconds:
                failures.popleft()
            failures.append(now)
            if len(failures) >= self.max_failures:
                state["blocked_until"] = now + self.lockout_seconds
                failures.clear()
                return self.lockout_seconds
            return 0.0

    def record_success(self, client_ip):
        with self.lock:
            self.clients.pop(client_ip, None)


def _accepts_gzip(header_value):
    if not header_value:
        return False
    for part in header_value.split(","):
        token = part.strip().lower()
        if not token:
            continue
        encoding, _, params = token.partition(";")
        encoding = encoding.strip()
        if encoding not in ("gzip", "*"):
            continue
        q_value = 1.0
        for param in params.split(";"):
            key, _, val = param.strip().partition("=")
            if key.strip() == "q":
                try:
                    q_value = float(val.strip())
                except ValueError:
                    q_value = 0.0
        if q_value > 0:
            return True
    return False


def _etag_matches(header_value, etag):
    if not header_value:
        return False
    target = etag[2:] if etag.startswith("W/") else etag
    for raw in header_value.split(","):
        candidate = raw.strip()
        if candidate == "*":
            return True
        if candidate.startswith("W/"):
            candidate = candidate[2:]
        if candidate == target:
            return True
    return False


class _DeadlineReader:
    """包装 rfile，在单次请求头/体读取期间按 monotonic 截止时间动态收紧 socket 超时。"""

    def __init__(self, stream, sock, deadline):
        self._stream = stream
        self._sock = sock
        self._deadline = deadline

    def _update_timeout(self):
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            raise socket.timeout("request read deadline exceeded")
        if self._sock is not None:
            self._sock.settimeout(min(remaining, REQUEST_READ_DEADLINE))

    def readline(self, size=-1):
        self._update_timeout()
        data = self._stream.readline(size)
        if time.monotonic() > self._deadline:
            raise socket.timeout("request read deadline exceeded")
        return data

    def read(self, size=-1):
        if size is None or size < 0:
            self._update_timeout()
            return self._stream.read(size)
        chunks = []
        remaining = size
        while remaining > 0:
            self._update_timeout()
            chunk = self._stream.read(min(remaining, 1024))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def __getattr__(self, name):
        return getattr(self._stream, name)


class ThreadingHTTPServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = REQUEST_QUEUE_SIZE
    max_connections = MAX_CONCURRENT_CONNECTIONS

    def __init__(self, server_address, RequestHandlerClass, bind_and_activate=True, max_connections=None):
        limit = self.max_connections if max_connections is None else max(1, int(max_connections))
        self.max_connections = limit
        self.connection_slots = threading.BoundedSemaphore(limit)
        self._active_lock = threading.Lock()
        self._active_connections = 0
        self.trusted_proxy_networks = ()
        super().__init__(server_address, RequestHandlerClass, bind_and_activate=bind_and_activate)

    def is_high_load(self):
        with self._active_lock:
            return self._active_connections > (self.max_connections // 2)

    def _reject_overloaded(self, request):
        try:
            request.settimeout(0.5)
            request.sendall(_OVERLOAD_RESPONSE)
        except OSError:
            pass
        finally:
            self.shutdown_request(request)

    def _run_connection_thread(self, request, client_address, slots):
        try:
            self.process_request_thread(request, client_address)
        finally:
            with self._active_lock:
                self._active_connections -= 1
            slots.release()

    def process_request(self, request, client_address):
        slots = self.connection_slots
        if not slots.acquire(blocking=False):
            self._reject_overloaded(request)
            return
        with self._active_lock:
            self._active_connections += 1
        try:
            worker = threading.Thread(
                target=self._run_connection_thread,
                args=(request, client_address, slots),
                daemon=self.daemon_threads,
            )
            worker.start()
        except Exception:
            with self._active_lock:
                self._active_connections -= 1
            slots.release()
            self._reject_overloaded(request)


class AuditHandler(BaseHTTPRequestHandler):
    server_version = "sing-box-audit/" + SERVICE_VERSION
    protocol_version = "HTTP/1.1"
    timeout = CLIENT_IDLE_TIMEOUT

    def log_message(self, message, *args):
        return

    def _wait_keepalive_idle(self):
        """等待后续 keep-alive 请求首字节（最长 CLIENT_IDLE_TIMEOUT），随后切入 10s 读截止。"""
        if getattr(self, "_requests_handled", 0) == 0:
            return True
        sock = getattr(self, "connection", None)
        if sock is None:
            return True
        try:
            ready, _, _ = select.select([sock], [], [], self.timeout)
            return bool(ready)
        except (OSError, ValueError, TypeError):
            return True

    def handle_one_request(self):
        self._requests_handled = getattr(self, "_requests_handled", 0)
        if not self._wait_keepalive_idle():
            self.close_connection = True
            return
        raw_rfile = self.rfile
        deadline = time.monotonic() + REQUEST_READ_DEADLINE
        self._request_deadline = deadline
        sock = getattr(self, "connection", None)
        try:
            if sock is not None:
                sock.settimeout(REQUEST_READ_DEADLINE)
            self.rfile = _DeadlineReader(raw_rfile, sock, deadline)
            self.raw_requestline = self.rfile.readline(65537)
            if len(self.raw_requestline) > 65536:
                self.requestline = ""
                self.request_version = ""
                self.command = ""
                self.close_connection = True
                self.send_error(HTTPStatus.REQUEST_URI_TOO_LONG)
                return
            if not self.raw_requestline:
                self.close_connection = True
                return
            if not self.parse_request():
                return
            if hasattr(self.server, "is_high_load") and self.server.is_high_load():
                self.close_connection = True
            mname = "do_" + self.command
            if not hasattr(self, mname):
                self.close_connection = True
                self.send_error(HTTPStatus.NOT_IMPLEMENTED, "Unsupported method ({!r})".format(self.command))
                return
            method = getattr(self, mname)
            # 读头完毕；响应写出恢复常规超时（POST 读体内部仍使用 _DeadlineReader）。
            method()
            self.wfile.flush()
            self._requests_handled += 1
        except (socket.timeout, TimeoutError, ConnectionResetError, BrokenPipeError, ConnectionAbortedError):
            self.close_connection = True
        finally:
            self.rfile = raw_rfile
            if sock is not None:
                try:
                    sock.settimeout(self.timeout)
                except OSError:
                    pass

    def _client_ip(self):
        remote_ip = self.client_address[0] if self.client_address else ""
        trusted = getattr(self.server, "trusted_proxy_networks", ())
        return resolve_client_ip(remote_ip, self.headers.get("X-Forwarded-For", ""), trusted)

    def _internal_error(self, error):
        sys.stderr.write("请求处理失败: {}: {}\n".format(type(error).__name__, error))
        traceback.print_exc()
        if getattr(self, "response_started", False):
            self.close_connection = True
            return
        try:
            self._json({"error": "internal_error", "message": "审计服务内部错误"}, HTTPStatus.INTERNAL_SERVER_ERROR)
        except OSError:
            self.close_connection = True

    def _run_request(self, handler):
        self.response_started = False
        started = time.monotonic()
        try:
            handler()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            self.close_connection = True
        except Exception as error:
            self._internal_error(error)
        finally:
            self.server.store.release_reader()
            self._report_slow_request(time.monotonic() - started)

    def _report_slow_request(self, elapsed):
        threshold = getattr(self.server, "slow_request_seconds", SLOW_REQUEST_SECONDS)
        if elapsed >= threshold:
            path_text = str(self.path or "")
            if len(path_text) > 512:
                path_text = path_text[:512] + "..."
            sys.stderr.write("慢请求 {:.1f}s: {}\n".format(elapsed, path_text))

    def end_headers(self):
        self.response_started = True
        if self.close_connection:
            self.send_header("Connection", "close")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
        )
        super().end_headers()

    def _restore_write_timeout(self):
        sock = getattr(self, "connection", None)
        if sock is not None:
            try:
                sock.settimeout(self.timeout)
            except OSError:
                pass

    def _json(self, payload, status=200, extra_headers=None):
        self._send_json(
            json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8"),
            status,
            extra_headers=extra_headers,
        )

    def _send_json(self, body, status=200, extra_headers=None, gzip_body=None, etag=None, cache_control="no-store"):
        self._restore_write_timeout()
        if etag and status == 200 and _etag_matches(self.headers.get("If-None-Match", ""), etag):
            self.send_response(HTTPStatus.NOT_MODIFIED)
            self.send_header("ETag", etag)
            self.send_header("Cache-Control", cache_control)
            self.send_header("Vary", "Accept-Encoding")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        wants_gzip = len(body) >= GZIP_MIN_BYTES and _accepts_gzip(self.headers.get("Accept-Encoding", ""))
        if wants_gzip:
            wire_body = gzip_body if gzip_body is not None else gzip.compress(body, compresslevel=GZIP_COMPRESS_LEVEL)
        else:
            wire_body = body
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", cache_control)
        self.send_header("Vary", "Accept-Encoding")
        if etag:
            self.send_header("ETag", etag)
        if wants_gzip:
            self.send_header("Content-Encoding", "gzip")
        if extra_headers:
            for key, value in extra_headers.items():
                self.send_header(key, str(value))
        self.send_header("Content-Length", str(len(wire_body)))
        self.end_headers()
        self.wfile.write(wire_body)

    def _send_rate_limited(self, retry_after, include_ok=False):
        payload = {"error": "rate_limited", "message": "尝试次数过多，请稍后再试"}
        if include_ok:
            payload["ok"] = False
        self._json(
            payload,
            HTTPStatus.TOO_MANY_REQUESTS,
            extra_headers={"Retry-After": str(max(1, int(math.ceil(retry_after))))},
        )

    def _authorized(self):
        expected = self.server.web_token
        if not expected:
            return False
        supplied = self.headers.get("Authorization", "")
        if supplied.startswith("Bearer "):
            supplied = supplied[7:]
        else:
            supplied = ""
        return _compare_token(supplied, expected)

    def _require_auth(self):
        limiter = getattr(self.server, "auth_limiter", None)
        client_ip = self._client_ip()
        if limiter is not None:
            retry_after = limiter.retry_after(client_ip)
            if retry_after > 0:
                self._send_rate_limited(retry_after)
                return False
        if self._authorized():
            if limiter is not None:
                limiter.record_success(client_ip)
            return True
        if limiter is not None:
            limiter.record_failure(client_ip)
        self._json({"error": "unauthorized", "message": "访问令牌无效"}, HTTPStatus.UNAUTHORIZED)
        return False

    def do_GET(self):
        self._run_request(self._do_get)

    def _do_get(self):
        parsed = urlparse(self.path)
        if parsed.path == "/api/health":
            collector = self.server.collector.status()
            self._json({
                "ok": True, "service": "sing-box-audit", "version": SERVICE_VERSION,
                "auth_required": bool(self.server.web_token),
                "refresh_interval": self.server.refresh_interval,
                "collector_running": collector["running"], "collector_connected": collector["connected"],
                "collector_failures": collector["failures"],
            })
            return
        if parsed.path.startswith("/api/"):
            if not self._require_auth():
                return
            self._handle_api(parsed)
            return
        if parsed.path not in ("/", "/index.html", "/app.js", "/styles.css"):
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        self._serve_static("/index.html" if parsed.path == "/" else parsed.path)

    def _load_static_asset(self, full_path):
        info = os.stat(full_path)
        signature = (info.st_mtime_ns, info.st_size)
        cache = getattr(self.server, "static_cache", None)
        cache_lock = getattr(self.server, "static_cache_lock", None)
        if cache is not None and cache_lock is not None:
            with cache_lock:
                cached = cache.get(full_path)
                if cached and cached[0] == signature:
                    return cached[1], cached[2], cached[3]
        with open(full_path, "rb") as handle:
            body = handle.read()
        etag = '"{}"'.format(hashlib.sha256(body).hexdigest()[:16])
        gzip_body = gzip.compress(body, compresslevel=GZIP_COMPRESS_LEVEL) if len(body) >= GZIP_MIN_BYTES else None
        if cache is not None and cache_lock is not None:
            with cache_lock:
                cache[full_path] = (signature, etag, body, gzip_body)
        return etag, body, gzip_body

    def _serve_static(self, path):
        self._restore_write_timeout()
        files = {
            "/index.html": ("index.html", "text/html; charset=utf-8"),
            "/app.js": ("app.js", "text/javascript; charset=utf-8"),
            "/styles.css": ("styles.css", "text/css; charset=utf-8"),
        }
        filename, content_type = files[path]
        full_path = os.path.join(self.server.web_root, filename)
        try:
            etag, body, gzip_body = self._load_static_asset(full_path)
        except OSError:
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        if _etag_matches(self.headers.get("If-None-Match", ""), etag):
            self.send_response(HTTPStatus.NOT_MODIFIED)
            self.send_header("ETag", etag)
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Vary", "Accept-Encoding")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        use_gzip = gzip_body is not None and _accepts_gzip(self.headers.get("Accept-Encoding", ""))
        wire_body = gzip_body if use_gzip else body
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("ETag", etag)
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Vary", "Accept-Encoding")
        if use_gzip:
            self.send_header("Content-Encoding", "gzip")
        self.send_header("Content-Length", str(len(wire_body)))
        self.end_headers()
        self.wfile.write(wire_body)

    def do_POST(self):
        self._run_request(self._do_post)

    def _do_post(self):
        parsed = urlparse(self.path)
        if parsed.path != "/api/auth":
            # 未知 POST 未读取请求体，必须关闭连接防止 keep-alive 错位。
            self.close_connection = True
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        if self.headers.get("Transfer-Encoding"):
            self.close_connection = True
            self._json({"ok": False, "message": "不支持的传输编码"}, HTTPStatus.LENGTH_REQUIRED)
            return
        raw_length = self.headers.get("Content-Length")
        length = 0
        if raw_length is not None:
            try:
                length = int(raw_length.strip())
            except ValueError:
                length = -1
        if length < 0:
            self.close_connection = True
            self._json({"ok": False, "message": "请求长度无效"}, HTTPStatus.BAD_REQUEST)
            return
        if length > POST_BODY_LIMIT:
            self.close_connection = True
            self._json({"ok": False, "message": "请求内容过大"}, HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
            return
        try:
            raw_body = self.rfile.read(length) if length else b""
            if len(raw_body) < length:
                self.close_connection = True
                self._json({"ok": False, "message": "请求体不完整"}, HTTPStatus.BAD_REQUEST)
                return
            payload = json.loads(raw_body.decode("utf-8")) if length else {}
        except ValueError:
            self.close_connection = True
            self._json({"ok": False, "message": "请求格式无效"}, HTTPStatus.BAD_REQUEST)
            return
        if not isinstance(payload, dict):
            self.close_connection = True
            self._json({"ok": False, "message": "请求格式无效"}, HTTPStatus.BAD_REQUEST)
            return
        client_ip = self._client_ip()
        limiter = getattr(self.server, "auth_limiter", None)
        if limiter is not None:
            retry_after = limiter.retry_after(client_ip)
            if retry_after > 0:
                self._send_rate_limited(retry_after, include_ok=True)
                return
        token_value = payload.get("token")
        supplied = str(token_value) if token_value is not None else ""
        if not self.server.web_token or not _compare_token(supplied, self.server.web_token):
            if limiter is not None:
                limiter.record_failure(client_ip)
            self._json({"ok": False, "message": "访问令牌无效"}, HTTPStatus.UNAUTHORIZED)
            return
        if limiter is not None:
            limiter.record_success(client_ip)
        self._json({"ok": True})

    def _handle_api(self, parsed):
        params = parse_qs(parsed.query, keep_blank_values=True)
        range_name = params.get("range", ["24h"])[0]
        if range_name not in RANGES and range_name != "all":
            range_name = "24h"
            params["range"] = [range_name]
        start = params.get("start", [None])[0]
        end = params.get("end", [None])[0]
        try:
            _since, until = self.server.store.time_window(range_name, start, end)
        except ValueError as error:
            self._json({"error": "invalid_time_range", "message": str(error)}, HTTPStatus.BAD_REQUEST)
            return
        is_cacheable = parsed.path in CACHEABLE_API_PATHS
        try:
            if is_cacheable:
                cache = self.server.response_cache
                cache_key = _canonical_cache_key(parsed.path, params, range_name)
                entry_ttl = _tiered_ttl(cache.ttl, range_name, start, end, until, time.time())
                store = self.server.store

                def compute_body():
                    payload = self._dispatch_api(parsed, params, range_name, start, end)
                    if payload is None:
                        return None
                    return json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")

                result = cache.get_or_compute(
                    cache_key,
                    compute_body,
                    ttl=entry_ttl,
                    data_version_fn=lambda: getattr(store, "data_version", None),
                    purge_version_fn=lambda: getattr(store, "purge_version", None),
                )
                if result is None:
                    return
                body, gzip_body, etag = result
                if parsed.path == "/api/summary":
                    # 仅缓存不含 collector 的摘要数据，每次响应动态注入实时采集状态再算弱 ETag，
                    # 避免分层 TTL（最长 60s/300s）内误报旧的 connected 状态或返回错误的 304。
                    summary_payload = json.loads(body.decode("utf-8"))
                    summary_payload["collector"] = self.server.collector.status()
                    body = json.dumps(summary_payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                    gzip_body = None
                    etag = _make_weak_etag(body)
                self._send_json(
                    body,
                    gzip_body=gzip_body,
                    etag=etag,
                    cache_control="no-cache, private",
                )
                return
            payload = self._dispatch_api(parsed, params, range_name, start, end)
        except StoreBusy as error:
            self._json(
                {"error": "busy", "message": str(error)},
                HTTPStatus.SERVICE_UNAVAILABLE,
                extra_headers={"Retry-After": str(STORE_BUSY_RETRY_AFTER)},
            )
            return
        if payload is None:
            return
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self._send_json(body)

    def _dispatch_api(self, parsed, params, range_name, start, end):
        store = self.server.store
        if parsed.path == "/api/summary":
            # collector 状态由 _handle_api 在缓存命中后实时注入，避免被 ResponseCache 固化。
            return store.summary(range_name, start, end)
        if parsed.path == "/api/timeseries":
            return store.timeseries(range_name, params.get("bucket", [None])[0], start, end)
        if parsed.path == "/api/activity":
            return store.activity(range_name, params.get("timezone_offset", [0])[0], start, end)
        if parsed.path == "/api/top-destinations":
            return {"items": store.top_destinations(range_name, params.get("limit", [8])[0], start, end)}
        if parsed.path == "/api/traffic-flow":
            return store.traffic_flow(range_name, params.get("limit", [12])[0], start, end)
        if parsed.path == "/api/options":
            return store.options(range_name, start, end)
        if parsed.path == "/api/client-usage":
            return store.client_usage(params)
        if parsed.path == "/api/config-usage":
            return store.config_usage(params)
        if parsed.path == "/api/connections":
            return store.connections(params)
        if parsed.path == "/api/usage-export":
            self._export(params, usage=True)
            return None
        if parsed.path == "/api/config-usage-export":
            self._export(params, config_usage=True)
            return None
        if parsed.path == "/api/export":
            self._export(params)
            return None
        self._json({"error": "not_found"}, HTTPStatus.NOT_FOUND)
        return None

    def _write_chunked_bytes(self, data, use_chunked):
        if not data:
            return
        if use_chunked:
            self.wfile.write("{:x}\r\n".format(len(data)).encode("ascii") + data + b"\r\n")
        else:
            self.wfile.write(data)

    def _export(self, params, usage=False, config_usage=False):
        export_format = params.get("format", ["csv"])[0].lower()
        stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
        name_part = "config-usage" if config_usage else ("usage" if usage else "connections")
        if export_format == "json":
            content_type = "application/json; charset=utf-8"
            filename = "sing-box-audit-{}-{}.json".format(name_part, stamp)
        elif export_format == "csv":
            content_type = "text/csv; charset=utf-8"
            filename = "sing-box-audit-{}-{}.csv".format(name_part, stamp)
        else:
            self._json({"error": "invalid_format", "message": "仅支持 csv 或 json"}, HTTPStatus.BAD_REQUEST)
            return
        self._restore_write_timeout()
        chunks = self.server.store.iter_export_chunks(
            params, export_format, usage=usage, config_usage=config_usage
        )
        # 先拉取首块，若首批即遇 StoreBusy 可干净返回 JSON 503，不污染 HTTP 200 流。
        first_chunk = next(chunks, b"")
        use_gzip = _accepts_gzip(self.headers.get("Accept-Encoding", ""))
        use_chunked = self.request_version >= "HTTP/1.1"
        if not use_chunked:
            self.close_connection = True
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Disposition", 'attachment; filename="{}"'.format(filename))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Vary", "Accept-Encoding")
        if use_gzip:
            self.send_header("Content-Encoding", "gzip")
        if use_chunked:
            self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()

        compressor = zlib.compressobj(level=GZIP_COMPRESS_LEVEL, wbits=31) if use_gzip else None
        if first_chunk:
            out = compressor.compress(first_chunk) if compressor else first_chunk
            self._write_chunked_bytes(out, use_chunked)
        for chunk in chunks:
            if not chunk:
                continue
            out = compressor.compress(chunk) if compressor else chunk
            self._write_chunked_bytes(out, use_chunked)
        if compressor is not None:
            tail = compressor.flush()
            self._write_chunked_bytes(tail, use_chunked)
        if use_chunked:
            self.wfile.write(b"0\r\n\r\n")
        self.wfile.flush()
