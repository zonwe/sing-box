"""HTTP API server, response cache, auth rate limiter, and static asset serving."""

import collections
import datetime
import gzip
import hashlib
import hmac
import json
import math
import os
import socket
import sys
import tempfile
import threading
import time
import traceback
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from urllib.parse import parse_qs, urlparse

from store import RANGES, SERVICE_VERSION, StoreBusy


REQUEST_QUEUE_SIZE = 128
CLIENT_IDLE_TIMEOUT = 30
POST_BODY_LIMIT = 4096
SLOW_REQUEST_SECONDS = 1.0
CACHE_MAX_ENTRIES = 64
# 超过此字节数且客户端声明支持 gzip 时启用压缩，减少弱网与 SSH 转发传输体积。
GZIP_MIN_BYTES = 1024
# /api/auth 按 IP 的默认失败限流：60 秒窗口内失败 10 次后锁定 60 秒。
AUTH_RATE_LIMIT_MAX_FAILURES = 10
AUTH_RATE_LIMIT_WINDOW = 60.0
AUTH_RATE_LIMIT_LOCKOUT = 60.0
AUTH_RATE_LIMIT_MAX_CLIENTS = 4096

CACHEABLE_API_PATHS = frozenset({
    "/api/summary", "/api/timeseries", "/api/activity", "/api/top-destinations",
    "/api/traffic-flow", "/api/options", "/api/client-usage", "/api/config-usage",
    "/api/connections",
})


class ResponseCache:
    """Keep the last answer of a read endpoint for a few seconds."""

    def __init__(self, ttl, max_entries=CACHE_MAX_ENTRIES):
        self.ttl = max(0.0, float(ttl))
        self.max_entries = max(1, int(max_entries))
        self.lock = threading.Lock()
        self.entries = collections.OrderedDict()

    def get(self, key):
        if self.ttl <= 0:
            return None
        now = time.monotonic()
        with self.lock:
            entry = self.entries.get(key)
            if entry is None:
                return None
            stored, body = entry
            if now - stored >= self.ttl:
                del self.entries[key]
                return None
            self.entries.move_to_end(key)
            return body

    def put(self, key, body):
        if self.ttl <= 0:
            return
        with self.lock:
            self.entries[key] = (time.monotonic(), body)
            self.entries.move_to_end(key)
            while len(self.entries) > self.max_entries:
                self.entries.popitem(last=False)


class AuthRateLimiter:
    """按客户端 IP 限制 /api/auth 失败次数，防范令牌暴力破解。"""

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

    def _prune(self, now):
        expired = []
        for ip, state in self.clients.items():
            failures = state["failures"]
            while failures and now - failures[0] > self.window_seconds:
                failures.popleft()
            if not failures and state["blocked_until"] <= now:
                expired.append(ip)
        for ip in expired:
            del self.clients[ip]
        while len(self.clients) > self.max_clients:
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
                    self._prune(now)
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


class ThreadingHTTPServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = REQUEST_QUEUE_SIZE


class AuditHandler(BaseHTTPRequestHandler):
    server_version = "sing-box-audit/" + SERVICE_VERSION
    protocol_version = "HTTP/1.1"
    timeout = CLIENT_IDLE_TIMEOUT

    def log_message(self, message, *args):
        return

    def handle_one_request(self):
        try:
            super().handle_one_request()
        except (socket.timeout, TimeoutError, ConnectionResetError, BrokenPipeError, ConnectionAbortedError):
            self.close_connection = True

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
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True
        except Exception as error:
            self._internal_error(error)
        finally:
            self.server.store.release_reader()
            self._report_slow_request(time.monotonic() - started)

    def _report_slow_request(self, elapsed):
        threshold = getattr(self.server, "slow_request_seconds", SLOW_REQUEST_SECONDS)
        if elapsed >= threshold:
            sys.stderr.write("慢请求 {:.1f}s: {}\n".format(elapsed, self.path))

    def end_headers(self):
        self.response_started = True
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

    def _json(self, payload, status=200, extra_headers=None):
        self._send_json(
            json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8"),
            status,
            extra_headers=extra_headers,
        )

    def _send_json(self, body, status=200, extra_headers=None):
        use_gzip = len(body) >= GZIP_MIN_BYTES and _accepts_gzip(self.headers.get("Accept-Encoding", ""))
        wire_body = gzip.compress(body, compresslevel=5) if use_gzip else body
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Vary", "Accept-Encoding")
        if use_gzip:
            self.send_header("Content-Encoding", "gzip")
        if extra_headers:
            for key, value in extra_headers.items():
                self.send_header(key, str(value))
        self.send_header("Content-Length", str(len(wire_body)))
        self.end_headers()
        self.wfile.write(wire_body)

    def _authorized(self):
        expected = self.server.web_token
        if not expected:
            return False
        supplied = self.headers.get("Authorization", "")
        if supplied.startswith("Bearer "):
            supplied = supplied[7:]
        else:
            supplied = ""
        return hmac.compare_digest(supplied, expected)

    def _require_auth(self):
        if self._authorized():
            return True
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
        gzip_body = gzip.compress(body, compresslevel=5) if len(body) >= GZIP_MIN_BYTES else None
        if cache is not None and cache_lock is not None:
            with cache_lock:
                cache[full_path] = (signature, etag, body, gzip_body)
        return etag, body, gzip_body

    def _serve_static(self, path):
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
            payload = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
        except ValueError:
            self.close_connection = True
            self._json({"ok": False, "message": "请求格式无效"}, HTTPStatus.BAD_REQUEST)
            return
        client_ip = self.client_address[0] if self.client_address else ""
        limiter = getattr(self.server, "auth_limiter", None)
        if limiter is not None:
            retry_after = limiter.retry_after(client_ip)
            if retry_after > 0:
                self._json(
                    {"ok": False, "error": "rate_limited", "message": "尝试次数过多，请稍后再试"},
                    HTTPStatus.TOO_MANY_REQUESTS,
                    extra_headers={"Retry-After": str(max(1, int(math.ceil(retry_after))))},
                )
                return
        supplied = str(payload.get("token") or "")
        if self.server.web_token and not hmac.compare_digest(supplied, self.server.web_token):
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
            self.server.store.time_window(range_name, start, end)
        except ValueError as error:
            self._json({"error": "invalid_time_range", "message": str(error)}, HTTPStatus.BAD_REQUEST)
            return
        cache_key = self.path if parsed.path in CACHEABLE_API_PATHS else None
        if cache_key is not None:
            cached = self.server.response_cache.get(cache_key)
            if cached is not None:
                self._send_json(cached)
                return
        try:
            payload = self._dispatch_api(parsed, params, range_name, start, end)
        except StoreBusy as error:
            self._json({"error": "busy", "message": str(error)}, HTTPStatus.SERVICE_UNAVAILABLE)
            return
        if payload is None:
            return
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if cache_key is not None:
            self.server.response_cache.put(cache_key, body)
        self._send_json(body)

    def _dispatch_api(self, parsed, params, range_name, start, end):
        store = self.server.store
        if parsed.path == "/api/summary":
            payload = store.summary(range_name, start, end)
            payload["collector"] = self.server.collector.status()
            return payload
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
        with tempfile.TemporaryFile(mode="w+b") as export_file:
            if config_usage:
                size = self.server.store.write_config_usage_export(params, export_format, export_file)
            elif usage:
                size = self.server.store.write_usage_export(params, export_format, export_file)
            else:
                size = self.server.store.write_export(params, export_format, export_file)
            export_file.seek(0)
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Disposition", 'attachment; filename="{}"'.format(filename))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(size))
            self.end_headers()
            while True:
                chunk = export_file.read(65536)
                if not chunk:
                    break
                self.wfile.write(chunk)
