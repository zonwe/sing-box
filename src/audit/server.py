#!/usr/bin/env python3
"""sing-box traffic audit service entrypoint.

The service polls the local sing-box Clash-compatible API, persists traffic
samples and connection metadata in SQLite, and exposes a small read-only web
dashboard/API.  It intentionally uses only the Python standard library.
"""

import argparse
import json
import os
import signal
import sqlite3
import sys
import threading
import time

# 兼容直接执行 `python3 src/audit/server.py` 与 `importlib` 按路径加载。
_MODULE_DIR = os.path.dirname(os.path.abspath(__file__))
if _MODULE_DIR not in sys.path:
    sys.path.insert(0, _MODULE_DIR)

import collector as _collector_mod  # noqa: E402
import http_api as _http_api_mod  # noqa: E402
import store as _store_mod  # noqa: E402

from collector import COLLECTOR_RETRY_MAX, Collector
from http_api import (
    AUTH_RATE_LIMIT_LOCKOUT,
    AUTH_RATE_LIMIT_MAX_FAILURES,
    MAX_CONCURRENT_CONNECTIONS,
    AuditHandler,
    AuthRateLimiter,
    ResponseCache,
    ThreadingHTTPServer,
    parse_trusted_proxies,
    resolve_client_ip,
)
from store import (
    CACHE_SECONDS_BOUNDS,
    DEFAULT_CACHE_SECONDS,
    DEFAULT_FLUSH_INTERVAL,
    DEFAULT_IDLE_INTERVAL,
    DEFAULT_REFRESH_INTERVAL,
    FLUSH_INTERVAL_BOUNDS,
    IDLE_INTERVAL_BOUNDS,
    LEGACY_DROPPED_INDEXES,
    MAX_IDLE_INTERVAL,
    POLL_INTERVAL_BOUNDS,
    REFRESH_INTERVAL_BOUNDS,
    SCHEMA_USER_VERSION,
    SQLITE_CACHE_MB_BOUNDS,
    SQLITE_DEFAULT_CACHE_MB,
    SQLITE_DEFAULT_MMAP_MB,
    SQLITE_DEFAULT_READER_CACHE_MB,
    SQLITE_FALLBACK_CACHE_KIB,
    SQLITE_JOURNAL_SIZE_LIMIT,
    SQLITE_MMAP_MB_BOUNDS,
    SQLITE_READER_CACHE_MB_BOUNDS,
    SQLITE_READ_SLOTS_BOUNDS,
    SQLITE_WAL_AUTOCHECKPOINT,
    STORE_READ_SLOTS,
    AuditStore,
    ConfigIdentityResolver,
    StoreBusy,
    as_int,
    clamp,
)


def normalize_settings(config):
    """Fill in the tunables with their defaults."""
    config["poll_interval"] = clamp(as_int(config.get("poll_interval", 1), 1), *POLL_INTERVAL_BOUNDS)
    config["idle_interval"] = clamp(
        as_int(config.get("idle_interval", DEFAULT_IDLE_INTERVAL), DEFAULT_IDLE_INTERVAL),
        *IDLE_INTERVAL_BOUNDS,
    )
    config["refresh_interval"] = clamp(
        as_int(config.get("refresh_interval", DEFAULT_REFRESH_INTERVAL), DEFAULT_REFRESH_INTERVAL),
        *REFRESH_INTERVAL_BOUNDS,
    )
    config["cache_seconds"] = clamp(
        as_int(config.get("cache_seconds", DEFAULT_CACHE_SECONDS), DEFAULT_CACHE_SECONDS),
        *CACHE_SECONDS_BOUNDS,
    )
    config["flush_interval"] = clamp(
        as_int(config.get("flush_interval", DEFAULT_FLUSH_INTERVAL), DEFAULT_FLUSH_INTERVAL),
        *FLUSH_INTERVAL_BOUNDS,
    )
    config["sqlite_mmap_mb"] = clamp(
        as_int(config.get("sqlite_mmap_mb", SQLITE_DEFAULT_MMAP_MB), SQLITE_DEFAULT_MMAP_MB),
        *SQLITE_MMAP_MB_BOUNDS,
    )
    config["sqlite_cache_mb"] = clamp(
        as_int(config.get("sqlite_cache_mb", SQLITE_DEFAULT_CACHE_MB), SQLITE_DEFAULT_CACHE_MB),
        *SQLITE_CACHE_MB_BOUNDS,
    )
    config["sqlite_reader_cache_mb"] = clamp(
        as_int(
            config.get("sqlite_reader_cache_mb", SQLITE_DEFAULT_READER_CACHE_MB),
            SQLITE_DEFAULT_READER_CACHE_MB,
        ),
        *SQLITE_READER_CACHE_MB_BOUNDS,
    )
    config["sqlite_read_slots"] = clamp(
        as_int(config.get("sqlite_read_slots", STORE_READ_SLOTS), STORE_READ_SLOTS),
        *SQLITE_READ_SLOTS_BOUNDS,
    )
    raw_temp = str(config.get("sqlite_temp_store", "memory") or "memory").strip().lower()
    config["sqlite_temp_store"] = "file" if raw_temp == "file" else "memory"
    raw_proxies = config.get("trusted_proxies")
    if isinstance(raw_proxies, list):
        config["trusted_proxies"] = [str(item).strip() for item in raw_proxies if str(item or "").strip()]
    else:
        config["trusted_proxies"] = []
    config["max_connections"] = clamp(
        as_int(config.get("max_connections", MAX_CONCURRENT_CONNECTIONS), MAX_CONCURRENT_CONNECTIONS),
        4,
        256,
    )
    config["auth_rate_limit_max_failures"] = clamp(
        as_int(
            config.get("auth_rate_limit_max_failures", AUTH_RATE_LIMIT_MAX_FAILURES),
            AUTH_RATE_LIMIT_MAX_FAILURES,
        ),
        1,
        1000,
    )
    config["auth_rate_limit_lockout"] = clamp(
        as_int(config.get("auth_rate_limit_lockout", AUTH_RATE_LIMIT_LOCKOUT), AUTH_RATE_LIMIT_LOCKOUT),
        1,
        3600,
    )
    return config


def _store_kwargs(config):
    return {
        "flush_interval": config["flush_interval"],
        "sqlite_mmap_mb": config["sqlite_mmap_mb"],
        "sqlite_cache_mb": config["sqlite_cache_mb"],
        "sqlite_reader_cache_mb": config["sqlite_reader_cache_mb"],
        "sqlite_read_slots": config["sqlite_read_slots"],
        "sqlite_temp_store": config["sqlite_temp_store"],
    }


def load_config(path):
    with open(path, "r", encoding="utf-8") as handle:
        config = json.load(handle)
    required = ("listen", "port", "database", "collector_url")
    missing = [key for key in required if config.get(key) in (None, "")]
    if missing:
        raise ValueError("缺少配置项: " + ", ".join(missing))
    port = as_int(config["port"])
    if port < 1 or port > 65535:
        raise ValueError("port 必须在 1 到 65535 之间")
    if len(str(config.get("web_token") or "")) < 16:
        raise ValueError("web_token 至少需要 16 个字符")
    config["port"] = port
    normalize_settings(config)
    if not config.get("config_dir"):
        config["config_dir"] = os.path.abspath(os.path.join(os.path.dirname(path), "..", "conf"))
    return config


def _resolve_web_root(config):
    web_root = config.get("web_root") or os.path.join(_MODULE_DIR, "web")
    if not os.path.isfile(os.path.join(web_root, "index.html")):
        raise ValueError("找不到前端资源: " + web_root)
    return web_root


def build_server(config):
    config = normalize_settings(dict(config))
    web_root = _resolve_web_root(config)
    web_token = str(config.get("web_token") or "")
    if not web_token:
        raise ValueError("web_token 不能为空")
    store = AuditStore(config["database"], config.get("retention_days", 90), **_store_kwargs(config))
    try:
        server = ThreadingHTTPServer(
            (config["listen"], config["port"]),
            AuditHandler,
            max_connections=config["max_connections"],
        )
    except Exception:
        store.close()
        raise
    server.auth_limiter = AuthRateLimiter(
        max_failures=config["auth_rate_limit_max_failures"],
        lockout_seconds=config["auth_rate_limit_lockout"],
    )
    resolver = ConfigIdentityResolver(config.get("config_dir", ""))
    collector = Collector(
        store, config["collector_url"], config.get("collector_secret", ""),
        config["poll_interval"], resolver, config["idle_interval"],
    )
    server.store = store
    server.collector = collector
    server.web_root = web_root
    server.web_token = web_token
    server.refresh_interval = config["refresh_interval"]
    server.response_cache = ResponseCache(config["cache_seconds"])
    server.trusted_proxy_networks = parse_trusted_proxies(config["trusted_proxies"])
    return server


def check_database_config(config):
    """只读校验数据库配置：已存在则以 mode=ro 打开，不存在仅检查父目录可写，不建 DB/-wal。"""
    database = config["database"]
    if database == ":memory:" or str(database).startswith("file::memory:"):
        return
    abs_db = os.path.abspath(database)
    if os.path.exists(abs_db):
        if os.path.isdir(abs_db):
            raise ValueError("数据库路径不能是目录: " + abs_db)
        store = AuditStore(abs_db, config.get("retention_days", 90), read_only=True, **_store_kwargs(config))
        store.close()
        return
    parent_dir = os.path.dirname(abs_db)
    if not parent_dir or not os.path.isdir(parent_dir):
        raise ValueError("数据库父目录不存在: " + parent_dir)
    if not os.access(parent_dir, os.W_OK | os.X_OK):
        raise ValueError("数据库父目录不可写: " + parent_dir)


def main():
    os.umask(0o027)
    parser = argparse.ArgumentParser(description="sing-box 流量审计服务")
    parser.add_argument("--config", required=True, help="配置文件路径")
    parser.add_argument("--check", action="store_true", help="验证配置后退出")
    parser.add_argument("--purge", type=int, metavar="DAYS", help="删除 DAYS 天以前的审计数据")
    args = parser.parse_args()

    try:
        config = load_config(args.config)
        if args.check:
            _resolve_web_root(config)
            check_database_config(config)
            print("配置有效")
            return 0
        if args.purge is not None:
            store = AuditStore(config["database"], config.get("retention_days", 90), **_store_kwargs(config))
            try:
                result = store.purge(args.purge)
            finally:
                store.close()
            print(json.dumps(result, ensure_ascii=False))
            return 0
        server = build_server(config)
    except (OSError, ValueError, sqlite3.Error) as error:
        sys.stderr.write("启动失败: {}\n".format(error))
        return 1

    stop_requested = threading.Event()

    def stop_handler(_signum, _frame):
        if not stop_requested.is_set():
            stop_requested.set()
            threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, stop_handler)
    signal.signal(signal.SIGINT, stop_handler)
    server.collector.start()
    display_host = "[{}]".format(config["listen"]) if ":" in str(config["listen"]) else config["listen"]
    print("sing-box audit listening on http://{}:{}".format(display_host, config["port"]), flush=True)
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        server.collector.stop()
        server.server_close()
        server.store.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
