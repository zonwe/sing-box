"""SQLite storage, aggregation queries, and CSV/JSON export for sing-box audit."""

import contextlib
import csv
import datetime
import glob
import io
import json
import os
import pathlib
import queue
import re
import sqlite3
import sys
import threading
import time


SERVICE_VERSION = "1.4.0"
USAGE_BUCKET_SECONDS = 60
TRAFFIC_15M_BUCKET_SECONDS = 900
OPTION_BUCKET_SECONDS = 86400
# destination_samples only ever feeds the "top destinations" ranking, which
# aggregates the whole window and never shows a timestamp, so it does not need
# per-minute resolution.  A five minute bucket cuts the stored rows - and with
# them the range scan the dashboard runs on every refresh - by five.  Client and
# config usage keep the one minute bucket because those views do show first_seen
# and last_seen and support custom windows.
DESTINATION_BUCKET_SECONDS = 300
# flow_samples backs the traffic path chart and follows the same reasoning: the
# chart picks the busiest paths of a whole window, so five minute buckets hold
# every number it shows while keeping the table - and the scan behind each
# dashboard refresh - far smaller than the connection rows it replaces.
FLOW_BUCKET_SECONDS = 300
RANGES = {
    "1h": 3600,
    "6h": 21600,
    "24h": 86400,
    "7d": 604800,
    "30d": 2592000,
}
DEFAULT_REFRESH_INTERVAL = 15
MAX_REFRESH_INTERVAL = 3600
DEFAULT_CACHE_SECONDS = 3
DEFAULT_IDLE_INTERVAL = 5
MAX_IDLE_INTERVAL = 60
DEFAULT_FLUSH_INTERVAL = 0
MAX_FLUSH_INTERVAL = 30
MAX_PENDING_BUFFER = 2000
# 0 增量活跃连接延迟刷新 last_seen 的间隔（秒），减少稳态长连接写放大。
IDLE_LAST_SEEN_SYNC_SECONDS = 30
SQLITE_DEFAULT_MMAP_MB = 256
SQLITE_DEFAULT_CACHE_MB = 16
SQLITE_DEFAULT_READER_CACHE_MB = 8
SQLITE_MMAP_BYTES = SQLITE_DEFAULT_MMAP_MB * 1024 * 1024
SQLITE_FALLBACK_CACHE_KIB = 32 * 1024
SQLITE_WAL_AUTOCHECKPOINT = 4000
SQLITE_JOURNAL_SIZE_LIMIT = 64 * 1024 * 1024
SQLITE_ANALYSIS_LIMIT = 400
STORE_READ_SLOTS = 6
STORE_READ_SLOT_WAIT = 2.0
STORE_READ_LOCK_WAIT = 3.0
STORE_CLOSE_LOCK_WAIT = 5.0
# 分批清理单次事务删除上限，避免历史数据量较大时长时间持锁阻塞采集。
PURGE_BATCH_SIZE = 5000
PURGE_SCHEDULED_MAX_BATCHES = 4
PURGE_SCHEDULED_BUDGET_SECONDS = 0.15
PURGE_PASSIVE_CHECKPOINT_INTERVAL = 8
INCREMENTAL_VACUUM_PAGES = 500
EXPORT_BATCH_SIZE = 2000
EXPORT_CHUNK_TARGET_BYTES = 65536
SCHEMA_USER_VERSION = 2
UNSEEN_LOOKUP_CHUNK_SIZE = 500
# 需在迁移或启动时自动移除的冗余/死索引。
LEGACY_DROPPED_INDEXES = (
    "idx_usage_samples_ts",
    "idx_destination_samples_ts",
    "idx_connections_start_time",
    "idx_connections_user",
    "idx_connections_host",
    "idx_connections_config_name",
    "idx_connections_status",
)
# CSV 公式注入防护前缀字符集合（Excel / LibreOffice 可能将其解释为公式）。
CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_INT_TIMESTAMP_RE = re.compile(r"[0-9]+")
_ISO_TIMESTAMP_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:?\d{2})?$"
)


def utc_iso(timestamp):
    if not timestamp:
        return None
    return datetime.datetime.fromtimestamp(int(timestamp), datetime.timezone.utc).isoformat().replace("+00:00", "Z")


def parse_timestamp(value, fallback):
    if not value:
        return fallback
    if isinstance(value, (int, float)):
        return int(value)
    text = str(value)
    if _INT_TIMESTAMP_RE.fullmatch(text):
        return int(text)
    match = _ISO_TIMESTAMP_RE.match(text)
    if not match:
        return fallback
    try:
        parts = [int(part) for part in match.groups()[:6]]
        fraction = match.group(7) or "0"
        microsecond = int((fraction + "000000")[:6])
        zone = match.group(8) or "Z"
        if zone == "Z":
            timezone = datetime.timezone.utc
        else:
            sign = 1 if zone[0] == "+" else -1
            compact = zone[1:].replace(":", "")
            offset = datetime.timedelta(hours=int(compact[:2]), minutes=int(compact[2:]))
            timezone = datetime.timezone(sign * offset)
        parsed = datetime.datetime(*parts, microsecond=microsecond, tzinfo=timezone)
        return int(parsed.timestamp())
    except (TypeError, ValueError, OverflowError):
        return fallback


def as_int(value, default=0):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def clamp(value, minimum, maximum):
    return max(minimum, min(maximum, value))


def sanitize_csv_cell(value):
    """对可能被电子表格解析为公式的字符串单元格加单引号前缀转义。"""
    if not isinstance(value, str) or not value:
        return value
    if value[0] in CSV_FORMULA_PREFIXES:
        return "'" + value
    stripped = value.lstrip(" \t\r\n")
    if stripped and stripped[0] in ("=", "+", "-", "@"):
        return "'" + value
    return value


class ConfigIdentityResolver:
    """Resolve an inbound tag to its local config file and non-secret user ID."""

    def __init__(self, config_dir):
        self.config_dir = os.path.abspath(config_dir) if config_dir else ""
        self.entries = {}
        self.files = {}
        self.last_refresh = 0

    @staticmethod
    def _user_identity(user):
        # UUID is the only credential intentionally exposed as an audit identity.
        # Passwords are never copied into the audit database or dashboard.
        return str(user.get("uuid") or user.get("name") or user.get("username") or "")

    def _refresh(self):
        now = time.monotonic()
        if self.last_refresh and now - self.last_refresh < 5:
            return
        self.last_refresh = now
        entries = {}
        files = {}
        if not self.config_dir or not os.path.isdir(self.config_dir):
            self.files = files
            self.entries = entries
            return
        for path in glob.glob(os.path.join(self.config_dir, "*.json")):
            try:
                info = os.stat(path)
            except OSError:
                continue
            signature = (info.st_mtime_ns, info.st_size)
            cached = self.files.get(path)
            if cached and cached[0] == signature:
                file_entries = cached[1]
            else:
                file_entries = self._read_config(path)
            files[path] = (signature, file_entries)
            entries.update(file_entries)
        self.files = files
        self.entries = entries

    def _read_config(self, path):
        try:
            with open(path, "r", encoding="utf-8") as handle:
                config = json.load(handle)
        except (OSError, ValueError):
            return {}
        config_name = os.path.basename(path)
        entries = {}
        for inbound in config.get("inbounds") or []:
            if not isinstance(inbound, dict):
                continue
            tag = str(inbound.get("tag") or config_name)
            users = [user for user in (inbound.get("users") or []) if isinstance(user, dict)]
            named_users = {
                str(user.get("name") or user.get("username") or ""): self._user_identity(user)
                for user in users
                if user.get("name") or user.get("username")
            }
            identities = [self._user_identity(user) for user in users]
            identities = [identity for identity in identities if identity]
            entries[tag] = {
                "config_name": config_name,
                "named_users": named_users,
                "single_identity": identities[0] if len(identities) == 1 else "",
            }
        return entries

    def refresh(self):
        self._refresh()

    def resolve(self, inbound, api_user, refresh=True):
        if refresh:
            self._refresh()
        inbound = os.path.basename(str(inbound or ""))
        api_user = str(api_user or "")
        entry = self.entries.get(inbound)
        if not entry:
            return inbound, api_user
        user = entry["named_users"].get(api_user, api_user) if api_user else entry["single_identity"]
        return entry["config_name"], user


class StoreBusy(RuntimeError):
    """Raised when the store is already loaded and will not accept more work."""


class AuditStore:
    CONNECTION_COLUMNS = (
        "id", "start_time", "end_time", "last_seen", "status", "network",
        "inbound", "inbound_type", "config_name", "source_ip", "source_port", "destination",
        "destination_ip", "destination_port", "host", "user", "protocol",
        "process", "outbound", "chains", "rule", "upload", "download",
    )
    CONNECTION_UPDATE_COLUMNS = tuple(
        column for column in CONNECTION_COLUMNS if column not in ("id", "start_time")
    )
    CONNECTION_HOT_COLUMNS = ("last_seen", "upload", "download")
    CONNECTION_META_COLUMNS = tuple(
        column for column in CONNECTION_UPDATE_COLUMNS
        if column not in ("last_seen", "upload", "download")
    )
    CONNECTION_HOT_UPDATE_SQL = "UPDATE connections SET {} WHERE id = ?".format(
        ",".join([column + " = ?" for column in CONNECTION_HOT_COLUMNS])
    )
    CONNECTION_INSERT_SQL = "INSERT INTO connections ({}) VALUES ({})".format(
        ",".join(CONNECTION_COLUMNS), ",".join(["?"] * len(CONNECTION_COLUMNS))
    )
    CONNECTION_UPDATE_SQL = "UPDATE connections SET {} WHERE id = ?".format(
        ",".join([column + " = ?" for column in CONNECTION_UPDATE_COLUMNS])
    )
    USAGE_UPSERT_SQL = (
        "INSERT INTO usage_samples (ts, source_ip, config_name, user, upload, download) "
        "VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(ts, source_ip, config_name, user) DO UPDATE SET "
        "upload = upload + excluded.upload, download = download + excluded.download"
    )
    DESTINATION_UPSERT_SQL = (
        "INSERT INTO destination_samples (ts, destination, upload, download) VALUES (?, ?, ?, ?) "
        "ON CONFLICT(ts, destination) DO UPDATE SET "
        "upload = upload + excluded.upload, download = download + excluded.download"
    )
    USAGE_ADD_SQL = (
        "UPDATE usage_samples SET upload = upload + ?, download = download + ? "
        "WHERE ts = ? AND source_ip = ? AND config_name = ? AND user = ?"
    )
    USAGE_INSERT_SQL = (
        "INSERT OR IGNORE INTO usage_samples (ts, source_ip, config_name, user, upload, download) "
        "VALUES (?, ?, ?, ?, ?, ?)"
    )
    DESTINATION_ADD_SQL = (
        "UPDATE destination_samples SET upload = upload + ?, download = download + ? "
        "WHERE ts = ? AND destination = ?"
    )
    DESTINATION_INSERT_SQL = (
        "INSERT OR IGNORE INTO destination_samples (ts, destination, upload, download) "
        "VALUES (?, ?, ?, ?)"
    )
    FLOW_UPSERT_SQL = (
        "INSERT INTO flow_samples (ts, source_ip, config_name, route, target, upload, download) "
        "VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(ts, source_ip, config_name, route, target) DO UPDATE SET "
        "upload = upload + excluded.upload, download = download + excluded.download"
    )
    FLOW_ADD_SQL = (
        "UPDATE flow_samples SET upload = upload + ?, download = download + ? "
        "WHERE ts = ? AND source_ip = ? AND config_name = ? AND route = ? AND target = ?"
    )
    FLOW_INSERT_SQL = (
        "INSERT OR IGNORE INTO flow_samples (ts, source_ip, config_name, route, target, upload, download) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)"
    )
    TRAFFIC_UPSERT_SQL = (
        "INSERT INTO traffic_samples (ts, upload, download) VALUES (?, ?, ?) "
        "ON CONFLICT(ts) DO UPDATE SET "
        "upload = upload + excluded.upload, download = download + excluded.download"
    )
    TRAFFIC_ADD_SQL = "UPDATE traffic_samples SET upload = upload + ?, download = download + ? WHERE ts = ?"
    TRAFFIC_INSERT_SQL = "INSERT OR IGNORE INTO traffic_samples (ts, upload, download) VALUES (?, ?, ?)"
    TRAFFIC_15M_UPSERT_SQL = (
        "INSERT INTO traffic_15m (ts, upload, download) VALUES (?, ?, ?) "
        "ON CONFLICT(ts) DO UPDATE SET "
        "upload = upload + excluded.upload, download = download + excluded.download"
    )
    TRAFFIC_15M_ADD_SQL = "UPDATE traffic_15m SET upload = upload + ?, download = download + ? WHERE ts = ?"
    TRAFFIC_15M_INSERT_SQL = "INSERT OR IGNORE INTO traffic_15m (ts, upload, download) VALUES (?, ?, ?)"
    OPTION_INSERT_SQL = (
        "INSERT OR IGNORE INTO option_samples (ts, protocol, user, config_name) VALUES (?, ?, ?, ?)"
    )
    CLOSE_CONNECTION_SQL = (
        "UPDATE connections SET status = 'closed', end_time = ?, "
        "last_seen = CASE WHEN last_seen < ? THEN ? ELSE last_seen END WHERE id = ?"
    )
    STATE_WRITE_SQL = "INSERT OR REPLACE INTO state(key, value) VALUES (?, ?)"
    USAGE_EXPORT_COLUMNS = (
        "source_ip", "config_name", "user", "first_seen", "last_seen",
        "connections", "upload", "download", "total",
    )
    CONFIG_USAGE_EXPORT_COLUMNS = (
        "config_name", "first_seen", "last_seen", "clients", "users",
        "connections", "upload", "download", "total",
    )

    def __init__(
        self,
        database,
        retention_days,
        flush_interval=0,
        sqlite_mmap_mb=None,
        sqlite_cache_mb=SQLITE_DEFAULT_CACHE_MB,
        sqlite_reader_cache_mb=SQLITE_DEFAULT_READER_CACHE_MB,
        sqlite_read_slots=STORE_READ_SLOTS,
        sqlite_temp_store="memory",
        read_only=False,
    ):
        self.database = database
        self.is_memory = database == ":memory:" or str(database).startswith("file::memory:")
        self.read_only = bool(read_only)
        self.retention_days = clamp(as_int(retention_days, 90), 1, 3650)
        self.flush_interval = clamp(as_int(flush_interval, DEFAULT_FLUSH_INTERVAL), 0, MAX_FLUSH_INTERVAL)
        mmap_mb = (
            SQLITE_DEFAULT_MMAP_MB
            if sqlite_mmap_mb is None
            else clamp(as_int(sqlite_mmap_mb, SQLITE_DEFAULT_MMAP_MB), 0, 1024)
        )
        self.sqlite_mmap_bytes = mmap_mb * 1024 * 1024
        self.sqlite_cache_kib = clamp(as_int(sqlite_cache_mb, SQLITE_DEFAULT_CACHE_MB), 2, 256) * 1024
        self.sqlite_reader_cache_kib = (
            clamp(as_int(sqlite_reader_cache_mb, SQLITE_DEFAULT_READER_CACHE_MB), 1, 128) * 1024
        )
        self.read_slots_count = clamp(as_int(sqlite_read_slots, STORE_READ_SLOTS), 1, 32)
        temp_mode = str(sqlite_temp_store or "memory").strip().lower()
        self.sqlite_temp_store = "FILE" if temp_mode == "file" else "MEMORY"
        self.lock = threading.RLock()
        self.read_slots = threading.BoundedSemaphore(self.read_slots_count)
        self.read_pool = queue.LifoQueue(maxsize=self.read_slots_count)
        self._readers_lock = threading.Lock()
        self._all_readers = set()
        self._closed = False
        self.supports_upsert = sqlite3.sqlite_version_info >= (3, 24, 0)
        self.supports_window = sqlite3.sqlite_version_info >= (3, 25, 0)
        self.supports_partial_index = sqlite3.sqlite_version_info >= (3, 8, 0)
        self.supports_row_values = sqlite3.sqlite_version_info >= (3, 15, 0)
        self.local = threading.local()
        self.connection_meta = {}
        # 活跃连接基线内存缓存：{id: (start_time, upload, download)}，启动时加载一次。
        self.active_connections = {}
        # 活跃连接最新观测时间与已落盘 last_seen，用于延迟刷新 0 增量连接。
        self._active_last_seen = {}
        self._db_last_seen = {}
        self._state_cache = {}
        self._seen_option_day = None
        self._seen_options = set()
        self.data_version = 1
        self.purge_version = 1
        self._last_flush_mono = time.monotonic()
        self._last_cleanup_mono = None
        self._scheduled_purge_batches = 0
        self._reset_pending_buffers()

        if self.read_only:
            if self.is_memory:
                self.db = sqlite3.connect(database, check_same_thread=False)
            else:
                uri = pathlib.Path(os.path.abspath(database)).as_uri() + "?mode=ro"
                self.db = sqlite3.connect(uri, uri=True, check_same_thread=False)
            self.db.row_factory = sqlite3.Row
            self.db.execute("PRAGMA query_only=ON")
            self.db.execute("PRAGMA busy_timeout=5000")
            self._configure_connection(self.db, reader=True)
            # 仅做轻量只读探活，不触发迁移、不建 -wal/-shm、不持写锁。
            self.db.execute("SELECT name FROM sqlite_master LIMIT 1").fetchall()
            return

        if not self.is_memory:
            database_dir = os.path.dirname(os.path.abspath(database))
            os.makedirs(database_dir, mode=0o750, exist_ok=True)
        self.db = sqlite3.connect(database, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        try:
            # 仅在全新空库（page_count == 0）上启用增量回收，避免改动既有库头。
            if self.db.execute("PRAGMA page_count").fetchone()[0] == 0:
                self.db.execute("PRAGMA auto_vacuum=INCREMENTAL")
        except sqlite3.Error:
            pass
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=NORMAL")
        self.db.execute("PRAGMA busy_timeout=5000")
        try:
            self.db.execute("PRAGMA wal_autocheckpoint={}".format(SQLITE_WAL_AUTOCHECKPOINT))
            self.db.execute("PRAGMA journal_size_limit={}".format(SQLITE_JOURNAL_SIZE_LIMIT))
        except sqlite3.Error:
            pass
        self._configure_connection(self.db, reader=False)
        self._migrate()
        self._load_active_connections()
        self._load_state_cache()
        self._run_optimize()
        if not self.is_memory:
            try:
                os.chmod(database, 0o640)
            except OSError:
                pass

    def _reset_pending_buffers(self):
        self._pending_state = None
        self._pending_traffic = {}
        self._pending_traffic_15m = {}
        self._pending_usage = {}
        self._pending_dest = {}
        self._pending_flow = {}
        self._pending_options = set()
        self._pending_inserts = {}
        self._pending_updates = {}
        self._pending_hot_updates = {}
        self._pending_closes = {}
        self._pending_has_data_change = False

    def _pending_item_count(self):
        return (
            len(self._pending_inserts)
            + len(self._pending_updates)
            + len(self._pending_hot_updates)
            + len(self._pending_closes)
            + len(self._pending_usage)
            + len(self._pending_dest)
            + len(self._pending_flow)
            + len(self._pending_traffic)
            + len(self._pending_options)
        )

    def _configure_connection(self, connection=None, reader=False):
        connection = connection or self.db
        mapped = 0
        try:
            row = connection.execute("PRAGMA mmap_size={}".format(self.sqlite_mmap_bytes)).fetchone()
            mapped = row[0] if row else 0
        except sqlite3.Error:
            mapped = 0
        cache_kib = self.sqlite_reader_cache_kib if reader else self.sqlite_cache_kib
        # 当期望启用 mmap 但系统不支持时，放大页缓存兜底（保持旧测试契约）；
        # mmap 成功时也始终显式设 cache_size，避免停留在 SQLite 默认 ~2MB。
        if self.sqlite_mmap_bytes > 0 and not mapped and not reader:
            cache_kib = max(cache_kib, SQLITE_FALLBACK_CACHE_KIB)
        try:
            connection.execute("PRAGMA cache_size=-{}".format(cache_kib))
        except sqlite3.Error:
            pass
        try:
            connection.execute("PRAGMA temp_store={}".format(self.sqlite_temp_store))
        except sqlite3.Error:
            pass

    def _open_read_cache(self, connection=None):
        self._configure_connection(connection=connection, reader=connection not in (None, self.db))

    def _run_optimize(self):
        try:
            self.db.execute("PRAGMA analysis_limit={}".format(SQLITE_ANALYSIS_LIMIT))
        except sqlite3.Error:
            pass
        try:
            self.db.execute("PRAGMA optimize")
        except sqlite3.Error:
            pass

    def _open_reader_connection(self):
        connection = sqlite3.connect(self.database, check_same_thread=False)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA query_only=ON")
        connection.execute("PRAGMA busy_timeout=5000")
        self._configure_connection(connection, reader=True)
        with self._readers_lock:
            self._all_readers.add(connection)
        return connection

    def _discard_reader(self, connection):
        with self._readers_lock:
            self._all_readers.discard(connection)
        try:
            connection.close()
        except sqlite3.Error:
            pass

    def _reader(self):
        """借出本线程复用的只读连接，直到 release_reader() 归还连接池。"""
        if self.is_memory or self.read_only:
            return self.db
        connection = getattr(self.local, "connection", None)
        if connection is not None:
            return connection
        try:
            connection = self.read_pool.get_nowait()
        except queue.Empty:
            connection = self._open_reader_connection()
        self.local.connection = connection
        return connection

    def release_reader(self):
        connection = getattr(self.local, "connection", None)
        if connection is None:
            return
        self.local.connection = None
        if connection is self.db:
            return
        try:
            connection.set_trace_callback(None)
            if connection.in_transaction:
                connection.rollback()
        except sqlite3.Error:
            self._discard_reader(connection)
            return
        if self._closed:
            self._discard_reader(connection)
            return
        try:
            self.read_pool.put_nowait(connection)
        except queue.Full:
            self._discard_reader(connection)

    @contextlib.contextmanager
    def _read_tx(self, rdb):
        """在只读连接上开启单一 DEFERRED 读事务，确保多语句查询快照一致。"""
        if rdb.in_transaction:
            yield
            return
        rdb.execute("BEGIN DEFERRED")
        try:
            yield
        finally:
            try:
                if rdb.in_transaction:
                    rdb.rollback()
            except sqlite3.Error:
                pass

    def _migrate(self):
        with self.lock:
            current_version = self.db.execute("PRAGMA user_version").fetchone()[0]
            placeholders = ",".join(["?"] * len(LEGACY_DROPPED_INDEXES))
            stale_indexes = [
                row[0]
                for row in self.db.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'index' AND name IN ({})".format(placeholders),
                    LEGACY_DROPPED_INDEXES,
                ).fetchall()
            ]
            # SQLite <3.8.0 无部分索引，保留 idx_connections_status。
            if not self.supports_partial_index and "idx_connections_status" in stale_indexes:
                stale_indexes.remove("idx_connections_status")
            if current_version >= SCHEMA_USER_VERSION and not stale_indexes:
                return
            with self.db:
                if current_version < SCHEMA_USER_VERSION:
                    self.db.executescript(
                        """
                        CREATE TABLE IF NOT EXISTS traffic_samples (
                            ts INTEGER PRIMARY KEY,
                            upload INTEGER NOT NULL DEFAULT 0,
                            download INTEGER NOT NULL DEFAULT 0
                        );
                        CREATE TABLE IF NOT EXISTS traffic_15m (
                            ts INTEGER PRIMARY KEY,
                            upload INTEGER NOT NULL DEFAULT 0,
                            download INTEGER NOT NULL DEFAULT 0
                        );
                        CREATE TABLE IF NOT EXISTS option_samples (
                            ts INTEGER NOT NULL,
                            protocol TEXT NOT NULL DEFAULT '',
                            user TEXT NOT NULL DEFAULT '',
                            config_name TEXT NOT NULL DEFAULT '',
                            PRIMARY KEY (ts, protocol, user, config_name)
                        );
                        CREATE TABLE IF NOT EXISTS connections (
                            id TEXT PRIMARY KEY,
                            start_time INTEGER NOT NULL,
                            end_time INTEGER,
                            last_seen INTEGER NOT NULL,
                            status TEXT NOT NULL,
                            network TEXT NOT NULL DEFAULT '',
                            inbound TEXT NOT NULL DEFAULT '',
                            inbound_type TEXT NOT NULL DEFAULT '',
                            config_name TEXT NOT NULL DEFAULT '',
                            source_ip TEXT NOT NULL DEFAULT '',
                            source_port INTEGER NOT NULL DEFAULT 0,
                            destination TEXT NOT NULL DEFAULT '',
                            destination_ip TEXT NOT NULL DEFAULT '',
                            destination_port INTEGER NOT NULL DEFAULT 0,
                            host TEXT NOT NULL DEFAULT '',
                            user TEXT NOT NULL DEFAULT '',
                            protocol TEXT NOT NULL DEFAULT '',
                            process TEXT NOT NULL DEFAULT '',
                            outbound TEXT NOT NULL DEFAULT '',
                            chains TEXT NOT NULL DEFAULT '[]',
                            rule TEXT NOT NULL DEFAULT '',
                            upload INTEGER NOT NULL DEFAULT 0,
                            download INTEGER NOT NULL DEFAULT 0
                        );
                        CREATE TABLE IF NOT EXISTS usage_samples (
                            ts INTEGER NOT NULL,
                            source_ip TEXT NOT NULL DEFAULT '',
                            config_name TEXT NOT NULL DEFAULT '',
                            user TEXT NOT NULL DEFAULT '',
                            upload INTEGER NOT NULL DEFAULT 0,
                            download INTEGER NOT NULL DEFAULT 0,
                            PRIMARY KEY (ts, source_ip, config_name, user)
                        );
                        CREATE TABLE IF NOT EXISTS destination_samples (
                            ts INTEGER NOT NULL,
                            destination TEXT NOT NULL,
                            upload INTEGER NOT NULL DEFAULT 0,
                            download INTEGER NOT NULL DEFAULT 0,
                            PRIMARY KEY (ts, destination)
                        );
                        CREATE TABLE IF NOT EXISTS flow_samples (
                            ts INTEGER NOT NULL,
                            source_ip TEXT NOT NULL DEFAULT '',
                            config_name TEXT NOT NULL DEFAULT '',
                            route TEXT NOT NULL DEFAULT '',
                            target TEXT NOT NULL DEFAULT '',
                            upload INTEGER NOT NULL DEFAULT 0,
                            download INTEGER NOT NULL DEFAULT 0,
                            PRIMARY KEY (ts, source_ip, config_name, route, target)
                        );
                        CREATE TABLE IF NOT EXISTS state (
                            key TEXT PRIMARY KEY,
                            value TEXT NOT NULL
                        );
                        CREATE INDEX IF NOT EXISTS idx_connections_last_seen ON connections(last_seen);
                        CREATE INDEX IF NOT EXISTS idx_usage_samples_source_ip ON usage_samples(source_ip, ts);
                        CREATE INDEX IF NOT EXISTS idx_usage_samples_config_name ON usage_samples(config_name, ts);
                        CREATE INDEX IF NOT EXISTS idx_usage_samples_user ON usage_samples(user, ts);
                        """
                    )
                    columns = {row[1] for row in self.db.execute("PRAGMA table_info(connections)").fetchall()}
                    if "config_name" not in columns:
                        self.db.execute("ALTER TABLE connections ADD COLUMN config_name TEXT NOT NULL DEFAULT ''")
                    # 仅在版本迁移时回填 config_name，避免每次重启全表扫描。
                    self.db.execute(
                        "UPDATE connections SET config_name = inbound WHERE config_name = '' AND inbound != ''"
                    )
                # 先删除旧索引（尤其是 idx_connections_status），避免优化器误选旧索引而非部分索引。
                for index_name in LEGACY_DROPPED_INDEXES:
                    if index_name == "idx_connections_status" and not self.supports_partial_index:
                        continue
                    self.db.execute("DROP INDEX IF EXISTS {}".format(index_name))
                if self.supports_partial_index:
                    self.db.execute(
                        "CREATE INDEX IF NOT EXISTS idx_connections_active_last_seen "
                        "ON connections(last_seen DESC, start_time) WHERE status = 'active'"
                    )
                else:
                    self.db.execute("CREATE INDEX IF NOT EXISTS idx_connections_status ON connections(status)")
                if current_version < SCHEMA_USER_VERSION:
                    self.db.execute("PRAGMA user_version={}".format(SCHEMA_USER_VERSION))

    def _load_active_connections(self):
        with self.lock:
            rows = self.db.execute(
                "SELECT id, start_time, last_seen, upload, download FROM connections WHERE status = 'active'"
            ).fetchall()
            self.active_connections = {
                row["id"]: (row["start_time"], row["upload"], row["download"])
                for row in rows
            }
            self._active_last_seen = {row["id"]: row["last_seen"] for row in rows}
            self._db_last_seen = dict(self._active_last_seen)

    def _load_state_cache(self):
        with self.lock:
            self._state_cache = self._state_all()

    def close(self):
        self._closed = True
        self.release_reader()
        while True:
            try:
                pooled = self.read_pool.get_nowait()
            except queue.Empty:
                break
            self._discard_reader(pooled)
        with self._readers_lock:
            remaining = list(self._all_readers)
            self._all_readers.clear()
        for connection in remaining:
            try:
                connection.close()
            except sqlite3.Error:
                pass
        if not self.lock.acquire(timeout=STORE_CLOSE_LOCK_WAIT):
            sys.stderr.write("关闭数据库超时, 跳过 (下次启动由 WAL 恢复)\n")
            return
        try:
            if not self.read_only:
                try:
                    self._flush_locked(force_last_seen=True)
                except sqlite3.Error as error:
                    sys.stderr.write("退出前刷盘失败: {}\n".format(error))
            self.db.close()
        finally:
            self.lock.release()

    @contextlib.contextmanager
    def _read(self):
        """Admission control for a dashboard read."""
        if not self.read_slots.acquire(timeout=STORE_READ_SLOT_WAIT):
            raise StoreBusy("审计服务繁忙, 请稍后重试")
        try:
            if self.is_memory or self.read_only:
                with self.lock:
                    yield
            else:
                yield
        finally:
            self.read_slots.release()

    def _state_get(self, key):
        row = self.db.execute("SELECT value FROM state WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else None

    def _state_set(self, key, value):
        self.db.execute("INSERT OR REPLACE INTO state(key, value) VALUES (?, ?)", (key, str(value)))

    def _state_all(self):
        return {row["key"]: row["value"] for row in self.db.execute("SELECT key, value FROM state").fetchall()}

    def _state_write(self, values):
        self.db.executemany(self.STATE_WRITE_SQL, [(key, str(value)) for key, value in values.items()])

    @staticmethod
    def _connection_record(connection, now, resolver=None, parse_start=True, refresh_resolver=True):
        metadata = connection.get("metadata")
        if not isinstance(metadata, dict):
            metadata = {}
        chains = connection.get("chains") or []
        if not isinstance(chains, list):
            chains = [str(chains)]
        else:
            chains = [str(item) for item in chains]
        raw_type = str(metadata.get("type") or metadata.get("inboundType") or "")
        inbound_type = str(metadata.get("inboundType") or "")
        inbound = str(metadata.get("inbound") or metadata.get("inboundName") or "")
        if "/" in raw_type:
            type_name, type_tag = raw_type.split("/", 1)
            inbound_type = inbound_type or type_name
            inbound = inbound or type_tag
        else:
            inbound_type = inbound_type or raw_type
        api_user = str(metadata.get("user") or metadata.get("inboundUser") or "")
        config_name, user = (
            resolver.resolve(inbound, api_user, refresh=refresh_resolver) if resolver else (inbound, api_user)
        )
        destination_ip = str(metadata.get("destinationIP") or metadata.get("remoteDestination") or "")
        host = str(metadata.get("host") or metadata.get("sniffHost") or "")
        destination = host or destination_ip
        outbound = chains[0] if chains else ""
        start_time = min(parse_timestamp(connection.get("start"), now), now) if parse_start else now
        return {
            "id": str(connection.get("id") or ""),
            "start_time": start_time,
            "end_time": None,
            "last_seen": now,
            "status": "active",
            "network": str(metadata.get("network") or ""),
            "inbound": inbound,
            "inbound_type": inbound_type,
            "config_name": config_name,
            "source_ip": str(metadata.get("sourceIP") or ""),
            "source_port": as_int(metadata.get("sourcePort")),
            "destination": destination,
            "destination_ip": destination_ip,
            "destination_port": as_int(metadata.get("destinationPort")),
            "host": host,
            "user": user,
            "protocol": inbound_type,
            "process": str(metadata.get("processPath") or metadata.get("process") or ""),
            "outbound": outbound,
            "chains": tuple(chains),
            "rule": str(connection.get("rule") or ""),
            "upload": max(0, as_int(connection.get("upload"))),
            "download": max(0, as_int(connection.get("download"))),
        }

    @staticmethod
    def _serialize_chains(chains_value):
        if isinstance(chains_value, str):
            return chains_value
        return json.dumps(list(chains_value), ensure_ascii=False, separators=(",", ":"))

    @staticmethod
    def _accumulate_pair(mapping, key, upload, download):
        prev = mapping.get(key)
        if prev is None:
            mapping[key] = [upload, download]
        else:
            prev[0] += upload
            prev[1] += download

    def _lookup_unseen_connections(self, unseen_ids):
        found = {}
        if not unseen_ids:
            return found
        ids_list = list(unseen_ids)
        for start_idx in range(0, len(ids_list), UNSEEN_LOOKUP_CHUNK_SIZE):
            chunk = ids_list[start_idx:start_idx + UNSEEN_LOOKUP_CHUNK_SIZE]
            placeholders = ",".join(["?"] * len(chunk))
            rows = self.db.execute(
                "SELECT id, start_time, last_seen, upload, download FROM connections WHERE id IN ({})".format(
                    placeholders
                ),
                chunk,
            ).fetchall()
            for row in rows:
                found[row["id"]] = (row["start_time"], row["last_seen"], row["upload"], row["download"])
        return found

    def _write_upsert_pairs(self, rows, upsert_sql, add_sql, insert_sql, add_reorder):
        if not rows:
            return
        if self.supports_upsert:
            self.db.executemany(upsert_sql, rows)
        else:
            self.db.executemany(add_sql, [add_reorder(row) for row in rows])
            self.db.executemany(insert_sql, rows)

    def _flush_locked(self, force_last_seen=False):
        if self.read_only:
            return False
        if force_last_seen:
            # 显式 flush（退出/清理前）把延迟的 0 增量活跃连接 last_seen 一并同步。
            for conn_id, latest_seen in self._active_last_seen.items():
                if conn_id in self._pending_inserts:
                    self._pending_inserts[conn_id][3] = latest_seen
                elif conn_id in self._pending_updates:
                    self._pending_updates[conn_id][1] = latest_seen
                elif conn_id not in self._pending_hot_updates and conn_id not in self._pending_closes:
                    if latest_seen > self._db_last_seen.get(conn_id, -1):
                        baseline = self.active_connections.get(conn_id)
                        if baseline is not None:
                            self._pending_hot_updates[conn_id] = (latest_seen, baseline[1], baseline[2])
        has_work = bool(
            self._pending_state
            or self._pending_traffic
            or self._pending_traffic_15m
            or self._pending_usage
            or self._pending_dest
            or self._pending_flow
            or self._pending_options
            or self._pending_inserts
            or self._pending_updates
            or self._pending_hot_updates
            or self._pending_closes
        )
        if not has_work:
            self._last_flush_mono = time.monotonic()
            return False

        state_to_write = dict(self._pending_state) if self._pending_state else {}
        data_changed = self._pending_has_data_change
        flushed_last_seen = {}

        with self.db:
            if self._pending_traffic_15m and "traffic_15m_since" not in self._state_cache:
                max_row = self.db.execute("SELECT MAX(ts) FROM traffic_samples").fetchone()
                if max_row is None or max_row[0] is None:
                    state_to_write["traffic_15m_since"] = "0"
                else:
                    state_to_write["traffic_15m_since"] = str(
                        (max_row[0] // TRAFFIC_15M_BUCKET_SECONDS + 1) * TRAFFIC_15M_BUCKET_SECONDS
                    )
            if self._pending_options and "option_samples_since" not in self._state_cache:
                max_conn = self.db.execute("SELECT MAX(last_seen) FROM connections").fetchone()
                if max_conn is None or max_conn[0] is None:
                    state_to_write["option_samples_since"] = "0"
                else:
                    state_to_write["option_samples_since"] = str(
                        (max_conn[0] // OPTION_BUCKET_SECONDS + 1) * OPTION_BUCKET_SECONDS
                    )

            if state_to_write:
                self._state_write(state_to_write)

            if self._pending_traffic:
                traffic_rows = [
                    (ts, pair[0], pair[1])
                    for ts, pair in self._pending_traffic.items()
                    if pair[0] or pair[1]
                ]
                self._write_upsert_pairs(
                    traffic_rows,
                    self.TRAFFIC_UPSERT_SQL,
                    self.TRAFFIC_ADD_SQL,
                    self.TRAFFIC_INSERT_SQL,
                    lambda r: (r[1], r[2], r[0]),
                )

            if self._pending_traffic_15m:
                traffic_15m_rows = [
                    (ts, pair[0], pair[1])
                    for ts, pair in self._pending_traffic_15m.items()
                    if pair[0] or pair[1]
                ]
                self._write_upsert_pairs(
                    traffic_15m_rows,
                    self.TRAFFIC_15M_UPSERT_SQL,
                    self.TRAFFIC_15M_ADD_SQL,
                    self.TRAFFIC_15M_INSERT_SQL,
                    lambda r: (r[1], r[2], r[0]),
                )

            if self._pending_hot_updates:
                hot_rows = [
                    (vals[0], vals[1], vals[2], conn_id)
                    for conn_id, vals in self._pending_hot_updates.items()
                ]
                self.db.executemany(self.CONNECTION_HOT_UPDATE_SQL, hot_rows)
                for conn_id, vals in self._pending_hot_updates.items():
                    flushed_last_seen[conn_id] = vals[0]

            if self._pending_updates:
                update_rows = [
                    vals + [conn_id] for conn_id, vals in self._pending_updates.items()
                ]
                self.db.executemany(self.CONNECTION_UPDATE_SQL, update_rows)
                for conn_id, vals in self._pending_updates.items():
                    flushed_last_seen[conn_id] = vals[1]

            if self._pending_inserts:
                self.db.executemany(self.CONNECTION_INSERT_SQL, list(self._pending_inserts.values()))
                for conn_id, vals in self._pending_inserts.items():
                    if vals[4] == "active":
                        flushed_last_seen[conn_id] = vals[3]

            if self._pending_usage:
                usage_rows = [
                    (key[0], key[1], key[2], key[3], pair[0], pair[1])
                    for key, pair in self._pending_usage.items()
                ]
                self._write_upsert_pairs(
                    usage_rows,
                    self.USAGE_UPSERT_SQL,
                    self.USAGE_ADD_SQL,
                    self.USAGE_INSERT_SQL,
                    lambda r: (r[4], r[5], r[0], r[1], r[2], r[3]),
                )

            if self._pending_dest:
                dest_rows = [
                    (key[0], key[1], pair[0], pair[1])
                    for key, pair in self._pending_dest.items()
                ]
                self._write_upsert_pairs(
                    dest_rows,
                    self.DESTINATION_UPSERT_SQL,
                    self.DESTINATION_ADD_SQL,
                    self.DESTINATION_INSERT_SQL,
                    lambda r: (r[2], r[3], r[0], r[1]),
                )

            if self._pending_flow:
                flow_rows = [
                    (key[0], key[1], key[2], key[3], key[4], pair[0], pair[1])
                    for key, pair in self._pending_flow.items()
                ]
                self._write_upsert_pairs(
                    flow_rows,
                    self.FLOW_UPSERT_SQL,
                    self.FLOW_ADD_SQL,
                    self.FLOW_INSERT_SQL,
                    lambda r: (r[5], r[6], r[0], r[1], r[2], r[3], r[4]),
                )

            if self._pending_options:
                self.db.executemany(self.OPTION_INSERT_SQL, list(self._pending_options))

            if self._pending_closes:
                close_rows = [
                    (end_ts, latest_seen, latest_seen, conn_id)
                    for conn_id, (end_ts, latest_seen) in self._pending_closes.items()
                ]
                self.db.executemany(self.CLOSE_CONNECTION_SQL, close_rows)

        # 事务提交成功后再更新缓存状态与数据版本号。
        for key, value in state_to_write.items():
            self._state_cache[key] = str(value)
        for conn_id, seen_ts in flushed_last_seen.items():
            self._db_last_seen[conn_id] = seen_ts
        for conn_id in self._pending_closes:
            if conn_id not in flushed_last_seen:
                self._db_last_seen.pop(conn_id, None)
        self._reset_pending_buffers()
        self._last_flush_mono = time.monotonic()
        if data_changed:
            self.data_version += 1
        return True

    def flush(self):
        """将内存中的增量缓冲立即落盘（退出/清理/测试前调用）。"""
        with self.lock:
            return self._flush_locked(force_last_seen=True)

    def capture(self, snapshot, resolver=None):
        sampled_at = time.time()
        now = int(sampled_at)
        raw_connections = snapshot.get("connections")
        if raw_connections is None:
            connections = []
        elif isinstance(raw_connections, list):
            connections = raw_connections
        else:
            raise ValueError("sing-box API 返回了无效连接列表")
        upload_total = max(0, as_int(snapshot.get("uploadTotal")))
        download_total = max(0, as_int(snapshot.get("downloadTotal")))

        # 在持锁与开事务之外刷新本地配置文件缓存，避免磁盘 stat/read 阻塞 SQLite 写入。
        if resolver is not None:
            refresh_fn = getattr(resolver, "refresh", None)
            if callable(refresh_fn):
                refresh_fn()

        should_purge = False
        day_bucket = (now // OPTION_BUCKET_SECONDS) * OPTION_BUCKET_SECONDS
        usage_ts = (now // USAGE_BUCKET_SECONDS) * USAGE_BUCKET_SECONDS
        dest_ts = (now // DESTINATION_BUCKET_SECONDS) * DESTINATION_BUCKET_SECONDS
        flow_ts = (now // FLOW_BUCKET_SECONDS) * FLOW_BUCKET_SECONDS
        traffic_15m_ts = (now // TRAFFIC_15M_BUCKET_SECONDS) * TRAFFIC_15M_BUCKET_SECONDS

        with self.lock:
            state = self._state_cache
            known = self.active_connections
            # 先过滤有效 dict 与快照内重复 id，避免 IntegrityError 导致整批回滚。
            unique_items = []
            active_ids = set()
            unseen_ids = []
            for item in connections:
                if not isinstance(item, dict):
                    continue
                meta_obj = item.get("metadata")
                if meta_obj is not None and not isinstance(meta_obj, dict):
                    continue
                conn_id = str(item.get("id") or "")
                if not conn_id or conn_id in active_ids:
                    continue
                active_ids.add(conn_id)
                unique_items.append((conn_id, item))
                if conn_id not in known and conn_id not in self._pending_inserts:
                    unseen_ids.append(conn_id)

            # 仅对未命中活跃缓存与待插缓冲的 id 做分块批量主键查询，消除 N+1。
            db_found = self._lookup_unseen_connections(unseen_ids)

            old_upload = state.get("collector_upload_total")
            old_download = state.get("collector_download_total")
            previous_sample = float(
                state.get("collector_sample_time") or state.get("collector_last_success") or sampled_at
            )
            sample_seconds = max(0.0, sampled_at - previous_sample)
            initial_snapshot = old_upload is None and old_download is None
            upload_delta = (
                0
                if old_upload is None
                else (upload_total - as_int(old_upload) if upload_total >= as_int(old_upload) else upload_total)
            )
            download_delta = (
                0
                if old_download is None
                else (download_total - as_int(old_download) if download_total >= as_int(old_download) else download_total)
            )
            upload_delta = max(0, upload_delta)
            download_delta = max(0, download_delta)
            new_up_speed = int(upload_delta / sample_seconds) if sample_seconds else 0
            new_down_speed = int(download_delta / sample_seconds) if sample_seconds else 0
            prev_up_speed = as_int(state.get("collector_upload_speed"))
            prev_down_speed = as_int(state.get("collector_download_speed"))

            new_state = {
                "collector_upload_speed": new_up_speed,
                "collector_download_speed": new_down_speed,
                "collector_sample_seconds": sample_seconds,
                "collector_sample_time": sampled_at,
                "collector_upload_total": upload_total,
                "collector_download_total": download_total,
                "collector_last_success": now,
            }

            immediate_mode = self.flush_interval == 0
            next_active = {}
            next_meta = dict(self.connection_meta)
            next_active_ls = {}
            next_db_ls = dict(self._db_last_seen)
            if self._seen_option_day != day_bucket:
                seen_options = set()
            else:
                seen_options = set(self._seen_options) if immediate_mode else self._seen_options

            if immediate_mode:
                self._reset_pending_buffers()

            if self._pending_state is None:
                self._pending_state = new_state
            else:
                self._pending_state.update(new_state)

            round_changed = bool(
                upload_delta or download_delta or new_up_speed != prev_up_speed or new_down_speed != prev_down_speed
            )
            if upload_delta or download_delta:
                self._accumulate_pair(self._pending_traffic, now, upload_delta, download_delta)
                self._accumulate_pair(self._pending_traffic_15m, traffic_15m_ts, upload_delta, download_delta)

            for conn_id, item in unique_items:
                existing = known.get(conn_id)
                in_pending_insert = conn_id in self._pending_inserts
                db_existing = None
                if existing is None and not in_pending_insert:
                    db_existing = db_found.get(conn_id)
                    if db_existing is not None:
                        start_t, seen_t, up_t, down_t = db_existing
                        if conn_id in self._pending_updates:
                            upd_row = self._pending_updates[conn_id]
                            seen_t, up_t, down_t = upd_row[1], upd_row[19], upd_row[20]
                        elif conn_id in self._pending_hot_updates:
                            seen_t, up_t, down_t = self._pending_hot_updates[conn_id]
                        existing = (start_t, up_t, down_t)
                        next_db_ls[conn_id] = seen_t
                    next_meta.pop(conn_id, None)
                elif existing is None and in_pending_insert:
                    ins_row = self._pending_inserts[conn_id]
                    existing = (ins_row[1], ins_row[21], ins_row[22])
                    next_meta.pop(conn_id, None)

                need_parse_start = existing is None
                record = self._connection_record(
                    item, now, resolver, parse_start=need_parse_start, refresh_resolver=False
                )
                metadata = tuple(record[column] for column in self.CONNECTION_META_COLUMNS)

                opt_key = (day_bucket, record["protocol"], record["user"], record["config_name"])
                if (opt_key[1] or opt_key[2] or opt_key[3]) and opt_key not in seen_options:
                    seen_options.add(opt_key)
                    self._pending_options.add(opt_key)
                    round_changed = True

                if existing is not None:
                    existing_start, existing_upload, existing_download = existing
                    record["start_time"] = existing_start
                    connection_upload = (
                        record["upload"] - existing_upload
                        if record["upload"] >= existing_upload
                        else record["upload"]
                    )
                    connection_download = (
                        record["download"] - existing_download
                        if record["download"] >= existing_download
                        else record["download"]
                    )
                    meta_changed = next_meta.get(conn_id) != metadata
                    if in_pending_insert:
                        if meta_changed:
                            record["chains"] = self._serialize_chains(record["chains"])
                            self._pending_inserts[conn_id] = [record[col] for col in self.CONNECTION_COLUMNS]
                            next_meta[conn_id] = metadata
                            round_changed = True
                        else:
                            ins_row = self._pending_inserts[conn_id]
                            ins_row[2] = None
                            ins_row[3] = now
                            ins_row[4] = "active"
                            ins_row[21] = record["upload"]
                            ins_row[22] = record["download"]
                            if connection_upload or connection_download:
                                round_changed = True
                    elif meta_changed:
                        record["chains"] = self._serialize_chains(record["chains"])
                        self._pending_updates[conn_id] = [record[col] for col in self.CONNECTION_UPDATE_COLUMNS]
                        self._pending_hot_updates.pop(conn_id, None)
                        self._pending_closes.pop(conn_id, None)
                        next_meta[conn_id] = metadata
                        round_changed = True
                    else:
                        db_seen = next_db_ls.get(conn_id, -1)
                        # 0 增量活跃连接在 30s 内跳过 last_seen 落盘，降低稳态长连接写放大。
                        need_hot_write = bool(
                            connection_upload
                            or connection_download
                            or db_seen < 0
                            or now - db_seen >= IDLE_LAST_SEEN_SYNC_SECONDS
                        )
                        if need_hot_write:
                            if conn_id in self._pending_updates:
                                upd_row = self._pending_updates[conn_id]
                                upd_row[1] = now
                                upd_row[19] = record["upload"]
                                upd_row[20] = record["download"]
                            else:
                                self._pending_hot_updates[conn_id] = (now, record["upload"], record["download"])
                            round_changed = True
                else:
                    connection_upload = 0 if initial_snapshot else record["upload"]
                    connection_download = 0 if initial_snapshot else record["download"]
                    record["chains"] = self._serialize_chains(record["chains"])
                    self._pending_inserts[conn_id] = [record[col] for col in self.CONNECTION_COLUMNS]
                    next_meta[conn_id] = metadata
                    round_changed = True

                next_active[conn_id] = (record["start_time"], record["upload"], record["download"])
                next_active_ls[conn_id] = now

                if connection_upload or connection_download:
                    self._accumulate_pair(
                        self._pending_usage,
                        (usage_ts, record["source_ip"], record["config_name"], record["user"]),
                        connection_upload,
                        connection_download,
                    )
                    if record["destination"]:
                        self._accumulate_pair(
                            self._pending_dest,
                            (dest_ts, record["destination"]),
                            connection_upload,
                            connection_download,
                        )
                    self._accumulate_pair(
                        self._pending_flow,
                        (
                            flow_ts,
                            record["source_ip"],
                            record["config_name"],
                            record["outbound"],
                            record["host"] or record["destination"],
                        ),
                        connection_upload,
                        connection_download,
                    )

            for conn_id in known:
                if conn_id in active_ids:
                    continue
                round_changed = True
                latest_seen = self._active_last_seen.get(conn_id, now)
                if conn_id in self._pending_inserts:
                    # 同一刷盘窗口内新建又关闭的短连接直接合并为单次 closed INSERT。
                    ins_row = self._pending_inserts[conn_id]
                    ins_row[2] = now
                    ins_row[3] = max(ins_row[3], latest_seen)
                    ins_row[4] = "closed"
                else:
                    self._pending_closes[conn_id] = (now, latest_seen)
                next_meta.pop(conn_id, None)

            if round_changed:
                self._pending_has_data_change = True

            now_mono = time.monotonic()
            should_flush = (
                immediate_mode
                or (now_mono - self._last_flush_mono >= self.flush_interval)
                or (self._pending_item_count() >= MAX_PENDING_BUFFER)
            )

            if immediate_mode:
                try:
                    self._flush_locked(force_last_seen=False)
                except Exception:
                    self._reset_pending_buffers()
                    raise
                self.active_connections = next_active
                self.connection_meta = next_meta
                self._active_last_seen = next_active_ls
                # 仅保留仍活跃连接的 _db_last_seen；已刷盘的已在 _flush_locked 刷新。
                self._db_last_seen = {
                    cid: self._db_last_seen.get(cid, next_db_ls.get(cid, now))
                    for cid in next_active
                }
                self._seen_option_day = day_bucket
                self._seen_options = seen_options
            else:
                self.active_connections = next_active
                self.connection_meta = next_meta
                self._active_last_seen = next_active_ls
                self._db_last_seen = next_db_ls
                for key, value in new_state.items():
                    self._state_cache[key] = str(value)
                self._seen_option_day = day_bucket
                self._seen_options = seen_options
                if should_flush:
                    self._flush_locked(force_last_seen=False)

            last_cleanup = as_int(self._state_cache.get("last_cleanup"))
            if self._last_cleanup_mono is None:
                # 兼容 NTP 时钟回拨：若 last_cleanup 晚于当前墙钟也允许立即触发清理。
                if last_cleanup > now or now - last_cleanup >= 3600:
                    should_purge = True
            elif now_mono - self._last_cleanup_mono >= 3600:
                should_purge = True

        # 将过期数据清理拆出主采集事务并限额分批执行，失败不污染采集状态。
        if should_purge:
            self._run_scheduled_purge(now)

        return {
            "connections": len(active_ids),
            "upload": upload_delta,
            "download": download_delta,
        }

    def _delete_in_batches(self, table, where_sql, params, batch_size, max_batches=None, deadline_mono=None, on_batch=None):
        total_deleted = 0
        batches_run = 0
        completed = True
        sql = "DELETE FROM {table} WHERE rowid IN (SELECT rowid FROM {table} WHERE {where} LIMIT ?)".format(
            table=table, where=where_sql,
        )
        while True:
            if max_batches is not None and batches_run >= max_batches:
                completed = False
                break
            if deadline_mono is not None and batches_run > 0 and time.monotonic() >= deadline_mono:
                completed = False
                break
            with self.lock, self.db:
                deleted = self.db.execute(sql, tuple(params) + (batch_size,)).rowcount
            if deleted <= 0:
                break
            batches_run += 1
            total_deleted += deleted
            if on_batch is not None:
                on_batch()
            if deleted < batch_size:
                break
        return total_deleted, batches_run, completed

    def _checkpoint_passive(self):
        with self.lock:
            try:
                self.db.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchone()
            except sqlite3.Error:
                pass

    def _checkpoint_after_purge(self):
        with self.lock:
            try:
                row = self.db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
                busy = row[0] if row else 1
                if busy == 0:
                    try:
                        self.db.execute("PRAGMA incremental_vacuum({})".format(INCREMENTAL_VACUUM_PAGES))
                    except sqlite3.Error:
                        pass
                self._run_optimize()
                return busy == 0
            except sqlite3.Error:
                return False

    def _purge_batched(self, days, batch_size=PURGE_BATCH_SIZE, max_batches=None, budget_seconds=None, flush_first=True):
        if flush_first:
            self.flush()
        batch_size = max(1, as_int(batch_size, PURGE_BATCH_SIZE))
        cutoff = int(time.time()) - clamp(as_int(days, self.retention_days), 1, 3650) * 86400
        cutoff_15m = (cutoff // TRAFFIC_15M_BUCKET_SECONDS) * TRAFFIC_15M_BUCKET_SECONDS
        cutoff_day = (cutoff // OPTION_BUCKET_SECONDS) * OPTION_BUCKET_SECONDS
        deadline = (time.monotonic() + budget_seconds) if budget_seconds is not None else None
        remaining = max_batches
        total_batches = [0]
        completed = True

        def track_batch():
            total_batches[0] += 1
            self._scheduled_purge_batches += 1
            if self._scheduled_purge_batches >= PURGE_PASSIVE_CHECKPOINT_INTERVAL:
                self._scheduled_purge_batches = 0
                self._checkpoint_passive()

        specs = (
            ("samples", "traffic_samples", "ts < ?", (cutoff,)),
            ("traffic_15m", "traffic_15m", "ts < ?", (cutoff_15m,)),
            ("connections", "connections", "status != 'active' AND last_seen < ?", (cutoff,)),
            ("usage_samples", "usage_samples", "ts < ?", (cutoff,)),
            ("destination_samples", "destination_samples", "ts < ?", (cutoff,)),
            ("flow_samples", "flow_samples", "ts < ?", (cutoff,)),
            ("option_samples", "option_samples", "ts < ?", (cutoff_day,)),
        )
        counts = {key: 0 for key, *_ in specs}
        for key, table, where_sql, params in specs:
            if remaining is not None and remaining <= 0:
                completed = False
                break
            if deadline is not None and total_batches[0] > 0 and time.monotonic() >= deadline:
                completed = False
                break
            deleted, used, table_done = self._delete_in_batches(
                table,
                where_sql,
                params,
                batch_size,
                max_batches=remaining,
                deadline_mono=deadline,
                on_batch=track_batch,
            )
            counts[key] = deleted
            if remaining is not None:
                remaining -= used
            if not table_done:
                completed = False
                break

        any_deleted = any(counts.values())
        if any_deleted:
            with self.lock:
                self.data_version += 1
                self.purge_version += 1
        if completed and any_deleted:
            self._scheduled_purge_batches = 0
            self._checkpoint_after_purge()

        return {
            "samples": counts["samples"],
            "traffic_15m": counts["traffic_15m"],
            "usage_samples": counts["usage_samples"],
            "destination_samples": counts["destination_samples"],
            "flow_samples": counts["flow_samples"],
            "option_samples": counts["option_samples"],
            "connections": counts["connections"],
            "cutoff": cutoff,
            "completed": completed,
        }

    def _run_scheduled_purge(self, now):
        try:
            result = self._purge_batched(
                self.retention_days,
                batch_size=PURGE_BATCH_SIZE,
                max_batches=PURGE_SCHEDULED_MAX_BATCHES,
                budget_seconds=PURGE_SCHEDULED_BUDGET_SECONDS,
                flush_first=False,
            )
            if result.get("completed"):
                with self.lock, self.db:
                    self._state_set("last_cleanup", now)
                    self._state_cache["last_cleanup"] = str(now)
                    self._last_cleanup_mono = time.monotonic()
            return result
        except sqlite3.Error as error:
            # 定时清理异常仅记录日志，不向上抛出，避免污染 collector_connected 状态。
            sys.stderr.write("定时清理过期数据失败: {}\n".format(error))
            return None

    def purge(self, days, batch_size=PURGE_BATCH_SIZE):
        result = self._purge_batched(days, batch_size=batch_size, flush_first=True)
        result.pop("completed", None)
        return result

    @staticmethod
    def since_for_range(range_name):
        if range_name == "all":
            return 0
        return int(time.time()) - RANGES.get(range_name, RANGES["24h"])

    @staticmethod
    def time_window(range_name, start=None, end=None):
        now = int(time.time())
        if start or end:
            if not start or not end:
                raise ValueError("自定义时间段必须同时提供 start 和 end")
            since = parse_timestamp(start, None)
            until = parse_timestamp(end, None)
            if since is None or until is None:
                raise ValueError("start 或 end 时间格式无效")
            if since > until:
                raise ValueError("start 不能晚于 end")
            try:
                datetime.datetime.fromtimestamp(since, datetime.timezone.utc)
                datetime.datetime.fromtimestamp(until, datetime.timezone.utc)
            except (OSError, OverflowError, ValueError):
                raise ValueError("start 或 end 超出支持的时间范围")
            return since, until
        return AuditStore.since_for_range(range_name), now

    @staticmethod
    def _params_window(params):
        return AuditStore.time_window(
            params.get("range", ["24h"])[0],
            params.get("start", [None])[0],
            params.get("end", [None])[0],
        )

    @staticmethod
    def _traffic_15m_bounds(rdb, since, until):
        """若 traffic_15m 完整覆盖 [since, until]，返回 (left_full, right_full)，否则返回 None。"""
        if until - since < TRAFFIC_15M_BUCKET_SECONDS:
            return None
        row = rdb.execute("SELECT value FROM state WHERE key = 'traffic_15m_since'").fetchone()
        if not row:
            return None
        covered_since = as_int(row["value"], -1)
        if covered_since < 0 or since < covered_since:
            return None
        step = TRAFFIC_15M_BUCKET_SECONDS
        left_full = ((since + step - 1) // step) * step
        right_full = ((until + 1) // step) * step
        if left_full >= right_full:
            return None
        return left_full, right_full

    @staticmethod
    def _traffic_union_source(since, until, left_full, right_full):
        """拼装左边界原始秒表 + 中间 15 分钟 rollup + 右边界原始秒表，保证精确到秒。"""
        parts = []
        params = []
        if since < left_full:
            parts.append("SELECT ts, upload, download FROM traffic_samples WHERE ts BETWEEN ? AND ?")
            params.extend((since, left_full - 1))
        parts.append("SELECT ts, upload, download FROM traffic_15m WHERE ts BETWEEN ? AND ?")
        params.extend((left_full, right_full - TRAFFIC_15M_BUCKET_SECONDS))
        if right_full <= until:
            parts.append("SELECT ts, upload, download FROM traffic_samples WHERE ts BETWEEN ? AND ?")
            params.extend((right_full, until))
        return "(" + " UNION ALL ".join(parts) + ")", params

    def summary(self, range_name, start=None, end=None):
        rdb = self._reader()
        now = time.time()
        since, until = self.time_window(range_name, start, end)
        with self._read(), self._read_tx(rdb):
            bounds = self._traffic_15m_bounds(rdb, since, until)
            if bounds is not None:
                src_sql, src_params = self._traffic_union_source(since, until, bounds[0], bounds[1])
                totals = rdb.execute(
                    "SELECT COALESCE(SUM(upload), 0) AS upload, COALESCE(SUM(download), 0) AS download FROM "
                    + src_sql,
                    src_params,
                ).fetchone()
            else:
                totals = rdb.execute(
                    "SELECT COALESCE(SUM(upload), 0) AS upload, COALESCE(SUM(download), 0) AS download "
                    "FROM traffic_samples WHERE ts BETWEEN ? AND ?",
                    (since, until),
                ).fetchone()
            state = {
                row["key"]: row["value"]
                for row in rdb.execute(
                    "SELECT key, value FROM state WHERE key IN "
                    "('collector_sample_time', 'collector_sample_seconds', "
                    "'collector_upload_speed', 'collector_download_speed')"
                ).fetchall()
            }
            sample_time = float(state.get("collector_sample_time") or 0)
            sample_seconds = float(state.get("collector_sample_seconds") or 0)
            fresh = 0 <= now - sample_time <= max(10, min(sample_seconds, 60) * 3 + 2)
            upload_speed = as_int(state.get("collector_upload_speed")) if fresh else 0
            download_speed = as_int(state.get("collector_download_speed")) if fresh else 0
            counts = rdb.execute(
                "SELECT COUNT(*) AS total, "
                "SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END) AS active, "
                "COUNT(DISTINCT NULLIF(source_ip, '')) AS clients, "
                "COUNT(DISTINCT NULLIF(CASE WHEN host != '' THEN host ELSE destination END, '')) AS destinations "
                "FROM connections INDEXED BY idx_connections_last_seen "
                "WHERE start_time <= ? AND last_seen >= ?",
                (until, since),
            ).fetchone()
        return {
            "range": range_name,
            "start": utc_iso(since),
            "end": utc_iso(until),
            "upload": totals["upload"],
            "download": totals["download"],
            "total": totals["upload"] + totals["download"],
            "upload_speed": upload_speed,
            "download_speed": download_speed,
            "connections": counts["total"] or 0,
            "active_connections": counts["active"] or 0,
            "unique_clients": counts["clients"] or 0,
            "unique_destinations": counts["destinations"] or 0,
        }

    def timeseries(self, range_name, bucket=None, start=None, end=None):
        rdb = self._reader()
        since, until = self.time_window(range_name, start, end)
        default_buckets = {"1h": 60, "6h": 300, "24h": 900, "7d": 3600, "30d": 21600, "all": 86400}
        if start or end:
            duration = max(1, until - since)
            default_bucket = max(10, duration // 96)
        else:
            default_bucket = default_buckets.get(range_name, 900)
        bucket = clamp(as_int(bucket, default_bucket), 10, 604800)
        with self._read(), self._read_tx(rdb):
            bounds = (
                self._traffic_15m_bounds(rdb, since, until)
                if bucket >= TRAFFIC_15M_BUCKET_SECONDS and bucket % TRAFFIC_15M_BUCKET_SECONDS == 0
                else None
            )
            if bounds is not None:
                src_sql, src_params = self._traffic_union_source(since, until, bounds[0], bounds[1])
                rows = rdb.execute(
                    "SELECT (ts / ?) * ? AS bucket, SUM(upload) AS upload, SUM(download) AS download "
                    "FROM " + src_sql + " GROUP BY bucket ORDER BY bucket",
                    [bucket, bucket] + src_params,
                ).fetchall()
            else:
                rows = rdb.execute(
                    "SELECT (ts / ?) * ? AS bucket, SUM(upload) AS upload, SUM(download) AS download "
                    "FROM traffic_samples WHERE ts BETWEEN ? AND ? GROUP BY bucket ORDER BY bucket",
                    (bucket, bucket, since, until),
                ).fetchall()
        return {
            "bucket_seconds": bucket,
            "points": [
                {"ts": row["bucket"], "time": utc_iso(row["bucket"]), "upload": row["upload"], "download": row["download"]}
                for row in rows
            ],
        }

    def activity(self, range_name, timezone_offset=0, start=None, end=None):
        """Aggregate traffic by local weekday and hour for a compact heatmap."""
        rdb = self._reader()
        since, until = self.time_window(range_name, start, end)
        tz_minutes = clamp(as_int(timezone_offset, 0), -840, 840)
        shift_seconds = -tz_minutes * 60
        with self._read(), self._read_tx(rdb):
            bounds = self._traffic_15m_bounds(rdb, since, until) if tz_minutes % 15 == 0 else None
            if bounds is not None:
                src_sql, src_params = self._traffic_union_source(since, until, bounds[0], bounds[1])
                rows = rdb.execute(
                    "SELECT ((ts + ?) / 86400 + 4) % 7 AS weekday, "
                    "((ts + ?) / 3600) % 24 AS hour, "
                    "SUM(upload) AS upload, SUM(download) AS download "
                    "FROM " + src_sql + " GROUP BY weekday, hour ORDER BY weekday, hour",
                    [shift_seconds, shift_seconds] + src_params,
                ).fetchall()
            else:
                rows = rdb.execute(
                    "SELECT ((ts + ?) / 86400 + 4) % 7 AS weekday, "
                    "((ts + ?) / 3600) % 24 AS hour, "
                    "SUM(upload) AS upload, SUM(download) AS download "
                    "FROM traffic_samples WHERE ts BETWEEN ? AND ? GROUP BY weekday, hour ORDER BY weekday, hour",
                    (shift_seconds, shift_seconds, since, until),
                ).fetchall()
        return {
            "timezone_offset": -shift_seconds // 60,
            "cells": [
                {
                    "weekday": row["weekday"], "hour": row["hour"],
                    "upload": row["upload"], "download": row["download"],
                    "total": row["upload"] + row["download"],
                }
                for row in rows
            ],
        }

    def top_destinations(self, range_name, limit=8, start=None, end=None):
        rdb = self._reader()
        since, until = self.time_window(range_name, start, end)
        since = (since // DESTINATION_BUCKET_SECONDS) * DESTINATION_BUCKET_SECONDS
        until = (until // DESTINATION_BUCKET_SECONDS) * DESTINATION_BUCKET_SECONDS
        limit = clamp(as_int(limit, 8), 1, 50)
        with self._read():
            rows = rdb.execute(
                "SELECT destination AS name, SUM(upload) AS upload, SUM(download) AS download, 0 AS connections "
                "FROM destination_samples WHERE ts BETWEEN ? AND ? AND destination != '' GROUP BY destination "
                "ORDER BY (SUM(upload) + SUM(download)) DESC LIMIT ?",
                (since, until, limit),
            ).fetchall()
        return [dict(row) for row in rows]

    def traffic_flow(self, range_name, limit=12, start=None, end=None):
        """Aggregate the busiest connection paths seen inside a time window."""
        rdb = self._reader()
        since, until = self.time_window(range_name, start, end)
        since = (since // FLOW_BUCKET_SECONDS) * FLOW_BUCKET_SECONDS
        until = (until // FLOW_BUCKET_SECONDS) * FLOW_BUCKET_SECONDS
        limit = clamp(as_int(limit, 12), 1, 30)
        with self._read():
            rows = rdb.execute(
                "SELECT source_ip, config_name, route, target, "
                "SUM(upload) AS upload, SUM(download) AS download, "
                "SUM(upload) + SUM(download) AS total "
                "FROM flow_samples WHERE ts BETWEEN ? AND ? AND (upload + download) > 0 "
                "GROUP BY source_ip, config_name, route, target ORDER BY total DESC LIMIT ?",
                (since, until, limit),
            ).fetchall()
        return {
            "items": [
                {
                    "source": row["source_ip"] or "未知来源",
                    "config": row["config_name"] or "未识别",
                    "route": row["route"] or "其他路由",
                    "target": row["target"] or "未知目标",
                    "upload": row["upload"],
                    "download": row["download"],
                    "total": row["total"],
                }
                for row in rows
            ],
            "scope": "paths_sampled_in_window",
        }

    def options(self, range_name, start=None, end=None):
        rdb = self._reader()
        since, until = self.time_window(range_name, start, end)
        since_day = (since // OPTION_BUCKET_SECONDS) * OPTION_BUCKET_SECONDS
        until_day = (until // OPTION_BUCKET_SECONDS) * OPTION_BUCKET_SECONDS
        with self._read(), self._read_tx(rdb):
            opt_row = rdb.execute("SELECT value FROM state WHERE key = 'option_samples_since'").fetchone()
            use_rollup = (
                opt_row is not None
                and as_int(opt_row["value"], -1) >= 0
                and since_day >= as_int(opt_row["value"], until_day + 1)
            )
            if use_rollup:
                rows = rdb.execute(
                    "SELECT DISTINCT protocol, user, config_name FROM option_samples WHERE ts BETWEEN ? AND ?",
                    (since_day, until_day),
                ).fetchall()
            else:
                rows = rdb.execute(
                    "SELECT DISTINCT protocol, user, config_name FROM connections "
                    "INDEXED BY idx_connections_last_seen WHERE start_time <= ? AND last_seen >= ?",
                    (until, since),
                ).fetchall()
        protocols = set()
        users = set()
        configs = set()
        for row in rows:
            if row[0]:
                protocols.add(row[0])
            if row[1]:
                users.add(row[1])
            if row[2]:
                configs.add(row[2])
        return {"protocols": sorted(protocols), "users": sorted(users), "configs": sorted(configs)}

    @staticmethod
    def _connection_where(params, window=None):
        since, until = window if window is not None else AuditStore._params_window(params)
        clauses = ["start_time <= ?", "last_seen >= ?"]
        values = [until, since]
        for key, column in (("status", "status"), ("protocol", "protocol"), ("user", "user"), ("config", "config_name")):
            value = params.get(key, [""])[0].strip()
            if value:
                clauses.append(column + " = ?")
                values.append(value)
        search = params.get("search", [""])[0].strip()
        if search:
            pattern = "%{}%".format(search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_"))
            clauses.append(
                "(source_ip LIKE ? ESCAPE '\\' OR destination LIKE ? ESCAPE '\\' OR destination_ip LIKE ? ESCAPE '\\' "
                "OR host LIKE ? ESCAPE '\\' OR user LIKE ? ESCAPE '\\' OR inbound LIKE ? ESCAPE '\\' "
                "OR config_name LIKE ? ESCAPE '\\' OR process LIKE ? ESCAPE '\\')"
            )
            values.extend([pattern] * 8)
        return " AND ".join(clauses), values

    @staticmethod
    def _usage_where(params, window=None):
        since, until = window if window is not None else AuditStore._params_window(params)
        since = (since // USAGE_BUCKET_SECONDS) * USAGE_BUCKET_SECONDS
        until = (until // USAGE_BUCKET_SECONDS) * USAGE_BUCKET_SECONDS
        clauses = ["ts BETWEEN ? AND ?"]
        values = [since, until]
        for key, column in (("source_ip", "source_ip"), ("config", "config_name"), ("user", "user")):
            value = params.get(key, [""])[0].strip()
            if value:
                clauses.append(column + " = ?")
                values.append(value)
        config_search = params.get("config_search", [""])[0].strip()
        if config_search:
            pattern = "%{}%".format(config_search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_"))
            clauses.append("config_name LIKE ? ESCAPE '\\'")
            values.append(pattern)
        search = params.get("search", [""])[0].strip()
        if search:
            pattern = "%{}%".format(search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_"))
            clauses.append(
                "(source_ip LIKE ? ESCAPE '\\' OR config_name LIKE ? ESCAPE '\\' OR user LIKE ? ESCAPE '\\')"
            )
            values.extend([pattern] * 3)
        return " AND ".join(clauses), values

    @staticmethod
    def _usage_select():
        return (
            "SELECT source_ip, config_name, user, MIN(ts) AS first_seen, MAX(ts) AS last_seen, "
            "SUM(upload) AS upload, SUM(download) AS download, "
            "SUM(upload) + SUM(download) AS total FROM usage_samples WHERE "
        )

    @staticmethod
    def _usage_window_bounds(window):
        since = (window[0] // USAGE_BUCKET_SECONDS) * USAGE_BUCKET_SECONDS
        until = (window[1] // USAGE_BUCKET_SECONDS) * USAGE_BUCKET_SECONDS + USAGE_BUCKET_SECONDS - 1
        return since, until

    @staticmethod
    def _connection_counts_query(params, group_columns, window=None):
        raw_window = window if window is not None else AuditStore._params_window(params)
        since, until = AuditStore._usage_window_bounds(raw_window)
        clauses = ["start_time <= ?", "last_seen >= ?"]
        values = [until, since]
        for key, column in (("source_ip", "source_ip"), ("config", "config_name"), ("user", "user")):
            value = params.get(key, [""])[0].strip()
            if value:
                clauses.append(column + " = ?")
                values.append(value)
        config_search = params.get("config_search", [""])[0].strip()
        if config_search:
            pattern = "%{}%".format(config_search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_"))
            clauses.append("config_name LIKE ? ESCAPE '\\'")
            values.append(pattern)
        search = params.get("search", [""])[0].strip()
        if search:
            pattern = "%{}%".format(search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_"))
            clauses.append(
                "(source_ip LIKE ? ESCAPE '\\' OR config_name LIKE ? ESCAPE '\\' OR user LIKE ? ESCAPE '\\')"
            )
            values.extend([pattern] * 3)
        return (
            "SELECT " + ", ".join(group_columns) + ", COUNT(*) AS connections FROM connections "
            "INDEXED BY idx_connections_last_seen WHERE "
            + " AND ".join(clauses) + " GROUP BY " + ", ".join(group_columns),
            values,
        )

    @staticmethod
    def _identity_connection_counts(params, window=None):
        return AuditStore._connection_counts_query(params, ("source_ip", "config_name", "user"), window=window)

    def _connection_count_map(self, params, window=None):
        rdb = self._reader()
        query, values = self._identity_connection_counts(params, window=window)
        rows = rdb.execute(query, values).fetchall()
        return {(row["source_ip"], row["config_name"], row["user"]): row["connections"] for row in rows}

    def _page_identity_connection_counts(self, rdb, window, keys):
        """仅针对当前分页命中的身份键统计重叠连接数，避免把全表身份拉入内存 dict。"""
        counts = {}
        if not keys:
            return counts
        since, until = self._usage_window_bounds(window)
        unique_keys = list(dict.fromkeys(keys))
        # 每组 3 个绑定参数，250 组 = 750 参数，兼容 SQLite 旧版 999 参数上限。
        for start_idx in range(0, len(unique_keys), 250):
            chunk = unique_keys[start_idx:start_idx + 250]
            flat = [until, since]
            for ip, cfg, usr in chunk:
                flat.extend((ip, cfg, usr))
            if self.supports_row_values:
                tuples_sql = ",".join(["(?,?,?)"] * len(chunk))
                predicate = "(source_ip, config_name, user) IN (VALUES {})".format(tuples_sql)
            else:
                predicate = "(" + " OR ".join(
                    ["(source_ip = ? AND config_name = ? AND user = ?)"] * len(chunk)
                ) + ")"
            rows = rdb.execute(
                "SELECT source_ip, config_name, user, COUNT(*) AS connections FROM connections "
                "INDEXED BY idx_connections_last_seen WHERE start_time <= ? AND last_seen >= ? AND "
                + predicate
                + " GROUP BY source_ip, config_name, user",
                flat,
            ).fetchall()
            for row in rows:
                counts[(row["source_ip"], row["config_name"], row["user"])] = row["connections"]
        return counts

    def _page_config_connection_counts(self, rdb, params, window, config_names):
        """仅针对当前分页命中的配置文件统计重叠连接数（保留 source_ip/user/search 筛选）。"""
        counts = {}
        if not config_names:
            return counts
        since, until = self._usage_window_bounds(window)
        base_clauses = ["start_time <= ?", "last_seen >= ?"]
        base_values = [until, since]
        for key, column in (("source_ip", "source_ip"), ("user", "user")):
            value = params.get(key, [""])[0].strip()
            if value:
                base_clauses.append(column + " = ?")
                base_values.append(value)
        search = params.get("search", [""])[0].strip()
        if search:
            pattern = "%{}%".format(search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_"))
            base_clauses.append(
                "(source_ip LIKE ? ESCAPE '\\' OR config_name LIKE ? ESCAPE '\\' OR user LIKE ? ESCAPE '\\')"
            )
            base_values.extend([pattern] * 3)
        unique_names = list(dict.fromkeys(config_names))
        for start_idx in range(0, len(unique_names), UNSEEN_LOOKUP_CHUNK_SIZE):
            chunk = unique_names[start_idx:start_idx + UNSEEN_LOOKUP_CHUNK_SIZE]
            placeholders = ",".join(["?"] * len(chunk))
            rows = rdb.execute(
                "SELECT config_name, COUNT(*) AS connections FROM connections "
                "INDEXED BY idx_connections_last_seen WHERE "
                + " AND ".join(base_clauses)
                + " AND config_name IN ({}) GROUP BY config_name".format(placeholders),
                base_values + chunk,
            ).fetchall()
            for row in rows:
                counts[row["config_name"]] = row["connections"]
        return counts

    def client_usage(self, params):
        rdb = self._reader()
        window = self._params_window(params)
        where, values = self._usage_where(params, window=window)
        group = " GROUP BY source_ip, config_name, user"
        page = max(1, as_int(params.get("page", [1])[0], 1))
        limit = clamp(as_int(params.get("limit", [50])[0], 50), 1, 200)
        offset = (page - 1) * limit
        with self._read(), self._read_tx(rdb):
            if self.supports_window:
                rows = rdb.execute(
                    "SELECT source_ip, config_name, user, MIN(ts) AS first_seen, MAX(ts) AS last_seen, "
                    "SUM(upload) AS upload, SUM(download) AS download, "
                    "SUM(upload) + SUM(download) AS total, COUNT(*) OVER() AS _total "
                    "FROM usage_samples WHERE " + where + group
                    + " ORDER BY total DESC, source_ip LIMIT ? OFFSET ?",
                    values + [limit, offset],
                ).fetchall()
                if rows:
                    total = rows[0]["_total"]
                elif offset > 0:
                    total = rdb.execute(
                        "SELECT COUNT(*) FROM (SELECT DISTINCT source_ip, config_name, user "
                        "FROM usage_samples WHERE " + where + ")",
                        values,
                    ).fetchone()[0]
                else:
                    total = 0
            else:
                total = rdb.execute(
                    "SELECT COUNT(*) FROM (SELECT DISTINCT source_ip, config_name, user "
                    "FROM usage_samples WHERE " + where + ")",
                    values,
                ).fetchone()[0]
                rows = rdb.execute(
                    self._usage_select() + where + group + " ORDER BY total DESC, source_ip LIMIT ? OFFSET ?",
                    values + [limit, offset],
                ).fetchall()
            page_keys = [(row["source_ip"], row["config_name"], row["user"]) for row in rows]
            connection_counts = self._page_identity_connection_counts(rdb, window, page_keys)
        items = []
        for row in rows:
            item = dict(row)
            item.pop("_total", None)
            item["connections"] = connection_counts.get((item["source_ip"], item["config_name"], item["user"]), 0)
            item["first_seen_at"] = utc_iso(item["first_seen"])
            item["last_seen_at"] = utc_iso(item["last_seen"])
            items.append(item)
        return {
            "items": items, "page": page, "limit": limit, "total": total,
            "pages": max(1, (total + limit - 1) // limit), "bucket_seconds": USAGE_BUCKET_SECONDS,
        }

    def _config_connection_count_map(self, params, window=None):
        rdb = self._reader()
        query, values = self._connection_counts_query(params, ("config_name",), window=window)
        return {row["config_name"]: row["connections"] for row in rdb.execute(query, values).fetchall()}

    @staticmethod
    def _config_usage_select():
        return (
            "SELECT config_name, MIN(ts) AS first_seen, MAX(ts) AS last_seen, "
            "COUNT(DISTINCT NULLIF(source_ip, '')) AS clients, "
            "COUNT(DISTINCT NULLIF(user, '')) AS users, "
            "SUM(upload) AS upload, SUM(download) AS download, "
            "SUM(upload) + SUM(download) AS total FROM usage_samples WHERE "
        )

    def config_usage(self, params):
        rdb = self._reader()
        window = self._params_window(params)
        where, values = self._usage_where(params, window=window)
        group = " GROUP BY config_name"
        page = max(1, as_int(params.get("page", [1])[0], 1))
        limit = clamp(as_int(params.get("limit", [50])[0], 50), 1, 200)
        offset = (page - 1) * limit
        with self._read(), self._read_tx(rdb):
            grouped = rdb.execute(
                self._config_usage_select() + where + group + " ORDER BY total DESC, config_name", values
            ).fetchall()
            paged_rows = grouped[offset:offset + limit]
            page_configs = [row["config_name"] for row in paged_rows]
            connection_counts = self._page_config_connection_counts(rdb, params, window, page_configs)
        total = len(grouped)
        items = []
        for row in paged_rows:
            item = dict(row)
            item["connections"] = connection_counts.get(item["config_name"], 0)
            item["first_seen_at"] = utc_iso(item["first_seen"])
            item["last_seen_at"] = utc_iso(item["last_seen"])
            items.append(item)
        return {
            "items": items, "page": page, "limit": limit, "total": total,
            "pages": max(1, (total + limit - 1) // limit), "bucket_seconds": USAGE_BUCKET_SECONDS,
        }

    def connections(self, params):
        rdb = self._reader()
        window = self._params_window(params)
        where, values = self._connection_where(params, window=window)
        status_filter = params.get("status", [""])[0].strip()
        page = max(1, as_int(params.get("page", [1])[0], 1))
        limit = clamp(as_int(params.get("limit", [50])[0], 50), 1, 200)
        offset = (page - 1) * limit
        with self._read(), self._read_tx(rdb):
            count_index = (
                ""
                if (status_filter == "active" and self.supports_partial_index)
                else "INDEXED BY idx_connections_last_seen "
            )
            total = rdb.execute(
                "SELECT COUNT(*) FROM connections " + count_index + "WHERE " + where, values
            ).fetchone()[0]
            rows = self._connection_page(where, values, status_filter, limit, offset)
        items = []
        for row in rows:
            item = dict(row)
            item["start"] = utc_iso(item.pop("start_time"))
            item["end"] = utc_iso(item.pop("end_time"))
            item["last_seen_at"] = utc_iso(item["last_seen"])
            try:
                item["chains"] = json.loads(item["chains"])
            except (TypeError, ValueError):
                item["chains"] = []
            items.append(item)
        return {"items": items, "page": page, "limit": limit, "total": total, "pages": max(1, (total + limit - 1) // limit)}

    def _connection_page(self, where, values, status, limit, offset):
        """按 SQL 级 LIMIT/OFFSET 读取单页连接；活跃分支走部分索引并截断 LIMIT。"""
        rdb = self._reader()
        active_hint = "" if self.supports_partial_index else "INDEXED BY idx_connections_last_seen "

        def page_query(group, use_active_index=False):
            hint = active_hint if use_active_index else "INDEXED BY idx_connections_last_seen "
            return (
                "SELECT * FROM connections " + hint + "WHERE " + where + group
                + " ORDER BY last_seen DESC LIMIT ? OFFSET ?"
            )

        if status:
            return rdb.execute(
                page_query("", use_active_index=(status == "active")),
                values + [limit, offset],
            ).fetchall()
        active_count = rdb.execute(
            "SELECT COUNT(*) FROM connections " + active_hint + "WHERE " + where + " AND status = 'active'",
            values,
        ).fetchone()[0]
        if active_count <= offset:
            return rdb.execute(
                page_query(" AND status != 'active'"),
                values + [limit, offset - active_count],
            ).fetchall()
        active_limit = max(0, min(limit, active_count - offset))
        active = (
            rdb.execute(
                page_query(" AND status = 'active'", use_active_index=True),
                values + [active_limit, offset],
            ).fetchall()
            if active_limit > 0
            else []
        )
        remaining = limit - len(active)
        if remaining <= 0:
            return active
        finished = rdb.execute(
            page_query(" AND status != 'active'"),
            values + [remaining, 0],
        ).fetchall()
        return active + finished

    @staticmethod
    def _row_to_csv_values(row, columns, transform=None):
        if transform is not None:
            item = transform(row)
            return [sanitize_csv_cell(item.get(key)) for key in columns]
        return [sanitize_csv_cell(row[key]) for key in columns]

    @staticmethod
    def _write_tabular_export(rows, columns, export_format, output, transform=None):
        """统一的 CSV/JSON 流式导出实现，并对 CSV 单元格执行公式注入转义。"""
        if export_format == "csv":
            output.write(b"\xef\xbb\xbf")
            text_output = io.TextIOWrapper(output, encoding="utf-8", newline="")
            try:
                writer = csv.writer(text_output)
                writer.writerow(columns)
                for row in rows:
                    writer.writerow(AuditStore._row_to_csv_values(row, columns, transform))
                text_output.flush()
            finally:
                text_output.detach()
        else:
            output.write(b"[\n")
            first = True
            for row in rows:
                if not first:
                    output.write(b",\n")
                item = transform(row) if transform else dict(row)
                output.write(json.dumps(item, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
                first = False
            output.write(b"\n]\n")
        return output.tell()

    @staticmethod
    def _iter_formatted_export(batches, columns, export_format, transform=None):
        """按分批行集流式生成约 64KB 的字节块，避免导出大文件占用 /tmp。"""
        if export_format == "csv":
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(columns)
            head_bytes = b"\xef\xbb\xbf" + buf.getvalue().encode("utf-8")
            buf.seek(0)
            buf.truncate(0)
            pending = bytearray(head_bytes)
            for rows in batches:
                for row in rows:
                    writer.writerow(AuditStore._row_to_csv_values(row, columns, transform))
                    if buf.tell() >= EXPORT_CHUNK_TARGET_BYTES:
                        pending.extend(buf.getvalue().encode("utf-8"))
                        buf.seek(0)
                        buf.truncate(0)
                        yield bytes(pending)
                        pending.clear()
                if buf.tell() > 0:
                    pending.extend(buf.getvalue().encode("utf-8"))
                    buf.seek(0)
                    buf.truncate(0)
                if len(pending) >= EXPORT_CHUNK_TARGET_BYTES:
                    yield bytes(pending)
                    pending.clear()
            if pending:
                yield bytes(pending)
            return

        pending = bytearray(b"[\n")
        first = True
        for rows in batches:
            for row in rows:
                if not first:
                    pending.extend(b",\n")
                item = transform(row) if transform else dict(row)
                pending.extend(json.dumps(item, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
                first = False
                if len(pending) >= EXPORT_CHUNK_TARGET_BYTES:
                    yield bytes(pending)
                    pending.clear()
        pending.extend(b"\n]\n")
        yield bytes(pending)

    def _iter_connection_export_batches(self, params, window, batch_size):
        where, values = self._connection_where(params, window=window)
        cols_sql = ",".join(self.CONNECTION_COLUMNS)
        cursor_seen = None
        cursor_rowid = None
        while True:
            rdb = self._reader()
            with self._read(), self._read_tx(rdb):
                if cursor_seen is None:
                    sql = (
                        "SELECT rowid AS _export_rowid, " + cols_sql
                        + " FROM connections INDEXED BY idx_connections_last_seen WHERE " + where
                        + " ORDER BY last_seen DESC, rowid DESC LIMIT ?"
                    )
                    rows = rdb.execute(sql, values + [batch_size]).fetchall()
                else:
                    sql = (
                        "SELECT rowid AS _export_rowid, " + cols_sql
                        + " FROM connections INDEXED BY idx_connections_last_seen WHERE " + where
                        + " AND (last_seen < ? OR (last_seen = ? AND rowid < ?)) "
                        + "ORDER BY last_seen DESC, rowid DESC LIMIT ?"
                    )
                    rows = rdb.execute(
                        sql, values + [cursor_seen, cursor_seen, cursor_rowid, batch_size]
                    ).fetchall()
            if not rows:
                break
            last_row = rows[-1]
            cursor_seen = last_row["last_seen"]
            cursor_rowid = last_row["_export_rowid"]
            yield rows
            if len(rows) < batch_size:
                break

    def _iter_usage_export_batches(self, params, window, batch_size):
        where, values = self._usage_where(params, window=window)
        query = (
            self._usage_select() + where
            + " GROUP BY source_ip, config_name, user ORDER BY total DESC, source_ip LIMIT ? OFFSET ?"
        )
        offset = 0
        while True:
            rdb = self._reader()
            with self._read(), self._read_tx(rdb):
                rows = rdb.execute(query, values + [batch_size, offset]).fetchall()
                if not rows:
                    break
                keys = [(row["source_ip"], row["config_name"], row["user"]) for row in rows]
                counts = self._page_identity_connection_counts(rdb, window, keys)
            enriched = []
            for row in rows:
                item = dict(row)
                item["connections"] = counts.get((item["source_ip"], item["config_name"], item["user"]), 0)
                enriched.append(item)
            yield enriched
            if len(rows) < batch_size:
                break
            offset += len(rows)

    def _iter_config_usage_export_batches(self, params, window, batch_size):
        where, values = self._usage_where(params, window=window)
        query = (
            self._config_usage_select() + where
            + " GROUP BY config_name ORDER BY total DESC, config_name LIMIT ? OFFSET ?"
        )
        offset = 0
        while True:
            rdb = self._reader()
            with self._read(), self._read_tx(rdb):
                rows = rdb.execute(query, values + [batch_size, offset]).fetchall()
                if not rows:
                    break
                names = [row["config_name"] for row in rows]
                counts = self._page_config_connection_counts(rdb, params, window, names)
            enriched = []
            for row in rows:
                item = dict(row)
                item["connections"] = counts.get(item["config_name"], 0)
                enriched.append(item)
            yield enriched
            if len(rows) < batch_size:
                break
            offset += len(rows)

    def iter_export_chunks(self, params, export_format, usage=False, config_usage=False, batch_size=EXPORT_BATCH_SIZE):
        """分批流式导出 CSV/JSON 字节块，每批之间释放读事务与读槽位。"""
        batch_size = max(1, as_int(batch_size, EXPORT_BATCH_SIZE))
        window = self._params_window(params)
        if config_usage:
            return self._iter_formatted_export(
                self._iter_config_usage_export_batches(params, window, batch_size),
                self.CONFIG_USAGE_EXPORT_COLUMNS,
                export_format,
                transform=lambda item: item,
            )
        if usage:
            return self._iter_formatted_export(
                self._iter_usage_export_batches(params, window, batch_size),
                self.USAGE_EXPORT_COLUMNS,
                export_format,
                transform=lambda item: item,
            )
        cols = self.CONNECTION_COLUMNS

        def strip_rowid(row):
            return {key: row[key] for key in cols}

        return self._iter_formatted_export(
            self._iter_connection_export_batches(params, window, batch_size),
            cols,
            export_format,
            transform=strip_rowid if export_format == "json" else None,
        )

    def write_export(self, params, export_format, output):
        for chunk in self.iter_export_chunks(params, export_format):
            output.write(chunk)
        return output.tell()

    def write_usage_export(self, params, export_format, output):
        for chunk in self.iter_export_chunks(params, export_format, usage=True):
            output.write(chunk)
        return output.tell()

    def write_config_usage_export(self, params, export_format, output):
        for chunk in self.iter_export_chunks(params, export_format, config_usage=True):
            output.write(chunk)
        return output.tell()
