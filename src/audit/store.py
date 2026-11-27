"""SQLite storage, aggregation queries, and CSV/JSON export for sing-box audit."""

import contextlib
import csv
import datetime
import glob
import io
import json
import os
import re
import sqlite3
import sys
import threading
import time


SERVICE_VERSION = "1.4.0"
USAGE_BUCKET_SECONDS = 60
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
SQLITE_MMAP_BYTES = 256 * 1024 * 1024
SQLITE_FALLBACK_CACHE_KIB = 32 * 1024
STORE_READ_SLOTS = 6
STORE_READ_SLOT_WAIT = 2.0
STORE_READ_LOCK_WAIT = 3.0
STORE_CLOSE_LOCK_WAIT = 5.0
# 分批清理单次事务删除上限，避免历史数据量较大时长时间持锁阻塞采集。
PURGE_BATCH_SIZE = 5000
# CSV 公式注入防护前缀字符集合（Excel / LibreOffice 可能将其解释为公式）。
CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def utc_iso(timestamp):
    if not timestamp:
        return None
    return datetime.datetime.fromtimestamp(int(timestamp), datetime.timezone.utc).isoformat().replace("+00:00", "Z")


def parse_timestamp(value, fallback):
    if not value:
        return fallback
    if isinstance(value, (int, float)):
        return int(value)
    if re.fullmatch(r"[0-9]+", str(value)):
        return int(value)
    match = re.match(
        r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:?\d{2})?$",
        str(value),
    )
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

    def resolve(self, inbound, api_user):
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
    CLOSE_CONNECTION_SQL = "UPDATE connections SET status = 'closed', end_time = ? WHERE id = ?"
    STATE_WRITE_SQL = "INSERT OR REPLACE INTO state(key, value) VALUES (?, ?)"
    USAGE_EXPORT_COLUMNS = (
        "source_ip", "config_name", "user", "first_seen", "last_seen",
        "connections", "upload", "download", "total",
    )
    CONFIG_USAGE_EXPORT_COLUMNS = (
        "config_name", "first_seen", "last_seen", "clients", "users",
        "connections", "upload", "download", "total",
    )

    def __init__(self, database, retention_days):
        database_dir = os.path.dirname(os.path.abspath(database))
        os.makedirs(database_dir, mode=0o750, exist_ok=True)
        self.database = database
        self.retention_days = clamp(as_int(retention_days, 90), 1, 3650)
        self.lock = threading.RLock()
        self.read_slots = threading.BoundedSemaphore(STORE_READ_SLOTS)
        self.supports_upsert = sqlite3.sqlite_version_info >= (3, 24, 0)
        self.db = sqlite3.connect(database, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=NORMAL")
        self.db.execute("PRAGMA busy_timeout=5000")
        self._open_read_cache()
        self.local = threading.local()
        self.connection_meta = {}
        # 活跃连接基线内存缓存：{id: (start_time, upload, download)}，启动时加载一次。
        self.active_connections = {}
        self._migrate()
        self._load_active_connections()
        try:
            os.chmod(database, 0o640)
        except OSError:
            pass

    def _open_read_cache(self, connection=None):
        connection = connection or self.db
        try:
            row = connection.execute("PRAGMA mmap_size={}".format(SQLITE_MMAP_BYTES)).fetchone()
            mapped = row[0] if row else 0
        except sqlite3.Error:
            mapped = 0
        if not mapped:
            connection.execute("PRAGMA cache_size=-{}".format(SQLITE_FALLBACK_CACHE_KIB))

    def _reader(self):
        """Return this thread's read-only connection, opening it on first use."""
        connection = getattr(self.local, "connection", None)
        if connection is None:
            connection = sqlite3.connect(self.database)
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA query_only=ON")
            connection.execute("PRAGMA busy_timeout=5000")
            self._open_read_cache(connection)
            self.local.connection = connection
        return connection

    def release_reader(self):
        connection = getattr(self.local, "connection", None)
        if connection is None:
            return
        self.local.connection = None
        try:
            connection.close()
        except sqlite3.Error:
            pass

    def _migrate(self):
        with self.lock, self.db:
            self.db.executescript(
                """
                CREATE TABLE IF NOT EXISTS traffic_samples (
                    ts INTEGER PRIMARY KEY,
                    upload INTEGER NOT NULL DEFAULT 0,
                    download INTEGER NOT NULL DEFAULT 0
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
                CREATE INDEX IF NOT EXISTS idx_connections_start_time ON connections(start_time);
                CREATE INDEX IF NOT EXISTS idx_connections_status ON connections(status);
                CREATE INDEX IF NOT EXISTS idx_connections_user ON connections(user);
                CREATE INDEX IF NOT EXISTS idx_connections_host ON connections(host);
                CREATE INDEX IF NOT EXISTS idx_usage_samples_source_ip ON usage_samples(source_ip, ts);
                CREATE INDEX IF NOT EXISTS idx_usage_samples_config_name ON usage_samples(config_name, ts);
                CREATE INDEX IF NOT EXISTS idx_usage_samples_user ON usage_samples(user, ts);
                DROP INDEX IF EXISTS idx_usage_samples_ts;
                DROP INDEX IF EXISTS idx_destination_samples_ts;
                """
            )
            columns = {row[1] for row in self.db.execute("PRAGMA table_info(connections)").fetchall()}
            if "config_name" not in columns:
                self.db.execute("ALTER TABLE connections ADD COLUMN config_name TEXT NOT NULL DEFAULT ''")
            self.db.execute("UPDATE connections SET config_name = inbound WHERE config_name = '' AND inbound != ''")
            self.db.execute("CREATE INDEX IF NOT EXISTS idx_connections_config_name ON connections(config_name)")

    def _load_active_connections(self):
        with self.lock:
            rows = self.db.execute(
                "SELECT id, start_time, upload, download FROM connections WHERE status = 'active'"
            ).fetchall()
            self.active_connections = {
                row["id"]: (row["start_time"], row["upload"], row["download"])
                for row in rows
            }

    def close(self):
        self.release_reader()
        if not self.lock.acquire(timeout=STORE_CLOSE_LOCK_WAIT):
            sys.stderr.write("关闭数据库超时, 跳过 (下次启动由 WAL 恢复)\n")
            return
        try:
            self.db.close()
        finally:
            self.lock.release()

    @contextlib.contextmanager
    def _read(self):
        """Admission control for a dashboard read."""
        if not self.read_slots.acquire(timeout=STORE_READ_SLOT_WAIT):
            raise StoreBusy("审计服务繁忙, 请稍后重试")
        try:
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
    def _connection_record(connection, now, resolver=None):
        metadata = connection.get("metadata") or {}
        chains = connection.get("chains") or []
        if not isinstance(chains, list):
            chains = [str(chains)]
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
        config_name, user = resolver.resolve(inbound, api_user) if resolver else (inbound, api_user)
        destination_ip = str(metadata.get("destinationIP") or metadata.get("remoteDestination") or "")
        host = str(metadata.get("host") or metadata.get("sniffHost") or "")
        destination = host or destination_ip
        outbound = str(chains[0]) if chains else ""
        return {
            "id": str(connection.get("id") or ""),
            "start_time": min(parse_timestamp(connection.get("start"), now), now),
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
            "chains": json.dumps(chains, ensure_ascii=False, separators=(",", ":")),
            "rule": str(connection.get("rule") or ""),
            "upload": max(0, as_int(connection.get("upload"))),
            "download": max(0, as_int(connection.get("download"))),
        }

    def capture(self, snapshot, resolver=None):
        sampled_at = time.time()
        now = int(sampled_at)
        connections = snapshot.get("connections") or []
        upload_total = max(0, as_int(snapshot.get("uploadTotal")))
        download_total = max(0, as_int(snapshot.get("downloadTotal")))
        active_ids = set()
        usage_deltas = {}
        destination_deltas = {}
        flow_deltas = {}
        connection_updates = []
        connection_hot_updates = []
        connection_inserts = []
        should_purge = False

        with self.lock:
            next_active = {}
            next_meta = dict(self.connection_meta)
            with self.db:
                state = self._state_all()
                old_upload = state.get("collector_upload_total")
                old_download = state.get("collector_download_total")
                previous_sample = float(state.get("collector_sample_time") or state.get("collector_last_success") or sampled_at)
                sample_seconds = max(0.0, sampled_at - previous_sample)
                initial_snapshot = old_upload is None and old_download is None
                upload_delta = 0 if old_upload is None else (upload_total - as_int(old_upload) if upload_total >= as_int(old_upload) else upload_total)
                download_delta = 0 if old_download is None else (download_total - as_int(old_download) if download_total >= as_int(old_download) else download_total)
                upload_delta = max(0, upload_delta)
                download_delta = max(0, download_delta)
                self._state_write({
                    "collector_upload_speed": int(upload_delta / sample_seconds) if sample_seconds else 0,
                    "collector_download_speed": int(download_delta / sample_seconds) if sample_seconds else 0,
                    "collector_sample_seconds": sample_seconds,
                    "collector_sample_time": sampled_at,
                    "collector_upload_total": upload_total,
                    "collector_download_total": download_total,
                    "collector_last_success": now,
                })
                row = self.db.execute("SELECT upload, download FROM traffic_samples WHERE ts = ?", (now,)).fetchone()
                if row:
                    upload_delta += row["upload"]
                    download_delta += row["download"]
                self.db.execute(
                    "INSERT OR REPLACE INTO traffic_samples(ts, upload, download) VALUES (?, ?, ?)",
                    (now, upload_delta, download_delta),
                )

                known = self.active_connections

                for connection in connections:
                    record = self._connection_record(connection, now, resolver)
                    if not record["id"]:
                        continue
                    conn_id = record["id"]
                    active_ids.add(conn_id)
                    metadata = tuple(record[column] for column in self.CONNECTION_META_COLUMNS)
                    existing = known.get(conn_id)
                    if existing is None:
                        # 新连接或曾经 closed 后重新出现的连接，仅对未命中缓存的 id 做单行主键查询。
                        db_row = self.db.execute(
                            "SELECT start_time, upload, download FROM connections WHERE id = ?", (conn_id,)
                        ).fetchone()
                        if db_row:
                            existing = (db_row["start_time"], db_row["upload"], db_row["download"])
                        next_meta.pop(conn_id, None)
                    if existing is not None:
                        existing_start, existing_upload, existing_download = existing
                        record["start_time"] = existing_start
                        connection_upload = record["upload"] - existing_upload if record["upload"] >= existing_upload else record["upload"]
                        connection_download = record["download"] - existing_download if record["download"] >= existing_download else record["download"]
                        if next_meta.get(conn_id) == metadata:
                            connection_hot_updates.append(
                                [record[column] for column in self.CONNECTION_HOT_COLUMNS] + [conn_id]
                            )
                        else:
                            next_meta[conn_id] = metadata
                            connection_updates.append(
                                [record[column] for column in self.CONNECTION_UPDATE_COLUMNS] + [conn_id]
                            )
                    else:
                        connection_upload = 0 if initial_snapshot else record["upload"]
                        connection_download = 0 if initial_snapshot else record["download"]
                        connection_inserts.append([record[column] for column in self.CONNECTION_COLUMNS])
                        next_meta[conn_id] = metadata
                    next_active[conn_id] = (record["start_time"], record["upload"], record["download"])
                    if connection_upload or connection_download:
                        usage_key = (record["source_ip"], record["config_name"], record["user"])
                        old_usage = usage_deltas.get(usage_key, (0, 0))
                        usage_deltas[usage_key] = (old_usage[0] + connection_upload, old_usage[1] + connection_download)
                        if record["destination"]:
                            old_destination = destination_deltas.get(record["destination"], (0, 0))
                            destination_deltas[record["destination"]] = (
                                old_destination[0] + connection_upload, old_destination[1] + connection_download,
                            )
                        flow_key = (
                            record["source_ip"], record["config_name"], record["outbound"],
                            record["host"] or record["destination"],
                        )
                        old_flow = flow_deltas.get(flow_key, (0, 0))
                        flow_deltas[flow_key] = (old_flow[0] + connection_upload, old_flow[1] + connection_download)

                if connection_hot_updates:
                    self.db.executemany(self.CONNECTION_HOT_UPDATE_SQL, connection_hot_updates)
                if connection_updates:
                    self.db.executemany(self.CONNECTION_UPDATE_SQL, connection_updates)
                if connection_inserts:
                    self.db.executemany(self.CONNECTION_INSERT_SQL, connection_inserts)

                if usage_deltas:
                    usage_ts = (now // USAGE_BUCKET_SECONDS) * USAGE_BUCKET_SECONDS
                    usage_rows = [
                        (usage_ts, source_ip, config_name, user, sample_upload, sample_download)
                        for (source_ip, config_name, user), (sample_upload, sample_download) in usage_deltas.items()
                    ]
                    if self.supports_upsert:
                        self.db.executemany(self.USAGE_UPSERT_SQL, usage_rows)
                    else:
                        self.db.executemany(self.USAGE_ADD_SQL, [
                            (sample_upload, sample_download, ts, source_ip, config_name, user)
                            for ts, source_ip, config_name, user, sample_upload, sample_download in usage_rows
                        ])
                        self.db.executemany(self.USAGE_INSERT_SQL, usage_rows)
                if destination_deltas:
                    destination_ts = (now // DESTINATION_BUCKET_SECONDS) * DESTINATION_BUCKET_SECONDS
                    destination_rows = [
                        (destination_ts, destination, sample_upload, sample_download)
                        for destination, (sample_upload, sample_download) in destination_deltas.items()
                    ]
                    if self.supports_upsert:
                        self.db.executemany(self.DESTINATION_UPSERT_SQL, destination_rows)
                    else:
                        self.db.executemany(self.DESTINATION_ADD_SQL, [
                            (sample_upload, sample_download, ts, destination)
                            for ts, destination, sample_upload, sample_download in destination_rows
                        ])
                        self.db.executemany(self.DESTINATION_INSERT_SQL, destination_rows)
                if flow_deltas:
                    flow_ts = (now // FLOW_BUCKET_SECONDS) * FLOW_BUCKET_SECONDS
                    flow_rows = [
                        (flow_ts, source_ip, config_name, route, target, sample_upload, sample_download)
                        for (source_ip, config_name, route, target), (sample_upload, sample_download) in flow_deltas.items()
                    ]
                    if self.supports_upsert:
                        self.db.executemany(self.FLOW_UPSERT_SQL, flow_rows)
                    else:
                        self.db.executemany(self.FLOW_ADD_SQL, [
                            (sample_upload, sample_download, ts, source_ip, config_name, route, target)
                            for ts, source_ip, config_name, route, target, sample_upload, sample_download in flow_rows
                        ])
                        self.db.executemany(self.FLOW_INSERT_SQL, flow_rows)

                stale = [(now, connection_id) for connection_id in known if connection_id not in active_ids]
                if stale:
                    self.db.executemany(self.CLOSE_CONNECTION_SQL, stale)
                    for _end_time, connection_id in stale:
                        next_meta.pop(connection_id, None)

                last_cleanup = as_int(state.get("last_cleanup"))
                if now - last_cleanup >= 3600:
                    should_purge = True

            # 仅在数据库事务成功提交后更新内存基线与元数据缓存，确保回滚时内存与库一致。
            self.active_connections = next_active
            self.connection_meta = next_meta

        # 将过期数据清理拆出主采集事务并分批执行，避免大删除阻塞写入与 WAL 膨胀。
        if should_purge:
            self._run_scheduled_purge(now)

        return {
            "connections": len(active_ids),
            "upload": upload_delta,
            "download": download_delta,
        }

    def _delete_in_batches(self, table, where_sql, params, batch_size):
        total_deleted = 0
        sql = "DELETE FROM {table} WHERE rowid IN (SELECT rowid FROM {table} WHERE {where} LIMIT ?)".format(
            table=table, where=where_sql,
        )
        while True:
            with self.lock, self.db:
                deleted = self.db.execute(sql, tuple(params) + (batch_size,)).rowcount
            if deleted <= 0:
                break
            total_deleted += deleted
            if deleted < batch_size:
                break
        return total_deleted

    def _checkpoint_after_purge(self):
        with self.lock:
            try:
                self.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                self.db.execute("PRAGMA optimize")
            except sqlite3.Error:
                pass

    def _purge_batched(self, days, batch_size=PURGE_BATCH_SIZE):
        batch_size = max(1, as_int(batch_size, PURGE_BATCH_SIZE))
        cutoff = int(time.time()) - clamp(as_int(days, self.retention_days), 1, 3650) * 86400
        samples = self._delete_in_batches("traffic_samples", "ts < ?", (cutoff,), batch_size)
        connections = self._delete_in_batches(
            "connections", "status != 'active' AND last_seen < ?", (cutoff,), batch_size
        )
        usage_samples = self._delete_in_batches("usage_samples", "ts < ?", (cutoff,), batch_size)
        destination_samples = self._delete_in_batches("destination_samples", "ts < ?", (cutoff,), batch_size)
        flow_samples = self._delete_in_batches("flow_samples", "ts < ?", (cutoff,), batch_size)
        if samples or connections or usage_samples or destination_samples or flow_samples:
            self._checkpoint_after_purge()
        return {
            "samples": samples, "usage_samples": usage_samples, "destination_samples": destination_samples,
            "flow_samples": flow_samples, "connections": connections, "cutoff": cutoff,
        }

    def _run_scheduled_purge(self, now):
        result = self._purge_batched(self.retention_days)
        with self.lock, self.db:
            self._state_set("last_cleanup", now)
        return result

    def purge(self, days, batch_size=PURGE_BATCH_SIZE):
        return self._purge_batched(days, batch_size=batch_size)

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

    def summary(self, range_name, start=None, end=None):
        rdb = self._reader()
        now = time.time()
        since, until = self.time_window(range_name, start, end)
        with self._read():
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
        with self._read():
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
        shift_seconds = -clamp(as_int(timezone_offset, 0), -840, 840) * 60
        with self._read():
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
                "FROM destination_samples WHERE ts BETWEEN ? AND ? GROUP BY destination HAVING destination != '' "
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
                "SELECT "
                "COALESCE(NULLIF(source_ip, ''), '未知来源') AS source, "
                "COALESCE(NULLIF(config_name, ''), '未识别') AS config, "
                "COALESCE(NULLIF(route, ''), '其他路由') AS route, "
                "COALESCE(NULLIF(target, ''), '未知目标') AS target, "
                "SUM(upload) AS upload, SUM(download) AS download, "
                "SUM(upload) + SUM(download) AS total "
                "FROM flow_samples WHERE ts BETWEEN ? AND ? AND (upload + download) > 0 "
                "GROUP BY source, config, route, target ORDER BY total DESC LIMIT ?",
                (since, until, limit),
            ).fetchall()
        return {
            "items": [dict(row) for row in rows],
            "scope": "paths_sampled_in_window",
        }

    def options(self, range_name, start=None, end=None):
        rdb = self._reader()
        since, until = self.time_window(range_name, start, end)
        with self._read():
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
    def _connection_where(params):
        since, until = AuditStore._params_window(params)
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
    def _usage_where(params):
        since, until = AuditStore._params_window(params)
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
    def _connection_counts_query(params, group_columns):
        since, until = AuditStore._params_window(params)
        since = (since // USAGE_BUCKET_SECONDS) * USAGE_BUCKET_SECONDS
        until = (until // USAGE_BUCKET_SECONDS) * USAGE_BUCKET_SECONDS + USAGE_BUCKET_SECONDS - 1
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
    def _identity_connection_counts(params):
        return AuditStore._connection_counts_query(params, ("source_ip", "config_name", "user"))

    def _connection_count_map(self, params):
        rdb = self._reader()
        query, values = self._identity_connection_counts(params)
        rows = rdb.execute(query, values).fetchall()
        return {(row["source_ip"], row["config_name"], row["user"]): row["connections"] for row in rows}

    def client_usage(self, params):
        rdb = self._reader()
        where, values = self._usage_where(params)
        group = " GROUP BY source_ip, config_name, user"
        page = max(1, as_int(params.get("page", [1])[0], 1))
        limit = clamp(as_int(params.get("limit", [50])[0], 50), 1, 200)
        offset = (page - 1) * limit
        with self._read():
            connection_counts = self._connection_count_map(params)
            total = rdb.execute(
                "SELECT COUNT(*) FROM (SELECT DISTINCT source_ip, config_name, user "
                "FROM usage_samples WHERE " + where + ")", values
            ).fetchone()[0]
            rows = rdb.execute(
                self._usage_select() + where + group + " ORDER BY total DESC, source_ip LIMIT ? OFFSET ?",
                values + [limit, offset],
            ).fetchall()
        items = []
        for row in rows:
            item = dict(row)
            item["connections"] = connection_counts.get((item["source_ip"], item["config_name"], item["user"]), 0)
            item["first_seen_at"] = utc_iso(item["first_seen"])
            item["last_seen_at"] = utc_iso(item["last_seen"])
            items.append(item)
        return {
            "items": items, "page": page, "limit": limit, "total": total,
            "pages": max(1, (total + limit - 1) // limit), "bucket_seconds": USAGE_BUCKET_SECONDS,
        }

    def _config_connection_count_map(self, params):
        rdb = self._reader()
        query, values = self._connection_counts_query(params, ("config_name",))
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
        where, values = self._usage_where(params)
        group = " GROUP BY config_name"
        page = max(1, as_int(params.get("page", [1])[0], 1))
        limit = clamp(as_int(params.get("limit", [50])[0], 50), 1, 200)
        offset = (page - 1) * limit
        with self._read():
            connection_counts = self._config_connection_count_map(params)
            grouped = rdb.execute(
                self._config_usage_select() + where + group + " ORDER BY total DESC, config_name", values
            ).fetchall()
        total = len(grouped)
        items = []
        for row in grouped[offset:offset + limit]:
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
        where, values = self._connection_where(params)
        page = max(1, as_int(params.get("page", [1])[0], 1))
        limit = clamp(as_int(params.get("limit", [50])[0], 50), 1, 200)
        offset = (page - 1) * limit
        with self._read():
            total = rdb.execute(
                "SELECT COUNT(*) FROM connections INDEXED BY idx_connections_last_seen WHERE " + where, values
            ).fetchone()[0]
            rows = self._connection_page(where, values, params.get("status", [""])[0].strip(), limit, offset)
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
        """按 SQL 级 LIMIT/OFFSET 读取单页连接，避免深分页把前 offset 条全量拉入内存。"""
        rdb = self._reader()

        def page_query(group):
            return (
                "SELECT * FROM connections INDEXED BY idx_connections_last_seen WHERE " + where + group
                + " ORDER BY last_seen DESC LIMIT ? OFFSET ?"
            )

        if status:
            return rdb.execute(page_query(""), values + [limit, offset]).fetchall()
        active_count = rdb.execute(
            "SELECT COUNT(*) FROM connections INDEXED BY idx_connections_last_seen WHERE "
            + where + " AND status = 'active'",
            values,
        ).fetchone()[0]
        if offset >= active_count:
            return rdb.execute(
                page_query(" AND status != 'active'"),
                values + [limit, offset - active_count],
            ).fetchall()
        active = rdb.execute(
            page_query(" AND status = 'active'"),
            values + [limit, offset],
        ).fetchall()
        remaining = limit - len(active)
        if remaining <= 0:
            return active
        finished = rdb.execute(
            page_query(" AND status != 'active'"),
            values + [remaining, 0],
        ).fetchall()
        return active + finished

    @staticmethod
    def _write_tabular_export(rows, columns, export_format, output, transform=None):
        """统一的 CSV/JSON 流式导出实现，并对 CSV 单元格执行公式注入转义。"""
        if export_format == "csv":
            output.write(b"\xef\xbb\xbf")
            text_output = io.TextIOWrapper(output, encoding="utf-8", newline="", write_through=True)
            writer = csv.DictWriter(text_output, fieldnames=list(columns), extrasaction="ignore")
            writer.writeheader()
            for row in rows:
                item = transform(row) if transform else dict(row)
                safe_item = {key: sanitize_csv_cell(item.get(key)) for key in columns}
                writer.writerow(safe_item)
            text_output.flush()
            text_output.detach()
        else:
            output.write(b"[\n")
            first = True
            for row in rows:
                if not first:
                    output.write(b",\n")
                item = transform(row) if transform else dict(row)
                output.write(json.dumps(item, ensure_ascii=False).encode("utf-8"))
                first = False
            output.write(b"\n]\n")
        return output.tell()

    def write_export(self, params, export_format, output):
        rdb = self._reader()
        where, values = self._connection_where(params)
        with self._read():
            rows = rdb.execute(
                "SELECT * FROM connections INDEXED BY idx_connections_last_seen WHERE " + where
                + " ORDER BY start_time DESC", values
            )
            return self._write_tabular_export(rows, self.CONNECTION_COLUMNS, export_format, output)

    def write_usage_export(self, params, export_format, output):
        rdb = self._reader()
        where, values = self._usage_where(params)
        query = self._usage_select() + where + " GROUP BY source_ip, config_name, user ORDER BY total DESC, source_ip"
        with self._read():
            connection_counts = self._connection_count_map(params)
            rows = rdb.execute(query, values)

            def attach_counts(row):
                item = dict(row)
                item["connections"] = connection_counts.get((item["source_ip"], item["config_name"], item["user"]), 0)
                return item

            return self._write_tabular_export(
                rows, self.USAGE_EXPORT_COLUMNS, export_format, output, transform=attach_counts
            )

    def write_config_usage_export(self, params, export_format, output):
        rdb = self._reader()
        where, values = self._usage_where(params)
        query = self._config_usage_select() + where + " GROUP BY config_name ORDER BY total DESC, config_name"
        with self._read():
            connection_counts = self._config_connection_count_map(params)
            rows = rdb.execute(query, values)

            def attach_counts(row):
                item = dict(row)
                item["connections"] = connection_counts.get(item["config_name"], 0)
                return item

            return self._write_tabular_export(
                rows, self.CONFIG_USAGE_EXPORT_COLUMNS, export_format, output, transform=attach_counts
            )
