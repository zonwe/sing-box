import gzip
import importlib.util
import http.client
import io
import json
import os
import socket
import sqlite3
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
SERVER_PATH = ROOT / "src" / "audit" / "server.py"
SPEC = importlib.util.spec_from_file_location("audit_server", SERVER_PATH)
audit = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(audit)


def connection(connection_id="conn-1", upload=10, download=20, source_ip="198.51.100.10"):
    return {
        "id": connection_id,
        "start": "2026-08-26T01:00:00Z",
        "upload": upload,
        "download": download,
        "chains": ["direct"],
        "rule": "final",
        "metadata": {
            "network": "tcp",
            "type": "vless",
            "inbound": "vless-in",
            "sourceIP": source_ip,
            "sourcePort": 41000,
            "destinationIP": "203.0.113.20",
            "destinationPort": 443,
            "host": "example.com",
            "user": "demo-user",
        },
    }


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = audit.AuditStore(os.path.join(self.temp.name, "audit.db"), 90)

    def tearDown(self):
        self.store.close()
        self.temp.cleanup()

    def test_capture_persists_deltas_and_closes_connections(self):
        with mock.patch.object(audit.time, "time", return_value=1000):
            self.store.capture({"uploadTotal": 100, "downloadTotal": 200, "connections": [connection()]})
        with mock.patch.object(audit.time, "time", return_value=1002):
            self.store.capture({"uploadTotal": 130, "downloadTotal": 260, "connections": [connection(upload=40, download=80)]})
        # A lower total means the sing-box process restarted; the new counters
        # are added instead of producing a negative delta.
        with mock.patch.object(audit.time, "time", return_value=1004):
            self.store.capture({"uploadTotal": 5, "downloadTotal": 10, "connections": []})
            summary = self.store.summary("1h")
            records = self.store.connections({"range": ["1h"]})

        self.assertEqual(summary["upload"], 35)
        self.assertEqual(summary["download"], 70)
        self.assertEqual(records["total"], 1)
        self.assertEqual(records["items"][0]["status"], "closed")
        self.assertEqual(records["items"][0]["upload"], 40)
        self.assertEqual(records["items"][0]["host"], "example.com")

    def test_capture_reports_activity_for_the_idle_check(self):
        # The collector decides whether it may slow down from this summary, so a
        # poll with connections and bytes must never look idle.
        with mock.patch.object(audit.time, "time", return_value=3000):
            busy = self.store.capture({"uploadTotal": 100, "downloadTotal": 200, "connections": [connection()]})
        self.assertEqual(busy["connections"], 1)
        self.assertEqual(busy["upload"], 0)
        with mock.patch.object(audit.time, "time", return_value=3001):
            idle = self.store.capture({"uploadTotal": 100, "downloadTotal": 200, "connections": []})
        self.assertEqual(idle, {"connections": 0, "upload": 0, "download": 0})

    def test_filters_and_export_rows(self):
        with mock.patch.object(audit.time, "time", return_value=2000):
            self.store.capture({"uploadTotal": 0, "downloadTotal": 0, "connections": [connection()]})
            result = self.store.connections({"range": ["1h"], "search": ["demo-user"], "protocol": ["vless"]})
            missing = self.store.connections({"range": ["1h"], "search": ["does-not-exist"]})
        self.assertEqual(result["total"], 1)
        self.assertEqual(missing["total"], 0)

    def test_connection_pages_keep_active_rows_first(self):
        first = connection("conn-a", upload=0, download=0)
        second = connection("conn-b", upload=0, download=0)
        third = connection("conn-c", upload=0, download=0)
        # Staggered polls give the rows distinct last_seen values, so the
        # expected order does not depend on how SQLite breaks ties.
        with mock.patch.object(audit.time, "time", return_value=9200):
            self.store.capture({"uploadTotal": 0, "downloadTotal": 0, "connections": [first]})
        with mock.patch.object(audit.time, "time", return_value=9202):
            self.store.capture({"uploadTotal": 0, "downloadTotal": 0, "connections": [second]})
        with mock.patch.object(audit.time, "time", return_value=9204):
            self.store.capture({"uploadTotal": 0, "downloadTotal": 0, "connections": [third]})
            complete = self.store.connections({"range": ["1h"]})
            second_page = self.store.connections({"range": ["1h"], "page": ["2"], "limit": ["1"]})
            finished = self.store.connections({"range": ["1h"], "status": ["closed"]})
            # The second page of size two starts on the live row and has to
            # continue into the finished ones.
            boundary_page = self.store.connections({"range": ["1h"], "page": ["1"], "limit": ["2"]})
            tail_page = self.store.connections({"range": ["1h"], "page": ["2"], "limit": ["2"]})

        self.assertEqual([item["id"] for item in complete["items"]], ["conn-c", "conn-b", "conn-a"])
        self.assertEqual(complete["total"], 3)
        self.assertEqual([item["id"] for item in second_page["items"]], ["conn-b"])
        self.assertEqual([item["id"] for item in finished["items"]], ["conn-b", "conn-a"])
        self.assertEqual([item["id"] for item in boundary_page["items"]], ["conn-c", "conn-b"])
        self.assertEqual([item["id"] for item in tail_page["items"]], ["conn-a"])

    def test_metadata_changes_are_written_while_steady_polls_stay_hot(self):
        statements = []
        self.store.db.set_trace_callback(statements.append)
        try:
            item = connection()
            with mock.patch.object(audit.time, "time", return_value=9000):
                self.store.capture({"uploadTotal": 10, "downloadTotal": 20, "connections": [item]})
            statements.clear()
            item.update(upload=25, download=50)
            with mock.patch.object(audit.time, "time", return_value=9002):
                self.store.capture({"uploadTotal": 25, "downloadTotal": 50, "connections": [item]})
            # An unchanged connection only rewrites last_seen and the counters.
            # (The trace callback reports the expanded statement, so match on the
            # column list rather than on the placeholders.)
            self.assertTrue(any("UPDATE connections SET last_seen =" in statement for statement in statements))
            self.assertFalse(any("UPDATE connections SET end_time =" in statement for statement in statements))

            statements.clear()
            item["metadata"]["host"] = "changed.example.com"
            with mock.patch.object(audit.time, "time", return_value=9004):
                self.store.capture({"uploadTotal": 30, "downloadTotal": 60, "connections": [item]})
        finally:
            self.store.db.set_trace_callback(None)
        # New metadata must reach the database, not just the cache.
        self.assertTrue(any("UPDATE connections SET end_time =" in statement for statement in statements))
        with self.store.lock:
            row = self.store.db.execute("SELECT host FROM connections WHERE id = 'conn-1'").fetchone()
        self.assertEqual(row["host"], "changed.example.com")

    def test_reappearing_connection_returns_to_active_with_fresh_metadata(self):
        item = connection()
        with mock.patch.object(audit.time, "time", return_value=9100):
            self.store.capture({"uploadTotal": 10, "downloadTotal": 20, "connections": [item]})
        with mock.patch.object(audit.time, "time", return_value=9102):
            self.store.capture({"uploadTotal": 10, "downloadTotal": 20, "connections": []})
        with self.store.lock:
            stored = self.store.db.execute("SELECT status FROM connections WHERE id = 'conn-1'").fetchone()
        self.assertEqual(stored["status"], "closed")
        self.assertEqual(self.store.connection_meta, {})

        item.update(upload=15, download=30)
        item["metadata"]["host"] = "revived.example.com"
        with mock.patch.object(audit.time, "time", return_value=9104):
            self.store.capture({"uploadTotal": 15, "downloadTotal": 30, "connections": [item]})
            records = self.store.connections({"range": ["1h"]})

        self.assertEqual(records["items"][0]["status"], "active")
        self.assertEqual(records["items"][0]["host"], "revived.example.com")
        self.assertEqual(records["items"][0]["upload"], 15)

    def test_connection_column_partitions_cover_every_update_column(self):
        hot = set(audit.AuditStore.CONNECTION_HOT_COLUMNS)
        metadata = set(audit.AuditStore.CONNECTION_META_COLUMNS)
        update = set(audit.AuditStore.CONNECTION_UPDATE_COLUMNS)
        self.assertEqual(hot & metadata, set())
        self.assertEqual(hot | metadata, update)

    def test_steady_polling_keeps_every_metadata_column_in_sync(self):
        items = [connection("conn-{:03d}".format(index), upload=0, download=0) for index in range(120)]
        moment = 30000
        with mock.patch.object(audit.time, "time", return_value=moment):
            self.store.capture({"uploadTotal": 0, "downloadTotal": 0, "connections": items})
        for step in range(20):
            moment += 1
            for index, item in enumerate(items):
                item["upload"] += 5
                item["download"] += 9
                # Change metadata for a shifting subset, so both the hot path
                # and the full update path run in every round.
                if (index + step) % 7 == 0:
                    item["metadata"]["host"] = "host-{}-{}.example.com".format(index, step)
                if (index + step) % 11 == 0:
                    item["metadata"]["user"] = "user-{}-{}".format(index, step)
                if (index + step) % 13 == 0:
                    item["chains"] = ["direct", "proxy-{}".format(step)]
            with mock.patch.object(audit.time, "time", return_value=moment):
                self.store.capture({"uploadTotal": moment, "downloadTotal": moment * 2, "connections": items})

        # Half of them disappear: the close path must not leak cache entries.
        survivors = items[::2]
        moment += 1
        for item in survivors:
            item["upload"] += 5
        with mock.patch.object(audit.time, "time", return_value=moment):
            self.store.capture({"uploadTotal": moment, "downloadTotal": moment * 2, "connections": survivors})

        with self.store.lock:
            rows = {row["id"]: row for row in self.store.db.execute("SELECT * FROM connections")}
        self.assertEqual(len(rows), len(items))
        for item in items:
            row = rows[item["id"]]
            self.assertEqual(row["host"], item["metadata"]["host"], item["id"])
            self.assertEqual(row["user"], item["metadata"]["user"], item["id"])
            self.assertEqual(row["chains"], json.dumps(item["chains"], ensure_ascii=False, separators=(",", ":")),
                             item["id"])
            self.assertEqual(row["upload"], item["upload"], item["id"])
            self.assertEqual(row["status"], "active" if item in survivors else "closed", item["id"])
        self.assertEqual(set(self.store.connection_meta), {item["id"] for item in survivors})

    def test_read_cache_is_configured_for_window_scans(self):
        mapped = self.store.db.execute("PRAGMA mmap_size").fetchone()[0]
        cache = self.store.db.execute("PRAGMA cache_size").fetchone()[0]
        # Either the file is memory mapped, or the fallback page cache was
        # enlarged (a negative cache_size counts KiB).
        self.assertTrue(mapped > 0 or cache <= -audit.SQLITE_FALLBACK_CACHE_KIB,
                        "mmap={} cache={}".format(mapped, cache))

    def test_database_and_counter_baseline_survive_service_restart(self):
        with mock.patch.object(audit.time, "time", return_value=3000):
            self.store.capture({"uploadTotal": 100, "downloadTotal": 200, "connections": [connection()]})
        self.store.close()
        self.store = audit.AuditStore(os.path.join(self.temp.name, "audit.db"), 90)
        with mock.patch.object(audit.time, "time", return_value=3002):
            self.store.capture({"uploadTotal": 125, "downloadTotal": 250, "connections": [connection(upload=35, download=70)]})
            summary = self.store.summary("1h")
            records = self.store.connections({"range": ["1h"]})
        self.assertEqual(summary["upload"], 25)
        self.assertEqual(summary["download"], 50)
        self.assertEqual(records["items"][0]["upload"], 35)

    def test_client_usage_is_grouped_by_ip_identity_and_time_window(self):
        with mock.patch.object(audit.time, "time", return_value=4020):
            self.store.capture({"uploadTotal": 100, "downloadTotal": 200, "connections": [connection()]})
        with mock.patch.object(audit.time, "time", return_value=4082):
            self.store.capture({"uploadTotal": 130, "downloadTotal": 260, "connections": [connection(upload=40, download=80)]})
        with mock.patch.object(audit.time, "time", return_value=4143):
            self.store.capture({
                "uploadTotal": 135,
                "downloadTotal": 266,
                "connections": [
                    connection(upload=40, download=80),
                    connection("conn-2", upload=5, download=6),
                ],
            })
            first_window = self.store.client_usage({"range": ["24h"], "start": ["4082"], "end": ["4082"]})
            full_window = self.store.client_usage({"range": ["24h"], "start": ["4082"], "end": ["4143"]})

        self.assertEqual(first_window["items"][0]["upload"], 30)
        self.assertEqual(first_window["items"][0]["download"], 60)
        self.assertEqual(full_window["items"][0]["upload"], 35)
        self.assertEqual(full_window["items"][0]["download"], 66)
        self.assertEqual(full_window["items"][0]["connections"], 2)
        self.assertEqual(full_window["items"][0]["source_ip"], "198.51.100.10")

    def test_config_usage_combines_clients_and_users_by_config_file(self):
        first = connection("conn-a", upload=0, download=0, source_ip="198.51.100.10")
        first["metadata"]["inbound"] = "config-a.json"
        first["metadata"]["user"] = "user-a"
        second = connection("conn-b", upload=0, download=0, source_ip="198.51.100.11")
        second["metadata"]["inbound"] = "config-a.json"
        second["metadata"]["user"] = "user-b"
        third = connection("conn-c", upload=0, download=0, source_ip="198.51.100.10")
        third["metadata"]["inbound"] = "config-b.json"
        third["metadata"]["user"] = "user-a"

        with mock.patch.object(audit.time, "time", return_value=7000):
            self.store.capture({"uploadTotal": 0, "downloadTotal": 0, "connections": [first, second, third]})
        first.update(upload=10, download=20)
        second.update(upload=30, download=40)
        third.update(upload=5, download=6)
        with mock.patch.object(audit.time, "time", return_value=7062):
            self.store.capture({"uploadTotal": 45, "downloadTotal": 66, "connections": [first, second, third]})
            result = self.store.config_usage({"range": ["24h"]})
            filtered = self.store.config_usage({"range": ["24h"], "config_search": ["config-b"]})
            second_page = self.store.config_usage({"range": ["24h"], "page": ["2"], "limit": ["1"]})
            exported = io.BytesIO()
            self.store.write_config_usage_export({"range": ["24h"]}, "csv", exported)
            json_exported = io.BytesIO()
            self.store.write_config_usage_export({"range": ["24h"]}, "json", json_exported)

        self.assertEqual(result["total"], 2)
        self.assertEqual(result["items"][0]["config_name"], "config-a.json")
        self.assertEqual(result["items"][0]["clients"], 2)
        self.assertEqual(result["items"][0]["users"], 2)
        self.assertEqual(result["items"][0]["connections"], 2)
        self.assertEqual(result["items"][0]["total"], 100)
        self.assertEqual(filtered["items"][0]["config_name"], "config-b.json")
        # The grouped rows are paged in Python now, so the total and the page
        # count have to stay consistent with them.
        self.assertEqual(second_page["total"], 2)
        self.assertEqual(second_page["pages"], 2)
        self.assertEqual([item["config_name"] for item in second_page["items"]], ["config-b.json"])
        self.assertIn("config_name,first_seen,last_seen,clients,users", exported.getvalue().decode("utf-8-sig"))
        self.assertEqual(json.loads(json_exported.getvalue())[0]["config_name"], "config-a.json")

    def test_traffic_flow_groups_connection_paths_in_time_window(self):
        item = connection(upload=0, download=0)
        with mock.patch.object(audit.time, "time", return_value=8000):
            self.store.capture({"uploadTotal": 0, "downloadTotal": 0, "connections": [item]})
        item.update(upload=40, download=80)
        with mock.patch.object(audit.time, "time", return_value=8062):
            self.store.capture({"uploadTotal": 40, "downloadTotal": 80, "connections": [item]})
            result = self.store.traffic_flow("24h")

        self.assertEqual(len(result["items"]), 1)
        self.assertEqual(result["items"][0]["source"], "198.51.100.10")
        self.assertEqual(result["items"][0]["config"], "vless-in")
        self.assertEqual(result["items"][0]["route"], "direct")
        self.assertEqual(result["items"][0]["target"], "example.com")
        self.assertEqual(result["items"][0]["total"], 120)

    def test_activity_groups_traffic_by_local_weekday_and_hour(self):
        monday_utc = 1788134400  # 2026-08-31 00:00:00 UTC
        with self.store.lock, self.store.db:
            self.store.db.execute(
                "INSERT INTO traffic_samples(ts, upload, download) VALUES (?, ?, ?)",
                (monday_utc, 10, 20),
            )
        result = self.store.activity(
            "24h", timezone_offset=-480,
            start=str(monday_utc), end=str(monday_utc),
        )

        self.assertEqual(result["timezone_offset"], -480)
        self.assertEqual(result["cells"][0]["weekday"], 1)
        self.assertEqual(result["cells"][0]["hour"], 8)
        self.assertEqual(result["cells"][0]["total"], 30)

    def test_config_resolver_maps_inbound_to_file_and_uuid(self):
        config_dir = Path(self.temp.name) / "conf"
        config_dir.mkdir()
        config_name = "vless-443.json"
        config_dir.joinpath(config_name).write_text(json.dumps({
            "inbounds": [{
                "tag": config_name,
                "type": "vless",
                "users": [{"uuid": "11111111-1111-4111-8111-111111111111"}],
            }],
        }), encoding="utf-8")
        resolver = audit.ConfigIdentityResolver(str(config_dir))
        item = connection()
        item["metadata"].pop("inbound")
        item["metadata"].pop("user")
        item["metadata"]["type"] = "vless/" + config_name

        with mock.patch.object(audit.time, "time", return_value=5000):
            self.store.capture({"uploadTotal": 0, "downloadTotal": 0, "connections": [item]}, resolver)
            records = self.store.connections({"range": ["1h"]})

        self.assertEqual(records["items"][0]["config_name"], config_name)
        self.assertEqual(records["items"][0]["user"], "11111111-1111-4111-8111-111111111111")
        self.assertEqual(records["items"][0]["protocol"], "vless")

    def test_config_resolver_never_uses_password_as_identity(self):
        config_dir = Path(self.temp.name) / "conf-password"
        config_dir.mkdir()
        config_name = "trojan-443.json"
        config_dir.joinpath(config_name).write_text(json.dumps({
            "inbounds": [{"tag": config_name, "type": "trojan", "users": [{"password": "synthetic-secret"}]}],
        }), encoding="utf-8")
        resolver = audit.ConfigIdentityResolver(str(config_dir))

        resolved_config, resolved_user = resolver.resolve(config_name, "")

        self.assertEqual(resolved_config, config_name)
        self.assertEqual(resolved_user, "")

    def test_config_resolver_only_rereads_changed_files(self):
        config_dir = Path(self.temp.name) / "conf-cache"
        config_dir.mkdir()
        config_name = "vless-8443.json"
        path = config_dir / config_name
        path.write_text(json.dumps({
            "inbounds": [{
                "tag": config_name,
                "type": "vless",
                "users": [{"uuid": "11111111-1111-4111-8111-111111111111"}],
            }],
        }), encoding="utf-8")
        resolver = audit.ConfigIdentityResolver(str(config_dir))
        reads = []
        original = resolver._read_config

        def record(target):
            reads.append(target)
            return original(target)

        with mock.patch.object(resolver, "_read_config", side_effect=record):
            # The five second cache window is simulated by clearing the stamp.
            resolver.last_refresh = 0
            self.assertEqual(resolver.resolve(config_name, "")[1], "11111111-1111-4111-8111-111111111111")
            resolver.last_refresh = 0
            resolver.resolve(config_name, "")
            self.assertEqual(len(reads), 1)

            path.write_text(json.dumps({
                "inbounds": [{
                    "tag": config_name,
                    "type": "vless",
                    "users": [{"uuid": "22222222-2222-4222-8222-222222222222"}],
                }],
            }), encoding="utf-8")
            # Force a newer modification time so the test does not depend on the
            # timestamp resolution of the file system.
            stamp = path.stat().st_mtime_ns + 1_000_000_000
            os.utime(path, ns=(stamp, stamp))
            resolver.last_refresh = 0
            self.assertEqual(resolver.resolve(config_name, "")[1], "22222222-2222-4222-8222-222222222222")
            self.assertEqual(len(reads), 2)

    def test_speed_uses_actual_poll_duration_and_expires(self):
        for index, interval in enumerate((1, 1.5, 5, 20, 60)):
            with self.subTest(interval=interval):
                start = 10000 + index * 1000
                with mock.patch.object(audit.time, "time", return_value=start):
                    self.store.capture({"uploadTotal": 0, "downloadTotal": 0, "connections": []})
                with mock.patch.object(audit.time, "time", return_value=start + interval):
                    self.store.capture({"uploadTotal": int(100 * interval), "downloadTotal": int(200 * interval), "connections": []})
                    summary = self.store.summary("1h")
                self.assertEqual(summary["upload_speed"], 100)
                self.assertEqual(summary["download_speed"], 200)
                with mock.patch.object(audit.time, "time", return_value=start + interval * 4 + 12):
                    self.assertEqual(self.store.summary("1h")["upload_speed"], 0)

    def test_sqlite_failure_rolls_back_baseline_before_retry(self):
        with mock.patch.object(audit.time, "time", return_value=20000):
            self.store.capture({"uploadTotal": 0, "downloadTotal": 0, "connections": []})
        self.store.db.execute("CREATE TEMP TRIGGER fail_sample BEFORE INSERT ON traffic_samples "
                              "BEGIN SELECT RAISE(FAIL, 'synthetic write failure'); END")
        with mock.patch.object(audit.time, "time", return_value=20002):
            with self.assertRaises(sqlite3.Error):
                self.store.capture({"uploadTotal": 200, "downloadTotal": 0, "connections": []})
        self.store.db.execute("DROP TRIGGER fail_sample")
        with mock.patch.object(audit.time, "time", return_value=20004):
            self.store.capture({"uploadTotal": 400, "downloadTotal": 0, "connections": []})
            summary = self.store.summary("1h")
        self.assertEqual(summary["upload"], 400)
        self.assertEqual(summary["upload_speed"], 100)

    def test_usage_and_destination_buckets_accumulate_on_both_sqlite_paths(self):
        # SQLite older than 3.24 has no UPSERT, so the store falls back to an
        # add-then-fill pair. Both paths must produce identical buckets, and CI
        # only ever runs on a SQLite new enough to hide the fallback.
        results = {}
        for supports_upsert in (True, False):
            with self.subTest(supports_upsert=supports_upsert):
                temp = tempfile.TemporaryDirectory()
                try:
                    store = audit.AuditStore(os.path.join(temp.name, "audit.db"), 90)
                    store.supports_upsert = supports_upsert
                    # Two polls inside one minute bucket plus one in the next.
                    for index, (moment, item) in enumerate((
                        (4020, connection(upload=10, download=20)),
                        (4040, connection(upload=40, download=80)),
                        (4090, connection(upload=55, download=110)),
                    )):
                        with mock.patch.object(audit.time, "time", return_value=moment):
                            store.capture({"uploadTotal": item["upload"], "downloadTotal": item["download"],
                                           "connections": [item]})
                    results[supports_upsert] = (
                        [tuple(row) for row in store.db.execute(
                            "SELECT ts, source_ip, config_name, user, upload, download "
                            "FROM usage_samples ORDER BY ts")],
                        [tuple(row) for row in store.db.execute(
                            "SELECT ts, destination, upload, download FROM destination_samples ORDER BY ts")],
                    )
                    store.close()
                finally:
                    temp.cleanup()

        self.assertEqual(results[True], results[False])
        usage, destinations = results[True]
        # Usage keeps the one minute bucket: 4020 and 4040 share a bucket and
        # 4090 opens the next one. The first poll only seeds the baseline.
        self.assertEqual([row[0] for row in usage], [4020, 4080])
        self.assertEqual([row[4] for row in usage], [30, 15])
        self.assertEqual([row[5] for row in usage], [60, 30])
        # Destinations use a coarser bucket, so all three polls fold into one row.
        self.assertEqual([row[0] for row in destinations], [3900])
        self.assertEqual([row[2] for row in destinations], [45])
        self.assertEqual([row[3] for row in destinations], [90])

    def test_existing_database_is_migrated_without_losing_connections(self):
        self.store.close()
        database = os.path.join(self.temp.name, "legacy.db")
        db = sqlite3.connect(database)
        db.execute("CREATE TABLE connections (id TEXT PRIMARY KEY, start_time INTEGER NOT NULL, end_time INTEGER, "
                   "last_seen INTEGER NOT NULL, status TEXT NOT NULL, network TEXT NOT NULL DEFAULT '', "
                   "inbound TEXT NOT NULL DEFAULT '', inbound_type TEXT NOT NULL DEFAULT '', source_ip TEXT NOT NULL DEFAULT '', "
                   "source_port INTEGER NOT NULL DEFAULT 0, destination TEXT NOT NULL DEFAULT '', destination_ip TEXT NOT NULL DEFAULT '', "
                   "destination_port INTEGER NOT NULL DEFAULT 0, host TEXT NOT NULL DEFAULT '', user TEXT NOT NULL DEFAULT '', "
                   "protocol TEXT NOT NULL DEFAULT '', process TEXT NOT NULL DEFAULT '', outbound TEXT NOT NULL DEFAULT '', "
                   "chains TEXT NOT NULL DEFAULT '[]', rule TEXT NOT NULL DEFAULT '', upload INTEGER NOT NULL DEFAULT 0, "
                   "download INTEGER NOT NULL DEFAULT 0)")
        db.execute(
            "INSERT INTO connections (id, start_time, last_seen, status, inbound) "
            "VALUES ('legacy', 1, 2, 'closed', 'vless-443')"
        )
        db.commit()
        db.close()

        self.store = audit.AuditStore(database, 90)
        columns = {row[1] for row in self.store.db.execute("PRAGMA table_info(connections)")}
        self.assertIn("config_name", columns)
        self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM connections").fetchone()[0], 1)
        self.assertEqual(
            self.store.db.execute("SELECT config_name FROM connections WHERE id = 'legacy'").fetchone()[0],
            "vless-443",
        )

    def test_redundant_indexes_are_absent_and_dropped_on_migration(self):
        indexes = {
            row[0] for row in self.store.db.execute("SELECT name FROM sqlite_master WHERE type = 'index'")
        }
        self.assertNotIn("idx_usage_samples_ts", indexes)
        self.assertNotIn("idx_destination_samples_ts", indexes)
        self.assertIn("idx_usage_samples_source_ip", indexes)

        # 模拟旧库里存在这两个冗余索引，重新打开时应自动清理。
        with self.store.lock, self.store.db:
            self.store.db.execute("CREATE INDEX idx_usage_samples_ts ON usage_samples(ts)")
            self.store.db.execute("CREATE INDEX idx_destination_samples_ts ON destination_samples(ts)")
        db_path = self.store.database
        self.store.close()
        self.store = audit.AuditStore(db_path, 90)
        indexes_after = {
            row[0] for row in self.store.db.execute("SELECT name FROM sqlite_master WHERE type = 'index'")
        }
        self.assertNotIn("idx_usage_samples_ts", indexes_after)
        self.assertNotIn("idx_destination_samples_ts", indexes_after)

    def test_active_connection_baseline_is_cached_in_memory(self):
        item = connection()
        with mock.patch.object(audit.time, "time", return_value=15000):
            self.store.capture({"uploadTotal": 10, "downloadTotal": 20, "connections": [item]})
        statements = []
        self.store.db.set_trace_callback(statements.append)
        try:
            item.update(upload=30, download=60)
            with mock.patch.object(audit.time, "time", return_value=15001):
                self.store.capture({"uploadTotal": 30, "downloadTotal": 60, "connections": [item]})
        finally:
            self.store.db.set_trace_callback(None)
        self.assertFalse(any("WHERE status = 'active'" in sql for sql in statements))

        # 事务失败回滚后，内存里的活跃基线不能被提前污染。
        self.store.db.execute(
            "CREATE TEMP TRIGGER fail_hot BEFORE UPDATE ON connections "
            "BEGIN SELECT RAISE(FAIL, 'synthetic rollback'); END"
        )
        try:
            item.update(upload=99, download=199)
            with mock.patch.object(audit.time, "time", return_value=15002):
                with self.assertRaises(sqlite3.Error):
                    self.store.capture({"uploadTotal": 99, "downloadTotal": 199, "connections": [item]})
        finally:
            self.store.db.execute("DROP TRIGGER fail_hot")
        self.assertEqual(self.store.active_connections["conn-1"][1:], (30, 60))

    def test_deep_pagination_uses_sql_limit_offset(self):
        # 2 条 active + 4 条 closed，验证跨边界页与纯 closed 深分页。
        for idx in range(4):
            item = connection("closed-{}".format(idx), upload=0, download=0)
            with mock.patch.object(audit.time, "time", return_value=16000 + idx * 2):
                self.store.capture({"uploadTotal": 0, "downloadTotal": 0, "connections": [item]})
        active_items = [
            connection("active-1", upload=0, download=0),
            connection("active-2", upload=0, download=0),
        ]
        with mock.patch.object(audit.time, "time", return_value=16020):
            self.store.capture({"uploadTotal": 0, "downloadTotal": 0, "connections": [active_items[0]]})
        with mock.patch.object(audit.time, "time", return_value=16022):
            self.store.capture({"uploadTotal": 0, "downloadTotal": 0, "connections": active_items})

        rdb = self.store._reader()
        statements = []
        rdb.set_trace_callback(statements.append)
        try:
            with mock.patch.object(audit.time, "time", return_value=16025):
                page1 = self.store.connections({"range": ["1h"], "page": ["1"], "limit": ["2"]})
                page2 = self.store.connections({"range": ["1h"], "page": ["2"], "limit": ["2"]})
                page3 = self.store.connections({"range": ["1h"], "page": ["3"], "limit": ["2"]})
                closed_page2 = self.store.connections({"range": ["1h"], "status": ["closed"], "page": ["2"], "limit": ["2"]})
        finally:
            rdb.set_trace_callback(None)

        self.assertEqual(len(page1["items"]), 2)
        self.assertEqual({item["id"] for item in page1["items"]}, {"active-1", "active-2"})
        self.assertEqual([item["id"] for item in page2["items"]], ["closed-3", "closed-2"])
        self.assertEqual([item["id"] for item in page3["items"]], ["closed-1", "closed-0"])
        self.assertEqual([item["id"] for item in closed_page2["items"]], ["closed-1", "closed-0"])
        self.assertTrue(any("LIMIT 2 OFFSET 2" in sql for sql in statements))

    def test_csv_export_escapes_formula_injection_and_json_stays_raw(self):
        evil = connection("conn-evil", upload=10, download=20)
        evil["metadata"]["host"] = "=CMD|' /C calc'!A0"
        evil["metadata"]["user"] = "+1+1"
        evil["metadata"]["inbound"] = "@SUM(A1:A2)"
        evil["rule"] = "-2+3"
        with mock.patch.object(audit.time, "time", return_value=17000):
            self.store.capture({"uploadTotal": 0, "downloadTotal": 0, "connections": [evil]})
        evil.update(upload=50, download=80)
        with mock.patch.object(audit.time, "time", return_value=17005):
            self.store.capture({"uploadTotal": 50, "downloadTotal": 80, "connections": [evil]})
            csv_out = io.BytesIO()
            self.store.write_export({"range": ["1h"]}, "csv", csv_out)
            json_out = io.BytesIO()
            self.store.write_export({"range": ["1h"]}, "json", json_out)
            usage_csv = io.BytesIO()
            self.store.write_usage_export({"range": ["1h"]}, "csv", usage_csv)

        csv_text = csv_out.getvalue().decode("utf-8-sig")
        self.assertIn("'=CMD|' /C calc'!A0", csv_text)
        self.assertIn("'+1+1", csv_text)
        self.assertIn("'@SUM(A1:A2)", csv_text)
        self.assertIn("'-2+3", csv_text)
        json_rows = json.loads(json_out.getvalue().decode("utf-8"))
        self.assertEqual(json_rows[0]["host"], "=CMD|' /C calc'!A0")
        self.assertIn("'+1+1", usage_csv.getvalue().decode("utf-8-sig"))

    def test_batched_purge_deletes_old_rows_and_preserves_active(self):
        now = 200_000_000
        old_ts = now - 10 * 86400
        with self.store.lock, self.store.db:
            for idx in range(10):
                self.store.db.execute(
                    "INSERT INTO traffic_samples(ts, upload, download) VALUES (?, 1, 2)",
                    (old_ts - idx,),
                )
                self.store.db.execute(
                    "INSERT INTO connections(id, start_time, last_seen, status) VALUES (?, ?, ?, ?)",
                    ("old-closed-{}".format(idx), old_ts - idx, old_ts - idx, "closed"),
                )
            self.store.db.execute(
                "INSERT INTO connections(id, start_time, last_seen, status) VALUES ('old-active', ?, ?, 'active')",
                (old_ts, old_ts),
            )
            self.store.db.execute(
                "INSERT INTO traffic_samples(ts, upload, download) VALUES (?, 5, 6)",
                (now,),
            )
        with mock.patch.object(audit.time, "time", return_value=now):
            result = self.store.purge(5, batch_size=3)
        self.assertEqual(result["samples"], 10)
        self.assertEqual(result["connections"], 10)
        self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM traffic_samples").fetchone()[0], 1)
        remaining_ids = [row[0] for row in self.store.db.execute("SELECT id FROM connections").fetchall()]
        self.assertEqual(remaining_ids, ["old-active"])


class FakeClashResponse:
    status = 200

    def __init__(self, payload):
        self._buf = io.BytesIO(json.dumps(payload).encode("utf-8"))

    def read(self, size=-1):
        return self._buf.read(size)

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


class FakeOpener:
    """Stand-in for the urlopen opener, so Collector._poll runs without a server."""

    def __init__(self, payload):
        self.payload = payload

    def open(self, _request, timeout=None):
        return FakeClashResponse(self.payload)


class CollectorTests(unittest.TestCase):
    def test_poll_marks_the_collector_idle_only_when_nothing_moved(self):
        store = mock.Mock()
        collector = audit.Collector(store, "http://127.0.0.1:1", "", 1, None, 5)
        collector.opener = FakeOpener({"uploadTotal": 0, "downloadTotal": 0, "connections": []})
        store.capture.return_value = {"connections": 0, "upload": 0, "download": 0}
        collector._poll()
        self.assertTrue(collector.idle)
        # One connection, or a single byte, brings the active cadence straight back.
        store.capture.return_value = {"connections": 1, "upload": 0, "download": 0}
        collector._poll()
        self.assertFalse(collector.idle)

    def test_idle_backoff_can_be_disabled_and_never_polls_faster(self):
        store = mock.Mock()
        store.capture.return_value = {"connections": 0, "upload": 0, "download": 0}
        disabled = audit.Collector(store, "http://127.0.0.1:1", "", 1, None, 0)
        self.assertEqual(disabled.idle_interval, 0)
        disabled.opener = FakeOpener({"uploadTotal": 0, "downloadTotal": 0, "connections": []})
        disabled._poll()
        self.assertFalse(disabled.idle)
        # An idle interval below the active one would poll faster than the
        # configured cadence, so it is raised to match.
        raised = audit.Collector(store, "http://127.0.0.1:1", "", 30, None, 5)
        self.assertEqual(raised.idle_interval, 30)

    def test_idle_collector_waits_longer_and_activity_resumes_the_interval(self):
        collector = audit.Collector(None, "http://127.0.0.1:1", "", 1, None, 5)
        collector.stop_event = mock.Mock()
        collector.stop_event.is_set.side_effect = [False, False, True]
        polls = []

        def fake_poll():
            # The first poll finds an idle server, the second one finds traffic;
            # _poll marks this itself in the service.
            polls.append(True)
            collector.idle = len(polls) == 1

        with mock.patch.object(collector, "_poll", side_effect=fake_poll):
            with mock.patch.object(audit.time, "monotonic", return_value=0):
                collector._run()
        self.assertEqual(collector.stop_event.wait.call_args_list, [mock.call(5), mock.call(1)])

    def test_status_reports_the_interval_in_use_while_idle(self):
        collector = audit.Collector(None, "http://127.0.0.1:1", "", 1, None, 30)
        collector.thread = mock.Mock()
        collector.thread.is_alive.return_value = True
        collector.last_error = ""
        # Twenty seconds without a poll is normal for an idle collector but a
        # missed deadline for an active one, so the freshness check has to follow
        # the interval in use.
        collector.last_success = time.time() - 20
        collector.idle = True
        idle_status = collector.status()
        self.assertEqual(idle_status["interval"], 30)
        self.assertEqual(idle_status["active_interval"], 1)
        self.assertTrue(idle_status["idle"])
        self.assertTrue(idle_status["connected"])
        collector.idle = False
        self.assertFalse(collector.status()["connected"])

    def test_sqlite_error_retries_and_success_resets_backoff(self):
        collector = audit.Collector(None, "http://127.0.0.1:1", "", 1)
        collector.stop_event = mock.Mock()
        collector.stop_event.is_set.side_effect = [False, False, True]
        with mock.patch.object(collector, "_poll", side_effect=[sqlite3.OperationalError("synthetic failure"), None]) as poll:
            with mock.patch.object(audit.time, "monotonic", return_value=0):
                collector._run()
        self.assertEqual(poll.call_count, 2)
        self.assertEqual(collector.stop_event.wait.call_args_list, [mock.call(2), mock.call(1)])

    def test_connection_status_requires_live_thread_and_no_error(self):
        collector = audit.Collector(None, "http://127.0.0.1:1", "", 1)
        collector.last_success = time.time()
        collector.last_error = ""
        collector.thread = mock.Mock()
        collector.thread.is_alive.return_value = False
        self.assertFalse(collector.status()["connected"])
        collector.thread.is_alive.return_value = True
        self.assertTrue(collector.status()["connected"])
        collector.last_error = "synthetic failure"
        self.assertFalse(collector.status()["connected"])

    def test_status_tolerates_a_slow_poll_and_reports_failure_count(self):
        collector = audit.Collector(None, "http://127.0.0.1:1", "", 1)
        collector.thread = mock.Mock()
        collector.thread.is_alive.return_value = True
        collector.last_error = ""
        # A capture that takes ten seconds must not be reported as broken before
        # the grace period is over.
        collector.last_success = time.time() - 10
        status = collector.status()
        self.assertTrue(status["connected"])
        self.assertEqual(status["failures"], 0)

    def test_retry_backoff_is_capped(self):
        collector = audit.Collector(None, "http://127.0.0.1:1", "", 1)
        collector.stop_event = mock.Mock()
        collector.stop_event.is_set.side_effect = [False] * 8 + [True]
        with mock.patch.object(collector, "_poll", side_effect=sqlite3.OperationalError("synthetic failure")):
            with mock.patch.object(audit.time, "monotonic", return_value=0):
                collector._run()
        waits = [call.args[0] for call in collector.stop_event.wait.call_args_list]
        self.assertEqual(waits, [2, 4, 8, audit.COLLECTOR_RETRY_MAX, audit.COLLECTOR_RETRY_MAX,
                                 audit.COLLECTOR_RETRY_MAX, audit.COLLECTOR_RETRY_MAX, audit.COLLECTOR_RETRY_MAX])
        self.assertEqual(collector.status()["failures"], 8)


class ResponseCacheTests(unittest.TestCase):
    def test_entry_expires_after_its_ttl(self):
        cache = audit.ResponseCache(5)
        with mock.patch.object(audit.time, "monotonic", return_value=100):
            cache.put("/api/summary?range=24h", b'{"total":1}')
            self.assertEqual(cache.get("/api/summary?range=24h"), b'{"total":1}')
        with mock.patch.object(audit.time, "monotonic", return_value=104.9):
            self.assertEqual(cache.get("/api/summary?range=24h"), b'{"total":1}')
        with mock.patch.object(audit.time, "monotonic", return_value=105):
            self.assertIsNone(cache.get("/api/summary?range=24h"))

    def test_zero_ttl_keeps_nothing(self):
        cache = audit.ResponseCache(0)
        cache.put("/api/connections?range=1h", b"[]")
        self.assertIsNone(cache.get("/api/connections?range=1h"))

    def test_entries_are_bounded_and_the_oldest_is_dropped(self):
        cache = audit.ResponseCache(60, max_entries=2)
        cache.put("a", b"1")
        cache.put("b", b"2")
        cache.put("c", b"3")
        self.assertIsNone(cache.get("a"))
        self.assertEqual(cache.get("b"), b"2")
        self.assertEqual(cache.get("c"), b"3")


class ServerConfigTests(unittest.TestCase):
    @staticmethod
    def config(token):
        return {
            "listen": "127.0.0.1",
            "port": 0,
            "database": ":memory:",
            "collector_url": "http://127.0.0.1:1",
            "web_token": token,
            "web_root": str(ROOT / "src" / "audit" / "web"),
        }

    def test_normalize_settings_fills_defaults_for_an_older_config(self):
        # A config written before these keys existed must keep working.
        settings = audit.normalize_settings({"port": 9091})
        self.assertEqual(settings["poll_interval"], 1)
        self.assertEqual(settings["idle_interval"], audit.DEFAULT_IDLE_INTERVAL)
        self.assertEqual(settings["refresh_interval"], audit.DEFAULT_REFRESH_INTERVAL)
        self.assertEqual(settings["cache_seconds"], audit.DEFAULT_CACHE_SECONDS)

    def test_normalize_settings_clamps_hand_edited_values(self):
        settings = audit.normalize_settings({
            "poll_interval": 0, "idle_interval": 999, "refresh_interval": 1, "cache_seconds": -5,
        })
        self.assertEqual(settings["poll_interval"], 1)
        self.assertEqual(settings["idle_interval"], audit.MAX_IDLE_INTERVAL)
        self.assertEqual(settings["refresh_interval"], 5)
        self.assertEqual(settings["cache_seconds"], 0)

    def test_build_server_refuses_an_empty_web_token(self):
        # AuditHandler treats an empty token as "authentication disabled", so a
        # server built without one would answer every request anonymously.
        with self.assertRaisesRegex(ValueError, "web_token"):
            audit.build_server(self.config(""))

    def test_handler_denies_anonymous_requests_without_a_token(self):
        # Second line of defence: a running server whose token is empty must
        # still refuse anonymous requests instead of serving the audit data.
        handler = audit.AuditHandler.__new__(audit.AuditHandler)
        handler.server = type("Server", (), {"web_token": ""})()
        handler.headers = {}
        self.assertFalse(handler._authorized())


class FakeClashHandler(BaseHTTPRequestHandler):
    snapshot = {"uploadTotal": 100, "downloadTotal": 200, "connections": [connection()]}

    def do_GET(self):
        if self.path != "/connections":
            self.send_error(404)
            return
        body = json.dumps(self.snapshot).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, _format, *_args):
        return


class HttpIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        # Every test starts from the same synthetic snapshot, so the deltas the
        # usage reports are built from stay predictable.
        FakeClashHandler.snapshot = {"uploadTotal": 100, "downloadTotal": 200, "connections": [connection()]}
        self.clash = HTTPServer(("127.0.0.1", 0), FakeClashHandler)
        self.clash_thread = threading.Thread(target=self.clash.serve_forever, daemon=True)
        self.clash_thread.start()
        config = {
            "listen": "127.0.0.1",
            "port": 0,
            "database": os.path.join(self.temp.name, "audit.db"),
            "collector_url": "http://127.0.0.1:{}".format(self.clash.server_address[1]),
            "collector_secret": "source-secret",
            "web_token": "test-web-token-123456",
            "poll_interval": 1,
            # Every request of this fixture has to hit the database, otherwise the
            # polling loops below would keep reading a cached answer; the cache
            # itself is covered by test_repeated_dashboard_query_is_served_from_the_cache.
            "cache_seconds": 0,
            "retention_days": 90,
            "web_root": str(ROOT / "src" / "audit" / "web"),
        }
        self.server = audit.build_server(config)
        self.server.collector.start()
        self.server_thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.server_thread.start()
        self.base = "http://127.0.0.1:{}".format(self.server.server_address[1])
        deadline = time.time() + 3
        while time.time() < deadline and not self.server.collector.status()["connected"]:
            time.sleep(0.05)

    def tearDown(self):
        self.server.shutdown()
        self.server.collector.stop()
        self.server.server_close()
        self.server.store.close()
        self.clash.shutdown()
        self.clash.server_close()
        self.temp.cleanup()

    def request(self, path, token=None):
        headers = {"Authorization": "Bearer " + token} if token else {}
        return urlopen(Request(self.base + path, headers=headers), timeout=2)

    def test_health_auth_dashboard_and_export(self):
        with self.request("/api/health") as response:
            health = json.load(response)
            self.assertTrue(health["ok"])
            self.assertTrue(health["collector_running"])
            self.assertTrue(health["collector_connected"])
            self.assertEqual(health["collector_failures"], 0)
            # The dashboard polls at the cadence this installation asks for.
            self.assertEqual(health["refresh_interval"], audit.DEFAULT_REFRESH_INTERVAL)
        with self.assertRaises(HTTPError) as denied:
            self.request("/api/summary")
        self.assertEqual(denied.exception.code, 401)
        denied.exception.close()
        with self.request("/api/summary", "test-web-token-123456") as response:
            payload = json.load(response)
            self.assertEqual(payload["active_connections"], 1)
            self.assertTrue(payload["collector"]["connected"])
        # The flow chart is built from per-poll deltas, so move the counters once
        # and wait for the next poll to record a path.
        FakeClashHandler.snapshot = {
            "uploadTotal": 300,
            "downloadTotal": 600,
            "connections": [connection(upload=90, download=180)],
        }
        deadline = time.time() + 5
        payload = {"items": []}
        while time.time() < deadline and not payload["items"]:
            with self.request("/api/traffic-flow?range=24h", "test-web-token-123456") as response:
                payload = json.load(response)
            if not payload["items"]:
                time.sleep(0.1)
        self.assertEqual(payload["items"][0]["target"], "example.com")
        self.assertEqual(payload["scope"], "paths_sampled_in_window")
        with self.request("/api/activity?range=24h&timezone_offset=-480", "test-web-token-123456") as response:
            payload = json.load(response)
            self.assertEqual(payload["timezone_offset"], -480)
        with self.request("/api/export?format=csv&range=24h", "test-web-token-123456") as response:
            body = response.read().decode("utf-8-sig")
            self.assertIn("example.com", body)
            self.assertIn("text/csv", response.headers["Content-Type"])
        with self.request("/api/export?format=json&range=24h", "test-web-token-123456") as response:
            exported = json.load(response)
            self.assertEqual(exported[0]["host"], "example.com")
        with self.request("/") as response:
            page = response.read().decode("utf-8")
            self.assertIn("连接审计记录", page)
            self.assertIn("IP / 配置流量", page)
            self.assertIn("配置文件流量", page)
            self.assertIn("访问热力", page)
            self.assertIn("流量路径", page)

    def test_repeated_dashboard_query_is_served_from_the_cache(self):
        self.server.response_cache = audit.ResponseCache(30)
        calls = []
        original = audit.AuditStore.summary

        def counting_summary(store_self, *args, **kwargs):
            calls.append(args)
            return original(store_self, *args, **kwargs)

        with mock.patch.object(audit.AuditStore, "summary", counting_summary):
            for _ in range(3):
                with self.request("/api/summary?range=24h", "test-web-token-123456") as response:
                    payload = json.load(response)
                    self.assertTrue(payload["collector"]["connected"])
        self.assertEqual(len(calls), 1)
        # A different window is a different key, so it must reach the database.
        with mock.patch.object(audit.AuditStore, "summary", counting_summary):
            with self.request("/api/summary?range=1h", "test-web-token-123456") as response:
                response.read()
        self.assertEqual(len(calls), 2)

    def test_keep_alive_serves_several_requests_on_one_connection(self):
        connection = http.client.HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=5)
        try:
            for _ in range(3):
                connection.request("GET", "/api/health")
                response = connection.getresponse()
                self.assertEqual(response.status, 200)
                self.assertFalse(response.will_close)
                json.load(response)
        finally:
            connection.close()

    def test_malformed_post_body_is_refused_without_losing_the_connection_state(self):
        """An unread body must never desynchronise the next keep-alive request.

        Clamping an oversized Content-Length used to leave the surplus bytes in
        the socket, so the parser read the remainder as a request line, closed
        the connection without a reply and logged a traceback.
        """
        port = self.server.server_address[1]
        cases = (
            ("Content-Length: 999999999\r\n", 413),
            ("Content-Length: 3\r\nTransfer-Encoding: chunked\r\n", 411),
            ("Content-Length: not-a-number\r\n", 400),
            ("Content-Length: -5\r\n", 400),
        )
        for headers, expected in cases:
            with self.subTest(headers=headers):
                log = io.StringIO()
                with mock.patch.object(audit.sys, "stderr", log):
                    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                    try:
                        connection.putrequest("POST", "/api/auth")
                        for line in headers.splitlines():
                            name, _, value = line.partition(": ")
                            connection.putheader(name, value)
                        connection.endheaders(b"{}")
                        response = connection.getresponse()
                        self.assertEqual(response.status, expected)
                        response.read()
                    finally:
                        connection.close()
                    # The refusal is a normal answer, not an internal failure.
                    self.assertNotIn("Traceback", log.getvalue())
                # The service still answers afterwards on a fresh connection.
                with self.request("/api/health") as response:
                    self.assertEqual(response.status, 200)
                    response.read()

    def test_slow_requests_are_named_in_the_service_log(self):
        quiet = io.StringIO()
        with mock.patch.object(audit._http_api_mod, "SLOW_REQUEST_SECONDS", 3600):
            with mock.patch.object(audit.sys, "stderr", quiet):
                with self.request("/api/health") as response:
                    response.read()
        self.assertEqual(quiet.getvalue(), "")

        log = io.StringIO()
        with mock.patch.object(audit._http_api_mod, "SLOW_REQUEST_SECONDS", 0):
            with mock.patch.object(audit.sys, "stderr", log):
                with self.request("/api/summary?range=24h", "test-web-token-123456") as response:
                    response.read()
                deadline = time.time() + 2
                while time.time() < deadline and "/api/summary?range=24h" not in log.getvalue():
                    time.sleep(0.05)
        self.assertIn("/api/summary?range=24h", log.getvalue())

    def test_internal_failure_returns_a_json_error_instead_of_dropping_the_request(self):
        log = io.StringIO()
        with mock.patch.object(audit.sys, "stderr", log):
            with mock.patch.object(audit.AuditStore, "summary", side_effect=RuntimeError("synthetic failure")):
                with self.assertRaises(HTTPError) as failure:
                    self.request("/api/summary?range=24h", "test-web-token-123456")
        self.assertEqual(failure.exception.code, 500)
        payload = json.loads(failure.exception.read().decode("utf-8"))
        self.assertEqual(payload["error"], "internal_error")
        failure.exception.close()
        # The traceback must reach the service log, otherwise the dashboard error
        # cannot be diagnosed.
        self.assertIn("synthetic failure", log.getvalue())

    def test_usage_api_custom_range_and_export(self):
        self.server.collector.stop()
        captured_at = int(time.time())
        with mock.patch.object(audit.time, "time", return_value=captured_at):
            self.server.store.capture({
                "uploadTotal": 130,
                "downloadTotal": 260,
                "connections": [connection(upload=40, download=80)],
            })
        query = "?start={}&end={}".format(captured_at - 1, captured_at + 1)
        with self.request("/api/client-usage" + query, "test-web-token-123456") as response:
            payload = json.load(response)
            self.assertEqual(payload["items"][0]["source_ip"], "198.51.100.10")
            self.assertEqual(payload["items"][0]["total"], 90)
            self.assertEqual(payload["bucket_seconds"], 60)
        with self.request("/api/usage-export" + query + "&format=csv", "test-web-token-123456") as response:
            body = response.read().decode("utf-8-sig")
            self.assertIn("source_ip,config_name,user", body)
            self.assertIn("198.51.100.10", body)
        with self.request("/api/config-usage" + query, "test-web-token-123456") as response:
            payload = json.load(response)
            self.assertEqual(payload["items"][0]["config_name"], "vless-in")
            self.assertEqual(payload["items"][0]["total"], 90)
        with self.request("/api/config-usage-export" + query + "&format=csv", "test-web-token-123456") as response:
            body = response.read().decode("utf-8-sig")
            self.assertIn("config_name,first_seen,last_seen,clients,users", body)
            self.assertIn("vless-in", body)
        with self.assertRaises(HTTPError) as invalid:
            self.request("/api/client-usage?start=invalid&end=10", "test-web-token-123456")
        self.assertEqual(invalid.exception.code, 400)
        invalid.exception.close()

    def test_auth_rate_limiting_blocks_repeated_failures(self):
        self.server.auth_limiter = audit.AuthRateLimiter(max_failures=3, window_seconds=60, lockout_seconds=60)
        body = json.dumps({"token": "wrong-token-000000"}).encode("utf-8")
        for _ in range(3):
            req = Request(self.base + "/api/auth", data=body, headers={"Content-Type": "application/json"})
            with self.assertRaises(HTTPError) as denied:
                urlopen(req, timeout=2)
            self.assertEqual(denied.exception.code, 401)
            denied.exception.close()
        req = Request(self.base + "/api/auth", data=body, headers={"Content-Type": "application/json"})
        with self.assertRaises(HTTPError) as limited:
            urlopen(req, timeout=2)
        self.assertEqual(limited.exception.code, 429)
        self.assertTrue(int(limited.exception.headers["Retry-After"]) >= 1)
        limited.exception.close()

    def test_static_asset_etag_304_and_gzip_json_responses(self):
        with self.request("/app.js") as response:
            etag = response.headers.get("ETag")
            self.assertTrue(etag)
            body = response.read()
            self.assertGreater(len(body), 1024)
        req_304 = Request(self.base + "/app.js", headers={"If-None-Match": etag})
        with self.assertRaises(HTTPError) as not_modified:
            urlopen(req_304, timeout=2)
        self.assertEqual(not_modified.exception.code, 304)
        self.assertEqual(not_modified.exception.read(), b"")
        not_modified.exception.close()

        # 构造大于 GZIP_MIN_BYTES 的连接列表响应，验证 gzip 压缩生效。
        self.server.collector.stop()
        items = [connection("gzip-conn-{}".format(i), upload=i, download=i * 2) for i in range(12)]
        self.server.store.capture({"uploadTotal": 1000, "downloadTotal": 2000, "connections": items})
        req_gzip = Request(
            self.base + "/api/connections?range=24h",
            headers={"Authorization": "Bearer test-web-token-123456", "Accept-Encoding": "gzip"},
        )
        with urlopen(req_gzip, timeout=2) as response:
            self.assertEqual(response.headers.get("Content-Encoding"), "gzip")
            decoded = json.loads(gzip.decompress(response.read()).decode("utf-8"))
            self.assertGreaterEqual(decoded["total"], 12)

    def test_slow_post_body_timeout_closes_without_500_traceback(self):
        port = self.server.server_address[1]
        log = io.StringIO()
        with mock.patch.object(audit._http_api_mod, "REQUEST_READ_DEADLINE", 0.15):
            with mock.patch.object(audit.sys, "stderr", log):
                sock = socket.create_connection(("127.0.0.1", port), timeout=2)
                try:
                    sock.sendall(
                        b"POST /api/auth HTTP/1.1\r\n"
                        b"Host: 127.0.0.1\r\n"
                        b"Content-Length: 100\r\n\r\n"
                        b"partial"
                    )
                    reply = sock.recv(1024)
                finally:
                    sock.close()
        self.assertEqual(reply, b"")
        self.assertNotIn("请求处理失败", log.getvalue())
        self.assertNotIn("Traceback", log.getvalue())


class Phase1And2RegressionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.temp.name, "audit.db")

    def tearDown(self):
        self.temp.cleanup()

    def test_schema_drops_dead_indexes_and_uses_partial_active_index(self):
        store = audit.AuditStore(self.db_path, 90)
        try:
            self.assertEqual(store.db.execute("PRAGMA user_version").fetchone()[0], audit.SCHEMA_USER_VERSION)
            indexes = {row[0] for row in store.db.execute("SELECT name FROM sqlite_master WHERE type = 'index'")}
            for dead in audit.LEGACY_DROPPED_INDEXES:
                self.assertNotIn(dead, indexes)
            self.assertIn("idx_connections_active_last_seen", indexes)

            # 验证活跃计数与活跃分页确实命中部分索引。
            plan_count = " ".join(
                row[3]
                for row in store.db.execute(
                    "EXPLAIN QUERY PLAN SELECT COUNT(*) FROM connections "
                    "WHERE start_time <= 2000 AND last_seen >= 1000 AND status = 'active'"
                ).fetchall()
            )
            self.assertIn("idx_connections_active_last_seen", plan_count)

            plan_export = " ".join(
                row[3]
                for row in store.db.execute(
                    "EXPLAIN QUERY PLAN SELECT rowid, id FROM connections "
                    "INDEXED BY idx_connections_last_seen WHERE start_time <= 2000 AND last_seen >= 1000 "
                    "ORDER BY last_seen DESC, rowid DESC LIMIT 2000"
                ).fetchall()
            )
            self.assertNotIn("TEMP B-TREE FOR ORDER BY", plan_export)

            # 验证旧索引重新注入后重启会自动清理。
            with store.lock, store.db:
                store.db.execute("CREATE INDEX idx_connections_status ON connections(status)")
                store.db.execute("CREATE INDEX idx_connections_host ON connections(host)")
        finally:
            store.close()

        reopened = audit.AuditStore(self.db_path, 90)
        try:
            indexes_after = {
                row[0] for row in reopened.db.execute("SELECT name FROM sqlite_master WHERE type = 'index'")
            }
            self.assertNotIn("idx_connections_status", indexes_after)
            self.assertNotIn("idx_connections_host", indexes_after)
            self.assertIn("idx_connections_active_last_seen", indexes_after)
        finally:
            reopened.close()

    def test_v125_upgrade_skips_config_name_backfill_and_startup_optimize(self):
        legacy_db = sqlite3.connect(self.db_path)
        legacy_db.executescript(
            """
            CREATE TABLE connections (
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
            INSERT INTO connections (id, start_time, last_seen, status, inbound, config_name)
            VALUES ('v125-row', 100, 200, 'closed', 'vless-443', '');
            CREATE INDEX idx_connections_status ON connections(status);
            CREATE INDEX idx_connections_host ON connections(host);
            """
        )
        legacy_db.commit()
        legacy_db.close()

        statements = []
        real_connect = audit._store_mod.sqlite3.connect

        def tracing_connect(*args, **kwargs):
            conn = real_connect(*args, **kwargs)
            conn.set_trace_callback(statements.append)
            return conn

        with mock.patch.object(audit._store_mod.sqlite3, "connect", side_effect=tracing_connect):
            store = audit.AuditStore(self.db_path, 90)
        try:
            store.db.set_trace_callback(None)
            self.assertEqual(store.db.execute("PRAGMA user_version").fetchone()[0], audit.SCHEMA_USER_VERSION)
            indexes = {row[0] for row in store.db.execute("SELECT name FROM sqlite_master WHERE type = 'index'")}
            self.assertNotIn("idx_connections_status", indexes)
            self.assertNotIn("idx_connections_host", indexes)
            self.assertIn("idx_connections_active_last_seen", indexes)
            self.assertFalse(any("UPDATE connections SET config_name = inbound" in sql for sql in statements))
            self.assertFalse(any("PRAGMA optimize" in sql for sql in statements))
        finally:
            store.close()

    def test_active_page_caps_limit_to_active_count(self):
        store = audit.AuditStore(self.db_path, 90)
        try:
            for idx in range(5):
                with mock.patch.object(audit.time, "time", return_value=5000 + idx * 2):
                    store.capture({"uploadTotal": 0, "downloadTotal": 0, "connections": [connection(f"c-{idx}", 0, 0)]})
            with mock.patch.object(audit.time, "time", return_value=5020):
                store.capture({
                    "uploadTotal": 0,
                    "downloadTotal": 0,
                    "connections": [connection("a-1", 0, 0), connection("a-2", 0, 0)],
                })
            rdb = store._reader()
            statements = []
            rdb.set_trace_callback(statements.append)
            try:
                with mock.patch.object(audit.time, "time", return_value=5025):
                    page = store.connections({"range": ["1h"], "page": ["1"], "limit": ["50"]})
            finally:
                rdb.set_trace_callback(None)
                store.release_reader()
            self.assertEqual(len(page["items"]), 7)
            self.assertTrue(any("status = 'active' ORDER BY last_seen DESC LIMIT 2 OFFSET 0" in s for s in statements))
            self.assertFalse(any("status = 'active' ORDER BY last_seen DESC LIMIT 50 OFFSET 0" in s for s in statements))
        finally:
            store.close()

    def test_pragmas_explicit_cache_size_and_incremental_vacuum(self):
        store = audit.AuditStore(
            self.db_path,
            90,
            sqlite_mmap_mb=64,
            sqlite_cache_mb=12,
            sqlite_reader_cache_mb=4,
            sqlite_read_slots=3,
            sqlite_temp_store="file",
        )
        try:
            cache = store.db.execute("PRAGMA cache_size").fetchone()[0]
            self.assertLessEqual(cache, -12 * 1024)
            self.assertEqual(store.db.execute("PRAGMA wal_autocheckpoint").fetchone()[0], audit.SQLITE_WAL_AUTOCHECKPOINT)
            self.assertEqual(store.db.execute("PRAGMA journal_size_limit").fetchone()[0], audit.SQLITE_JOURNAL_SIZE_LIMIT)
            self.assertEqual(store.db.execute("PRAGMA temp_store").fetchone()[0], 1)  # FILE
            self.assertEqual(store.db.execute("PRAGMA auto_vacuum").fetchone()[0], 2)  # INCREMENTAL
            rdb = store._reader()
            try:
                rcache = rdb.execute("PRAGMA cache_size").fetchone()[0]
                self.assertEqual(rcache, -4 * 1024)
            finally:
                store.release_reader()
        finally:
            store.close()

    def test_reader_pool_reuses_connection_and_closes_readers(self):
        store = audit.AuditStore(self.db_path, 90, sqlite_read_slots=2)
        try:
            r1 = store._reader()
            store.release_reader()
            r2 = store._reader()
            self.assertIs(r1, r2)
            store.release_reader()
        finally:
            store.close()
        self.assertEqual(len(store._all_readers), 0)

    def test_read_only_mode_and_check_do_not_create_db_or_wal(self):
        missing_db = os.path.join(self.temp.name, "not-created.db")
        cfg = audit.normalize_settings({
            "listen": "127.0.0.1",
            "port": 9091,
            "database": missing_db,
            "collector_url": "http://127.0.0.1:9090",
            "web_token": "x" * 24,
            "web_root": str(ROOT / "src" / "audit" / "web"),
        })
        audit.check_database_config(cfg)
        self.assertFalse(os.path.exists(missing_db))
        self.assertFalse(os.path.exists(missing_db + "-wal"))

        # 已存在库以 mode=ro 打开，不跑迁移也不写 -wal。
        raw = sqlite3.connect(self.db_path)
        raw.execute("CREATE TABLE legacy_only (k TEXT PRIMARY KEY)")
        raw.commit()
        raw.close()
        cfg["database"] = self.db_path
        audit.check_database_config(cfg)
        self.assertFalse(os.path.exists(self.db_path + "-wal"))
        raw2 = sqlite3.connect(self.db_path)
        try:
            self.assertEqual(raw2.execute("PRAGMA user_version").fetchone()[0], 0)
        finally:
            raw2.close()

    def test_duplicate_connection_id_in_single_snapshot_is_skipped(self):
        store = audit.AuditStore(self.db_path, 90)
        try:
            with mock.patch.object(audit.time, "time", return_value=1000):
                res = store.capture({
                    "uploadTotal": 100,
                    "downloadTotal": 200,
                    "connections": [
                        connection("dup-1", 10, 20),
                        connection("dup-1", 10, 20),
                        "bad-element",
                        {"id": "bad-meta", "metadata": "not-a-dict"},
                    ],
                })
            self.assertEqual(res["connections"], 1)
            self.assertEqual(store.db.execute("SELECT COUNT(*) FROM connections").fetchone()[0], 1)
        finally:
            store.close()

    def test_buffered_flush_coalesces_short_lived_connections_and_defers_idle_last_seen(self):
        store = audit.AuditStore(self.db_path, 90, flush_interval=30)
        try:
            with mock.patch.object(audit.time, "time", return_value=1000):
                store.capture({
                    "uploadTotal": 0,
                    "downloadTotal": 0,
                    "connections": [connection("short-1", 0, 0), connection("idle-1", 0, 0)],
                })
            # 尚未到刷盘周期，数据库里还没有落盘行。
            self.assertEqual(store.db.execute("SELECT COUNT(*) FROM connections").fetchone()[0], 0)
            with mock.patch.object(audit.time, "time", return_value=1002):
                store.capture({
                    "uploadTotal": 50,
                    "downloadTotal": 80,
                    "connections": [connection("short-1", 50, 80), connection("idle-1", 0, 0)],
                })
            with mock.patch.object(audit.time, "time", return_value=1003):
                store.capture({
                    "uploadTotal": 50,
                    "downloadTotal": 80,
                    "connections": [connection("idle-1", 0, 0)],
                })
            store.flush()
            short_row = store.db.execute("SELECT status, upload, download, end_time FROM connections WHERE id = 'short-1'").fetchone()
            self.assertEqual((short_row["status"], short_row["upload"], short_row["download"], short_row["end_time"]), ("closed", 50, 80, 1003))
            idle_row = store.db.execute("SELECT status, last_seen FROM connections WHERE id = 'idle-1'").fetchone()
            self.assertEqual((idle_row["status"], idle_row["last_seen"]), ("active", 1003))
        finally:
            store.close()

        # 验证 immediate 模式下 0 增量活跃连接在 30s 内跳过 last_seen 写入，超 30s 或 flush() 时写入。
        store2 = audit.AuditStore(os.path.join(self.temp.name, "idle.db"), 90, flush_interval=0)
        try:
            with mock.patch.object(audit.time, "time", return_value=2000):
                store2.capture({"uploadTotal": 10, "downloadTotal": 20, "connections": [connection("keep-1", 10, 20)]})
            ver_before = store2.data_version
            statements = []
            store2.db.set_trace_callback(statements.append)
            try:
                with mock.patch.object(audit.time, "time", return_value=2010):
                    store2.capture({"uploadTotal": 10, "downloadTotal": 20, "connections": [connection("keep-1", 10, 20)]})
            finally:
                store2.db.set_trace_callback(None)
            self.assertFalse(any("UPDATE connections SET last_seen" in s for s in statements))
            self.assertEqual(store2.data_version, ver_before)
            with mock.patch.object(audit.time, "time", return_value=2035):
                store2.capture({"uploadTotal": 10, "downloadTotal": 20, "connections": [connection("keep-1", 10, 20)]})
            seen = store2.db.execute("SELECT last_seen FROM connections WHERE id = 'keep-1'").fetchone()[0]
            self.assertEqual(seen, 2035)
        finally:
            store2.close()

    def test_traffic_15m_and_option_samples_rollups_and_fallbacks(self):
        for supports_upsert in (True, False):
            with self.subTest(supports_upsert=supports_upsert):
                path = os.path.join(self.temp.name, f"rollup-{supports_upsert}.db")
                store = audit.AuditStore(path, 90)
                store.supports_upsert = supports_upsert
                try:
                    t0 = 1788134400  # 2026-08-31 00:00:00 UTC (900 & 86400 aligned)
                    with mock.patch.object(audit.time, "time", return_value=t0):
                        store.capture({"uploadTotal": 0, "downloadTotal": 0, "connections": [connection("r1", 0, 0)]})
                    with mock.patch.object(audit.time, "time", return_value=t0 + 120):
                        store.capture({"uploadTotal": 100, "downloadTotal": 200, "connections": [connection("r1", 100, 200)]})
                    with mock.patch.object(audit.time, "time", return_value=t0 + 1000):
                        store.capture({"uploadTotal": 160, "downloadTotal": 320, "connections": [connection("r1", 160, 320)]})

                    rdb = store._reader()
                    sqls = []
                    rdb.set_trace_callback(sqls.append)
                    try:
                        ts_res = store.timeseries("24h", bucket=900, start=str(t0), end=str(t0 + 1799))
                        act_15 = store.activity("24h", timezone_offset=-480, start=str(t0), end=str(t0 + 1799))
                        opts = store.options("24h", start=str(t0), end=str(t0 + 1799))
                    finally:
                        rdb.set_trace_callback(None)
                        store.release_reader()
                    self.assertTrue(any("FROM traffic_15m" in s for s in sqls))
                    self.assertTrue(any("FROM option_samples" in s for s in sqls))
                    self.assertEqual(sum(p["upload"] for p in ts_res["points"]), 160)
                    self.assertEqual(sum(p["download"] for p in ts_res["points"]), 320)
                    self.assertEqual(sum(c["total"] for c in act_15["cells"]), 480)
                    self.assertEqual(opts["protocols"], ["vless"])
                    self.assertEqual(opts["users"], ["demo-user"])

                    # 非 15 分钟倍数的时区偏移必须回退 traffic_samples。
                    rdb2 = store._reader()
                    sqls2 = []
                    rdb2.set_trace_callback(sqls2.append)
                    try:
                        act_odd = store.activity("24h", timezone_offset=-35, start=str(t0), end=str(t0 + 1799))
                    finally:
                        rdb2.set_trace_callback(None)
                        store.release_reader()
                    self.assertFalse(any("FROM traffic_15m" in s for s in sqls2))
                    self.assertEqual(sum(c["total"] for c in act_odd["cells"]), 480)
                finally:
                    store.close()

    def test_scheduled_purge_budget_and_error_isolation(self):
        store = audit.AuditStore(self.db_path, 5)
        try:
            now = 200_000_000
            old_ts = now - 10 * 86400
            with store.lock, store.db:
                store.db.executemany(
                    "INSERT INTO traffic_samples(ts, upload, download) VALUES (?, 1, 1)",
                    [(old_ts - i,) for i in range(10)],
                )
            with mock.patch.object(audit.time, "time", return_value=now):
                with mock.patch.object(audit._store_mod, "PURGE_BATCH_SIZE", 2):
                    with mock.patch.object(audit._store_mod, "PURGE_SCHEDULED_MAX_BATCHES", 2):
                        part = store._run_scheduled_purge(now)
            self.assertFalse(part["completed"])
            self.assertEqual(part["samples"], 4)
            self.assertIsNone(store._state_get("last_cleanup"))

            # 清理异常不得抛回采集循环。
            log = io.StringIO()
            with mock.patch.object(audit.sys, "stderr", log):
                with mock.patch.object(store, "_purge_batched", side_effect=sqlite3.OperationalError("locked")):
                    self.assertIsNone(store._run_scheduled_purge(now))
            self.assertIn("定时清理过期数据失败", log.getvalue())
        finally:
            store.close()

    def test_collector_survives_http_exception_unexpected_error_and_backpressure(self):
        store = mock.Mock()
        collector = audit.Collector(store, "http://127.0.0.1:1", "", 1, None, 5)
        collector.stop_event = mock.Mock()
        collector.stop_event.is_set.side_effect = [False, False, False, True]
        log = io.StringIO()
        with mock.patch.object(audit.sys, "stderr", log):
            with mock.patch.object(
                collector,
                "_poll",
                side_effect=[
                    http.client.IncompleteRead(b"part"),
                    KeyError("boom-1"),
                    KeyError("boom-2"),
                ],
            ):
                with mock.patch.object(audit.time, "monotonic", return_value=10.0):
                    collector._run()
        self.assertEqual(collector.status()["failures"], 3)
        # 同类未预期异常在 60s 内只打印一次 traceback。
        self.assertEqual(log.getvalue().count("采集线程发生未预期异常"), 1)

        # 慢轮询背压（elapsed = 0.8s > 0.5 * 1s => wait = 1.6s）。
        collector2 = audit.Collector(store, "http://127.0.0.1:1", "", 1, None, 5)
        collector2.stop_event = mock.Mock()
        collector2.stop_event.is_set.side_effect = [False, True]
        with mock.patch.object(collector2, "_poll", return_value=None):
            with mock.patch.object(audit.time, "monotonic", side_effect=[100.0, 100.8]):
                collector2._run()
        self.assertAlmostEqual(collector2.stop_event.wait.call_args_list[0].args[0], 1.6, places=2)

        # NTP 时钟回拨（last_success 晚于当前墙钟）不得误报 connected。
        collector2.thread = mock.Mock()
        collector2.thread.is_alive.return_value = True
        collector2.stop_event.is_set = mock.Mock(return_value=False)
        collector2.last_error = ""
        collector2.last_success = time.time() + 120
        self.assertFalse(collector2.status()["connected"])

        # stop() 自动触发 store.flush()。
        collector2.stop()
        store.flush.assert_called_once()

    def test_collector_enforces_snapshot_size_limit_and_sanitizes_payload(self):
        store = mock.Mock()
        store.capture.return_value = {"connections": 1, "upload": 0, "download": 0}
        collector = audit.Collector(store, "http://127.0.0.1:1", "", 1)
        collector.opener = FakeOpener({
            "uploadTotal": 0,
            "downloadTotal": 0,
            "connections": [connection("ok-1"), None, 123, {"id": "bad", "metadata": []}],
        })
        collector._poll()
        captured_snapshot = store.capture.call_args[0][0]
        self.assertEqual([c["id"] for c in captured_snapshot["connections"]], ["ok-1"])

        collector.opener = FakeOpener({"uploadTotal": 0, "downloadTotal": 0, "connections": "invalid"})
        with self.assertRaises(RuntimeError):
            collector._poll()

        collector.opener = FakeOpener({"uploadTotal": 0, "downloadTotal": 0, "connections": [connection("big")]})
        with mock.patch.object(audit._collector_mod, "MAX_SNAPSHOT_BYTES", 16):
            with self.assertRaises(ValueError):
                collector._poll()

    def test_auth_rate_limiter_cap_and_trusted_proxies(self):
        limiter = audit.AuthRateLimiter(max_failures=2, window_seconds=60, lockout_seconds=60, max_clients=16)
        limiter.record_failure("198.51.100.1")
        limiter.record_failure("198.51.100.1")  # blocked
        for idx in range(2, 30):
            limiter.record_failure(f"198.51.100.{idx}")
            self.assertLessEqual(len(limiter.clients), 16)
        # 被封禁 IP 不应被新来的未封禁 IP 挤掉。
        self.assertGreater(limiter.retry_after("198.51.100.1"), 0)

        trusted = audit.parse_trusted_proxies(["127.0.0.1", "10.0.0.0/8"])
        self.assertEqual(
            audit.resolve_client_ip("127.0.0.1", "1.1.1.1, 203.0.113.9, 10.0.0.2", trusted),
            "203.0.113.9",
        )
        # 非受信任直连 IP 伪造 X-Forwarded-For 必须被忽略。
        self.assertEqual(
            audit.resolve_client_ip("198.51.100.77", "203.0.113.9", trusted),
            "198.51.100.77",
        )

    def test_auth_rate_limiter_sweeps_expired_entries_before_evicting_active_clients(self):
        limiter = audit.AuthRateLimiter(max_failures=5, window_seconds=2.0, lockout_seconds=60, max_clients=16)
        with mock.patch.object(audit._http_api_mod.time, "monotonic", return_value=100.0):
            for idx in range(15):
                limiter.record_failure(f"198.51.100.{idx}")
        with mock.patch.object(audit._http_api_mod.time, "monotonic", return_value=101.5):
            limiter.record_failure("198.51.100.99")
        # 102.5 时前 15 个在 100.0 失败的已过期，但 .99 仍活跃；即使不到 5s 也要优先清理过期项。
        with mock.patch.object(audit._http_api_mod.time, "monotonic", return_value=102.5):
            limiter.record_failure("198.51.100.100")
        self.assertIn("198.51.100.99", limiter.clients)
        self.assertIn("198.51.100.100", limiter.clients)
        self.assertEqual(len(limiter.clients), 2)

    def test_wait_keepalive_idle_returns_false_on_socket_oserror(self):
        handler = audit.AuditHandler.__new__(audit.AuditHandler)
        handler._requests_handled = 1
        handler.timeout = 30
        bad_sock = mock.Mock()
        bad_sock.fileno.side_effect = OSError("bad fd")
        handler.connection = bad_sock
        self.assertFalse(handler._wait_keepalive_idle())

    def test_response_cache_single_flight_and_set_alias(self):
        cache = audit.ResponseCache(30)
        cache.set("k1", b"hello")
        self.assertEqual(cache.get("k1"), b"hello")

        started = threading.Event()
        release = threading.Event()
        calls = []

        def compute():
            calls.append(1)
            started.set()
            release.wait(timeout=2)
            return b'{"ok":true}'

        results = []

        def worker():
            results.append(cache.get_or_compute(("summary", ()), compute, ttl=30)[0])

        t1 = threading.Thread(target=worker)
        t2 = threading.Thread(target=worker)
        t1.start()
        started.wait(timeout=2)
        t2.start()
        time.sleep(0.05)
        release.set()
        t1.join(timeout=2)
        t2.join(timeout=2)
        self.assertEqual(len(calls), 1)
        self.assertEqual(results, [b'{"ok":true}', b'{"ok":true}'])

    def test_http_security_etag_304_chunked_gzip_export_and_overload(self):
        FakeClashHandler.snapshot = {"uploadTotal": 100, "downloadTotal": 200, "connections": [connection("exp-1", 10, 20)]}
        clash = HTTPServer(("127.0.0.1", 0), FakeClashHandler)
        clash_thread = threading.Thread(target=clash.serve_forever, daemon=True)
        clash_thread.start()
        cfg = {
            "listen": "127.0.0.1",
            "port": 0,
            "database": self.db_path,
            "collector_url": f"http://127.0.0.1:{clash.server_address[1]}",
            "web_token": "test-web-token-123456",
            "poll_interval": 1,
            "cache_seconds": 3,
            "web_root": str(ROOT / "src" / "audit" / "web"),
        }
        server = audit.build_server(cfg)
        server.store.capture(FakeClashHandler.snapshot)
        srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
        srv_thread.start()
        port = server.server_address[1]
        try:
            # 1) 非 ASCII 令牌在 /api/auth 与 Authorization 头下均返 401 而非 500。
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
            try:
                body_cn = json.dumps({"token": "中文令牌"}).encode("utf-8")
                conn.request("POST", "/api/auth", body=body_cn, headers={"Content-Type": "application/json"})
                resp = conn.getresponse()
                self.assertEqual(resp.status, 401)
                resp.read()

                conn.request("GET", "/api/summary", headers={"Authorization": "Bearer \xe9"})
                resp = conn.getresponse()
                self.assertEqual(resp.status, 401)
                resp.read()
            finally:
                conn.close()

            # 2) 非 dict JSON（null / []）返 400 而非 500。
            for raw in (b"null", b"[]", b"123"):
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
                try:
                    conn.request("POST", "/api/auth", body=raw, headers={"Content-Type": "application/json"})
                    resp = conn.getresponse()
                    self.assertEqual(resp.status, 400)
                    resp.read()
                finally:
                    conn.close()

            # 3) 未知 POST 404 关闭连接，不残留 body 污染 keep-alive。
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
            try:
                conn.request("POST", "/api/unknown", body=b'{"x":1}', headers={"Content-Type": "application/json"})
                resp = conn.getresponse()
                self.assertEqual(resp.status, 404)
                self.assertTrue(resp.will_close)
                resp.read()
            finally:
                conn.close()

            # 4) Bearer 鉴权失败同样受限流保护（返回 429 + Retry-After）。
            server.auth_limiter = audit.AuthRateLimiter(max_failures=2, window_seconds=60, lockout_seconds=60)
            for _ in range(2):
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
                try:
                    conn.request("GET", "/api/summary", headers={"Authorization": "Bearer wrong"})
                    resp = conn.getresponse()
                    self.assertEqual(resp.status, 401)
                    resp.read()
                finally:
                    conn.close()
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
            try:
                conn.request("GET", "/api/summary", headers={"Authorization": "Bearer wrong"})
                resp = conn.getresponse()
                self.assertEqual(resp.status, 429)
                self.assertTrue(int(resp.getheader("Retry-After")) >= 1)
                resp.read()
            finally:
                conn.close()
            server.auth_limiter = audit.AuthRateLimiter()

            # 5) API 弱 ETag + If-None-Match -> 304 Not Modified。
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
            try:
                auth_h = {"Authorization": "Bearer test-web-token-123456"}
                conn.request("GET", "/api/options?range=24h", headers=auth_h)
                resp = conn.getresponse()
                self.assertEqual(resp.status, 200)
                etag = resp.getheader("ETag")
                self.assertTrue(etag and etag.startswith('W/"'))
                self.assertIn("no-cache", resp.getheader("Cache-Control"))
                resp.read()

                conn.request("GET", "/api/options?range=24h", headers={**auth_h, "If-None-Match": etag})
                resp304 = conn.getresponse()
                self.assertEqual(resp304.status, 304)
                self.assertEqual(resp304.read(), b"")

                # 6) 流式 chunked + gzip 导出（无需 /tmp TemporaryFile）。
                conn.request(
                    "GET",
                    "/api/export?format=csv&range=24h",
                    headers={**auth_h, "Accept-Encoding": "gzip"},
                )
                exp_resp = conn.getresponse()
                self.assertEqual(exp_resp.status, 200)
                self.assertEqual(exp_resp.getheader("Transfer-Encoding"), "chunked")
                self.assertEqual(exp_resp.getheader("Content-Encoding"), "gzip")
                csv_body = gzip.decompress(exp_resp.read()).decode("utf-8-sig")
                self.assertIn("exp-1", csv_body)
            finally:
                conn.close()

            # 7) StoreBusy 返回 503 + Retry-After: 3。
            with mock.patch.object(server.store, "options", side_effect=audit.StoreBusy("busy")):
                server.response_cache = audit.ResponseCache(0)
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
                try:
                    conn.request("GET", "/api/options?range=1h", headers={"Authorization": "Bearer test-web-token-123456"})
                    busy_resp = conn.getresponse()
                    self.assertEqual(busy_resp.status, 503)
                    self.assertEqual(busy_resp.getheader("Retry-After"), "3")
                    busy_resp.read()
                finally:
                    conn.close()

            # 8) 连接槽打满时快返 503 + Retry-After: 2 + Connection: close。
            tiny_slots = threading.BoundedSemaphore(1)
            tiny_slots.acquire()
            orig_slots = server.connection_slots
            server.connection_slots = tiny_slots
            try:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
                try:
                    conn.request("GET", "/api/health")
                    ov_resp = conn.getresponse()
                    self.assertEqual(ov_resp.status, 503)
                    self.assertEqual(ov_resp.getheader("Retry-After"), "2")
                    self.assertTrue(ov_resp.will_close)
                    ov_resp.read()
                finally:
                    conn.close()
            finally:
                server.connection_slots = orig_slots
                tiny_slots.release()
        finally:
            server.shutdown()
            server.server_close()
            server.store.close()
            clash.shutdown()
            clash.server_close()

    def test_normalize_new_settings_and_bind_error_closes_store(self):
        defaults = audit.normalize_settings({})
        self.assertEqual(defaults["poll_interval"], 1)
        self.assertEqual(defaults["flush_interval"], 0)
        self.assertEqual(defaults["sqlite_mmap_mb"], 256)
        self.assertEqual(defaults["sqlite_cache_mb"], 16)
        self.assertEqual(defaults["sqlite_reader_cache_mb"], 8)
        self.assertEqual(defaults["sqlite_read_slots"], 6)
        self.assertEqual(defaults["sqlite_temp_store"], "memory")
        self.assertEqual(defaults["trusted_proxies"], [])

        clamped = audit.normalize_settings({
            "flush_interval": 99,
            "sqlite_mmap_mb": 4096,
            "sqlite_cache_mb": 1,
            "sqlite_reader_cache_mb": 999,
            "sqlite_read_slots": 0,
            "sqlite_temp_store": "FILE",
            "trusted_proxies": [" 127.0.0.1 ", ""],
        })
        self.assertEqual(clamped["flush_interval"], 30)
        self.assertEqual(clamped["sqlite_mmap_mb"], 1024)
        self.assertEqual(clamped["sqlite_cache_mb"], 2)
        self.assertEqual(clamped["sqlite_reader_cache_mb"], 128)
        self.assertEqual(clamped["sqlite_read_slots"], 1)
        self.assertEqual(clamped["sqlite_temp_store"], "file")
        self.assertEqual(clamped["trusted_proxies"], ["127.0.0.1"])

        closed_flag = []
        orig_close = audit.AuditStore.close

        def track_close(store_self):
            closed_flag.append(True)
            return orig_close(store_self)

        cfg = {
            "listen": "127.0.0.1",
            "port": 0,
            "database": self.db_path,
            "collector_url": "http://127.0.0.1:9090",
            "web_token": "test-web-token-123456",
            "web_root": str(ROOT / "src" / "audit" / "web"),
        }
        with mock.patch.object(audit, "ThreadingHTTPServer", side_effect=OSError("addr in use")):
            with mock.patch.object(audit.AuditStore, "close", track_close):
                with self.assertRaises(OSError):
                    audit.build_server(cfg)
        self.assertEqual(closed_flag, [True])

    def test_summary_cache_injects_live_collector_status_and_updates_etag(self):
        cfg = {
            "listen": "127.0.0.1",
            "port": 0,
            "database": self.db_path,
            "collector_url": "http://127.0.0.1:1",
            "web_token": "test-web-token-123456",
            "poll_interval": 1,
            "cache_seconds": 30,
            "web_root": str(ROOT / "src" / "audit" / "web"),
        }
        server = audit.build_server(cfg)
        server.collector.thread = mock.Mock()
        server.collector.thread.is_alive.return_value = True
        server.collector.last_success = int(time.time())
        server.collector.last_error = ""
        server.collector.failures = 0
        srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
        srv_thread.start()
        port = server.server_address[1]
        auth_h = {"Authorization": "Bearer test-web-token-123456"}
        db_calls = []
        orig_summary = server.store.summary

        def counting_summary(*args, **kwargs):
            db_calls.append(args)
            return orig_summary(*args, **kwargs)

        try:
            with mock.patch.object(server.store, "summary", side_effect=counting_summary):
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
                try:
                    # 1) 首次请求：connected=True，记录弱 ETag。
                    conn.request("GET", "/api/summary?range=30d", headers=auth_h)
                    r1 = conn.getresponse()
                    self.assertEqual(r1.status, 200)
                    etag_ok = r1.getheader("ETag")
                    self.assertTrue(etag_ok and etag_ok.startswith('W/"'))
                    p1 = json.loads(r1.read().decode("utf-8"))
                    self.assertTrue(p1["collector"]["connected"])
                    self.assertEqual(p1["collector"]["failures"], 0)

                    # 2) collector 状态未变且在 TTL 内：命中 304 且无额外 DB 扫描。
                    conn.request("GET", "/api/summary?range=30d", headers={**auth_h, "If-None-Match": etag_ok})
                    r2 = conn.getresponse()
                    self.assertEqual(r2.status, 304)
                    r2.read()

                    # 3) TTL 期内模拟采集故障：带旧 ETag 不得返 304，必须返 200 及最新故障状态。
                    server.collector.last_error = "connection refused"
                    server.collector.failures = 3
                    conn.request("GET", "/api/summary?range=30d", headers={**auth_h, "If-None-Match": etag_ok})
                    r3 = conn.getresponse()
                    self.assertEqual(r3.status, 200)
                    etag_err = r3.getheader("ETag")
                    self.assertNotEqual(etag_err, etag_ok)
                    p3 = json.loads(r3.read().decode("utf-8"))
                    self.assertFalse(p3["collector"]["connected"])
                    self.assertEqual(p3["collector"]["failures"], 3)
                    self.assertEqual(p3["collector"]["last_error"], "connection refused")

                    # 4) TTL 期内模拟采集恢复：带故障 ETag 必须返 200 及 connected=True。
                    server.collector.last_error = ""
                    server.collector.failures = 0
                    conn.request("GET", "/api/summary?range=30d", headers={**auth_h, "If-None-Match": etag_err})
                    r4 = conn.getresponse()
                    self.assertEqual(r4.status, 200)
                    p4 = json.loads(r4.read().decode("utf-8"))
                    self.assertTrue(p4["collector"]["connected"])
                    self.assertEqual(p4["collector"]["failures"], 0)
                finally:
                    conn.close()
            # 全部 4 次请求共享同一次 DB 摘要扫描。
            self.assertEqual(len(db_calls), 1)
        finally:
            server.shutdown()
            server.server_close()
            server.store.close()

    def test_purge_zero_clears_all_history_and_preserves_active(self):
        store = audit.AuditStore(self.db_path, 90)
        try:
            now = int(time.time())
            with store.lock, store.db:
                store.db.execute(
                    "INSERT INTO traffic_samples(ts, upload, download) VALUES (?, 1, 2)",
                    (now,),
                )
                store.db.execute(
                    "INSERT INTO traffic_15m(ts, upload, download) VALUES (?, 1, 2)",
                    ((now // 900) * 900,),
                )
                store.db.execute(
                    "INSERT INTO connections(id, start_time, last_seen, status) VALUES ('closed-now', ?, ?, 'closed')",
                    (now, now),
                )
                store.db.execute(
                    "INSERT INTO connections(id, start_time, last_seen, status) VALUES ('active-now', ?, ?, 'active')",
                    (now, now),
                )
            res = store.purge(0)
            self.assertEqual(res["samples"], 1)
            self.assertEqual(res["traffic_15m"], 1)
            self.assertEqual(res["connections"], 1)
            remaining = [r[0] for r in store.db.execute("SELECT id FROM connections").fetchall()]
            self.assertEqual(remaining, ["active-now"])
            self.assertEqual(store.db.execute("SELECT COUNT(*) FROM traffic_samples").fetchone()[0], 0)
        finally:
            store.close()

    def test_normalize_http_tuning_settings_and_build_server_applies_them(self):
        defaults = audit.normalize_settings({})
        self.assertEqual(defaults["max_connections"], 64)
        self.assertEqual(defaults["auth_rate_limit_max_failures"], 10)
        self.assertEqual(defaults["auth_rate_limit_lockout"], 60)

        cfg = {
            "listen": "127.0.0.1",
            "port": 0,
            "database": self.db_path,
            "collector_url": "http://127.0.0.1:1",
            "web_token": "test-web-token-123456",
            "max_connections": 96,
            "auth_rate_limit_max_failures": 25,
            "auth_rate_limit_lockout": 120,
            "web_root": str(ROOT / "src" / "audit" / "web"),
        }
        server = audit.build_server(cfg)
        try:
            self.assertEqual(server.max_connections, 96)
            self.assertEqual(server.auth_limiter.max_failures, 25)
            self.assertEqual(server.auth_limiter.lockout_seconds, 120.0)
        finally:
            server.server_close()
            server.store.close()

    def test_threading_http_server_supports_ipv6_loopback(self):
        try:
            server = audit.ThreadingHTTPServer(("::1", 0), audit.AuditHandler)
        except OSError:
            self.skipTest("IPv6 loopback not available in this environment")
        try:
            self.assertEqual(server.address_family, socket.AF_INET6)
        finally:
            server.server_close()


if __name__ == "__main__":
    unittest.main()
