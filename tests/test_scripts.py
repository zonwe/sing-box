"""Exercise shell failure handling in temporary directories with service stubs."""

import json
import io
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tempfile
import tarfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
BASH = os.environ.get("TEST_BASH") or (
    r"C:\Program Files\Git\bin\bash.exe" if os.name == "nt" else shutil.which("bash")
)
JQ = os.environ.get("TEST_JQ") or shutil.which("jq")


def _to_bash_path(path):
    value = str(path)
    if os.name == "nt" and re.match(r"^[A-Za-z]:[/\\]", value):
        return "/" + value[0].lower() + value[2:].replace("\\", "/")
    return value


def functions(path, *names):
    # LF 是 Bash 实际运行的内容; Windows 工作区可能是 CRLF 检出, 抽取前先归一化.
    source = (ROOT / path).read_text(encoding="utf-8").replace("\r\n", "\n")
    return "\n".join(
        re.search(r"(?ms)^" + re.escape(name) + r"\(\) \{\n.*?^\}", source).group()
        for name in names
    )


@unittest.skipUnless(BASH and JQ, "Bash and jq are required for isolated shell tests")
class ScriptTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="sing-box-test-")
        self.root = Path(self.temp.name).resolve()
        self.conf = self.root / "conf"
        self.conf.mkdir()
        self.original = '{"inbounds":[{"tag":"old"}]}\n'
        (self.conf / "old.json").write_text(self.original, encoding="utf-8")
        (self.root / "config.json").write_text("{}\n", encoding="utf-8")

    def tearDown(self):
        self.temp.cleanup()

    def run_shell(self, script, **variables):
        env = os.environ.copy()
        env.update({
            "is_core_dir": self.root.as_posix(),
            "is_conf_dir": self.conf.as_posix(),
            "is_config_json": (self.root / "config.json").as_posix(),
            "is_audit_config": (self.root / "config.json").as_posix(),
            "is_core_bin": "fake_core",
        })
        env.update(variables)
        if os.name == "nt":
            # GNU tar interprets C:/... as a remote archive; use Git Bash paths.
            for key, value in env.items():
                if key in variables or key.startswith("is_"):
                    env[key] = _to_bash_path(value)
        prelude = '''
err() { printf '%s\n' "$*" >&2; return 1; }
msg() { :; }
_green() { :; }
manage() { printf 'unexpected service operation\n' >&2; return 99; }
fake_core() {
    [[ $FAIL_CHECK != 1 ]] || return 1
    [[ -f $5/old.json && -f $5/new.json ]] && return 1
    jq empty "$3" || return 1
    local file
    for file in "$5"/*.json; do
        [[ -f $file ]] || continue
        jq empty "$file" || return 1
    done
    return 0
}
'''
        prelude += "\njq() { " + shlex.quote(Path(JQ).as_posix()) + ' "$@"; }\n'
        return subprocess.run(
            [BASH, "--noprofile", "--norc"], input=prelude + script,
            text=True, encoding="utf-8", capture_output=True, env=env, timeout=15,
        )

    def test_generation_failure_preserves_old_configuration(self):
        script = functions("src/core.sh", "create") + '''
get() { :; }
jq() { return 1; }
is_config_file=old.json
is_protocol=trojan
port=1443
json_str='users:[]'
create server Trojan
'''
        result = self.run_shell(script)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual((self.conf / "old.json").read_text(), self.original)
        self.assertFalse((self.conf / "Trojan-1443.json").exists())

    def test_invalid_configuration_preserves_old_file(self):
        for content, reject in (("invalid-json", "0"), ('{"inbounds":[]}', "1")):
            with self.subTest(content=content):
                script = functions("src/core.sh", "write_config") + '\nwrite_config "$is_conf_dir/old.json" "$CONTENT"\n'
                result = self.run_shell(script, CONTENT=content, FAIL_CHECK=reject)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual((self.conf / "old.json").read_text(), self.original)
                self.assertEqual(list(self.root.glob(".config.*")), [])

    def test_valid_replacement_is_backed_up_and_renames_validate_without_old_inbound(self):
        script = functions("src/core.sh", "write_config") + '\nwrite_config "$is_conf_dir/new.json" "$CONTENT" "$is_conf_dir/old.json"\n'
        content = '{"inbounds":[{"tag":"new"}]}'
        result = self.run_shell(script, CONTENT=content)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads((self.conf / "new.json").read_text()), json.loads(content))
        self.assertEqual((self.root / "backups" / "old.json").read_text(), self.original)
        self.assertEqual(list(self.root.glob(".config.*")), [])

    def test_bulk_repair_validates_each_candidate_and_checks_all_before_restart(self):
        script = functions("src/core.sh", "write_config", "main") + '''
_cli_lock() { :; }
fake_core() {
    local file
    if [[ $# == 3 ]]; then
        jq -e '.repaired == true' "$3" >/dev/null
    else
        for file in "$5"/*.json; do
            jq -e '.repaired == true' "$file" >/dev/null || return 1
        done
    fi
}
change() {
    local content='{"repaired":true}'
    [[ $FAIL_REPAIR == 1 && $1 == second.json ]] && content='{"repaired":false}'
    write_config "$is_conf_dir/$1" "$content"
}
manage() { printf 'restart\n' >"$is_core_dir/service.log"; }
main fix-all
result=$?
wait
exit "$result"
'''
        for fail in ("0", "1"):
            with self.subTest(fail=fail):
                for name in ("old.json", "second.json"):
                    (self.conf / name).write_text('{"repaired":false}')
                log = self.root / "service.log"
                if log.exists():
                    log.unlink()
                result = self.run_shell(script, FAIL_REPAIR=fail)
                if fail == "0":
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertTrue(log.exists())
                    self.assertTrue(json.loads((self.conf / "second.json").read_text())["repaired"])
                else:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertFalse(log.exists())
                    self.assertFalse(json.loads((self.conf / "second.json").read_text())["repaired"])

    def test_export_failure_preserves_report_and_success_replaces_it(self):
        output = self.root / "report with spaces.json"
        script = functions("src/audit.sh", "_audit_local_wget", "audit_format_host", "audit_export") + '''
audit_config_get() { printf 'synthetic\n'; }
_wget() {
    while [[ $# -gt 0 ]]; do
        if [[ $1 == -O ]]; then
            printf '{"exported":true}\n' >"$2"
            break
        fi
        shift
    done
    return "$DOWNLOAD_STATUS"
}
audit_export json 7d "$OUTPUT"
'''
        for status in ("1", "0"):
            with self.subTest(status=status):
                output.write_text("original report", encoding="utf-8")
                result = self.run_shell(script, OUTPUT=output.as_posix(), DOWNLOAD_STATUS=status)
                if status == "1":
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(output.read_text(), "original report")
                else:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertTrue(json.loads(output.read_text())["exported"])
                self.assertEqual(list(self.root.glob("*.tmp.*")), [])

    def test_audit_set_validates_the_cadence_options(self):
        # audit_set rewrites the service config through jq and only keeps the new
        # file after the service accepts it; the service check and the restart are
        # stubbed so this covers the validation and the rewrite alone.
        config = {
            "listen": "127.0.0.1",
            "port": 9091,
            "database": (self.root / "audit.db").as_posix(),
            "config_dir": self.conf.as_posix(),
            "collector_url": "http://127.0.0.1:9090",
            "web_token": "0123456789abcdef0123456789abcdef",
            "poll_interval": 1,
            "retention_days": 90,
        }
        script = functions("src/audit.sh", "audit_set", "_audit_update_config", "_audit_run_python") + '''
err() { printf '%s\\n' "$*" >&2; exit 1; }
audit_require_root() { :; }
audit_service_action() { return 0; }
audit_service_is_ready() { return 0; }
audit_sync_permissions() { :; }
python3() { return 0; }
audit_set "$OPTION" "$VALUE"
'''
        cases = (
            ("refresh", "30", "refresh_interval", 30),
            ("idle", "0", "idle_interval", 0),
            # Out of range values must be refused before the config is touched.
            ("refresh", "4", "refresh_interval", None),
            ("idle", "61", "idle_interval", None),
        )
        for option, value, key, expected in cases:
            with self.subTest(option=option, value=value):
                (self.root / "config.json").write_text(json.dumps(config), encoding="utf-8")
                result = self.run_shell(script, OPTION=option, VALUE=value)
                saved = json.loads((self.root / "config.json").read_text())
                if expected is None:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(option, result.stderr)
                    self.assertNotIn(key, saved)
                else:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(saved[key], expected)

    def test_audit_set_validation_failure_does_not_leak_temp_files(self):
        tmp_dir = self.root / "audit-tmp"
        tmp_dir.mkdir()
        config = {
            "listen": "127.0.0.1", "port": 9091,
            "database": (self.root / "audit.db").as_posix(),
            "config_dir": self.conf.as_posix(),
            "collector_url": "http://127.0.0.1:9090",
            "web_token": "0123456789abcdef0123456789abcdef",
            "poll_interval": 1, "retention_days": 90,
        }
        (self.root / "config.json").write_text(json.dumps(config), encoding="utf-8")
        script = functions("src/audit.sh", "audit_validate_listen", "audit_validate_port", "audit_set", "_audit_update_config", "_audit_run_python") + '''
err() { printf '%s\\n' "$*" >&2; exit 1; }
audit_require_root() { :; }
audit_service_action() { return 0; }
audit_service_is_ready() { return 0; }
audit_sync_permissions() { :; }
is_test() { [[ $1 == port && $2 =~ ^[0-9]+$ && $2 -ge 1 && $2 -le 65535 ]] && echo 1; }
audit_set "$OPTION" "$VALUE"
'''
        for option, value in (("retention", "0"), ("interval", "99"), ("token", "short"), ("unknown", "x")):
            with self.subTest(option=option, value=value):
                result = self.run_shell(script, OPTION=option, VALUE=value, TMPDIR=tmp_dir.as_posix())
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(list(tmp_dir.iterdir()), [])

    def test_audit_service_is_ready_checks_service_and_health(self):
        script = functions("src/audit.sh", "_audit_local_wget", "audit_format_host", "audit_service_is_ready") + '''
sleep() { :; }
systemctl() { [[ $SVC_ACTIVE == 1 ]]; }
_wget() {
    printf '%s\\n' "$*" >"$URL_LOG"
    printf '%s\\n' "$HEALTH_BODY"
}
is_systemd=1
is_audit_name=sing-box-audit
audit_service_is_ready "$LISTEN" "$PORT"
'''
        url_log = self.root / "health.log"
        ok = self.run_shell(
            script, LISTEN="0.0.0.0", PORT="9091", SVC_ACTIVE="1",
            HEALTH_BODY='{"ok":true}', URL_LOG=url_log.as_posix(),
        )
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertIn("http://127.0.0.1:9091/api/health", url_log.read_text(encoding="utf-8"))
        inactive = self.run_shell(
            script, LISTEN="127.0.0.1", PORT="9091", SVC_ACTIVE="0",
            HEALTH_BODY='{"ok":true}', URL_LOG=url_log.as_posix(),
        )
        self.assertNotEqual(inactive.returncode, 0)

    def test_update_preserves_stopped_service_and_rolls_back_failed_restart(self):
        for module in ("src/download.sh", "install.sh"):
            for directory in (False, True):
                for running in ("0", "1"):
                    with self.subTest(module=module, directory=directory, running=running):
                        case = self.root / (module.replace("/", "-") + str(directory) + running)
                        case.mkdir()
                        target = case / "installed"
                        candidate = case / "candidate"
                        if directory:
                            target.mkdir()
                            candidate.mkdir()
                        current_file = target / "value" if directory else target
                        new_file = candidate / "value" if directory else candidate
                        current_file.write_text("old")
                        new_file.write_text("new")
                        log = case / "restart.log"
                        script = functions(module, "install_update") + '''
update_service_running() { [[ $RUNNING == 1 ]]; }
update_service_restart() {
    cat "$CURRENT_FILE" >>"$RESTART_LOG"
    [[ $(cat "$CURRENT_FILE") == old ]]
}
install_update "$CANDIDATE" "$TARGET" synthetic-service
'''
                        result = self.run_shell(script, CANDIDATE=candidate.as_posix(), TARGET=target.as_posix(),
                                                CURRENT_FILE=current_file.as_posix(), RESTART_LOG=log.as_posix(), RUNNING=running)
                        if running == "1":
                            self.assertNotEqual(result.returncode, 0)
                            self.assertEqual(current_file.read_text(), "old")
                            self.assertEqual(log.read_text(), "newold")
                        else:
                            self.assertEqual(result.returncode, 0, result.stderr)
                            self.assertEqual(current_file.read_text(), "new")
                            self.assertFalse(log.exists())
                        self.assertEqual(list(case.glob(".update.*")), [])

    def test_failed_directory_switch_restores_previous_tree(self):
        target = self.root / "installed"
        target.mkdir()
        (target / "value").write_text("old")
        candidate = self.root / "candidate"
        candidate.mkdir()
        (candidate / "value").write_text("new")
        script = functions("src/download.sh", "install_update") + '''
update_service_running() { return 1; }
mv() {
    [[ $* == *'/new '* ]] && return 1
    command mv "$@"
}
install_update "$CANDIDATE" "$TARGET" synthetic-service
'''
        result = self.run_shell(script, CANDIDATE=candidate.as_posix(), TARGET=target.as_posix())
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual((target / "value").read_text(), "old")
        self.assertEqual(list(self.root.glob(".update.*")), [])

    def test_archive_rejects_corruption_traversal_and_links(self):
        for kind in ("valid", "corrupt", "traversal", "symlink"):
            archive = self.root / (kind + ".tar.gz")
            if kind == "corrupt":
                archive.write_bytes(b"not an archive")
            else:
                with tarfile.open(archive, "w:gz") as output:
                    item = tarfile.TarInfo("../outside" if kind == "traversal" else "file")
                    if kind == "symlink":
                        item.type = tarfile.SYMTYPE
                        item.linkname = "../outside"
                        output.addfile(item)
                    else:
                        item.size = 1
                        output.addfile(item, io.BytesIO(b"x"))
            for module in ("src/download.sh", "install.sh"):
                with self.subTest(kind=kind, module=module):
                    result = self.run_shell(functions(module, "validate_archive") + '\nvalidate_archive "$ARCHIVE"\n', ARCHIVE=archive.as_posix())
                    self.assertEqual(result.returncode == 0, kind == "valid", result.stderr)

    def test_download_rejects_invalid_digest_before_replacing_scripts(self):
        archive = self.root / "release.tar.gz"
        with tarfile.open(archive, "w:gz") as output:
            for name in ("sing-box.sh", "src/core.sh", "src/init.sh"):
                content = b"#!/bin/bash\ntrue\n"
                item = tarfile.TarInfo(name)
                item.size = len(content)
                output.addfile(item, io.BytesIO(content))
        target = self.root / "sh"
        target.mkdir()
        (target / "original").write_text("old")
        names = ("download", "validate_archive", "validate_scripts", "install_update")
        script = functions("src/download.sh", *names) + '''
warn() { :; }
update_service_running() { return 1; }
_wget() {
    local url output
    for arg in "$@"; do [[ $arg == https:* ]] && url=$arg; done
    while [[ $# -gt 0 ]]; do
        if [[ $1 == -O ]]; then output=$2; break; fi
        shift
    done
    if [[ $url == *.sha256 ]]; then
        if [[ $DIGEST == invalid ]]; then
            printf '%064d  code.tar.gz\n' 0 >"$output"
        else
            sha256sum "$ARCHIVE" >"$output"
        fi
    else
        cp "$ARCHIVE" "$output"
    fi
}
download sh v1.18
'''
        for digest in ("invalid", "valid"):
            result = self.run_shell(script, ARCHIVE=archive.as_posix(), DIGEST=digest,
                                    is_sh_dir=target.as_posix(), is_sh_repo="synthetic/repository", is_audit_name="synthetic-audit")
            if digest == "invalid":
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual((target / "original").read_text(), "old")
            else:
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue((target / "sing-box.sh").exists())

    def test_audit_set_rolls_back_on_unready_service_and_preserves_profile_fields(self):
        config = {
            "listen": "127.0.0.1",
            "port": 9091,
            "database": (self.root / "audit.db").as_posix(),
            "config_dir": self.conf.as_posix(),
            "collector_url": "http://127.0.0.1:9090",
            "web_token": "0123456789abcdef0123456789abcdef",
            "poll_interval": 5,
            "flush_interval": 10,
            "sqlite_mmap_mb": 64,
            "sqlite_cache_mb": 8,
            "sqlite_reader_cache_mb": 4,
            "sqlite_read_slots": 4,
            "sqlite_temp_store": "file",
            "retention_days": 90,
        }
        script = functions("src/audit.sh", "audit_validate_port", "audit_config_get", "audit_set", "_audit_update_config", "_audit_run_python") + '''
err() { printf '%s\\n' "$*" >&2; exit 1; }
audit_require_root() { :; }
audit_service_action() { printf 'action=%s\\n' "$1" >>"$RESTART_LOG"; return 0; }
audit_service_is_ready() { printf 'ready=%s:%s\\n' "$1" "$2" >>"$RESTART_LOG"; [[ $READY_OK == 1 ]]; }
audit_sync_permissions() { :; }
python3() { return 0; }
is_test() { [[ $1 == port && $2 =~ ^[0-9]+$ && $2 -ge 1 && $2 -le 65535 ]] && echo 1; }
audit_set "$OPTION" "$VALUE"
'''
        log = self.root / "audit-restart.log"
        (self.root / "config.json").write_text(json.dumps(config), encoding="utf-8")
        ok = self.run_shell(script, OPTION="refresh", VALUE="25", READY_OK="1", RESTART_LOG=log.as_posix())
        self.assertEqual(ok.returncode, 0, ok.stderr)
        saved = json.loads((self.root / "config.json").read_text(encoding="utf-8"))
        self.assertEqual(saved["refresh_interval"], 25)
        for key in ("flush_interval", "sqlite_mmap_mb", "sqlite_cache_mb", "sqlite_reader_cache_mb", "sqlite_read_slots", "sqlite_temp_store"):
            self.assertEqual(saved[key], config[key], key)

        log.unlink()
        fail = self.run_shell(script, OPTION="port", VALUE="9099", READY_OK="0", RESTART_LOG=log.as_posix())
        self.assertNotEqual(fail.returncode, 0)
        restored = json.loads((self.root / "config.json").read_text(encoding="utf-8"))
        self.assertEqual(restored["port"], 9091)
        log_text = log.read_text(encoding="utf-8")
        self.assertIn("ready=127.0.0.1:9099", log_text)
        self.assertEqual(log_text.count("action=restart"), 2)

    def test_audit_set_strips_leading_zeros_before_jq_argjson(self):
        config = {
            "listen": "127.0.0.1", "port": 9091,
            "database": (self.root / "audit.db").as_posix(),
            "config_dir": self.conf.as_posix(),
            "collector_url": "http://127.0.0.1:9090",
            "web_token": "0123456789abcdef0123456789abcdef",
            "poll_interval": 1, "retention_days": 90,
        }
        (self.root / "config.json").write_text(json.dumps(config), encoding="utf-8")
        script = functions("src/audit.sh", "audit_set", "_audit_update_config", "_audit_run_python") + '''
err() { printf '%s\\n' "$*" >&2; exit 1; }
audit_require_root() { :; }
audit_service_action() { return 0; }
audit_service_is_ready() { return 0; }
audit_sync_permissions() { :; }
python3() { return 0; }
audit_set interval 08
'''
        res = self.run_shell(script)
        self.assertEqual(res.returncode, 0, res.stderr)
        saved = json.loads((self.root / "config.json").read_text(encoding="utf-8"))
        self.assertEqual(saved["poll_interval"], 8)

    def test_audit_set_trusted_proxies(self):
        config = {
            "listen": "127.0.0.1", "port": 9091,
            "database": (self.root / "audit.db").as_posix(),
            "config_dir": self.conf.as_posix(),
            "collector_url": "http://127.0.0.1:9090",
            "web_token": "0123456789abcdef0123456789abcdef",
            "poll_interval": 1, "retention_days": 90,
        }
        (self.root / "config.json").write_text(json.dumps(config), encoding="utf-8")
        script = functions("src/audit.sh", "audit_set", "_audit_update_config", "_audit_run_python") + '''
err() { printf '%s\\n' "$*" >&2; exit 1; }
audit_require_root() { :; }
audit_service_action() { return 0; }
audit_service_is_ready() { return 0; }
audit_sync_permissions() { :; }
python3() { return 0; }
audit_set trusted-proxies "$PROXIES"
'''
        ok = self.run_shell(script, PROXIES="127.0.0.1,::1,10.0.0.0/8")
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertEqual(
            json.loads((self.root / "config.json").read_text(encoding="utf-8"))["trusted_proxies"],
            ["127.0.0.1", "::1", "10.0.0.0/8"],
        )
        clr = self.run_shell(script, PROXIES="none")
        self.assertEqual(clr.returncode, 0, clr.stderr)
        self.assertEqual(
            json.loads((self.root / "config.json").read_text(encoding="utf-8"))["trusted_proxies"],
            [],
        )

    def test_audit_local_wget_unsets_proxy_without_busybox_flag(self):
        script = functions("src/audit.sh", "_audit_local_wget", "audit_format_host", "audit_service_is_ready", "audit_export") + '''
sleep() { :; }
systemctl() { return 0; }
audit_config_get() {
    case $1 in
    .listen) printf '127.0.0.1\\n' ;;
    .port) printf '9091\\n' ;;
    .web_token) printf 'secret-token-value-1234\\n' ;;
    esac
}
_wget() {
    printf 'proxy=%s|%s args=%s\\n' "${http_proxy:-}" "${HTTP_PROXY:-}" "$*" >>"$WGET_LOG"
    while [[ $# -gt 0 ]]; do
        if [[ $1 == -O ]]; then
            printf '{"ok":true}\\n' >"$2"
            return 0
        fi
        shift
    done
    printf '{"ok":true}\\n'
}
is_systemd=1
is_audit_name=sing-box-audit
audit_service_is_ready 127.0.0.1 9091 || exit 1
audit_export json 1h "$OUT_FILE" || exit 1
'''
        wget_log = self.root / "wget.log"
        out_file = self.root / "out.json"
        res = self.run_shell(
            script, WGET_LOG=wget_log.as_posix(), OUT_FILE=out_file.as_posix(),
            http_proxy="http://198.51.100.2:8080", HTTP_PROXY="http://198.51.100.2:8080",
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        logged = wget_log.read_text(encoding="utf-8")
        self.assertNotIn("198.51.100.2", logged)
        self.assertNotIn("--no-proxy", logged)
        self.assertEqual(logged.count("proxy=|"), 2)

    def test_dns_and_log_set_prevent_injection_and_write_atomically(self):
        dns_src = (ROOT / "src/dns.sh").read_text(encoding="utf-8").replace("\r\n", "\n")
        dns_script = dns_src + "\n" + functions("src/core.sh", "write_config") + '''
manage() { :; }
dns_set set "$DNS_INPUT"
'''
        payload = '1.1.1.1"},{tag:"evil'
        for ver in ("1.12.0", "1.10.0"):
            with self.subTest(ver=ver):
                (self.root / "config.json").write_text("{}\n", encoding="utf-8")
                res = self.run_shell(dns_script, is_core_ver=ver, DNS_INPUT=payload)
                self.assertEqual(res.returncode, 0, res.stderr)
                parsed = json.loads((self.root / "config.json").read_text(encoding="utf-8"))
                self.assertEqual(len(parsed["dns"]["servers"]), 2)
                field = "server" if ver == "1.12.0" else "address"
                self.assertEqual(parsed["dns"]["servers"][0][field], payload)

        (self.root / "config.json").write_text('{"keep":true}\n', encoding="utf-8")
        bad_ws = self.run_shell(dns_script, is_core_ver="1.12.0", DNS_INPUT="1.1.1.1 8.8.8.8")
        self.assertNotEqual(bad_ws.returncode, 0)
        self.assertEqual(json.loads((self.root / "config.json").read_text(encoding="utf-8")), {"keep": True})

        log_src = (ROOT / "src/log.sh").read_text(encoding="utf-8").replace("\r\n", "\n")
        log_script = log_src + "\n" + functions("src/core.sh", "write_config") + '''
manage() { :; }
log_set "$LOG_INPUT"
'''
        (self.root / "config.json").write_text('{"keep":true}\n', encoding="utf-8")
        bad_re = self.run_shell(log_script, LOG_INPUT=".*", is_log_dir=(self.root / "log").as_posix())
        self.assertNotEqual(bad_re.returncode, 0)
        self.assertEqual(json.loads((self.root / "config.json").read_text(encoding="utf-8")), {"keep": True})

        ok_log = self.run_shell(log_script, LOG_INPUT="warn", is_log_dir=(self.root / "log").as_posix())
        self.assertEqual(ok_log.returncode, 0, ok_log.stderr)
        self.assertEqual(json.loads((self.root / "config.json").read_text(encoding="utf-8"))["log"]["level"], "warn")

    def test_core_reality_key_change_validates_with_jq_and_cleans_temp(self):
        tmp_dir = self.root / "key-tmp"
        tmp_dir.mkdir()
        reality_cfg = {
            "inbounds": [{
                "type": "vless",
                "listen_port": 443,
                "tls": {"enabled": True, "reality": {"enabled": True, "private_key": "old-key"}},
            }]
        }
        orig_text = json.dumps(reality_cfg)
        (self.conf / "reality.json").write_text(orig_text, encoding="utf-8")
        good_priv = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        good_pub = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
        script = functions("src/core.sh", "change") + '''
err() { printf '%s\\n' "$*" >&2; exit 1; }
info() { is_config_file=reality.json; is_reality=1; net=reality; }
get() { is_config_file=reality.json; is_reality=1; net=reality; }
add() { printf 'ADD:%s:%s\\n' "$is_private_key" "$is_public_key"; }
fake_core() {
    local val
    val=$(jq -r '.inbounds[0].tls.reality.private_key // ""' "$3")
    [[ $val == "$ALLOW_PRIV" || $val == "$ALLOW_PUB" ]]
}
change_list=(null)
is_change_id=9
change reality key "$NEW_PRIV" "$NEW_PUB"
'''
        bad = self.run_shell(
            script, TMPDIR=tmp_dir.as_posix(),
            NEW_PRIV=good_priv, NEW_PUB="not-valid-key!",
            ALLOW_PRIV=good_priv, ALLOW_PUB=good_pub,
        )
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn("Public key", bad.stderr)
        self.assertEqual((self.conf / "reality.json").read_text(encoding="utf-8"), orig_text)
        self.assertEqual(list(tmp_dir.glob("sing-box-key.*")), [])

        ok = self.run_shell(
            script, TMPDIR=tmp_dir.as_posix(),
            NEW_PRIV=good_priv, NEW_PUB=good_pub,
            ALLOW_PRIV=good_priv, ALLOW_PUB=good_pub,
        )
        # core.sh 顶层 update 路由兼容: 若只传了 --force, 目标默认为 core
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertIn(f"ADD:{good_priv}:{good_pub}", ok.stdout)
        self.assertEqual(list(tmp_dir.glob("sing-box-key.*")), [])

    def test_download_core_force_bypasses_staged_config_check(self):
        archive = self.root / "core.tar.gz"
        with tarfile.open(archive, "w:gz") as output:
            content = b"#!/bin/bash\n[[ $1 == version ]] && exit 0\nexit 1\n"
            item = tarfile.TarInfo("sing-box-1.12.0-linux-amd64/sing-box")
            item.size = len(content)
            item.mode = 0o755
            output.addfile(item, io.BytesIO(content))
        target = self.root / "sing-box"
        target.write_text("#!/bin/bash\necho old\n", encoding="utf-8")
        names = ("download", "validate_archive", "install_update")
        script = functions("src/download.sh", *names) + '''
warn() { printf 'WARN:%s\\n' "$*" >&2; }
update_service_running() { return 1; }
_wget() {
    local output
    while [[ $# -gt 0 ]]; do
        if [[ $1 == -O ]]; then output=$2; break; fi
        shift
    done
    cp "$ARCHIVE" "$output"
}
is_force_update=$FORCE
download core v1.12.0
'''
        blocked = self.run_shell(
            script, ARCHIVE=archive.as_posix(), FORCE="0",
            is_core="sing-box", is_core_name="sing-box", is_core_bin=target.as_posix(),
            is_core_repo="SagerNet/sing-box", is_arch="amd64",
        )
        self.assertNotEqual(blocked.returncode, 0)
        self.assertIn("--force", blocked.stderr)
        self.assertIn("old", target.read_text(encoding="utf-8"))

        forced = self.run_shell(
            script, ARCHIVE=archive.as_posix(), FORCE="1",
            is_core="sing-box", is_core_name="sing-box", is_core_bin=target.as_posix(),
            is_core_repo="SagerNet/sing-box", is_arch="amd64",
        )
        self.assertEqual(forced.returncode, 0, forced.stderr)
        self.assertNotIn("echo old", target.read_text(encoding="utf-8"))

    def test_import_in_conf_preserves_source_on_failure_and_backs_up_on_success(self):
        legacy = {
            "inbounds": [{
                "protocol": "vless",
                "port": 8443,
                "settings": {"clients": [{"id": "11111111-1111-1111-1111-111111111111"}]},
                "streamSettings": {"network": "tcp", "security": "none"},
            }]
        }
        script = functions("src/import.sh", "in_conf") + '''
warn() { printf 'WARN:%s\\n' "$*" >&2; }
add() { return "$ADD_RC"; }
in_conf "$SRC_FILE"
'''
        src_fail = self.root / "legacy-fail.json"
        src_fail.write_text(json.dumps(legacy), encoding="utf-8")
        res_fail = self.run_shell(script, SRC_FILE=src_fail.as_posix(), ADD_RC="1")
        self.assertNotEqual(res_fail.returncode, 0)
        self.assertTrue(src_fail.exists())
        self.assertFalse((self.root / "backups" / "import" / "legacy-fail.json").exists())

        src_ok = self.root / "legacy-ok.json"
        src_ok.write_text(json.dumps(legacy), encoding="utf-8")
        res_ok = self.run_shell(script, SRC_FILE=src_ok.as_posix(), ADD_RC="0")
        self.assertEqual(res_ok.returncode, 0, res_ok.stderr)
        self.assertFalse(src_ok.exists())
        self.assertTrue((self.root / "backups" / "import" / "legacy-ok.json").exists())


ACL_FUNCTIONS = (
    "_acl_addr_family_into", "acl_addr_family", "acl_trim", "acl_validate_cidr", "acl_state_load",
    "_acl_state_save_locked", "acl_state_save", "acl_validate_port", "acl_exclude_port", "acl_unexclude_port",
    "acl_nft_usable", "acl_iptables_bin",
    "acl_ipv6_usable", "acl_ipset_usable", "acl_backend_detect", "acl_frontend_detect",
    "acl_check_conflicts", "acl_collect_caddy_site_ports", "acl_collect_ports",
    "acl_ports_ok", "acl_print_ports", "acl_join_ports", "acl_port_chunks",
    "acl_render_nft", "acl_render_ipset", "acl_render_iptables", "acl_write_rules",
    "acl_nft_apply", "acl_nft_remove", "acl_iptables_chain_ok", "acl_iptables_apply",
    "acl_iptables_jump_indices", "acl_iptables_jump", "acl_iptables_remove",
    "_acl_apply_loaded", "acl_apply_locked", "acl_apply", "_acl_remove_locked", "acl_remove", "acl_require_root",
    "acl_index_of", "acl_add_entry", "acl_del_entry", "_acl_mutate_locked", "_acl_exclude_locked",
)
ACL_GLOBALS = re.search(  # 模块顶部的变量定义, 抽取函数时需要一并注入
    r"(?ms)^acl_table=.*?(?=^acl_state_load\(\) \{)",
    (ROOT / "src/acl.sh").read_text(encoding="utf-8").replace("\r\n", "\n")
).group()


@unittest.skipUnless(BASH and JQ, "Bash and jq are required for isolated shell tests")
class AclTests(unittest.TestCase):
    """Exercise the source IP allowlist helpers without touching any real firewall."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="sing-box-acl-test-")
        self.root = Path(self.temp.name).resolve()
        self.conf = self.root / "conf"
        self.conf.mkdir()
        self.state = self.root / "acl" / "config.json"

    def tearDown(self):
        self.temp.cleanup()

    def write_state(self, allow, enabled=True, backend="auto"):
        self.state.parent.mkdir(parents=True, exist_ok=True)
        self.state.write_text(
            json.dumps({"enabled": enabled, "backend": backend, "allow": list(allow)}),
            encoding="utf-8")

    def write_inbound(self, name, inbound_type, port, listen=None):
        inbound = {"type": inbound_type, "listen_port": port, "tag": name}
        if listen:
            inbound["listen"] = listen
        (self.conf / name).write_text(json.dumps({"inbounds": [inbound]}), encoding="utf-8")

    def acl_script(self, body):
        return ACL_GLOBALS + "\n" + functions("src/acl.sh", *ACL_FUNCTIONS) + "\n" + body

    def run_acl(self, body, **variables):
        env = os.environ.copy()
        env.update({
            "is_core": "sing-box",
            "is_core_dir": self.root.as_posix(),
            "is_conf_dir": self.conf.as_posix(),
            "acl_state_dir": self.state.parent.as_posix(),
            "acl_state": self.state.as_posix(),
            "acl_rules": (self.state.parent / "rules.nft").as_posix(),
        })
        env.update({key: str(value) for key, value in variables.items()})
        env["CMD_LOG"] = (self.root / "commands.log").as_posix()
        if os.name == "nt":
            for key in ("is_core_dir", "is_conf_dir", "acl_state_dir", "acl_state", "acl_rules",
                        "CMD_LOG", "is_sh_dir", "SH_DIR", "is_caddy_conf", "is_caddy_dir", "is_caddyfile"):
                if key in env:
                    env[key] = _to_bash_path(env[key])
        prelude = '''
err() { printf '%s\n' "$*" >&2; exit 1; }
msg() { printf '%s\n' "$*"; }
_green() { printf '%s\n' "$*"; }
_yellow() { printf '%s\n' "$*"; }
_red() { printf '%s\n' "$*"; }
_red_bg() { printf '%s\n' "$*"; }
warn() { printf 'WARN: %s\n' "$*"; }
nft() { printf 'nft %s\n' "$*" >>"$CMD_LOG"; }
iptables() { printf 'iptables %s\n' "$*" >>"$CMD_LOG"; }
ip6tables() { printf 'ip6tables %s\n' "$*" >>"$CMD_LOG"; }
iptables-restore() { printf 'iptables-restore %s\n' "$*" >>"$CMD_LOG"; cat >/dev/null; }
ip6tables-restore() { printf 'ip6tables-restore %s\n' "$*" >>"$CMD_LOG"; cat >/dev/null; }
[[ $ARGS ]] && read -r -a args <<<"$ARGS"
'''
        prelude += "\njq() { " + shlex.quote(Path(JQ).as_posix()) + ' "$@"; }\n'
        return subprocess.run(
            [BASH, "--noprofile", "--norc"], input=prelude + body,
            text=True, encoding="utf-8", capture_output=True, env=env, timeout=25,
        )

    def test_cidr_family_detection_rejects_malformed_values(self):
        valid = {
            "203.0.113.7": "ipv4",
            "198.51.100.0/24": "ipv4",
            "0.0.0.0/0": "ipv4",
            "255.255.255.255/32": "ipv4",
            "2001:db8::1": "ipv6",
            "2001:db8::/32": "ipv6",
            "::1": "ipv6",
        }
        invalid = ["300.1.1.1", "1.2.3", "1.2.3.4/33", "example.com", "1.2.3.4/abc", "2001:db8::/129", "1.2.3.256"]
        script = self.acl_script("\n" + "\n".join(
            f'printf "%s=%s\\n" {shlex.quote(v)} "$(acl_addr_family {shlex.quote(v)})"'
            for v in list(valid) + invalid))
        result = self.run_acl(script)
        self.assertEqual(result.returncode, 0, result.stderr)
        for value, family in valid.items():
            self.assertIn(f"{value}={family}", result.stdout, value)
        for value in invalid:
            self.assertIn(f"{value}=invalid", result.stdout, value)

    def test_cidr_validation_rejects_malformed_values(self):
        script = self.acl_script('''
acl_allow=()
acl_validate_cidr "$VALUE"
printf 'accepted=%s\n' "$VALUE"
''')
        result = self.run_acl(script, VALUE="198.51.100.0/24")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("accepted=198.51.100.0/24", result.stdout)
        result = self.run_acl(script, VALUE="not-an-ip")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("不是有效的 IP 或 CIDR", result.stderr)

    def test_loopback_inbounds_are_skipped_and_caddy_https_port_is_protected(self):
        self.write_state(["203.0.113.7"])
        self.write_inbound("reality-8443.json", "vless", 8443)
        self.write_inbound("vmess-ws-2053.json", "vmess", 2053, listen="::")
        self.write_inbound("trojan-ws-domain.json", "trojan", 9999, listen="127.0.0.1")
        self.write_inbound("hy2-9443.json", "hysteria2", 9443)
        script = self.acl_script('''
acl_state_load
acl_collect_ports
printf 'PORTS=%s\n' "${acl_ports[*]}"
printf 'SKIPPED=%s\n' "${acl_ports_skipped[*]}"
printf 'ALLOW=%s\n' "${acl_allow[*]}"
''')
        result = self.run_acl(script, is_caddy="1", is_https_port="443")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("PORTS=443 2053 8443 9443", result.stdout)
        self.assertIn("SKIPPED=9999", result.stdout)
        self.assertIn("ALLOW=203.0.113.7", result.stdout)

    def test_nftables_rules_keep_loopback_and_established_and_split_address_families(self):
        self.write_state(["203.0.113.7", "2001:db8::/32"])
        self.write_inbound("reality-8443.json", "vless", 8443)
        script = self.acl_script('''
acl_state_load
acl_collect_ports
acl_render_nft
''')
        result = self.run_acl(script)
        self.assertEqual(result.returncode, 0, result.stderr)
        rules = result.stdout
        self.assertIn("table inet nftables_singbox_acl {", rules)
        self.assertIn("set ports {", rules)
        self.assertIn("elements = { 8443 }", rules)
        self.assertIn("set allow_v4 {", rules)
        self.assertIn("flags interval", rules)
        self.assertIn("auto-merge", rules)
        self.assertIn("elements = { 203.0.113.7 }", rules)
        self.assertIn("set allow_v6 {", rules)
        self.assertIn("elements = { 2001:db8::/32 }", rules)
        self.assertIn("policy accept;", rules)
        self.assertIn('iifname "lo" accept', rules)
        self.assertIn("ct state established,related accept", rules)
        self.assertIn("tcp dport @ports ip saddr @allow_v4 accept", rules)
        self.assertIn("udp dport @ports ip saddr @allow_v4 accept", rules)
        self.assertIn("tcp dport @ports ip6 saddr @allow_v6 accept", rules)
        self.assertIn("udp dport @ports ip6 saddr @allow_v6 accept", rules)
        self.assertIn("tcp dport @ports drop", rules)
        self.assertIn("udp dport @ports drop", rules)
        self.assertNotIn("policy drop", rules)
        self.assertNotIn("flush ruleset", rules)
        self.assertNotIn("203.0.113.7", rules.split("set allow_v6")[1].split("}")[0])

    def test_nftables_rules_handle_single_stack_and_multiple_ips(self):
        self.write_state(["203.0.113.7", "198.51.100.0/24", "203.0.113.7"])
        self.write_inbound("reality-8443.json", "vless", 8443)
        script = self.acl_script('''
acl_state_load
acl_collect_ports
acl_render_nft
''')
        result = self.run_acl(script)
        self.assertEqual(result.returncode, 0, result.stderr)
        rules = result.stdout
        self.assertIn("set allow_v4 {", rules)
        self.assertIn("elements = { 203.0.113.7,198.51.100.0/24 }", rules)
        self.assertIn("tcp dport @ports ip saddr @allow_v4 accept", rules)
        self.assertIn("udp dport @ports ip saddr @allow_v4 accept", rules)
        self.assertNotIn("set allow_v6", rules)
        self.assertNotIn("ip6 saddr", rules)
        self.assertNotIn("{  }", rules)

        self.write_state(["2001:db8::1", "2001:db8::/32"])
        result6 = self.run_acl(script)
        self.assertEqual(result6.returncode, 0, result6.stderr)
        rules6 = result6.stdout
        self.assertIn("set allow_v6 {", rules6)
        self.assertIn("auto-merge", rules6)
        self.assertIn("elements = { 2001:db8::1,2001:db8::/32 }", rules6)
        self.assertIn("tcp dport @ports ip6 saddr @allow_v6 accept", rules6)
        self.assertIn("udp dport @ports ip6 saddr @allow_v6 accept", rules6)
        self.assertNotIn("set allow_v4", rules6)
        self.assertNotIn("ip saddr", rules6)
        self.assertNotIn("{  }", rules6)

    def test_iptables_rules_are_chain_scoped_and_skip_other_family(self):
        self.write_state(["203.0.113.7", "2001:db8::/32"])
        self.write_inbound("reality-8443.json", "vless", 8443)
        script = self.acl_script('''
acl_state_load
acl_collect_ports
acl_render_iptables 4
''')
        result = self.run_acl(script)
        self.assertEqual(result.returncode, 0, result.stderr)
        rules = result.stdout
        self.assertIn(":SB_ACL - [0:0]", rules)
        self.assertIn("-A SB_ACL -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT", rules)
        self.assertIn("-A SB_ACL -i lo -j ACCEPT", rules)
        self.assertIn("-A SB_ACL -s 203.0.113.7 -p tcp -m multiport --dports 8443 -j ACCEPT", rules)
        self.assertIn("-A SB_ACL -s 203.0.113.7 -p udp -m multiport --dports 8443 -j ACCEPT", rules)
        self.assertIn("-A SB_ACL -p tcp -m multiport --dports 8443 -j DROP", rules)
        self.assertIn("-A SB_ACL -p udp -m multiport --dports 8443 -j DROP", rules)
        self.assertIn("-A SB_ACL -j RETURN", rules)
        self.assertIn("COMMIT", rules)
        self.assertNotIn("2001:db8::/32", rules)
        self.assertNotIn("-F ", rules)
        self.assertNotIn("-X ", rules)

    def test_nft_apply_validates_then_rebuilds_own_table_only(self):
        self.write_state(["203.0.113.7"])
        self.write_inbound("reality-8443.json", "vless", 8443)
        script = self.acl_script('''
acl_state_load
acl_collect_ports
acl_nft_apply
printf 'RULES_FILE=%s\n' "$(wc -l <"$acl_rules")"
''')
        log = self.root / "commands.log"
        log.write_text("nft list table inet nftables_singbox_acl\n", encoding="utf-8")
        result = self.run_acl(script)
        self.assertEqual(result.returncode, 0, result.stderr)
        # nft -c 校验在写入之前, 且 nft -f 收到的批次以删除自有表开头.
        self.assertIn("nft -c -f -", log.read_text())
        self.assertIn("RULES_FILE=", result.stdout)
        rules_file = (self.state.parent / "rules.nft").read_text(encoding="utf-8")
        self.assertIn("table inet nftables_singbox_acl {", rules_file)
        self.assertNotIn("flush ruleset", rules_file)

    def test_cli_routes_acl_subcommands(self):
        # 验证 main() 的 acl 分支、参数转发, 以及 core.sh 提供的 acl() 包装会加载模块.
        module_env = {
            "is_core": "sing-box",
            "is_core_dir": self.root.as_posix(),
            "is_conf_dir": self.conf.as_posix(),
            "acl_state_dir": self.state.parent.as_posix(),
            "acl_state": self.state.as_posix(),
            "is_sh_dir": (self.root / "sh").as_posix(),
        }
        stub = '''
_cli_lock() { :; }
_acl_main() { printf 'routed=%s\\n' "$*"; }
load() { :; }
'''
        script = functions("src/core.sh", "main", "acl", "load_acl") + stub + '''
is_dont_auto_exit=1
main acl status
'''
        result = self.run_acl(script, **module_env)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("routed=status", result.stdout)

        # acl() 包装会先加载模块再转发参数
        wrapper = functions("src/core.sh", "acl", "load_acl")
        wrapper = wrapper.replace("load acl.sh", "_acl_main() { printf 'routed=%s\\n' \"$*\"; }")
        wrapper += "\nacl add 203.0.113.7\n"
        result = self.run_acl(wrapper, is_acl_loaded="", **module_env)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("routed=add 203.0.113.7", result.stdout)

    def test_apply_refuses_empty_allowlist_and_missing_ports(self):
        self.write_state([])
        self.write_inbound("reality-8443.json", "vless", 8443)
        body = self.acl_script('''
acl_state_load
acl_collect_ports
acl_ports_ok
''')
        result = self.run_acl(body)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("白名单为空", result.stderr)

        self.write_state(["203.0.113.7"])
        for stale in self.conf.glob("*.json"):
            stale.unlink()
        result = self.run_acl(body)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("没有找到需要保护的监听端口", result.stderr)

    def test_state_save_load_roundtrip_and_legacy_nested_array_compat(self):
        script = self.acl_script('''
acl_enabled=true
acl_backend=nft
acl_ignore_conflicts=false
acl_allow=("203.0.113.7" "198.51.100.0/24" "2001:db8::/32")
acl_state_save || exit 1
acl_allow=()
acl_state_load
printf 'ENABLED=%s BACKEND=%s COUNT=%d ITEMS=%s\\n' "$acl_enabled" "$acl_backend" "${#acl_allow[@]}" "${acl_allow[*]}"
''')
        result = self.run_acl(script)
        self.assertEqual(result.returncode, 0, result.stderr)
        saved = json.loads(self.state.read_text(encoding="utf-8"))
        # 必须是一维字符串数组, 绝不能嵌套成 [[...]].
        self.assertEqual(saved["allow"], ["203.0.113.7", "198.51.100.0/24", "2001:db8::/32"])
        self.assertIn("ENABLED=true BACKEND=nft COUNT=3 ITEMS=203.0.113.7 198.51.100.0/24 2001:db8::/32", result.stdout)

        # 空列表写为 [] 而非 [[]].
        empty_res = self.run_acl(self.acl_script('''
acl_enabled=false
acl_backend=auto
acl_allow=()
acl_state_save || exit 1
'''))
        self.assertEqual(empty_res.returncode, 0, empty_res.stderr)
        self.assertEqual(json.loads(self.state.read_text(encoding="utf-8"))["allow"], [])

        # 自动兼容修复历史 [[...]] 畸形数据.
        self.state.write_text(json.dumps({
            "enabled": True, "backend": "auto", "allow": [[" 203.0.113.7 ", "2001:db8::/32"]],
        }), encoding="utf-8")
        legacy_res = self.run_acl(self.acl_script('''
acl_state_load
printf 'COUNT=%d ITEMS=%s\\n' "${#acl_allow[@]}" "${acl_allow[*]}"
'''))
        self.assertEqual(legacy_res.returncode, 0, legacy_res.stderr)
        self.assertIn("COUNT=2 ITEMS=203.0.113.7 2001:db8::/32", legacy_res.stdout)

    def test_collect_ports_reads_all_inbounds_and_caddy_custom_site_ports(self):
        (self.conf / "multi.json").write_text(json.dumps({
            "inbounds": [
                {"type": "vless", "listen_port": 8443, "listen": "::"},
                {"type": "hysteria2", "listen_port": 9443, "listen": "0.0.0.0"},
                {"type": "trojan", "listen_port": 10001, "listen": "127.0.0.1"},
                {"type": "tun", "listen_port": 10002},
            ]
        }), encoding="utf-8")
        caddy_conf = self.root / "caddy-sites"
        caddy_conf.mkdir()
        (caddy_conf / "site.conf").write_text(
            "example.com:2053 {\n    reverse_proxy /ws 127.0.0.1:10001\n}\n",
            encoding="utf-8",
        )
        res = self.run_acl(
            self.acl_script("acl_collect_ports\nprintf 'PORTS=%s\\nSKIP=%s\\n' \"${acl_ports[*]}\" \"${acl_ports_skipped[*]}\"\n"),
            is_caddy="1", is_https_port="443", is_caddy_conf=caddy_conf.as_posix(),
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("PORTS=443 2053 8443 9443", res.stdout)
        self.assertIn("SKIP=10001", res.stdout)

    def test_apply_locked_checks_nft_policy_drop_and_rolls_back_ipv4_on_ipv6_failure(self):
        self.write_state(["203.0.113.7", "2001:db8::/32"])
        self.write_inbound("reality-8443.json", "vless", 8443)
        nft_conflict = self.run_acl(self.acl_script('''
acl_backend_detect() { echo nft; }
acl_frontend_detect() { acl_frontend=; }
nft() {
    if [[ $1 == -a && $2 == list && $3 == chains ]]; then
        printf 'table inet filter {\\n\\tchain input {\\n\\t\\ttype filter hook input priority 0; policy drop;\\n\\t}\\n}\\n'
        return 0
    fi
    return 0
}
acl_apply_locked ""
'''))
        self.assertNotEqual(nft_conflict.returncode, 0)
        self.assertIn("policy drop", nft_conflict.stdout + nft_conflict.stderr)

        rb_res = self.run_acl(self.acl_script('''
acl_backend_detect() { echo iptables-legacy; }
acl_frontend_detect() { acl_frontend=; }
acl_ipset_usable() { return 1; }
acl_ipv6_usable() { return 0; }
ip6tables-restore() { cat >/dev/null; return 1; }
acl_apply_locked ""
'''))
        self.assertNotEqual(rb_res.returncode, 0)
        log = (self.root / "commands.log").read_text(encoding="utf-8")
        self.assertIn("iptables -w -F SB_ACL", log)
        self.assertIn("iptables -w -X SB_ACL", log)

    def test_delete_last_entry_refused_when_enabled_and_exclude_ports_roundtrip(self):
        self.write_state(["203.0.113.7"], enabled=True)
        self.write_inbound("reality-8443.json", "vless", 8443)
        self.write_inbound("hy2-9443.json", "hysteria2", 9443)
        del_script = self.acl_script('''
_acl_mutate_locked del 203.0.113.7
''')
        del_res = self.run_acl(del_script)
        self.assertNotEqual(del_res.returncode, 0)
        self.assertIn("不能移除最后一条", del_res.stderr)
        saved = json.loads(self.state.read_text(encoding="utf-8"))
        self.assertEqual(saved["allow"], ["203.0.113.7"])

        excl_script = self.acl_script('''
_acl_apply_loaded() { return 0; }
_acl_exclude_locked exclude 8443 || exit 1
acl_state_load
acl_collect_ports
printf 'EXCL=%s|PORTS=%s\n' "${acl_exclude_ports[*]}" "${acl_ports[*]}"
''')
        excl_res = self.run_acl(excl_script)
        self.assertEqual(excl_res.returncode, 0, excl_res.stderr)
        self.assertIn("EXCL=8443|PORTS=9443", excl_res.stdout)
        saved_excl = json.loads(self.state.read_text(encoding="utf-8"))
        self.assertEqual(saved_excl["exclude_ports"], [8443])


@unittest.skipUnless(BASH, "Bash is required for standalone shell tests")
class BashOnlyScriptTests(unittest.TestCase):
    """不依赖 jq 的纯 Bash 回归测试, 可在 Windows Git Bash 与 Linux 上直接执行."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="sing-box-bash-test-")
        self.root = Path(self.temp.name).resolve()

    def tearDown(self):
        self.temp.cleanup()

    def _to_bash_path(self, path):
        return _to_bash_path(Path(path).as_posix())

    def run_bash(self, script, **variables):
        env = os.environ.copy()
        for key, value in variables.items():
            env[key] = _to_bash_path(value)
        return subprocess.run(
            [BASH, "--noprofile", "--norc"], input=script,
            text=True, encoding="utf-8", capture_output=True, env=env, timeout=20,
        )

    def test_acl_standalone_paths_never_freeze_to_root_acl(self):
        source = (ROOT / "src/acl.sh").read_text(encoding="utf-8").replace("\r\n", "\n")
        init_only = source.split("    case ${1,,} in\n", 1)[0] + (
            "    printf 'DIR=%s|STATE=%s|RULES=%s|LOCK=%s|CADDY=%s|HTTPS=%s\\n' "
            "\"$acl_state_dir\" \"$acl_state\" \"$acl_rules\" \"$acl_lock_file\" "
            "\"${is_caddy:-0}\" \"${is_https_port:-}\"\n"
            "    exit 0\nfi\n"
        )
        default_res = self.run_bash(init_only, is_core="", is_core_dir="")
        self.assertEqual(default_res.returncode, 0, default_res.stderr)
        self.assertIn("DIR=/etc/sing-box/acl|STATE=/etc/sing-box/acl/config.json|RULES=/etc/sing-box/acl/rules.nft|LOCK=/etc/sing-box/acl/.lock", default_res.stdout)

        caddy_dir = self.root / "caddy"
        caddy_dir.mkdir()
        caddy_bin = self.root / "caddy-bin"
        caddy_bin.write_text("#!/bin/sh\n", encoding="utf-8")
        caddyfile = caddy_dir / "Caddyfile"
        caddyfile.write_text("{\n  https_port 2443\n}\n", encoding="utf-8")
        custom_res = self.run_bash(
            init_only, is_core="", is_core_dir=self.root,
            is_caddy_bin=caddy_bin, is_caddy_dir=caddy_dir, is_caddyfile=caddyfile,
        )
        self.assertEqual(custom_res.returncode, 0, custom_res.stderr)
        expected_dir = self._to_bash_path(self.root / "acl")
        self.assertIn(f"DIR={expected_dir}|", custom_res.stdout)
        self.assertIn("CADDY=1|HTTPS=2443", custom_res.stdout)

    def test_acl_addr_family_pure_bash_strict_ipv4_and_ipv6(self):
        valid = {
            "203.0.113.7": "ipv4", "0.0.0.0/0": "ipv4", "198.51.100.0/24": "ipv4",
            "::1": "ipv6", "::/0": "ipv6", "2001:db8::/32": "ipv6",
            "2001:0db8:0000:0000:0000:0000:0000:0001": "ipv6",
            "::ffff:192.0.2.1": "ipv6", "::192.0.2.1": "ipv6",
        }
        invalid = [
            "08.1.1.1", "192.168.08.1", "1.2.3.256", "1.2.3.4/33",
            "::::", "1::2::3", "1:2:3", "12345::1", ":1:2", "1:2:", "2001:db8::/129",
        ]
        body = functions("src/acl.sh", "_acl_addr_family_into", "acl_addr_family") + "\n" + "\n".join(
            f'printf "%s=%s\\n" {shlex.quote(v)} "$(acl_addr_family {shlex.quote(v)})"'
            for v in list(valid) + invalid
        )
        res = self.run_bash(body)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stderr.strip(), "")
        for val, fam in valid.items():
            self.assertIn(f"{val}={fam}", res.stdout, val)
        for val in invalid:
            self.assertIn(f"{val}=invalid", res.stdout, val)

    def test_acl_iptables_16_plus_ports_chunking_and_ipset_render(self):
        body = (
            ACL_GLOBALS + "\n"
            + functions("src/acl.sh", "_acl_addr_family_into", "acl_addr_family", "acl_join_ports", "acl_port_chunks",
                        "acl_render_iptables", "acl_render_ipset")
            + '''
acl_ports=($(seq 8001 8018))
acl_allow=("203.0.113.7" "203.0.113.7" "2001:db8::/32")
echo "---PLAIN---"
acl_render_iptables 4 0
echo "---IPSET-IPT---"
acl_render_iptables 4 1
echo "---IPSET-SCRIPT---"
acl_render_ipset 4
'''
        )
        res = self.run_bash(body, is_core_dir=self.root)
        self.assertEqual(res.returncode, 0, res.stderr)
        chunk1 = ",".join(str(p) for p in range(8001, 8016))
        chunk2 = "8016,8017,8018"
        plain = res.stdout.split("---PLAIN---")[1].split("---IPSET-IPT---")[0]
        self.assertIn(f"-A SB_ACL -s 203.0.113.7 -p tcp -m multiport --dports {chunk1} -j ACCEPT", plain)
        self.assertIn(f"-A SB_ACL -s 203.0.113.7 -p tcp -m multiport --dports {chunk2} -j ACCEPT", plain)
        self.assertEqual(plain.count(f"-s 203.0.113.7 -p tcp -m multiport --dports {chunk1}"), 1)
        self.assertIn(f"-A SB_ACL -p udp -m multiport --dports {chunk2} -j DROP", plain)
        for line in plain.splitlines():
            if "--dports " in line:
                dports = line.split("--dports ", 1)[1].split()[0].split(",")
                self.assertLessEqual(len(dports), 15)
        ipset_ipt = res.stdout.split("---IPSET-IPT---")[1].split("---IPSET-SCRIPT---")[0]
        self.assertIn(f"-A SB_ACL -m set --match-set sb_acl_v4 src -p tcp -m multiport --dports {chunk1} -j ACCEPT", ipset_ipt)
        ipset_script = res.stdout.split("---IPSET-SCRIPT---")[1]
        self.assertIn("add sb_acl_v4_tmp 203.0.113.7 -exist", ipset_script)
        self.assertIn("swap sb_acl_v4_tmp sb_acl_v4", ipset_script)

    def test_acl_iptables_jump_dedup_comment_and_remove(self):
        log_file = self.root / "ipt.log"
        body = (
            ACL_GLOBALS + "\n"
            + functions("src/acl.sh", "acl_iptables_jump_indices", "acl_iptables_jump", "acl_iptables_remove")
            + '''
err() { printf '%s\\n' "$*" >&2; exit 1; }
iptables() {
    if [[ $2 == -S && $3 == INPUT ]]; then
        printf '%s\\n' "$FAKE_INPUT"
        return 0
    fi
    if [[ $2 == -m && $3 == comment && $4 == --help ]]; then
        return 0
    fi
    printf 'iptables %s\\n' "$*" >>"$LOG_FILE"
    return 0
}
ip6tables() { return 0; }
"$@"
'''
        )
        # 情况 1: 第 1 条已是唯一跳转 -> 零改动
        already_ok = "-P INPUT ACCEPT\n-A INPUT -m comment --comment \"singbox-acl\" -j SB_ACL\n-A INPUT -p tcp --dport 22 -j ACCEPT"
        r1 = self.run_bash(body + "\nacl_iptables_jump iptables\n", FAKE_INPUT=already_ok, LOG_FILE=log_file)
        self.assertEqual(r1.returncode, 0, r1.stderr)
        self.assertFalse(log_file.exists())

        # 情况 2: 存在重复/偏移跳转 (第 2 条带 comment, 第 4 条不带 comment) -> 先 -I INPUT 1 再倒序删 5、3
        dups = (
            "-P INPUT ACCEPT\n"
            "-A INPUT -p tcp --dport 22 -j ACCEPT\n"
            "-A INPUT -m comment --comment \"singbox-acl\" -j SB_ACL\n"
            "-A INPUT -i lo -j ACCEPT\n"
            "-A INPUT -j SB_ACL"
        )
        r2 = self.run_bash(body + "\nacl_iptables_jump iptables\n", FAKE_INPUT=dups, LOG_FILE=log_file)
        self.assertEqual(r2.returncode, 0, r2.stderr)
        lines = log_file.read_text(encoding="utf-8").splitlines()
        self.assertEqual(lines, [
            "iptables -w -I INPUT 1 -m comment --comment singbox-acl -j SB_ACL",
            "iptables -w -D INPUT 5",
            "iptables -w -D INPUT 3",
        ])

        # 情况 3: 卸载按行号倒序删除 (4, 2) 再 -F/-X
        log_file.unlink()
        r3 = self.run_bash(body + "\nacl_iptables_remove\n", FAKE_INPUT=dups, LOG_FILE=log_file)
        self.assertEqual(r3.returncode, 0, r3.stderr)
        rm_lines = log_file.read_text(encoding="utf-8").splitlines()
        self.assertEqual(rm_lines[:4], [
            "iptables -w -D INPUT 4",
            "iptables -w -D INPUT 2",
            "iptables -w -F SB_ACL",
            "iptables -w -X SB_ACL",
        ])

    def test_acl_collect_caddy_site_ports(self):
        caddy_conf = self.root / "233boy"
        caddy_conf.mkdir()
        (caddy_conf / "a.conf").write_text(
            "# ignored.example:7777 {\n"
            "site1.example:8443 {\n"
            "    reverse_proxy /ws 127.0.0.1:10000 {\n"
            "    }\n"
            "}\n"
            "https://a.example:2053, b.example:2083 { # inline comment\n"
            "}\n"
            "[2001:db8::1]:9443 {\n"
            "}\n"
            "http://plain.example:8080 {\n"
            "}\n"
            "acme.example:80 {\n"
            "}\n",
            encoding="utf-8",
        )
        body = functions("src/acl.sh", "acl_collect_caddy_site_ports") + '''
acl_ports=()
acl_collect_caddy_site_ports "$CADDY_CONF"
printf '%s\\n' "${acl_ports[@]}" | sort -n -u | tr '\\n' ' '
'''
        res = self.run_bash(body, CADDY_CONF=caddy_conf)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout.strip(), "2053 2083 8443 9443")

    def test_audit_detect_profile_tiers_and_fallback(self):
        script = functions("src/audit.sh", "audit_detect_profile") + '''
nproc() { echo "$FAKE_CPUS"; }
audit_detect_profile
printf '%s,%s,%s,%s,%s,%s,%s\\n' \
    "$audit_poll_interval" "$audit_flush_interval" "$audit_sqlite_mmap_mb" \
    "$audit_sqlite_cache_mb" "$audit_sqlite_reader_cache_mb" \
    "$audit_sqlite_read_slots" "$audit_sqlite_temp_store"
'''
        cases = [
            (512, 2, "5,10,64,8,4,4,file"),
            (2048, 1, "5,10,64,8,4,4,file"),
            (2048, 2, "3,5,128,16,8,6,memory"),
            (8192, 4, "2,5,256,32,16,6,memory"),
            (None, 1, "3,5,128,16,8,6,memory"),
        ]
        for mem_mb, cpus, expected in cases:
            with self.subTest(mem_mb=mem_mb, cpus=cpus):
                memfile = self.root / f"mem-{mem_mb}.info"
                if mem_mb is not None:
                    memfile.write_text(f"MemTotal:       {mem_mb * 1024} kB\n", encoding="utf-8")
                res = self.run_bash(script, is_audit_meminfo_file=memfile, FAKE_CPUS=str(cpus))
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertEqual(res.stdout.strip(), expected)

    def test_bbr_kernel_parsing_and_tiered_sysctl(self):
        bbr_src = (ROOT / "src/bbr.sh").read_text(encoding="utf-8").replace("\r\n", "\n")
        ver_script = bbr_src + '''
for r in 4.9.0 4.9-1 4.9-08 4.19-rc1 5.15.0 6.12.1; do
    _bbr_kernel_supported "$r" || { echo "FAIL_GOOD:$r"; exit 1; }
done
for r in 4.08.5 4.8.99 3.10.0-1160 invalid; do
    _bbr_kernel_supported "$r" && { echo "FAIL_BAD:$r"; exit 1; }
done
echo "OK"
'''
        r_ver = self.run_bash(ver_script)
        self.assertEqual(r_ver.returncode, 0, r_ver.stdout + r_ver.stderr)
        self.assertEqual(r_ver.stderr.strip(), "")
        self.assertIn("OK", r_ver.stdout)

        for mem_mb, buf, ct in ((512, "4194304", "65536"), (2048, "16777216", "262144"), (8192, "33554432", "1048576")):
            with self.subTest(mem_mb=mem_mb):
                out_ct = self.run_bash(bbr_src + f"\n_bbr_render_sysctl {mem_mb} 1\n")
                self.assertEqual(out_ct.returncode, 0, out_ct.stderr)
                text = out_ct.stdout
                self.assertLess(text.index("net.core.default_qdisc = fq"), text.index("net.ipv4.tcp_congestion_control = bbr"))
                self.assertIn(f"net.core.rmem_max = {buf}", text)
                self.assertIn(f"net.netfilter.nf_conntrack_max = {ct}", text)
                self.assertIn("net.ipv4.tcp_mtu_probing = 1", text)
                self.assertIn("net.ipv4.tcp_notsent_lowat = 131072", text)
                out_noct = self.run_bash(bbr_src + f"\n_bbr_render_sysctl {mem_mb} 0\n")
                self.assertNotIn("nf_conntrack_max", out_noct.stdout)

        # 验证 _open_bbr 写入 sysctl.d 并回读校验真实生效
        cc = self.root / "cc"
        avail = self.root / "avail"
        qdisc = self.root / "qdisc"
        conf = self.root / "sysctl.d" / "99-sing-box.conf"
        mem = self.root / "meminfo"
        mem.write_text("MemTotal:       1048576 kB\n", encoding="utf-8")
        avail.write_text("cubic reno bbr\n", encoding="utf-8")
        cc.write_text("cubic\n", encoding="utf-8")
        qdisc.write_text("pfifo_fast\n", encoding="utf-8")
        apply_script = bbr_src + '''
err() { printf 'ERR:%s\\n' "$*" >&2; exit 1; }
warn() { printf 'WARN:%s\\n' "$*"; }
_green() { printf '%s\\n' "$*"; }
sysctl() {
    if [[ $SIM_OK == 1 ]]; then
        printf 'bbr\\n' >"$is_bbr_cc_path"
        printf 'fq\\n' >"$is_bbr_qdisc_path"
    fi
    return 0
}
_open_bbr
'''
        fail_res = self.run_bash(
            apply_script, SIM_OK="0", is_bbr_cc_path=cc, is_bbr_avail_path=avail,
            is_bbr_qdisc_path=qdisc, is_bbr_sysctl_file=conf, is_bbr_meminfo_file=mem,
        )
        self.assertNotEqual(fail_res.returncode, 0)
        self.assertIn("未生效", fail_res.stderr)

        ok_res = self.run_bash(
            apply_script, SIM_OK="1", is_bbr_cc_path=cc, is_bbr_avail_path=avail,
            is_bbr_qdisc_path=qdisc, is_bbr_sysctl_file=conf, is_bbr_meminfo_file=mem,
        )
        self.assertEqual(ok_res.returncode, 0, ok_res.stderr)
        self.assertTrue(conf.exists())
        self.assertIn("net.core.rmem_max = 4194304", conf.read_text(encoding="utf-8"))

    def test_systemd_units_quotas_and_openrc_rc_ulimit(self):
        sd_src = (ROOT / "src/systemd.sh").read_text(encoding="utf-8").replace("\r\n", "\n")
        core_dir = self.root / "etc-sb"
        core_dir.mkdir()
        unit_dir = self.root / "units"
        init_dir = self.root / "init.d"
        sd_log = self.root / "sd.log"
        mem_low = self.root / "mem-low"
        mem_low.write_text("MemTotal:       524288 kB\n", encoding="utf-8")
        nr_open = self.root / "nr_open"
        nr_open.write_text("524288\n", encoding="utf-8")

        base_vars = dict(
            is_core="sing-box", is_core_name="sing-box", is_core_dir=core_dir,
            is_core_bin="/etc/sing-box/bin/sing-box", is_config_json="/etc/sing-box/config.json",
            is_conf_dir="/etc/sing-box/conf", is_caddy_bin="/usr/local/bin/caddy",
            is_caddyfile="/etc/caddy/Caddyfile", is_audit_name="sing-box-audit",
            is_audit_dir="/etc/sing-box/audit", is_audit_config="/etc/sing-box/audit/config.json",
            is_audit_data_dir="/var/lib/sing-box-audit", is_audit_server="/etc/sing-box/sh/src/audit/server.py",
            is_systemd_dir=unit_dir, is_openrc_dir=init_dir,
        )
        script = sd_src + '''
ensure_audit_user() { return 0; }
fix_audit_permissions() { :; }
systemctl() {
    if [[ $1 == --version ]]; then
        printf 'systemd %s (252.1)\\n' "$FAKE_SD_VER"
        return 0
    fi
    printf 'systemctl %s\\n' "$*" >>"$SD_LOG"
}
rc-update() { printf 'rc-update %s\\n' "$*" >>"$SD_LOG"; }
install_service_systemd sing-box
install_service_systemd caddy
install_service_systemd sing-box-audit
install_service_openrc sing-box
install_service_openrc caddy
install_service_openrc sing-box-audit
'''
        r_low = self.run_bash(
            script, FAKE_SD_VER="252", SD_LOG=sd_log, is_meminfo_file=mem_low,
            is_nr_open_file=nr_open, is_openrc_hard_limit="unlimited", is_systemd_container="0", **base_vars,
        )
        self.assertEqual(r_low.returncode, 0, r_low.stderr)
        sb_unit = (unit_dir / "sing-box.service").read_text(encoding="utf-8")
        self.assertIn("Wants=network-online.target", sb_unit)
        self.assertIn("StartLimitIntervalSec=60", sb_unit.split("[Service]")[0])
        self.assertIn("OOMScoreAdjust=-500", sb_unit)
        self.assertIn("TasksMax=8192", sb_unit)
        self.assertIn("TimeoutStopSec=10s", sb_unit)
        self.assertIn("ReadWritePaths=", sb_unit)
        self.assertIn("GOMEMLIMIT=256MiB", (core_dir / "env").read_text(encoding="utf-8"))

        # 用户自定义 env 文件在重复安装时不得被覆盖
        (core_dir / "env").write_text("GOMEMLIMIT=999MiB\n", encoding="utf-8")
        caddy_unit = (unit_dir / "caddy.service").read_text(encoding="utf-8")
        self.assertIn("Restart=on-failure", caddy_unit)
        self.assertIn("Wants=network-online.target", caddy_unit)
        self.assertNotIn("Requires=network-online.target", caddy_unit)
        self.assertIn("NoNewPrivileges=true", caddy_unit)
        self.assertIn("OOMScoreAdjust=-300", caddy_unit)
        self.assertIn("ReadWritePaths=", caddy_unit)

        audit_unit = (unit_dir / "sing-box-audit.service").read_text(encoding="utf-8")
        self.assertIn("CPUQuota=30%", audit_unit)
        self.assertIn("MemoryHigh=192M", audit_unit)
        self.assertIn("MemoryMax=384M", audit_unit)
        self.assertIn("TasksMax=128", audit_unit)
        self.assertIn("OOMScoreAdjust=500", audit_unit)
        self.assertIn("IOSchedulingClass=best-effort", audit_unit)
        self.assertIn("IOSchedulingPriority=7", audit_unit)
        self.assertIn("LimitNOFILE=4096", audit_unit)

        sd_lines = sd_log.read_text(encoding="utf-8").splitlines()
        self.assertEqual(sd_lines[:2], ["systemctl daemon-reload", "systemctl enable sing-box"])

        # OpenRC 钳制与 respawn 检查
        sb_rc = (init_dir / "sing-box").read_text(encoding="utf-8")
        self.assertIn('rc_ulimit="-n 524288"', sb_rc)
        self.assertIn("respawn_delay=3", sb_rc)
        self.assertIn("respawn_max=10", sb_rc)
        self.assertIn("respawn_period=60", sb_rc)
        self.assertIn("start_pre()", sb_rc)
        self.assertIn('rc_ulimit="-n 4096"', (init_dir / "sing-box-audit").read_text(encoding="utf-8"))

        # systemd 219 (CentOS 7) 将 StartLimitInterval 放 [Service] 且高配档配额提升
        mem_high = self.root / "mem-high"
        mem_high.write_text("MemTotal:       8388608 kB\n", encoding="utf-8")
        r_219 = self.run_bash(
            script, FAKE_SD_VER="219", SD_LOG=sd_log, is_meminfo_file=mem_high,
            is_nr_open_file=(self.root / "missing-nr"), is_openrc_hard_limit="unlimited",
            is_systemd_container="0", **base_vars,
        )
        self.assertEqual(r_219.returncode, 0, r_219.stderr)
        self.assertEqual((core_dir / "env").read_text(encoding="utf-8"), "GOMEMLIMIT=999MiB\n")
        audit_219 = (unit_dir / "sing-box-audit.service").read_text(encoding="utf-8")
        self.assertIn("StartLimitInterval=60", audit_219.split("[Service]")[1])
        self.assertIn("CPUQuota=75%", audit_219)
        self.assertIn("MemoryHigh=384M", audit_219)
        self.assertIn("MemoryMax=768M", audit_219)
        self.assertIn('rc_ulimit="-n 131072"', (init_dir / "sing-box").read_text(encoding="utf-8"))

        # 容器环境跳过 mount namespace 沙箱与负值 OOMScoreAdjust
        r_ctr = self.run_bash(
            script, FAKE_SD_VER="252", SD_LOG=sd_log, is_meminfo_file=mem_low,
            is_nr_open_file=nr_open, is_openrc_hard_limit="unlimited",
            is_systemd_container="1", **base_vars,
        )
        self.assertEqual(r_ctr.returncode, 0, r_ctr.stderr)
        for unit_name in ("sing-box.service", "caddy.service", "sing-box-audit.service"):
            text = (unit_dir / unit_name).read_text(encoding="utf-8")
            self.assertNotIn("ProtectSystem=full", text, unit_name)
            self.assertNotIn("PrivateTmp=true", text, unit_name)
            self.assertNotIn("OOMScoreAdjust=-", text, unit_name)
            self.assertIn("NoNewPrivileges=true", text, unit_name)

    def test_log_set_rejects_regex_wildcard_without_jq(self):
        log_src = (ROOT / "src/log.sh").read_text(encoding="utf-8").replace("\r\n", "\n")
        res = self.run_bash(log_src + '\nerr() { printf "%s\\n" "$*" >&2; return 1; }\nlog_set ".*"\n')
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("无法识别", res.stderr)

    def test_audit_run_python_syncs_permissions_even_on_failure(self):
        sync_log = self.root / "sync.log"
        script = functions("src/audit.sh", "_audit_run_python") + '''
is_audit_name=sing-box-audit
is_audit_server=/fake/server.py
is_systemd=
audit_sync_permissions() { printf 'synced\\n' >>"$SYNC_LOG"; }
python3() { return "$PY_RC"; }
_audit_run_python --config /fake/config.json --purge 30
'''
        fail_res = self.run_bash(script, SYNC_LOG=sync_log, PY_RC="1")
        self.assertNotEqual(fail_res.returncode, 0)
        self.assertEqual(sync_log.read_text(encoding="utf-8").splitlines(), ["synced"])

        ok_res = self.run_bash(script, SYNC_LOG=sync_log, PY_RC="0")
        self.assertEqual(ok_res.returncode, 0, ok_res.stderr)
        self.assertEqual(sync_log.read_text(encoding="utf-8").splitlines(), ["synced", "synced"])

    def test_update_service_restart_waits_for_slow_audit_and_fails_fast_on_inactive(self):
        for module in ("src/download.sh", "install.sh"):
            with self.subTest(module=module):
                case = self.root / ("restart-" + module.replace("/", "-"))
                case.mkdir()
                attempts_file = case / "attempts"
                wget_log = case / "wget.log"
                base = functions(module, "update_service_restart") + '''
is_systemd=1
is_audit_name=sing-box-audit
is_audit_config=/fake/audit.json
systemctl() { return 0; }
sleep() { :; }
jq() {
    case "$*" in
    *".listen"*) printf '%s\\n' "$MOCK_LISTEN" ;;
    *".port"*) printf '%s\\n' "$MOCK_PORT" ;;
    *".ok == true"*) grep -q '"ok"[[:space:]]*:[[:space:]]*true' ;;
    *) return 1 ;;
    esac
}
update_service_running() {
    local count=0
    [[ -f $ATTEMPTS_FILE ]] && count=$(cat "$ATTEMPTS_FILE")
    count=$((count + 1))
    printf '%s' "$count" >"$ATTEMPTS_FILE"
    [[ $RUNNING == 1 ]]
}
_wget() {
    printf 'proxy=%s args=%s\\n' "${http_proxy:-}" "$*" >>"$WGET_LOG"
    local count
    count=$(cat "$ATTEMPTS_FILE")
    if ((count >= READY_AT)); then
        printf '{"ok":true}\\n'
    fi
}
export http_proxy=http://127.0.0.1:7890
update_service_restart sing-box-audit
'''
                slow_ok = self.run_bash(
                    base,
                    ATTEMPTS_FILE=attempts_file,
                    WGET_LOG=wget_log,
                    MOCK_LISTEN="0.0.0.0",
                    MOCK_PORT="9091",
                    RUNNING="1",
                    READY_AT="8",
                )
                self.assertEqual(slow_ok.returncode, 0, slow_ok.stderr)
                self.assertEqual(attempts_file.read_text(encoding="utf-8"), "8")
                wget_lines = wget_log.read_text(encoding="utf-8").splitlines()
                self.assertEqual(len(wget_lines), 8)
                self.assertIn("proxy= args=", wget_lines[0])
                self.assertIn("http://127.0.0.1:9091/api/health", wget_lines[0])
                self.assertNotIn("--no-proxy", wget_lines[0])

                attempts_file.unlink()
                wget_log.unlink()
                crashed = self.run_bash(
                    base,
                    ATTEMPTS_FILE=attempts_file,
                    WGET_LOG=wget_log,
                    MOCK_LISTEN="127.0.0.1",
                    MOCK_PORT="9091",
                    RUNNING="0",
                    READY_AT="99",
                )
                self.assertNotEqual(crashed.returncode, 0)
                self.assertEqual(attempts_file.read_text(encoding="utf-8"), "5")
                self.assertFalse(wget_log.exists())

                attempts_file.unlink()
                bad_cfg = self.run_bash(
                    base,
                    ATTEMPTS_FILE=attempts_file,
                    WGET_LOG=wget_log,
                    MOCK_LISTEN="",
                    MOCK_PORT="",
                    RUNNING="1",
                    READY_AT="1",
                )
                self.assertNotEqual(bad_cfg.returncode, 0)
                self.assertFalse(attempts_file.exists())

    def test_audit_service_is_ready_waits_beyond_5s_and_fails_fast_on_inactive(self):
        attempts_file = self.root / "ready-attempts"
        wget_log = self.root / "ready-wget.log"
        script = functions("src/audit.sh", "_audit_local_wget", "audit_format_host", "audit_service_is_ready") + '''
is_systemd=1
is_audit_name=sing-box-audit
sleep() { :; }
systemctl() {
    local count=0
    [[ -f $ATTEMPTS_FILE ]] && count=$(cat "$ATTEMPTS_FILE")
    count=$((count + 1))
    printf '%s' "$count" >"$ATTEMPTS_FILE"
    [[ $SVC_ACTIVE == 1 ]]
}
jq() {
    grep -q '"ok"[[:space:]]*:[[:space:]]*true'
}
_wget() {
    printf '%s\\n' "$*" >>"$WGET_LOG"
    local count
    count=$(cat "$ATTEMPTS_FILE")
    if ((count >= READY_AT)); then
        printf '{"ok":true}\\n'
    fi
}
audit_service_is_ready 0.0.0.0 9091
'''
        slow_ok = self.run_bash(
            script,
            ATTEMPTS_FILE=attempts_file,
            WGET_LOG=wget_log,
            SVC_ACTIVE="1",
            READY_AT="8",
        )
        self.assertEqual(slow_ok.returncode, 0, slow_ok.stderr)
        self.assertEqual(attempts_file.read_text(encoding="utf-8"), "8")
        self.assertIn("http://127.0.0.1:9091/api/health", wget_log.read_text(encoding="utf-8"))

        attempts_file.unlink()
        wget_log.unlink()
        inactive = self.run_bash(
            script,
            ATTEMPTS_FILE=attempts_file,
            WGET_LOG=wget_log,
            SVC_ACTIVE="0",
            READY_AT="99",
        )
        self.assertNotEqual(inactive.returncode, 0)
        self.assertEqual(attempts_file.read_text(encoding="utf-8"), "5")
        self.assertFalse(wget_log.exists())

    def test_core_shuf_fallback_handles_compact_flags_and_full_port_range(self):
        source = (ROOT / "src/core.sh").read_text(encoding="utf-8").replace("\r\n", "\n")
        block = re.search(r"(?ms)^if ! type -P shuf &>/dev/null; then\n.*?^fi", source).group()
        shuf_fn = re.search(r"(?ms)^    shuf\(\) \{\n.*?^    \}", block).group()
        script = shuf_fn + '''
for _ in $(seq 1 30); do
    v=$(shuf -i 4-6 -n1)
    [[ $v =~ ^[0-9]+$ && $v -ge 4 && $v -le 6 ]] || { echo "BAD_SMALL=$v"; exit 1; }
    p=$(shuf -i 445-65535 -n1)
    [[ $p =~ ^[0-9]+$ && $p -ge 445 && $p -le 65535 ]] || { echo "BAD_PORT=$p"; exit 1; }
    z=$(shuf -i 0-5 -n1)
    [[ $z =~ ^[0-9]+$ && $z -ge 0 && $z -le 5 ]] || { echo "BAD_IDX=$z"; exit 1; }
done
echo OK
'''
        res = self.run_bash(script)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout.strip(), "OK")

    def test_init_err_returns_nonzero_when_auto_exit_disabled(self):
        script = functions("src/init.sh", "err") + '''
is_err="ERROR"
is_dont_auto_exit=1
err "boom" >/dev/null
'''
        res = self.run_bash(script)
        self.assertEqual(res.returncode, 1)

    def test_core_is_test_uuid_strict_and_version_comparison_handles_2x(self):
        script = functions("src/core.sh", "is_test") + '''
[[ -n $(is_test uuid "12345678-1234-1234-1234-123456789abc") ]] || exit 1
[[ -z $(is_test uuid "12345678-1234-1234-1234-123456789abc\\";bad") ]] || exit 2
[[ -z $(is_test uuid "prefix-12345678-1234-1234-1234-123456789abc") ]] || exit 3
for ver in v2.0.0 v1.14.0-beta.1 1.14.0; do
    ver_clean=${ver#v}
    ver_clean=${ver_clean%%[-+]*}
    IFS=. read -r maj min _ <<<"$ver_clean"
    ((10#$maj > 1 || (10#$maj == 1 && 10#$min >= 14))) || exit 4
done
echo OK
'''
        res = self.run_bash(script)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout.strip(), "OK")

    def test_acl_addr_family_into_and_port_chunks_zero_fork(self):
        script = (
            ACL_GLOBALS + "\n"
            + functions("src/acl.sh", "_acl_addr_family_into", "acl_port_chunks")
            + '''
_acl_addr_family_into "203.0.113.7" fam4
_acl_addr_family_into "2001:db8::/32" fam6
_acl_addr_family_into "bad.ip" fambad
acl_ports=($(seq 8001 8018))
acl_port_chunks
printf '%s|%s|%s|%d|%s|%s\\n' "$fam4" "$fam6" "$fambad" "${#acl_tmp_port_chunks[@]}" "${acl_tmp_port_chunks[0]}" "${acl_tmp_port_chunks[1]}"
'''
        )
        res = self.run_bash(script)
        self.assertEqual(res.returncode, 0, res.stderr)
        expected_c1 = ",".join(str(p) for p in range(8001, 8016))
        self.assertEqual(res.stdout.strip(), f"ipv4|ipv6|invalid|2|{expected_c1}|8016,8017,8018")

    def test_acl_apply_locked_skips_when_disabled(self):
        script = (
            ACL_GLOBALS + "\n"
            + functions("src/acl.sh", "acl_apply_locked")
            + '''
acl_state_load() { acl_enabled=false; acl_allow=("203.0.113.7"); }
_acl_apply_loaded() { echo "SHOULD_NOT_APPLY"; return 1; }
acl_apply_locked ""
'''
        )
        res = self.run_bash(script)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertNotIn("SHOULD_NOT_APPLY", res.stdout)

    def test_acl_frontend_detect_distinguishes_ufw_inactive_from_active(self):
        script = functions("src/acl.sh", "acl_frontend_detect") + '''
type() { [[ $2 == ufw ]] && return 0 || return 1; }
ufw() { printf '%s\\n' "$FAKE_UFW_OUT"; }
acl_frontend_detect
printf 'FRONTEND=%s\\n' "$acl_frontend"
'''
        for output, expected in (
            ("Status: inactive", ""),
            ("Status: active", "ufw"),
            ("Status: active (logging on)", "ufw"),
            ("Status: inactively", ""),
        ):
            with self.subTest(output=output):
                res = self.run_bash(script, FAKE_UFW_OUT=output)
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertEqual(res.stdout.strip(), f"FRONTEND={expected}")

    def test_acl_enable_and_sync_no_rollback_skip_arming_timer(self):
        script = (
            ACL_GLOBALS + "\n"
            + functions("src/acl.sh", "acl_enable", "acl_sync")
            + '''
acl_require_root() { :; }
_green() { printf '%s' "$*"; }
msg() { :; }
acl_lock_run() { return 0; }
acl_service_install() { :; }
acl_service_action() { :; }
acl_service_is_active() { return 0; }
acl_state_load() { acl_enabled=true; acl_ignore_conflicts=false; }
acl_apply() { return 0; }
acl_rollback_cancel() { printf 'CANCEL\\n'; }
acl_rollback_arm() { printf 'ARM\\n'; }
echo "---ENABLE-NORB---"
acl_enable "" 1
echo "---SYNC-NORB---"
acl_sync "" 1
echo "---SYNC-DEFAULT---"
acl_sync "" ""
'''
        )
        res = self.run_bash(script)
        self.assertEqual(res.returncode, 0, res.stderr)
        en = res.stdout.split("---ENABLE-NORB---")[1].split("---SYNC-NORB---")[0]
        sn = res.stdout.split("---SYNC-NORB---")[1].split("---SYNC-DEFAULT---")[0]
        sd = res.stdout.split("---SYNC-DEFAULT---")[1]
        self.assertIn("CANCEL", en)
        self.assertNotIn("ARM", en)
        self.assertIn("CANCEL", sn)
        self.assertNotIn("ARM", sn)
        self.assertIn("ARM", sd)

    def test_acl_exclude_ports_validation_and_filtering(self):
        script = (
            ACL_GLOBALS + "\n"
            + functions("src/acl.sh", "acl_trim", "acl_validate_port", "acl_exclude_port", "acl_unexclude_port")
            + '''
err() { printf '%s\\n' "$*" >&2; exit 1; }
msg() { :; }
_green() { printf '%s' "$*"; }
_yellow() { printf '%s' "$*"; }
acl_exclude_ports=()
acl_exclude_port 443
acl_exclude_port 08443
acl_exclude_port 443
printf 'AFTER_ADD=%s\\n' "${acl_exclude_ports[*]}"
acl_unexclude_port 443
printf 'AFTER_DEL=%s\\n' "${acl_exclude_ports[*]}"
'''
        )
        res = self.run_bash(script)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("AFTER_ADD=443 8443", res.stdout)
        self.assertIn("AFTER_DEL=8443", res.stdout)

        bad_res = self.run_bash(
            ACL_GLOBALS + "\n"
            + functions("src/acl.sh", "acl_trim", "acl_validate_port", "acl_exclude_port")
            + '\nerr() { printf "%s\\n" "$*" >&2; exit 1; }\nmsg() { :; }\nacl_exclude_ports=()\nacl_exclude_port 70000\n'
        )
        self.assertNotEqual(bad_res.returncode, 0)

    def test_core_is_test_path_relaxed_and_safe(self):
        script = functions("src/core.sh", "is_test") + '''
for p in / /a /ws /api/v1.0/ws /index.html /foo-bar_baz~1; do
    [[ -n $(is_test path "$p") ]] || { echo "REJECT_GOOD:$p"; exit 1; }
done
for p in "" "ws" "/a/../b" "/a//b" "/bad path" "/bad;cmd" "/bad{x}"; do
    [[ -z $(is_test path "$p") ]] || { echo "ACCEPT_BAD:$p"; exit 1; }
done
echo OK
'''
        res = self.run_bash(script)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(res.stdout.strip(), "OK")

    def test_core_is_port_used_separates_tcp_and_udp_and_ignores_remote_column(self):
        script = functions("src/core.sh", "_extract_listen_ports", "is_port_used") + '''
msg() { :; }
_yellow() { printf '%s' "$*"; }
type() { [[ $2 == ss ]] && return 0 || return 1; }
ss() {
    case "$*" in
    *-tlnp*)
        printf 'LISTEN 0 128 0.0.0.0:443 0.0.0.0:9999 users:(("nginx",pid=1234,fd=6))\\n'
        printf 'LISTEN 0 128 [::]:8443 [::]:* users:(("sing-box",pid=5678,fd=7))\\n'
        ;;
    *-ulnp*)
        printf 'UNCONN 0 0 0.0.0.0:51820 0.0.0.0:* users:(("wg",pid=1111,fd=5))\\n'
        ;;
    esac
}
[[ -n $(is_port_used 443 tcp) ]] || exit 1
[[ -z $(is_port_used 443 udp) ]] || exit 2
[[ -n $(is_port_used 51820 udp) ]] || exit 3
[[ -z $(is_port_used 51820 tcp) ]] || exit 4
[[ -z $(is_port_used 9999 all) ]] || exit 5
[[ -z $(is_port_used 1234 all) ]] || exit 6
[[ -n $(is_port_used 8443 tcp) ]] || exit 7
echo OK
'''
        res = self.run_bash(script)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(res.stdout.strip(), "OK")

    def test_core_anytls_version_gate_allows_dev_and_blocks_old_release(self):
        source = (ROOT / "src/core.sh").read_text(encoding="utf-8").replace("\r\n", "\n")
        block = re.search(r"(?ms)^    if \[\[ \$\{is_new_protocol,,\} == 'anytls' \]\]; then\n.*?^    fi", source).group()
        script = f'''
err() {{ printf '%s\\n' "$*" >&2; exit 1; }}
check_ver() {{
    is_new_protocol=AnyTLS
    is_core_ver=$1
    (
{block}
    )
}}
check_ver v1.12.0 || exit 1
check_ver dev || exit 2
check_ver unknown || exit 3
check_ver v1.11.9 && exit 4
echo OK
'''
        res = self.run_bash(script)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(res.stdout.strip(), "OK")

    def test_prerelease_version_regex_keeps_suffix(self):
        pattern = r"v[0-9]+(\.[0-9]+)+([-+][0-9A-Za-z._+-]+)?"
        for tag in ("v1.12.0", "v1.12.0-rc.1", "v1.14.0-beta.2", "v2.0.1-alpha.1+build.3"):
            with self.subTest(tag=tag):
                res = self.run_bash(
                    f'printf \'{{"tag_name": "{tag}"}}\\n\' | grep tag_name | grep -E -o \'{pattern}\' | head -n1'
                )
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertEqual(res.stdout.strip(), tag)

    def test_core_cli_unlock_helper_resets_lock_flag(self):
        script = functions("src/core.sh", "_cli_unlock") + '''
is_cli_locked=1
exec 9>/dev/null
_cli_unlock
[[ -z $is_cli_locked ]] || exit 1
_cli_unlock
echo OK
'''
        res = self.run_bash(script)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout.strip(), "OK")

    def test_audit_listen_ipv6_and_format_host_helpers(self):
        script = (
            functions("src/audit.sh", "audit_normalize_listen", "audit_validate_listen", "audit_format_host", "audit_controller_url")
            + '''
err() { printf 'ERR:%s\\n' "$*" >&2; exit 1; }
msg() { printf '%s\\n' "$*"; }
for addr in localhost 127.0.0.1 0.0.0.0 ::1 :: "[::1]" 2001:db8::1; do
    audit_validate_listen "$addr" || { echo "FAIL_GOOD:$addr"; exit 1; }
done
for addr in 0127.0.0.1 256.1.1.1 1::2::3 "[127.0.0.1]" not-an-ip; do
    (audit_validate_listen "$addr") >/dev/null 2>&1 && { echo "FAIL_BAD:$addr"; exit 1; }
done
[[ $(audit_normalize_listen "[::1]") == "::1" ]] || exit 2
[[ $(audit_format_host "::" loopback) == "[::1]" ]] || exit 3
[[ $(audit_format_host "2001:db8::1" loopback) == "[2001:db8::1]" ]] || exit 4
[[ $(audit_format_host "0.0.0.0" loopback) == "127.0.0.1" ]] || exit 5
[[ $(audit_format_host "::" display) == "服务器IP" ]] || exit 6
[[ $(audit_controller_url "[::]:9090") == "http://[::1]:9090" ]] || exit 7
echo OK
'''
        )
        res = self.run_bash(script)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(res.stdout.strip(), "OK")

    def test_install_validate_audit_listen_and_is_valid_ip(self):
        script = functions("install.sh", "is_valid_ip", "validate_audit_listen_arg") + '''
for addr in localhost 127.0.0.1 0.0.0.0 ::1 :: "[::1]" 2001:db8::1; do
    validate_audit_listen_arg "$addr" || { echo "FAIL_GOOD:$addr"; exit 1; }
done
for addr in 0127.0.0.1 256.1.1.1 1::2::3 "[127.0.0.1]" not-an-ip; do
    validate_audit_listen_arg "$addr" && { echo "FAIL_BAD:$addr"; exit 1; }
done
echo OK
'''
        res = self.run_bash(script)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(res.stdout.strip(), "OK")

    def test_audit_export_accepts_custom_range_and_purge_allows_zero(self):
        script = functions("src/audit.sh", "_audit_local_wget", "audit_format_host", "audit_export", "audit_purge") + '''
err() { printf 'ERR:%s\\n' "$*" >&2; exit 1; }
msg() { :; }
_green() { printf '%s\\n' "$*"; }
audit_require_root() { :; }
audit_config_get() {
    case $1 in
    .port) printf '9091\\n' ;;
    .listen) printf '::1\\n' ;;
    .web_token) printf 'secret-token-value-1234\\n' ;;
    esac
}
_wget() {
    printf '%s\\n' "$*" >"$WGET_LOG"
    while [[ $# -gt 0 ]]; do
        if [[ $1 == -O ]]; then printf '[]\\n' >"$2"; return 0; fi
        shift
    done
}
_audit_run_python() { printf '%s\\n' "$*" >"$PURGE_LOG"; }
audit_export json "2026-08-01T00:00:00+08:00..2026-08-02T00:00:00Z" "$OUT_FILE" || exit 1
audit_purge 0 || exit 2
'''
        wlog = self.root / "exp-wget.log"
        plog = self.root / "purge.log"
        out = self.root / "custom.json"
        cfg = self.root / "audit.json"
        cfg.write_text("{}\n", encoding="utf-8")
        res = self.run_bash(script, WGET_LOG=wlog, PURGE_LOG=plog, OUT_FILE=out, is_audit_config=cfg)
        self.assertEqual(res.returncode, 0, res.stderr)
        logged = wlog.read_text(encoding="utf-8")
        self.assertIn("http://[::1]:9091/api/export?format=json&start=2026-08-01T00:00:00%2B08:00&end=2026-08-02T00:00:00Z", logged)
        self.assertIn("--purge 0", plog.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
