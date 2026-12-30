from __future__ import annotations

import base64
import hashlib
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import quote

from kpassh import mcp_server
from kpassh.executor import (
    ALLOWED_COMMANDS_ENV,
    REDACTED,
    MaskingError,
    exec_with_entry,
    redact_secrets,
    render_template,
    resolve_single_entry,
)


def _make_entry(**overrides):
    defaults = {
        "title": "[app] Writer",
        "username": "dbuser",
        "password": "s3cr3t!Password",
        "url": "jdbc:mysql://db.internal:3306/appdb",
        "notes": "Host: db.internal\nPort: 3306",
        "tags": ["db"],
        "group": SimpleNamespace(name="DB-Dev"),
        "custom_properties": {"category": "dev"},
    }
    defaults.update(overrides)
    return SimpleNamespace(**defaults)


class ExecutorTests(unittest.TestCase):
    def test_resolve_single_entry_rejects_ambiguous_and_allows_exact_title(self):
        dev = _make_entry(title="[app] Writer", group=SimpleNamespace(name="DB-Dev"))
        prod = _make_entry(title="[app] Writer Prod", group=SimpleNamespace(name="DB-Prod"))

        with self.assertRaises(ValueError) as ctx:
            resolve_single_entry([dev, prod], "app")
        self.assertIn("Ambiguous query", str(ctx.exception))

        self.assertIs(resolve_single_entry([dev, prod], "[app] Writer"), dev)

    def test_render_template_placeholders_and_no_double_expansion(self):
        entry = _make_entry(username="user_{{password}}")
        rendered = render_template(
            "{{username}}@{{host}}/{{custom.category}} {{.Unknown}}",
            entry,
        )
        self.assertEqual(rendered, "user_{{password}}@db.internal/dev {{.Unknown}}")

    def test_redact_secrets_handles_encoded_variants(self):
        entry = _make_entry()
        url_encoded = quote(entry.password, safe="")
        b64_pw = base64.b64encode(entry.password.encode()).decode()
        b64_basic = base64.b64encode(f"{entry.username}:{entry.password}".encode()).decode()

        text = f"raw={entry.password} url={url_encoded} b64={b64_pw} basic={b64_basic}"
        out, was_redacted = redact_secrets(text, [entry.password], username=entry.username)
        self.assertTrue(was_redacted)
        self.assertEqual(out, f"raw={REDACTED} url={REDACTED} b64={REDACTED} basic={REDACTED}")

    def test_redact_secrets_presets_and_custom_patterns(self):
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
        text = (
            "Authorization: Bearer tok_secret_123\n"
            f"jwt={jwt}\n"
            "contact=alice@example.com ip=10.0.1.5 sn=SN-998877\n"
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----"
        )
        out, was_redacted = redact_secrets(
            text,
            [],
            presets=("private-key", "auth-header", "jwt", "email", "ip-address"),
            patterns=[r"SN-\d{6}"],
        )
        self.assertTrue(was_redacted)
        self.assertIn(f"Authorization: Bearer {REDACTED}", out)
        self.assertNotIn("tok_secret_123", out)
        self.assertNotIn(jwt, out)
        self.assertNotIn("alice@example.com", out)
        self.assertNotIn("10.0.1.5", out)
        self.assertNotIn("SN-998877", out)
        self.assertNotIn("MIIEowIBAAKCAQEA", out)

    def test_exec_injects_secret_via_env_and_writes_0600_audit_log(self):
        entry = _make_entry()
        expected_hash = hashlib.sha256(entry.password.encode()).hexdigest()

        script = (
            "import hashlib, os, sys; "
            "pw = os.environ['MYSQL_PWD']; "
            "print('HASH:' + hashlib.sha256(pw.encode()).hexdigest()); "
            "print('LEAK:' + pw); "
            "print('ERR:' + pw, file=sys.stderr); "
            "print('MASTER:' + os.environ.get('KDBX_PASSWORD', 'ABSENT'))"
        )

        with tempfile.TemporaryDirectory() as tmp:
            audit_path = Path(tmp) / "audit.log"
            with patch.dict(os.environ, {"KDBX_PASSWORD": "TopSecretMasterPassword"}):
                result = exec_with_entry(
                    entry,
                    command=[sys.executable, "-c", script],
                    env={"MYSQL_PWD": "{{password}}"},
                    audit_log_path=audit_path,
                )

            self.assertEqual(result["returncode"], 0)
            self.assertIn(f"HASH:{expected_hash}", result["stdout"])
            self.assertIn(f"LEAK:{REDACTED}", result["stdout"])
            self.assertNotIn(entry.password, result["stdout"])
            self.assertIn(f"ERR:{REDACTED}", result["stderr"])
            self.assertNotIn(entry.password, result["stderr"])
            self.assertIn("MASTER:ABSENT", result["stdout"])

            mode = stat.S_IMODE(audit_path.stat().st_mode)
            self.assertEqual(mode, 0o600)

            log_text = audit_path.read_text(encoding="utf-8")
            self.assertNotIn(entry.password, log_text)
            record = json.loads(log_text.strip())
            self.assertEqual(record["entry"], "[app] Writer")
            self.assertEqual(record["returncode"], 0)
            self.assertTrue(record["redacted"])

    def test_exec_allowed_commands_whitelist_and_os_error_audit(self):
        entry = _make_entry()
        with tempfile.TemporaryDirectory() as tmp:
            audit_path = Path(tmp) / "audit.log"

            with patch.dict(os.environ, {ALLOWED_COMMANDS_ENV: "mysql,psql"}):
                with self.assertRaises(PermissionError):
                    exec_with_entry(
                        entry,
                        command=[sys.executable, "-c", "print('blocked')"],
                        audit_log_path=audit_path,
                    )
                fake_mysql = Path(tmp) / "mysql"
                fake_mysql.write_text("#!/bin/sh\necho spoofed\n", encoding="utf-8")
                fake_mysql.chmod(0o700)
                with self.assertRaises(PermissionError):
                    exec_with_entry(
                        entry,
                        command=[str(fake_mysql)],
                        audit_log_path=audit_path,
                    )

            with self.assertRaises(FileNotFoundError):
                exec_with_entry(
                    entry,
                    command=["nonexistent-binary-kpassh-test"],
                    audit_log_path=audit_path,
                )

            lines = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(lines[0]["error"], "command_not_allowed")
            self.assertEqual(lines[1]["error"], "command_not_allowed")
            self.assertTrue(lines[2]["error"].startswith("os_error:"))

    def test_exec_injects_stdin_placeholder(self):
        entry = _make_entry()
        script = "import sys; data = sys.stdin.read(); print(len(data), data.strip())"
        with tempfile.TemporaryDirectory() as tmp:
            result = exec_with_entry(
                entry,
                command=[sys.executable, "-c", script],
                stdin="{{username}}:{{password}}\n",
                audit_log_path=Path(tmp) / "audit.log",
            )
        self.assertEqual(result["returncode"], 0)
        self.assertIn(f"dbuser:{REDACTED}", result["stdout"])
        self.assertNotIn(entry.password, result["stdout"])

    def test_exec_fail_closed_on_oversized_and_binary_output(self):
        entry = _make_entry()
        with tempfile.TemporaryDirectory() as tmp:
            audit_path = Path(tmp) / "audit.log"

            with self.assertRaises(MaskingError):
                exec_with_entry(
                    entry,
                    command=[sys.executable, "-c", "print('A' * 2048)"],
                    max_output_bytes=512,
                    audit_log_path=audit_path,
                )

            with self.assertRaises(MaskingError):
                exec_with_entry(
                    entry,
                    command=[sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'\\xff\\xfe\\x00')"],
                    audit_log_path=audit_path,
                )

            lines = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(lines[0]["error"], "response_unmaskable:size_limit")
            self.assertEqual(lines[1]["error"], "response_unmaskable:binary_output")

    def test_exec_fail_closed_on_invalid_mask_rule(self):
        entry = _make_entry()
        with self.assertRaises(MaskingError):
            exec_with_entry(entry, command=[sys.executable, "-c", "print('ok')"], mask_presets=["nonexistent"])
        with self.assertRaises(MaskingError):
            exec_with_entry(entry, command=[sys.executable, "-c", "print('ok')"], mask_patterns=["[unclosed"])

    def test_exec_timeout_raises(self):
        entry = _make_entry()
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(TimeoutError):
                exec_with_entry(
                    entry,
                    command=[sys.executable, "-c", "import time; time.sleep(2)"],
                    timeout=1,
                    audit_log_path=Path(tmp) / "audit.log",
                )


class McpServerTests(unittest.TestCase):
    def setUp(self):
        self.entry = _make_entry()
        self.groups = {"DB-Dev": [self.entry]}

    def test_get_entry_and_search_entries_redact_password(self):
        with (
            patch.object(mcp_server, "_open_db", return_value=object()),
            patch.object(mcp_server, "_build_groups", return_value=self.groups),
        ):
            got = mcp_server.get_entry("Writer")
            searched = mcp_server.search_entries("app")

        self.assertEqual(got[0]["password"], REDACTED)
        self.assertEqual(searched[0]["password"], REDACTED)
        self.assertEqual(got[0]["username"], "dbuser")

    def test_get_field_blocks_password_but_allows_username(self):
        with (
            patch.object(mcp_server, "_open_db", return_value=object()),
            patch.object(mcp_server, "_build_groups", return_value=self.groups),
        ):
            with self.assertRaises(ValueError):
                mcp_server.get_field("Writer", "password")
            with self.assertRaises(ValueError):
                mcp_server.get_field("Writer", "pass")
            self.assertEqual(mcp_server.get_field("Writer", "username"), "dbuser")

    def test_exec_with_secret_tool_and_presets(self):
        with (
            patch.object(mcp_server, "_open_db", return_value=object()),
            patch.object(mcp_server, "_build_groups", return_value=self.groups),
            tempfile.TemporaryDirectory() as tmp,
            patch("kpassh.executor._default_audit_log", return_value=Path(tmp) / "audit.log"),
        ):
            res = mcp_server.exec_with_secret(
                query="Writer",
                command=[
                    sys.executable,
                    "-c",
                    "import os; print(os.environ['MYSQL_PWD'], 'user@corp.com', 'Authorization: Bearer secret_tok')",
                ],
                env={"MYSQL_PWD": "{{password}}"},
                mask_presets=["email"],
            )

        self.assertEqual(res["entry"], "[app] Writer")
        self.assertEqual(res["returncode"], 0)
        self.assertNotIn(self.entry.password, res["stdout"])
        self.assertNotIn("user@corp.com", res["stdout"])
        self.assertNotIn("secret_tok", res["stdout"])
        self.assertIn(f"Authorization: Bearer {REDACTED}", res["stdout"])

    def test_exec_with_secret_rejects_ambiguous_query(self):
        groups = {
            "DB-Dev": [_make_entry(title="[app] Dev")],
            "DB-Prod": [_make_entry(title="[app] Prod")],
        }
        with (
            patch.object(mcp_server, "_open_db", return_value=object()),
            patch.object(mcp_server, "_build_groups", return_value=groups),
        ):
            with self.assertRaises(ValueError) as ctx:
                mcp_server.exec_with_secret(
                    query="app",
                    command=[sys.executable, "-c", "print('nope')"],
                )
        self.assertIn("Ambiguous query", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
