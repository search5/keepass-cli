"""MCP server for kpassh — exposes KeePass entries safely without leaking plaintext passwords."""

from __future__ import annotations

import os
from pathlib import Path

import appdirs
from mcp.server.mcpserver import MCPServer
from pykeepass import PyKeePass

from kpassh.cli import _build_groups, _entry_to_dict, _extract_host, _match
from kpassh.executor import (
    DEFAULT_MASK_PRESETS,
    REDACTED,
    exec_with_entry,
    resolve_single_entry,
)

APP_NAME = "kpassh"
mcp = MCPServer("kpassh")


def _default_kdbx() -> Path:
    return Path(appdirs.user_data_dir(APP_NAME)) / "database.kdbx"


def _open_db(file: str | None = None) -> PyKeePass:
    kdbx_path = Path(file) if file else _default_kdbx()
    if not kdbx_path.exists():
        raise FileNotFoundError(f"KDBX file not found: {kdbx_path}")

    password = os.environ.get("KDBX_PASSWORD")
    if not password:
        raise ValueError("KDBX_PASSWORD environment variable is not set")

    try:
        return PyKeePass(str(kdbx_path), password=password)
    except Exception as e:
        raise RuntimeError(f"Failed to open KDBX: {e}") from e


def _mask_entry_dict(entry) -> dict:
    data = _entry_to_dict(entry)
    if data.get("password"):
        data["password"] = REDACTED
    return data


@mcp.tool()
def list_groups(file: str = "") -> list[dict]:
    """List all groups in the KeePass database with entry counts."""
    kp = _open_db(file or None)
    groups = _build_groups(kp)
    return [{"group": name, "count": len(entries)} for name, entries in groups.items()]


@mcp.tool()
def list_entries(group: str = "", file: str = "") -> list[dict]:
    """List entries in the KeePass database, optionally filtered by group name."""
    kp = _open_db(file or None)
    groups = _build_groups(kp)

    if group:
        matched = {k: v for k, v in groups.items() if group.lower() in k.lower()}
        if not matched:
            raise ValueError(f"Group not found: {group}")
    else:
        matched = groups

    result = []
    for gname, entries in matched.items():
        for e in entries:
            result.append({
                "group": gname,
                "title": e.title or "",
                "username": e.username or "",
                "url": e.url or "",
            })
    return result


@mcp.tool()
def get_entry(query: str, file: str = "") -> list[dict]:
    """Get details of KeePass entries matching a query (title, username, url, group).

    Passwords are redacted. Use exec_with_secret to inject secrets into commands.
    """
    kp = _open_db(file or None)
    groups = _build_groups(kp)

    results = [e for entries in groups.values() for e in entries if _match(e, query)]
    if not results:
        raise ValueError(f"No entry found for: {query}")

    return [_mask_entry_dict(e) for e in results]


@mcp.tool()
def search_entries(query: str, file: str = "") -> list[dict]:
    """Search KeePass entries by title, username, url, or group.

    Passwords are redacted. Use exec_with_secret to inject secrets into commands.
    """
    kp = _open_db(file or None)
    groups = _build_groups(kp)

    results = [_mask_entry_dict(e) for entries in groups.values() for e in entries if _match(e, query)]
    if not results:
        raise ValueError(f"No results for: {query}")

    return results


@mcp.tool()
def get_field(query: str, field: str, file: str = "") -> str:
    """Extract a single non-secret field from the first matching KeePass entry.

    field: title | username | url | host | notes
    Passwords cannot be retrieved directly; use exec_with_secret instead.
    """
    field = field.lower()
    if field in ("password", "pass"):
        raise ValueError(
            "Password field cannot be exposed directly. "
            "Use exec_with_secret with {{password}} placeholder instead."
        )

    kp = _open_db(file or None)
    groups = _build_groups(kp)

    results = [e for entries in groups.values() for e in entries if _match(e, query)]
    if not results:
        raise ValueError(f"No entry found for: {query}")

    entry = results[0]
    mapping = {
        "title": entry.title,
        "username": entry.username,
        "user": entry.username,
        "url": entry.url,
        "host": _extract_host(entry),
        "notes": entry.notes,
    }
    if field not in mapping:
        raise ValueError(f"Unknown field: {field}. Available: title, username, url, host, notes")

    value = mapping[field]
    if not value:
        raise ValueError(f"Field '{field}' is empty for entry: {entry.title}")

    return value


@mcp.tool()
def exec_with_secret(
    query: str,
    command: list[str],
    env: dict[str, str] | None = None,
    stdin: str | None = None,
    cwd: str | None = None,
    timeout: int = 30,
    mask_presets: list[str] | None = None,
    mask_patterns: list[str] | None = None,
    file: str = "",
) -> dict:
    """Execute a local command with KeePass entry fields injected at runtime.

    Resolves placeholders in `command`, `env` values, and `stdin` without exposing
    the plaintext password to the model. Outputs are fail-closed masked for raw,
    URL-encoded, and Base64 secret variants plus credential patterns.

    Placeholders: {{password}}, {{username}}, {{host}}, {{url}}, {{title}},
    {{notes}}, {{custom.<key>}}

    Optional masking:
      - mask_presets: additional presets beyond defaults (private-key, auth-header).
        Available: private-key, auth-header, jwt, email, ip-address
      - mask_patterns: additional regex patterns to redact from stdout/stderr.

    Examples:
      - MySQL: command=["mysql", "-h", "{{host}}", "-u", "{{username}}", "-e", "SHOW TABLES;"],
               env={"MYSQL_PWD": "{{password}}"}
      - PostgreSQL: command=["psql", "-h", "{{host}}", "-U", "{{username}}", "-c", "SELECT 1;"],
                    env={"PGPASSWORD": "{{password}}"}
      - Redis: command=["redis-cli", "-h", "{{host}}", "PING"],
               env={"REDISCLI_AUTH": "{{password}}"}
      - HTTP: command=["curl", "-s", "-u", "{{username}}:{{password}}", "{{url}}"]
    """
    kp = _open_db(file or None)
    groups = _build_groups(kp)

    results = [e for entries in groups.values() for e in entries if _match(e, query)]
    entry = resolve_single_entry(results, query)

    effective_presets = list(DEFAULT_MASK_PRESETS)
    for preset in mask_presets or ():
        if preset not in effective_presets:
            effective_presets.append(preset)

    result = exec_with_entry(
        entry,
        command=command,
        env=env,
        stdin=stdin,
        cwd=cwd,
        timeout=timeout,
        mask_presets=effective_presets,
        mask_patterns=mask_patterns,
    )
    return {"entry": entry.title or "", **result}


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
