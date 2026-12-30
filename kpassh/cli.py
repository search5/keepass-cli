"""
kpassh-cli — Non-interactive CLI for querying KeePass password entries.

Designed for AI agents and scripting. Supports both human-readable (Rich)
and machine-readable (JSON) output.

Password can be supplied via the KDBX_PASSWORD environment variable
to enable fully non-interactive usage.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from pathlib import Path

import appdirs
from pykeepass import PyKeePass
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from kpassh.executor import (
    DEFAULT_MASK_PRESETS,
    MaskingError,
    exec_with_entry,
    extract_host as _extract_host,
    resolve_single_entry,
)

APP_NAME = "kpassh"
console = Console()
err_console = Console(stderr=True)


def _default_kdbx() -> Path:
    return Path(appdirs.user_data_dir(APP_NAME)) / "database.kdbx"


def _open_db(args: argparse.Namespace) -> PyKeePass:
    kdbx_path = Path(args.file) if args.file else _default_kdbx()
    if not kdbx_path.exists():
        err_console.print(f"[red]File not found:[/] {kdbx_path}")
        sys.exit(1)

    password = os.environ.get("KDBX_PASSWORD")
    if not password:
        if not sys.stdin.isatty():
            password = sys.stdin.readline().rstrip("\n")
        else:
            password = getpass.getpass("Master password: ")
    try:
        return PyKeePass(str(kdbx_path), password=password)
    except Exception as e:
        err_console.print(f"[red]Failed to open KDBX:[/] {e}")
        sys.exit(1)


def _build_groups(kp: PyKeePass) -> dict[str, list]:
    root = kp.root_group
    non_root_groups = [g for g in kp.groups if g != root]
    groups: dict[str, list] = {}
    for group in sorted(non_root_groups, key=lambda g: "/".join(g.path)):
        name = "/".join(group.path) or (group.name or "(no name)")
        groups[name] = sorted(group.entries, key=lambda e: e.title or "")
    root_entries = [e for e in root.entries if e.title]
    if root_entries:
        groups = {"(Root)": sorted(root_entries, key=lambda e: e.title or ""), **groups}
    return groups


def _entry_to_dict(entry) -> dict:
    d: dict = {
        "title": entry.title or "",
        "username": entry.username or "",
        "password": entry.password or "",
        "url": entry.url or "",
        "notes": entry.notes or "",
        "tags": list(entry.tags) if entry.tags else [],
        "group": entry.group.name if entry.group else "",
    }
    if entry.custom_properties:
        d["custom_properties"] = dict(entry.custom_properties)
    return d


def _match(entry, query: str) -> bool:
    q = query.lower()
    for field in (entry.title, entry.username, entry.url):
        if field and q in field.lower():
            return True
    if entry.group and entry.group.name and q in entry.group.name.lower():
        return True
    return False


def cmd_groups(args: argparse.Namespace) -> None:
    kp = _open_db(args)
    groups = _build_groups(kp)

    if args.json:
        data = [{"group": name, "count": len(entries)} for name, entries in groups.items()]
        console.print_json(json.dumps(data, ensure_ascii=False))
        return

    table = Table(title="Groups", title_style="bold magenta", border_style="bright_blue")
    table.add_column("#", style="dim", justify="right", width=4)
    table.add_column("Group", style="bold cyan")
    table.add_column("Entries", justify="right", style="green")
    for i, (name, entries) in enumerate(groups.items(), 1):
        table.add_row(str(i), escape(name), str(len(entries)))
    console.print(table)


def cmd_entries(args: argparse.Namespace) -> None:
    kp = _open_db(args)
    groups = _build_groups(kp)

    if args.group:
        matched = {k: v for k, v in groups.items() if args.group.lower() in k.lower()}
        if not matched:
            err_console.print(f"[red]Group not found:[/] {args.group}")
            sys.exit(1)
    else:
        matched = groups

    if args.json:
        data = []
        for gname, entries in matched.items():
            for e in entries:
                data.append({
                    "group": gname,
                    "title": e.title or "",
                    "username": e.username or "",
                    "url": e.url or "",
                })
        console.print_json(json.dumps(data, ensure_ascii=False))
        return

    table = Table(title="Entries", title_style="bold magenta", border_style="bright_blue")
    table.add_column("#", style="dim", justify="right", width=4)
    table.add_column("Group", style="cyan")
    table.add_column("Title", style="bold white")
    table.add_column("Username", style="green")
    table.add_column("URL", style="blue")
    idx = 0
    for gname, entries in matched.items():
        for e in entries:
            idx += 1
            table.add_row(
                str(idx),
                escape(gname),
                escape(e.title or ""),
                escape(e.username or ""),
                escape(e.url or ""),
            )
    console.print(table)


def cmd_get(args: argparse.Namespace) -> None:
    kp = _open_db(args)
    groups = _build_groups(kp)

    results = [e for entries in groups.values() for e in entries if _match(e, args.query)]
    if not results:
        err_console.print(f"[red]No entry found for:[/] {args.query}")
        sys.exit(1)

    if args.field:
        field = args.field.lower()
        for e in results:
            if field == "host":
                val = _extract_host(e)
            elif field in ("user", "username"):
                val = e.username
            elif field in ("pass", "password"):
                val = e.password
            elif field == "url":
                val = e.url
            elif field == "title":
                val = e.title
            elif field == "notes":
                val = e.notes
            else:
                err_console.print(f"[red]Unknown field:[/] {args.field}")
                err_console.print("[dim]Available: title, username, password, url, host, notes[/]")
                sys.exit(1)
            if val:
                if args.json:
                    console.print_json(json.dumps({"field": field, "value": val}, ensure_ascii=False))
                else:
                    console.print(val)
                return
        err_console.print(f"[red]{args.field} is empty[/]")
        sys.exit(1)

    if args.json:
        console.print_json(json.dumps(
            [_entry_to_dict(e) for e in results],
            ensure_ascii=False,
        ))
        return

    for e in results:
        group = e.group.name if e.group else ""
        lines = Text()
        lines.append("  Title:     ", style="bold cyan")
        lines.append(f"{e.title or ''}\n")
        lines.append("  Username:  ", style="bold cyan")
        lines.append(f"{e.username or ''}\n")
        lines.append("  Password:  ", style="bold cyan")
        lines.append(f"{e.password or ''}\n")
        lines.append("  URL:       ", style="bold cyan")
        lines.append(f"{e.url or ''}\n")
        host = _extract_host(e)
        if host and host != e.url:
            lines.append("  Host:      ", style="bold cyan")
            lines.append(f"{host}\n")
        if e.notes:
            lines.append("  Notes:     ", style="bold cyan")
            lines.append(f"{e.notes}\n")
        if e.tags:
            lines.append("  Tags:      ", style="bold cyan")
            lines.append(f"{', '.join(e.tags)}\n")
        if e.custom_properties:
            lines.append("  Custom:    ", style="bold cyan")
            lines.append(f"{dict(e.custom_properties)}\n")

        console.print(Panel(
            lines,
            title=f"[bold]{escape(group)} / {escape(e.title or '')}[/]",
            border_style="bright_blue",
            padding=(0, 1),
        ))


def cmd_search(args: argparse.Namespace) -> None:
    kp = _open_db(args)
    groups = _build_groups(kp)

    results = [(gname, e) for gname, entries in groups.items() for e in entries if _match(e, args.query)]
    if not results:
        err_console.print(f"[red]No results for:[/] {args.query}")
        sys.exit(1)

    if args.json:
        data = [_entry_to_dict(e) for _, e in results]
        console.print_json(json.dumps(data, ensure_ascii=False))
        return

    table = Table(
        title=f"Search: \"{args.query}\"",
        title_style="bold magenta",
        border_style="bright_blue",
    )
    table.add_column("#", style="dim", justify="right", width=4)
    table.add_column("Group", style="cyan")
    table.add_column("Title", style="bold white")
    table.add_column("Username", style="green")
    table.add_column("URL", style="blue")
    for i, (gname, e) in enumerate(results, 1):
        table.add_row(str(i), escape(gname), escape(e.title or ""), escape(e.username or ""), escape(e.url or ""))
    console.print(table)


def cmd_exec(args: argparse.Namespace) -> None:
    command = list(args.command)
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        err_console.print("[red]No command specified. Use: kpassh-cli exec <query> -- <command...>[/]")
        sys.exit(1)

    env_map: dict[str, str] = {}
    for item in args.env or []:
        if "=" not in item:
            err_console.print(f"[red]Invalid --env format (expected KEY=VALUE):[/] {item}")
            sys.exit(1)
        k, v = item.split("=", 1)
        env_map[k] = v

    kp = _open_db(args)
    groups = _build_groups(kp)

    results = [e for entries in groups.values() for e in entries if _match(e, args.query)]
    try:
        entry = resolve_single_entry(results, args.query)
    except ValueError as exc:
        err_console.print(f"[red]{exc}[/]")
        sys.exit(1)

    effective_presets = list(DEFAULT_MASK_PRESETS)
    for preset in args.mask_preset or ():
        if preset not in effective_presets:
            effective_presets.append(preset)

    try:
        result = exec_with_entry(
            entry,
            command=command,
            env=env_map or None,
            cwd=args.cwd,
            timeout=args.timeout,
            mask_presets=effective_presets,
            mask_patterns=args.mask_pattern,
        )
    except (ValueError, TimeoutError, MaskingError, PermissionError, OSError) as exc:
        err_console.print(f"[red]Execution failed:[/] {exc}")
        sys.exit(1)

    if args.json:
        console.print_json(json.dumps({"entry": entry.title or "", **result}, ensure_ascii=False))
        sys.exit(result["returncode"])

    if result["stdout"]:
        sys.stdout.write(result["stdout"])
    if result["stderr"]:
        sys.stderr.write(result["stderr"])
    sys.exit(result["returncode"])


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="kpassh-cli",
        description="Query KeePass password entries and inject secrets into commands",
    )
    parser.add_argument("-f", "--file", help="Path to KDBX file (default: app data directory)")
    parser.add_argument("--json", action="store_true", help="Output in JSON format")

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("-f", "--file", help="Path to KDBX file (default: app data directory)")
    common.add_argument("--json", action="store_true", help="Output in JSON format")

    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("groups", parents=[common], help="List all groups")

    p_entries = sub.add_parser("entries", parents=[common], help="List entries")
    p_entries.add_argument("-g", "--group", help="Filter by group name (partial match)")

    p_get = sub.add_parser("get", parents=[common], help="Get entry details by title")
    p_get.add_argument("query", help="Entry title to search for")
    p_get.add_argument("--field", help="Extract a single field: title, username, password, url, host, notes")

    p_search = sub.add_parser("search", parents=[common], help="Search entries")
    p_search.add_argument("query", help="Search query (matches title, username, url, group)")

    p_exec = sub.add_parser("exec", parents=[common],
                            help="Execute a command with KeePass entry fields injected via {{placeholders}}")
    p_exec.add_argument("query", help="Entry title to search for")
    p_exec.add_argument("-e", "--env", action="append", help="Environment variable KEY=VALUE (supports {{password}}, etc.)")
    p_exec.add_argument("--cwd", help="Working directory for the command")
    p_exec.add_argument("--timeout", type=int, default=30, help="Command timeout in seconds (default: 30)")
    p_exec.add_argument("--mask-preset", action="append", help="Additional response masking preset (jwt, email, ip-address, etc.)")
    p_exec.add_argument("--mask-pattern", action="append", help="Additional regex pattern to redact from output")
    p_exec.add_argument("command", nargs=argparse.REMAINDER, help="Command to run (prefix with --)")

    args = parser.parse_args()
    {
        "groups": cmd_groups,
        "entries": cmd_entries,
        "get": cmd_get,
        "search": cmd_search,
        "exec": cmd_exec,
    }[args.command](args)


if __name__ == "__main__":
    main()
