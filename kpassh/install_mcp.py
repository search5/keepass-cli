"""Install kpassh as a Claude Code MCP server."""

from __future__ import annotations

import getpass
import os
import shutil
import subprocess
import sys
from pathlib import Path


def _build_mcp_command() -> list[str]:
    project_dir = Path(__file__).parent.parent.resolve()
    if (project_dir / "pyproject.toml").is_file():
        return ["uv", "run", "--directory", str(project_dir), "kpassh-mcp"]
    return [shutil.which("kpassh-mcp") or "kpassh-mcp"]


def main() -> None:
    password = os.environ.get("KDBX_PASSWORD")
    if not password:
        password = getpass.getpass("KDBX Master password: ")
    if not password:
        print("KDBX master password must not be empty.", file=sys.stderr)
        sys.exit(1)

    cmd = [
        "claude", "mcp", "add", "kpassh",
        "--scope", "user",
        "-e", f"KDBX_PASSWORD={password}",
    ]
    allowed = os.environ.get("KPASSH_ALLOWED_COMMANDS", "").strip()
    if allowed:
        cmd.extend(["-e", f"KPASSH_ALLOWED_COMMANDS={allowed}"])
    cmd.append("--")
    cmd.extend(_build_mcp_command())

    result = subprocess.run(cmd, capture_output=True, text=True)

    if result.returncode != 0:
        print(result.stderr, file=sys.stderr)
        sys.exit(result.returncode)

    print("MCP server registered. Restart Claude Code to apply.")


if __name__ == "__main__":
    main()
