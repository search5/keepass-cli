"""Secret-injecting subprocess executor with response masking and audit logging."""

from __future__ import annotations

import base64
import json
import os
import re
import shutil
import subprocess
from collections.abc import Iterable
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

import appdirs

APP_NAME = "kpassh"
REDACTED = "[REDACTED]"
DEFAULT_MAX_OUTPUT_BYTES = 4 * 1024 * 1024  # 4 MiB fail-closed ceiling
ALLOWED_COMMANDS_ENV = "KPASSH_ALLOWED_COMMANDS"
_PLACEHOLDER_RE = re.compile(r"\{\{([a-zA-Z0-9_.-]+)\}\}")

MASK_PRESETS: dict[str, re.Pattern[str]] = {
    "private-key": re.compile(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
    ),
    "auth-header": re.compile(
        r"(?i)(Authorization\s*:\s*(?:Bearer|Basic)\s+)[^\s\"']+"
    ),
    "jwt": re.compile(
        r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"
    ),
    "email": re.compile(
        r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
    ),
    "ip-address": re.compile(
        r"\b(?:\d{1,3}\.){3}\d{1,3}\b"
    ),
}
DEFAULT_MASK_PRESETS: tuple[str, ...] = ("private-key", "auth-header")


class MaskingError(RuntimeError):
    """Raised when response masking cannot be safely completed (fail-closed)."""


def extract_host(entry) -> str | None:
    if entry.notes:
        for line in entry.notes.splitlines():
            if line.lower().startswith("host:"):
                return line.split(":", 1)[1].strip()
    return entry.url or None


def resolve_single_entry(results: list, query: str):
    if not results:
        raise ValueError(f"No entry found for: {query}")
    if len(results) == 1:
        return results[0]

    q_lower = query.lower()
    exact = [e for e in results if (e.title or "").lower() == q_lower]
    if len(exact) == 1:
        return exact[0]

    preview = ", ".join(
        f"{e.group.name}/{e.title}" if getattr(e, "group", None) and e.group.name else (e.title or "")
        for e in results[:10]
    )
    suffix = f" (+{len(results) - 10} more)" if len(results) > 10 else ""
    raise ValueError(
        f"Ambiguous query '{query}' matched {len(results)} entries: {preview}{suffix}. "
        "Specify an exact title."
    )


def render_template(text: str, entry) -> str:
    custom = entry.custom_properties or {}
    values = {
        "password": entry.password or "",
        "pass": entry.password or "",
        "username": entry.username or "",
        "user": entry.username or "",
        "url": entry.url or "",
        "host": extract_host(entry) or "",
        "title": entry.title or "",
        "notes": entry.notes or "",
    }

    def _replace(match: re.Match[str]) -> str:
        key = match.group(1)
        lower = key.lower()
        if lower in values:
            return values[lower]
        if key.startswith("custom."):
            prop = key[len("custom."):]
            if prop in custom:
                return custom[prop] or ""
        return match.group(0)

    return _PLACEHOLDER_RE.sub(_replace, text)


def _expand_secret_variants(
    secrets: Iterable[str | None],
    username: str | None = None,
) -> list[str]:
    variants: set[str] = set()
    for secret in secrets:
        if not secret:
            continue
        variants.add(secret)
        variants.add(quote(secret, safe=""))
        variants.add(base64.b64encode(secret.encode("utf-8")).decode("ascii"))
        if username:
            basic = f"{username}:{secret}"
            variants.add(base64.b64encode(basic.encode("utf-8")).decode("ascii"))
    return sorted((v for v in variants if v), key=len, reverse=True)


def _compile_mask_rules(
    presets: Iterable[str] | None,
    patterns: Iterable[str] | None,
) -> list[tuple[str, re.Pattern[str]]]:
    rules: list[tuple[str, re.Pattern[str]]] = []
    for name in presets or ():
        if name not in MASK_PRESETS:
            available = ", ".join(sorted(MASK_PRESETS))
            raise MaskingError(f"Unknown mask preset: '{name}'. Available: {available}")
        rules.append((name, MASK_PRESETS[name]))

    for raw in patterns or ():
        try:
            rules.append(("pattern", re.compile(raw)))
        except re.error as exc:
            raise MaskingError(f"Invalid mask regex '{raw}': {exc}") from exc
    return rules


def _apply_redaction(
    text: str,
    variants: list[str],
    rules: list[tuple[str, re.Pattern[str]]],
    max_bytes: int,
) -> tuple[str, bool]:
    if not text:
        return text, False

    if len(text.encode("utf-8", errors="replace")) > max_bytes:
        raise MaskingError(
            f"response_unmaskable: output exceeded {max_bytes} bytes limit; withheld for safety"
        )

    result = text
    redacted = False

    for variant in variants:
        if variant in result:
            result = result.replace(variant, REDACTED)
            redacted = True

    for name, regex in rules:
        if name == "auth-header":
            new_result, count = regex.subn(rf"\1{REDACTED}", result)
        else:
            new_result, count = regex.subn(REDACTED, result)
        if count:
            result = new_result
            redacted = True

    return result, redacted


def redact_secrets(
    text: str,
    secrets: Iterable[str | None],
    *,
    username: str | None = None,
    presets: Iterable[str] | None = (),
    patterns: Iterable[str] | None = None,
    max_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
) -> tuple[str, bool]:
    rules = _compile_mask_rules(presets, patterns)
    variants = _expand_secret_variants(secrets, username=username)
    return _apply_redaction(text, variants, rules, max_bytes)


def _check_command_allowed(executable: str) -> None:
    raw = os.environ.get(ALLOWED_COMMANDS_ENV, "").strip()
    if not raw:
        return
    allowed = {item.strip() for item in raw.split(",") if item.strip()}
    if not allowed:
        return
    if executable in allowed:
        return
    has_sep = os.sep in executable or "/" in executable
    if has_sep:
        binary = Path(executable).name
        if binary in allowed:
            resolved_default = shutil.which(binary)
            if resolved_default and Path(executable).resolve() == Path(resolved_default).resolve():
                return
    raise PermissionError(
        f"Command '{executable}' is not permitted by {ALLOWED_COMMANDS_ENV} "
        f"(allowed: {', '.join(sorted(allowed))})"
    )


def _default_audit_log() -> Path:
    return Path(appdirs.user_data_dir(APP_NAME)) / "audit.log"


def write_audit_log(
    *,
    entry_title: str,
    command_template: list[str],
    returncode: int | None,
    redacted: bool,
    error: str | None = None,
    audit_log_path: Path | None = None,
) -> None:
    path = audit_log_path or _default_audit_log()
    record = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "entry": entry_title,
        "command": command_template,
        "returncode": returncode,
        "redacted": redacted,
    }
    if error:
        record["error"] = error
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.fchmod(fd, 0o600)
            fp = os.fdopen(fd, "a", encoding="utf-8")
        except Exception:
            os.close(fd)
            raise
        with fp:
            fp.write(json.dumps(record, ensure_ascii=False) + "\n")
    except OSError:
        # Do not break command execution if audit log path is unwritable.
        pass


def exec_with_entry(
    entry,
    command: list[str],
    env: dict[str, str] | None = None,
    stdin: str | None = None,
    cwd: str | None = None,
    timeout: int = 30,
    mask_presets: Iterable[str] | None = DEFAULT_MASK_PRESETS,
    mask_patterns: Iterable[str] | None = None,
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
    audit_log_path: Path | None = None,
) -> dict:
    if not command or not command[0]:
        raise ValueError("command must not be empty")
    if timeout <= 0:
        raise ValueError("timeout must be positive")
    if max_output_bytes <= 0:
        raise ValueError("max_output_bytes must be positive")

    # Validate masking rules once upfront (fail-closed before running the command).
    compiled_rules = _compile_mask_rules(mask_presets, mask_patterns)

    resolved_cwd: str | None = None
    if cwd:
        cwd_path = Path(cwd).expanduser()
        if not cwd_path.is_dir():
            raise ValueError(f"Directory not found: {cwd_path}")
        resolved_cwd = str(cwd_path)

    resolved_cmd = [render_template(arg, entry) for arg in command]
    entry_title = entry.title or ""

    try:
        _check_command_allowed(resolved_cmd[0])
    except PermissionError:
        write_audit_log(
            entry_title=entry_title,
            command_template=command,
            returncode=None,
            redacted=False,
            error="command_not_allowed",
            audit_log_path=audit_log_path,
        )
        raise

    resolved_stdin = (
        render_template(stdin, entry).encode("utf-8") if stdin is not None else None
    )

    child_env = os.environ.copy()
    # Prevent leaking the KDBX master password to child processes.
    child_env.pop("KDBX_PASSWORD", None)
    if env:
        for k, v in env.items():
            child_env[k] = render_template(v, entry)

    secrets = [entry.password, os.environ.get("KDBX_PASSWORD")]
    variants = _expand_secret_variants(secrets, username=entry.username)

    try:
        proc = subprocess.run(
            resolved_cmd,
            env=child_env,
            input=resolved_stdin,
            cwd=resolved_cwd,
            capture_output=True,
            timeout=timeout,
            shell=False,
        )
    except subprocess.TimeoutExpired as exc:
        write_audit_log(
            entry_title=entry_title,
            command_template=command,
            returncode=None,
            redacted=False,
            error="timeout",
            audit_log_path=audit_log_path,
        )
        raise TimeoutError(f"Command timed out after {timeout}s") from exc
    except OSError as exc:
        write_audit_log(
            entry_title=entry_title,
            command_template=command,
            returncode=None,
            redacted=False,
            error=f"os_error:{exc.errno or type(exc).__name__}",
            audit_log_path=audit_log_path,
        )
        raise

    # Fail-closed on oversized or non-UTF-8 binary output that cannot be safely masked.
    if len(proc.stdout) > max_output_bytes or len(proc.stderr) > max_output_bytes:
        write_audit_log(
            entry_title=entry_title,
            command_template=command,
            returncode=proc.returncode,
            redacted=False,
            error="response_unmaskable:size_limit",
            audit_log_path=audit_log_path,
        )
        raise MaskingError(
            f"response_unmaskable: output exceeded {max_output_bytes} bytes limit; withheld for safety"
        )

    try:
        stdout_text = proc.stdout.decode("utf-8")
        stderr_text = proc.stderr.decode("utf-8")
    except UnicodeDecodeError as exc:
        write_audit_log(
            entry_title=entry_title,
            command_template=command,
            returncode=proc.returncode,
            redacted=False,
            error="response_unmaskable:binary_output",
            audit_log_path=audit_log_path,
        )
        raise MaskingError(
            "response_unmaskable: non-UTF-8 binary output cannot be safely masked; withheld"
        ) from exc

    masked_stdout, out_redacted = _apply_redaction(
        stdout_text, variants, compiled_rules, max_output_bytes
    )
    masked_stderr, err_redacted = _apply_redaction(
        stderr_text, variants, compiled_rules, max_output_bytes
    )

    write_audit_log(
        entry_title=entry_title,
        command_template=command,
        returncode=proc.returncode,
        redacted=out_redacted or err_redacted,
        audit_log_path=audit_log_path,
    )

    return {
        "returncode": proc.returncode,
        "stdout": masked_stdout,
        "stderr": masked_stderr,
    }
