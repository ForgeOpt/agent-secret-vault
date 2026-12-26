#!/usr/bin/env python3
"""Zero-knowledge secret vault for AI agents (Codex CLI, Claude Code, Telegram bots).

Stores secrets encrypted with Fernet (0700/0600 permissions) and lets an AI agent
use them in commands or HTTPS requests without ever seeing secret values.
Secret values are scrubbed from stdout/stderr/HTTP responses before returning.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

DEFAULT_VAULT_DIR = Path(os.environ.get("AGENT_VAULT_DIR", Path.home() / ".agent-vault"))
KEY_FILE_NAME = "master.key"
STORE_FILE_NAME = "secrets.enc"
NAME_RE = re.compile(r"^[A-Za-z0-9._:/ -]{1,120}$")


def _ensure_dir(vault_dir: Path) -> None:
    vault_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(vault_dir, 0o700)


def _atomic_write(path: Path, data: bytes, mode: int = 0o600) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def _load_fernet(vault_dir: Path) -> Fernet:
    _ensure_dir(vault_dir)
    key_path = vault_dir / KEY_FILE_NAME
    if not key_path.exists():
        key = Fernet.generate_key()
        _atomic_write(key_path, key, 0o600)
    else:
        key = key_path.read_bytes().strip()
    return Fernet(key)


def _load_store(vault_dir: Path) -> dict[str, str]:
    store_path = vault_dir / STORE_FILE_NAME
    if not store_path.exists():
        return {}
    fernet = _load_fernet(vault_dir)
    try:
        raw = fernet.decrypt(store_path.read_bytes())
    except InvalidToken as exc:
        raise SystemExit("Vault decryption failed: invalid key or corrupted store.") from exc
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict):
        raise SystemExit("Vault store is corrupted.")
    return {str(k): str(v) for k, v in data.items()}


def _save_store(vault_dir: Path, store: dict[str, str]) -> None:
    fernet = _load_fernet(vault_dir)
    payload = json.dumps(store, ensure_ascii=False, sort_keys=True).encode("utf-8")
    _atomic_write(vault_dir / STORE_FILE_NAME, fernet.encrypt(payload), 0o600)


def _validate_name(name: str) -> str:
    clean = name.strip()
    if not clean or not NAME_RE.match(clean):
        raise SystemExit(f"Invalid secret name: {name!r}")
    return clean


def redact_text(text: str, secrets: list[str]) -> str:
    """Replace all occurrences of secret values in output text."""
    out = text
    for sec in sorted({s for s in secrets if s}, key=len, reverse=True):
        out = out.replace(sec, "[REDACTED]")
    return out


def cmd_list(vault_dir: Path) -> int:
    for name in sorted(_load_store(vault_dir)):
        print(name)
    return 0


def cmd_has(vault_dir: Path, name: str) -> int:
    name = _validate_name(name)
    exists = name in _load_store(vault_dir)
    print("yes" if exists else "no")
    return 0 if exists else 1


def cmd_put(vault_dir: Path, name: str, overwrite: bool) -> int:
    name = _validate_name(name)
    store = _load_store(vault_dir)
    if name in store and not overwrite:
        raise SystemExit(f"Secret {name!r} already exists. Pass --overwrite to replace it.")
    value = sys.stdin.read().strip()
    if not value:
        raise SystemExit("Empty secret value on stdin.")
    store[name] = value
    _save_store(vault_dir, store)
    print(f"Saved: {name}")
    return 0


def cmd_delete(vault_dir: Path, name: str) -> int:
    name = _validate_name(name)
    store = _load_store(vault_dir)
    if name not in store:
        raise SystemExit(f"Secret not found: {name!r}")
    del store[name]
    _save_store(vault_dir, store)
    print(f"Deleted: {name}")
    return 0


def cmd_exec(vault_dir: Path, env_specs: list[str], command: list[str]) -> int:
    if not command:
        raise SystemExit("No command provided after --")
    if command[0] == "--":
        command = command[1:]
    if not command:
        raise SystemExit("No command provided after --")

    store = _load_store(vault_dir)
    env = os.environ.copy()
    injected: list[str] = []
    for spec in env_specs:
        if "=" not in spec:
            raise SystemExit(f"Invalid --env spec (expected VAR=SECRET_NAME): {spec!r}")
        var, sec_name = spec.split("=", 1)
        var = var.strip()
        sec_name = _validate_name(sec_name)
        if sec_name not in store:
            raise SystemExit(f"Secret not found: {sec_name!r}")
        env[var] = store[sec_name]
        injected.append(store[sec_name])

    proc = subprocess.run(command, env=env, capture_output=True, text=True)
    if proc.stdout:
        sys.stdout.write(redact_text(proc.stdout, injected))
    if proc.stderr:
        sys.stderr.write(redact_text(proc.stderr, injected))
    return proc.returncode


def cmd_http(
    vault_dir: Path,
    method: str,
    url: str,
    auth: str | None,
    headers: list[str],
    data: str | None,
    timeout: int,
) -> int:
    if not url.startswith("https://"):
        raise SystemExit("Only https:// URLs are allowed.")
    store = _load_store(vault_dir)
    req_headers: dict[str, str] = {"User-Agent": "agent-secret-vault/1.0"}
    injected: list[str] = []

    if auth:
        if auth.startswith("bearer:"):
            sec_name = _validate_name(auth.split(":", 1)[1])
            if sec_name not in store:
                raise SystemExit(f"Secret not found: {sec_name!r}")
            val = store[sec_name]
            req_headers["Authorization"] = f"Bearer {val}"
            injected.append(val)
        else:
            raise SystemExit("Unsupported --auth format. Use bearer:SECRET_NAME")

    for h in headers:
        if ":" not in h:
            raise SystemExit(f"Invalid header (expected Key: Value): {h!r}")
        k, v = h.split(":", 1)
        req_headers[k.strip()] = v.strip()

    body = data.encode("utf-8") if data is not None else None
    req = urllib.request.Request(url, data=body, headers=req_headers, method=method.upper())  # noqa: S310
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
            out = resp.read().decode("utf-8", errors="replace")
            print(f"HTTP {resp.status}")
            print(redact_text(out, injected))
            return 0
    except urllib.error.HTTPError as err:
        err_body = err.read().decode("utf-8", errors="replace")
        print(f"HTTP {err.code}")
        print(redact_text(err_body, injected))
        return 1


def cmd_write_env(vault_dir: Path, name: str, env_path: str, env_key: str) -> int:
    name = _validate_name(name)
    if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", env_key):
        raise SystemExit(f"Invalid env key: {env_key!r}")
    store = _load_store(vault_dir)
    if name not in store:
        raise SystemExit(f"Secret not found: {name!r}")
    val = store[name]
    target = Path(env_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    lines: list[str] = []
    if target.exists():
        lines = [
            line
            for line in target.read_text(encoding="utf-8").splitlines()
            if not line.startswith(f"{env_key}=")
        ]
    escaped = (
        val.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\r", "\\r")
        .replace("\n", "\\n")
    )
    lines.append(f'{env_key}="{escaped}"')
    _atomic_write(target, ("\n".join(lines) + "\n").encode("utf-8"), 0o600)
    print(f"Wrote {env_key} to {target} (0600)")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="agent-vault", description="Zero-knowledge secret vault for AI agents.")
    p.add_argument("--dir", dest="vault_dir", type=Path, default=DEFAULT_VAULT_DIR, help="Vault directory")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("list", help="List secret names")

    p_has = sub.add_parser("has", help="Check if a secret exists")
    p_has.add_argument("name")

    p_put = sub.add_parser("put", help="Store secret value from stdin")
    p_put.add_argument("name")
    p_put.add_argument("--overwrite", action="store_true")

    p_del = sub.add_parser("delete", help="Delete a secret")
    p_del.add_argument("name")

    p_exec = sub.add_parser("exec", help="Run a command with secrets injected into env")
    p_exec.add_argument("--env", action="append", default=[], help="VAR=SECRET_NAME")
    p_exec.add_argument("command", nargs=argparse.REMAINDER)

    p_http = sub.add_parser("http", help="Run an HTTPS request with secret auth")
    p_http.add_argument("method", choices=["GET", "POST", "PUT", "PATCH", "DELETE"])
    p_http.add_argument("url")
    p_http.add_argument("--auth", help="bearer:SECRET_NAME")
    p_http.add_argument("--header", action="append", default=[])
    p_http.add_argument("--data")
    p_http.add_argument("--timeout", type=int, default=20)

    p_we = sub.add_parser("write-env", help="Write secret to a 0600 .env file")
    p_we.add_argument("name")
    p_we.add_argument("file")
    p_we.add_argument("key")

    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    vd: Path = args.vault_dir
    if args.cmd == "list":
        return cmd_list(vd)
    if args.cmd == "has":
        return cmd_has(vd, args.name)
    if args.cmd == "put":
        return cmd_put(vd, args.name, args.overwrite)
    if args.cmd == "delete":
        return cmd_delete(vd, args.name)
    if args.cmd == "exec":
        return cmd_exec(vd, args.env, args.command)
    if args.cmd == "http":
        return cmd_http(vd, args.method, args.url, args.auth, args.header, args.data, args.timeout)
    if args.cmd == "write-env":
        return cmd_write_env(vd, args.name, args.file, args.key)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
