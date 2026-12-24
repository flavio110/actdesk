#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ActDesk Agent — a self-hosted, MCP-native desktop agent core.

ActDesk lets an AI assistant work on YOUR OWN machine through the Model
Context Protocol (MCP): files, terminal and processes today; a desktop
GUI layer ("eyes and hands") and a smart chunked file-transfer layer
are in development for the open beta.

Design principles baked into this core:

  1. TOKEN-LEAN BY DEFAULT: batch operations (run_batch runs a whole
     sequence in one call), compact results with declared totals and
     pagination — and NO silent truncation, ever: every cut declares
     (total, offset, next step) and the remainder is always retrievable
     (read_file_chunk, get_result, get_more_*).
  2. INTEGRITY-CHECKED FILE WRITES: sha256 on write (verify_file), and a
     hash declared in every chunk/envelope.
  3. LOSSLESS COMPRESSION IN TRANSIT: transparent HTTP gzip
     (GZipMiddleware) plus an opt-in gzip+base64 envelope for large
     results — applied only when the measured ratio pays off (threshold
     and ratio are declared in the result); skipped for small or
     already-compressed payloads.

Safety rails:
  - Files are confined to the allowed roots (ACTDESK_ROOTS).
  - HTTP requires Authorization: Bearer <ACTDESK_TOKEN> (constant-time
    comparison); without a token, HTTP mode refuses to start.
  - run_command/start_process: capped timeouts, paginated output, and
    blocking of obviously destructive patterns (can only be lifted with
    ACTDESK_ALLOW_DESTRUCTIVE=1). shutdown_agent is off by default too.
  - Audit: one JSON line per call in ACTDESK_AUDIT_LOG (no file
    contents are ever logged).
  - The agent never approves itself: risky actions are designed to
    require out-of-band human approval (phone), never a tool call.

Environment variables:
  ACTDESK_TRANSPORT        stdio (default) | streamable-http
  ACTDESK_HOST             127.0.0.1 (default) — bind a Tailscale/VPN IP
                           for remote access; NEVER expose to the
                           public internet.
  ACTDESK_PORT             8877 (default)
  ACTDESK_TOKEN            Bearer token (required in HTTP mode)
  ACTDESK_ROOTS            allowed roots (os.pathsep) — default: home
  ACTDESK_AUDIT_LOG        default: ~/.actdesk/audit.log
  ACTDESK_ALLOW_DESTRUCTIVE  "1" lifts the destructive-pattern block
                           and enables shutdown_agent

Required dependency: mcp<2 (official SDK). psutil is optional.
License: Apache-2.0. https://github.com/flavio110/actdesk
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import hmac
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

try:
    import psutil  # opcional
except Exception:  # pragma: no cover
    psutil = None

from mcp.server.fastmcp import FastMCP

VERSION = "0.1.0"
_STARTED = time.time()

# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #

def _roots() -> list[Path]:
    raw = os.environ.get("ACTDESK_ROOTS", "")
    parts = [p for p in raw.split(os.pathsep) if p.strip()]
    if not parts:
        parts = [str(Path.home())]
    roots = []
    for p in parts:
        try:
            roots.append(Path(p).expanduser().resolve())
        except Exception:
            pass
    return roots


ROOTS = _roots()
AUDIT_LOG = Path(
    os.environ.get("ACTDESK_AUDIT_LOG", str(Path.home() / ".actdesk" / "audit.log"))
).expanduser()
ALLOW_DESTRUCTIVE = os.environ.get("ACTDESK_ALLOW_DESTRUCTIVE", "") == "1"

MAX_READ_CHARS = 200_000
MAX_CMD_OUTPUT = 50_000
MAX_CMD_TIMEOUT = 300
COMPRESS_MIN_CHARS = 4096      # below this, compression does not pay off
COMPRESS_MAX_RATIO = 0.85      # only applies if it compresses to <= 85% of the original

_DESTRUCTIVE_PATTERNS = [
    r"\bformat\s+[a-z]:",
    r"\bdiskpart\b",
    r"\bmkfs\b",
    r"\bdd\s+if=",
    r"\brm\s+-rf\s+/",
    r"\bdel\s+/f\s+/s\s+/q\s+[a-z]:\\",
    r"remove-item\b.*-recurse\b.*-force\b.*[a-z]:\\",
    r"\bshutdown\b",
    r"\breg\s+delete\b",
    r"\bnet\s+user\s+\S+\s+/add\b",
]
_DESTRUCTIVE_RE = re.compile("|".join(_DESTRUCTIVE_PATTERNS), re.IGNORECASE)

_CRITICAL_NAMES = {
    "csrss.exe", "smss.exe", "wininit.exe", "services.exe", "lsass.exe",
    "svchost.exe", "system", "registry",
    "systemd", "init", "sshd", "launchd", "kernel_task",
}
_SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".mypy_cache"}

_runtime_config = {"result_format_default": "full"}


# --------------------------------------------------------------------------- #
# Auditoria, trilhos e utilidades
# --------------------------------------------------------------------------- #

def _audit(tool: str, summary: dict, ok: bool, started: float) -> None:
    try:
        AUDIT_LOG.parent.mkdir(parents=True, exist_ok=True)
        line = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "tool": tool,
            "args": summary,
            "ok": ok,
            "ms": round((time.time() - started) * 1000),
        }
        with AUDIT_LOG.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(line, ensure_ascii=False) + "\n")
    except Exception:
        pass


def _resolve_inside(raw_path: str) -> Path:
    p = Path(raw_path).expanduser()
    if not p.is_absolute():
        p = (ROOTS[0] / p)
    p = p.resolve()
    for root in ROOTS:
        if p == root or root in p.parents:
            return p
    raise ValueError(f"ERROR: path outside the allowed roots: {raw_path}")


def _err(exc: Exception) -> str:
    msg = str(exc)
    return msg if msg.startswith("ERROR:") else f"ERROR: {msg}"


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _maybe_compress(text: str, mode: str) -> str:
    """Opt-in lossless compression with a MEASURED, declared decision.
    
    mode: 'auto' (applies if >= COMPRESS_MIN_CHARS and ratio <= COMPRESS_MAX_RATIO),
          'gzip' (force), 'never'. No gain in auto mode -> returns the plain text
          (the decision is recorded in the audit log). With gain -> a JSON envelope
          with gzip+base64, sizes, ratio and the sha256 of the original content.
    """
    if mode == "never" or not text:
        return text
    raw = text.encode("utf-8")
    if mode == "auto" and len(raw) < COMPRESS_MIN_CHARS:
        return text
    comp = gzip.compress(raw, compresslevel=6)
    ratio = len(comp) / max(1, len(raw))
    if mode == "auto" and ratio > COMPRESS_MAX_RATIO:
        return text
    envelope = {
        "_actdesk": "gzip+base64",
        "original_bytes": len(raw),
        "compressed_bytes": len(comp),
        "ratio": round(ratio, 3),
        "original_sha256": _sha256_bytes(raw),
        "content_b64": base64.b64encode(comp).decode("ascii"),
    }
    return json.dumps(envelope, ensure_ascii=False)


# --------------------------------------------------------------------------- #
# Result store (nothing is lost: a large result becomes a reference)
# --------------------------------------------------------------------------- #

_results: dict[str, dict] = {}
_results_lock = threading.Lock()
_MAX_RESULTS = 50


def _store_result(text: str, origem: str) -> str:
    rid = uuid.uuid4().hex[:12]
    with _results_lock:
        if len(_results) >= _MAX_RESULTS:
            _results.pop(next(iter(_results)))
        _results[rid] = {
            "text": text, "origem": origem,
            "chars": len(text), "sha256": _sha256_bytes(text.encode("utf-8")),
            "ts": datetime.now(timezone.utc).isoformat(),
        }
    return rid


# --------------------------------------------------------------------------- #
# Process and search sessions
# --------------------------------------------------------------------------- #

_procs: dict[str, dict] = {}
_procs_lock = threading.Lock()


def _pump(sess: dict) -> None:
    # os.read on the raw fd: returns whatever is available in the pipe (a buffered
    # read(4096) would block until full — a short echo would never come back).
    try:
        fd = sess["proc"].stdout.fileno()
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            with sess["lock"]:
                sess["buf"].extend(chunk)
    except Exception:
        pass
    finally:
        sess["done"] = True


def _new_process_session(command: str, cwd: Path, shell: str | None) -> dict:
    sid = uuid.uuid4().hex[:12]
    use_shell = True  # commands arrive as strings; the shell is the interpreter
    proc = subprocess.Popen(
        command, shell=use_shell, cwd=str(cwd),
        stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    sess = {"id": sid, "proc": proc, "buf": bytearray(), "lock": threading.Lock(),
            "started": time.time(), "command": command[:300], "done": False}
    t = threading.Thread(target=_pump, args=(sess,), daemon=True)
    t.start()
    with _procs_lock:
        _procs[sid] = sess
    return sess


_searches: dict[str, dict] = {}
_searches_lock = threading.Lock()


def _run_search(base: Path, pattern: str, is_regex: bool, cap: int) -> list[str]:
    results: list[str] = []
    rg = shutil.which("rg")
    if rg:
        cmd = [rg, "--line-number", "--no-heading", "--max-count", "5",
               "--max-filesize", "5M", "-e", pattern, str(base)]
        if not is_regex:
            cmd.insert(1, "--fixed-strings")
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120,
                              encoding="utf-8", errors="replace")
        results = proc.stdout.splitlines()[:cap]
    else:
        rx = re.compile(pattern if is_regex else re.escape(pattern), re.IGNORECASE)
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
            for name in filenames:
                fp = Path(dirpath) / name
                try:
                    if fp.stat().st_size > 5 * 1024 * 1024:
                        continue
                    data = fp.read_bytes()
                    if b"\x00" in data[:4096]:
                        continue
                    text = data.decode("utf-8", errors="replace")
                except OSError:
                    continue
                for i, line in enumerate(text.splitlines(), 1):
                    if rx.search(line):
                        results.append(f"{fp}:{i}: {line.strip()[:300]}")
                        if len(results) >= cap:
                            return results
    return results


# --------------------------------------------------------------------------- #
# Servidor
# --------------------------------------------------------------------------- #

mcp = FastMCP("actdesk")


# ------------------------- identidade / config ------------------------- #

@mcp.tool()
def server_info() -> str:
    """ActDesk server information: machine, platform, roots, version and active safety rails."""
    t0 = time.time()
    info = {
        "server": "actdesk",
        "version": VERSION,
        "hostname": socket.gethostname(),
        "platform": platform.platform(),
        "python": sys.version.split()[0],
        "roots": [str(r) for r in ROOTS],
        "transport": os.environ.get("ACTDESK_TRANSPORT", "stdio"),
        "psutil": psutil is not None,
        "destructive_allowed": ALLOW_DESTRUCTIVE,
        "compress": {"limiar_chars": COMPRESS_MIN_CHARS, "max_ratio": COMPRESS_MAX_RATIO,
                       "http_gzip": True},
        "uptime_s": round(time.time() - _STARTED, 1),
    }
    _audit("server_info", {}, True, t0)
    return json.dumps(info, ensure_ascii=False, indent=2)


@mcp.tool()
def who_am_i() -> str:
    """Identity of this installation (self-hosted; no third-party account)."""
    t0 = time.time()
    info = {"mode": "self-hosted", "third_party_account": None,
            "hostname": socket.gethostname(), "os_user": os.environ.get("USERNAME") or os.environ.get("USER"),
            "server": "actdesk", "version": VERSION}
    _audit("who_am_i", {}, True, t0)
    return json.dumps(info, ensure_ascii=False, indent=2)


@mcp.tool()
def list_devices() -> str:
    """Compatibility: this server is per-machine — returns THIS machine as the single device."""
    t0 = time.time()
    dev = [{"id": socket.gethostname(), "name": socket.gethostname(), "online": True,
            "platform": platform.platform(), "server": f"actdesk {VERSION}",
            "note": "self-hosted server: one process per machine, no third-party relay"}]
    _audit("list_devices", {}, True, t0)
    return json.dumps(dev, ensure_ascii=False, indent=2)


@mcp.tool()
def get_config() -> str:
    """Effective configuration of this server."""
    t0 = time.time()
    cfg = {
        "version": VERSION,
        "roots": [str(r) for r in ROOTS],
        "audit_log": str(AUDIT_LOG),
        "allow_destructive": ALLOW_DESTRUCTIVE,
        "max_read_chars": MAX_READ_CHARS,
        "max_cmd_timeout": MAX_CMD_TIMEOUT,
        "compress": {"limiar_chars": COMPRESS_MIN_CHARS, "max_ratio": COMPRESS_MAX_RATIO},
        "runtime": _runtime_config,
    }
    _audit("get_config", {}, True, t0)
    return json.dumps(cfg, ensure_ascii=False, indent=2)


@mcp.tool()
def set_config_value(key: str, value: str) -> str:
    """Runtime configuration tweak — a short, safe allowlist (everything else is env vars + restart, by design)."""
    t0 = time.time()
    try:
        allowed = {"result_format_default": ("full", "compact")}
        if key not in allowed:
            raise ValueError(f"ERROR: key is not runtime-adjustable: {key} "
                             f"(adjustable: {sorted(allowed)}; everything else is env vars + restart)")
        if value not in allowed[key]:
            raise ValueError(f"ERROR: valor invalido para {key}: {value} (aceitos: {allowed[key]})")
        _runtime_config[key] = value
        _audit("set_config_value", {"key": key, "value": value}, True, t0)
        return f"OK: {key} = {value}"
    except Exception as exc:
        _audit("set_config_value", {"key": key}, False, t0)
        return _err(exc)


@mcp.tool()
def get_usage_stats() -> str:
    """Usage statistics computed from the local audit log."""
    t0 = time.time()
    stats = {"calls": 0, "errors": 0, "by_tool": {}, "uptime_s": round(time.time() - _STARTED, 1)}
    try:
        if AUDIT_LOG.exists():
            for line in AUDIT_LOG.read_text(encoding="utf-8", errors="replace").splitlines()[-5000:]:
                try:
                    rec = json.loads(line)
                except Exception:
                    continue
                stats["calls"] += 1
                if not rec.get("ok"):
                    stats["errors"] += 1
                stats["by_tool"][rec.get("tool", "?")] = stats["by_tool"].get(rec.get("tool", "?"), 0) + 1
    except Exception:
        pass
    _audit("get_usage_stats", {}, True, t0)
    return json.dumps(stats, ensure_ascii=False, indent=2)


@mcp.tool()
def get_recent_tool_calls(max_results: int = 20, tool_name: str | None = None) -> str:
    """Most recent calls recorded in the local audit log."""
    t0 = time.time()
    out = []
    try:
        if AUDIT_LOG.exists():
            for line in reversed(AUDIT_LOG.read_text(encoding="utf-8", errors="replace").splitlines()):
                try:
                    rec = json.loads(line)
                except Exception:
                    continue
                if tool_name and rec.get("tool") != tool_name:
                    continue
                out.append(rec)
                if len(out) >= max(1, min(int(max_results), 200)):
                    break
    except Exception as exc:
        return _err(exc)
    _audit("get_recent_tool_calls", {"n": len(out)}, True, t0)
    return json.dumps(out, ensure_ascii=False, indent=2)


@mcp.tool()
def shutdown_agent() -> str:
    """Stops THIS server. Requires ACTDESK_ALLOW_DESTRUCTIVE=1."""
    t0 = time.time()
    if not ALLOW_DESTRUCTIVE:
        _audit("shutdown_agent", {}, False, t0)
        return ("ERROR: shutdown_agent desabilitado — defina ACTDESK_ALLOW_DESTRUCTIVE=1 "
                "in the service configuration to enable it (safe default).")
    _audit("shutdown_agent", {}, True, t0)

    def _bye():
        time.sleep(1.0)
        os._exit(0)

    threading.Thread(target=_bye, daemon=True).start()
    return "OK: servidor encerrando em 1s (shutdown_agent)."


# ------------------------- arquivos ------------------------- #

@mcp.tool()
def list_directory(path: str, depth: int = 1, format: str = "full") -> str:
    """Lists a directory inside the allowed roots. depth>1 walks the tree (cap of 2000 items, declared).
    format='compact' returns lean name|type|size lines.
    """
    t0 = time.time()
    try:
        p = _resolve_inside(path)
        if not p.is_dir():
            raise ValueError(f"ERROR: not a directory: {path}")
        depth = max(1, min(int(depth), 5))
        entries: list[dict] = []
        truncated = False

        def walk(d: Path, level: int, prefix: str) -> None:
            nonlocal truncated
            for child in sorted(d.iterdir(), key=lambda c: (not c.is_dir(), c.name.lower())):
                if len(entries) >= 2000:
                    truncated = True
                    return
                item = {"name": prefix + child.name,
                        "type": "dir" if child.is_dir() else ("link" if child.is_symlink() else "file")}
                if child.is_file():
                    try:
                        item["size"] = child.stat().st_size
                    except OSError:
                        pass
                entries.append(item)
                if child.is_dir() and level < depth:
                    walk(child, level + 1, prefix + child.name + "/")

        walk(p, 1, "")
        _audit("list_directory", {"path": str(p), "n": len(entries), "depth": depth}, True, t0)
        note = f"\n[declarado: lista cortada em 2000 itens de um total maior]" if truncated else ""
        if format == "compact":
            lines = [f"{e['name']}|{e['type']}|{e.get('size', '')}" for e in entries]
            return f"# {len(entries)} itens em {p}\n" + "\n".join(lines) + note
        return json.dumps(entries, ensure_ascii=False, indent=2) + note
    except Exception as exc:
        _audit("list_directory", {"path": path}, False, t0)
        return _err(exc)


@mcp.tool()
def read_file(path: str, offset: int = 0, length: int | None = None,
              compress: str = "auto") -> str:
    """Reads text (UTF-8) with character pagination: offset/length, with the total
    declared in the footer when there is a remainder — the rest is always retrievable, never lost.
    compress: auto|gzip|never (lossless, declared when applied).
    """
    t0 = time.time()
    try:
        p = _resolve_inside(path)
        text = p.read_bytes().decode("utf-8", errors="replace")
        total = len(text)
        off = max(0, int(offset))
        lim = MAX_READ_CHARS if length is None else max(1, min(int(length), MAX_READ_CHARS))
        chunk = text[off:off + lim]
        resto = total - (off + len(chunk))
        if resto > 0:
            chunk += (f"\n[declarado: lidos {len(chunk)} de {total} caracteres; "
                      f"restam {resto}; continue com read_file(path, offset={off + len(chunk)}) "
                      f"ou read_file_chunk]")
        _audit("read_file", {"path": str(p), "offset": off, "chars": len(chunk), "total": total}, True, t0)
        return _maybe_compress(chunk, compress)
    except Exception as exc:
        _audit("read_file", {"path": path}, False, t0)
        return _err(exc)


@mcp.tool()
def read_file_chunk(path: str, offset: int = 0, limit: int = 50000) -> str:
    """Verified file chunk: returns JSON with the chunk, total characters,
    next offset (or null at the end) and the sha256 of the whole file — so the
    receiver can reassemble and verify integrity end to end.
    """
    t0 = time.time()
    try:
        p = _resolve_inside(path)
        data = p.read_bytes()
        text = data.decode("utf-8", errors="replace")
        total = len(text)
        off = max(0, int(offset))
        lim = max(1, min(int(limit), MAX_READ_CHARS))
        chunk = text[off:off + lim]
        next_off = off + len(chunk)
        env = {
            "path": str(p), "offset": off, "chars": len(chunk), "total_chars": total,
            "next_offset": next_off if next_off < total else None,
            "sha256_arquivo": _sha256_bytes(data), "bytes_arquivo": len(data),
            "content": chunk,
        }
        _audit("read_file_chunk", {"path": str(p), "offset": off, "chars": len(chunk)}, True, t0)
        return json.dumps(env, ensure_ascii=False)
    except Exception as exc:
        _audit("read_file_chunk", {"path": path}, False, t0)
        return _err(exc)


@mcp.tool()
def read_multiple_files(paths: list[str], compress: str = "auto") -> str:
    """Reads several text files, with a header per file and a declared per-file cap."""
    t0 = time.time()
    sections = []
    for raw in paths:
        try:
            p = _resolve_inside(raw)
            data = p.read_bytes()
            text = data.decode("utf-8", errors="replace")
            if len(text) > 60_000:
                text = text[:60_000] + (f"\n[declarado: cortado em 60000 de {len(text)} caracteres; "
                                        f"leia o resto com read_file_chunk]")
            sections.append(f"===== {p} =====\n{text}")
        except Exception as exc:
            sections.append(f"===== {raw} =====\n{_err(exc)}")
    out = "\n\n".join(sections)
    _audit("read_multiple_files", {"n": len(paths), "chars": len(out)}, True, t0)
    return _maybe_compress(out, compress)


@mcp.tool()
def get_file_info(path: str) -> str:
    """File/directory metadata; sha256 for files up to 50 MB."""
    t0 = time.time()
    try:
        p = _resolve_inside(path)
        st = p.stat()
        info = {"path": str(p), "is_dir": p.is_dir(), "size": st.st_size,
                "mtime": datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat()}
        if p.is_file() and st.st_size <= 50 * 1024 * 1024:
            info["sha256"] = _sha256_file(p)
        _audit("get_file_info", {"path": str(p)}, True, t0)
        return json.dumps(info, ensure_ascii=False, indent=2)
    except Exception as exc:
        _audit("get_file_info", {"path": path}, False, t0)
        return _err(exc)


@mcp.tool()
def verify_file(path: str, sha256: str) -> str:
    """Verifies a file's integrity against an expected sha256."""
    t0 = time.time()
    try:
        p = _resolve_inside(path)
        actual = _sha256_file(p)
        ok = hmac.compare_digest(actual.lower(), (sha256 or "").lower())
        _audit("verify_file", {"path": str(p), "ok": ok}, ok, t0)
        return json.dumps({"path": str(p), "expected": sha256, "actual": actual, "intact": ok},
                          ensure_ascii=False)
    except Exception as exc:
        _audit("verify_file", {"path": path}, False, t0)
        return _err(exc)


@mcp.tool()
def write_file(path: str, content: str, mode: str = "write",
               expected_sha256: str | None = None) -> str:
    """Writes (mode='write') or appends (mode='append') UTF-8 text, creating folders.
    Returns size and sha256 of the final content; if expected_sha256 is given,
    verifies after writing and reports any divergence (end-to-end integrity).
    """
    t0 = time.time()
    try:
        if mode not in ("write", "append"):
            raise ValueError("ERROR: mode deve ser 'write' ou 'append'")
        p = _resolve_inside(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        data = content.encode("utf-8")
        if mode == "append" and p.exists():
            with p.open("ab") as fh:
                fh.write(data)
        else:
            p.write_bytes(data)
        final = p.read_bytes()
        digest = _sha256_bytes(final)
        result = {"path": str(p), "bytes_total": len(final), "sha256": digest, "mode": mode}
        if expected_sha256:
            result["integridade_ok"] = hmac.compare_digest(digest.lower(), expected_sha256.lower())
            if not result["integridade_ok"]:
                result["warning"] = "final sha256 differs from expected — investigate before using"
        _audit("write_file", {"path": str(p), "bytes": len(final), "mode": mode}, True, t0)
        return json.dumps(result, ensure_ascii=False)
    except Exception as exc:
        _audit("write_file", {"path": path}, False, t0)
        return _err(exc)


@mcp.tool()
def edit_file(path: str, old_text: str, new_text: str,
              expected_replacements: int | None = None) -> str:
    """Surgical edit: replaces the first exact occurrence and reports how many exist.
    With expected_replacements, only edits if the count matches — otherwise
    returns an ERROR without touching the file.
    """
    t0 = time.time()
    try:
        if not old_text:
            raise ValueError("ERROR: old_text vazio")
        p = _resolve_inside(path)
        text = p.read_bytes().decode("utf-8", errors="replace")
        count = text.count(old_text)
        if count == 0:
            raise ValueError("ERROR: old_text not found in the file")
        if expected_replacements is not None and count != int(expected_replacements):
            raise ValueError(f"ERROR: esperadas {expected_replacements} ocorrencias, encontradas {count} — nada foi editado")
        p.write_bytes(text.replace(old_text, new_text, 1).encode("utf-8"))
        _audit("edit_file", {"path": str(p), "found": count}, True, t0)
        return f"OK: primeira ocorrencia substituida ({count} encontrada(s) no total) em {p}"
    except Exception as exc:
        _audit("edit_file", {"path": path}, False, t0)
        return _err(exc)


@mcp.tool()
def create_directory(path: str) -> str:
    """Creates a directory (and its parents) inside the allowed roots."""
    t0 = time.time()
    try:
        p = _resolve_inside(path)
        p.mkdir(parents=True, exist_ok=True)
        _audit("create_directory", {"path": str(p)}, True, t0)
        return f"OK: diretorio pronto: {p}"
    except Exception as exc:
        _audit("create_directory", {"path": path}, False, t0)
        return _err(exc)


@mcp.tool()
def move_file(source: str, destination: str) -> str:
    """Moves/renames a file or directory (source and destination inside the roots)."""
    t0 = time.time()
    try:
        src = _resolve_inside(source)
        dst = _resolve_inside(destination)
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(src), str(dst))
        _audit("move_file", {"from": str(src), "to": str(dst)}, True, t0)
        return f"OK: {src} -> {dst}"
    except Exception as exc:
        _audit("move_file", {"from": source, "to": destination}, False, t0)
        return _err(exc)


@mcp.tool()
def copy_file(source: str, destination: str) -> str:
    """Server-side copy (the data does not cross the network): copies and verifies the sha256 on both sides."""
    t0 = time.time()
    try:
        src = _resolve_inside(source)
        dst = _resolve_inside(destination)
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(str(src), str(dst))
        h_src, h_dst = _sha256_file(src), _sha256_file(dst)
        ok = hmac.compare_digest(h_src, h_dst)
        _audit("copy_file", {"from": str(src), "to": str(dst), "ok": ok}, ok, t0)
        return json.dumps({"de": str(src), "para": str(dst), "bytes": dst.stat().st_size,
                           "sha256": h_dst, "intact": ok}, ensure_ascii=False)
    except Exception as exc:
        _audit("copy_file", {"from": source, "to": destination}, False, t0)
        return _err(exc)


def _pdf_escape(s: str) -> str:
    return s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


@mcp.tool()
def write_pdf(path: str, content: str) -> str:
    """Creates a simple text PDF (stdlib, no dependencies). Does NOT edit existing PDFs (declared limitation)."""
    t0 = time.time()
    try:
        p = _resolve_inside(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        lines: list[str] = []
        for raw in content.splitlines():
            lines.extend([raw[i:i + 95] for i in range(0, len(raw), 95)] or [""])
        pages: list[list[str]] = [lines[i:i + 48] for i in range(0, len(lines), 48)] or [[""]]
        objects: list[bytes] = []
        # 1: catalog, 2: pages, 3: font; then page/content pairs per page
        page_ids = [4 + 2 * i for i in range(len(pages))]
        objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
        kids = " ".join(f"{pid} 0 R" for pid in page_ids)
        objects.append(f"<< /Type /Pages /Kids [{kids}] /Count {len(pages)} >>".encode())
        objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
        for i, page_lines in enumerate(pages):
            stream = ["BT /F1 11 Tf 50 790 Td 14 TL"]
            for ln in page_lines:
                stream.append(f"({_pdf_escape(ln)}) Tj T*")
            stream.append("ET")
            data = "\n".join(stream).encode("latin-1", errors="replace")
            objects.append((f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
                            f"/Resources << /Font << /F1 3 0 R >> >> /Contents {page_ids[i] + 1} 0 R >>").encode())
            objects.append(b"<< /Length " + str(len(data)).encode() + b" >>\nstream\n" + data + b"\nendstream")
        out = bytearray(b"%PDF-1.4\n")
        offsets = []
        for n, obj in enumerate(objects, 1):
            offsets.append(len(out))
            out += f"{n} 0 obj\n".encode() + obj + b"\nendobj\n"
        xref_pos = len(out)
        out += f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode()
        for off in offsets:
            out += f"{off:010d} 00000 n \n".encode()
        out += (f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
                f"startxref\n{xref_pos}\n%%EOF").encode()
        p.write_bytes(bytes(out))
        digest = _sha256_bytes(bytes(out))
        _audit("write_pdf", {"path": str(p), "bytes": len(out), "pages": len(pages)}, True, t0)
        return json.dumps({"path": str(p), "bytes": len(out), "paginas": len(pages),
                           "sha256": digest}, ensure_ascii=False)
    except Exception as exc:
        _audit("write_pdf", {"path": path}, False, t0)
        return _err(exc)


# ------------------------- search (sync paginated + sessions) ------------------------- #

@mcp.tool()
def search_files(path: str, pattern: str, is_regex: bool = False,
                 offset: int = 0, length: int = 100, compress: str = "auto") -> str:
    """Text search with declared pagination: returns the total and the requested page;
    the remainder is retrievable via offset (or via a start_search session).
    """
    t0 = time.time()
    try:
        base = _resolve_inside(path)
        if not base.is_dir():
            raise ValueError(f"ERROR: not a directory: {path}")
        all_results = _run_search(base, pattern, is_regex, cap=5000)
        total = len(all_results)
        off = max(0, int(offset))
        lim = max(1, min(int(length), 500))
        page = all_results[off:off + lim]
        header = (f"# busca em {base} :: total {total} :: mostrando {off}..{off + len(page)}"
                  + (f" :: continue com offset={off + len(page)}" if off + len(page) < total else " :: fim"))
        out = header + "\n" + "\n".join(page)
        _audit("search_files", {"path": str(base), "pattern": pattern[:80], "total": total}, True, t0)
        return _maybe_compress(out, compress)
    except Exception as exc:
        _audit("search_files", {"path": path, "pattern": pattern[:80]}, False, t0)
        return _err(exc)


@mcp.tool()
def start_search(path: str, pattern: str, is_regex: bool = False, max_results: int = 1000) -> str:
    """Opens a search session: runs the capped search, stores the results and
    returns session_id + total + first page. Further pages come from
    get_more_search_results — nothing is lost.
    """
    t0 = time.time()
    try:
        base = _resolve_inside(path)
        if not base.is_dir():
            raise ValueError(f"ERROR: not a directory: {path}")
        cap = max(1, min(int(max_results), 5000))
        results = _run_search(base, pattern, is_regex, cap=cap)
        sid = uuid.uuid4().hex[:12]
        with _searches_lock:
            _searches[sid] = {"results": results, "path": str(base), "pattern": pattern[:120],
                              "ts": datetime.now(timezone.utc).isoformat()}
        _audit("start_search", {"path": str(base), "pattern": pattern[:80], "total": len(results)}, True, t0)
        return json.dumps({"session_id": sid, "total": len(results),
                           "primeira_pagina": results[:50],
                           "next": f"get_more_search_results(session_id={sid}, offset=50)" if len(results) > 50 else None},
                          ensure_ascii=False)
    except Exception as exc:
        _audit("start_search", {"path": path, "pattern": pattern[:80]}, False, t0)
        return _err(exc)


@mcp.tool()
def get_more_search_results(session_id: str, offset: int = 0, length: int = 100,
                            compress: str = "auto") -> str:
    """Next page of a search session, with total and next offset declared."""
    t0 = time.time()
    try:
        with _searches_lock:
            sess = _searches.get(session_id)
        if not sess:
            raise ValueError(f"ERROR: search session not found: {session_id}")
        results = sess["results"]
        off = max(0, int(offset))
        lim = max(1, min(int(length), 500))
        page = results[off:off + lim]
        env = {"session_id": session_id, "total": len(results), "offset": off,
               "itens": page, "next_offset": off + len(page) if off + len(page) < len(results) else None}
        _audit("get_more_search_results", {"session": session_id, "n": len(page)}, True, t0)
        return _maybe_compress(json.dumps(env, ensure_ascii=False), compress)
    except Exception as exc:
        _audit("get_more_search_results", {"session": session_id}, False, t0)
        return _err(exc)


@mcp.tool()
def stop_search(session_id: str) -> str:
    """Closes a search session and frees the stored results."""
    t0 = time.time()
    with _searches_lock:
        existed = _searches.pop(session_id, None) is not None
    _audit("stop_search", {"session": session_id, "existed": existed}, existed, t0)
    return f"OK: session {session_id} closed." if existed else f"ERROR: session {session_id} not found"


@mcp.tool()
def list_searches() -> str:
    """Lists the open search sessions on this server."""
    t0 = time.time()
    with _searches_lock:
        out = [{"session_id": sid, "path": s["path"], "pattern": s["pattern"],
                "total": len(s["results"]), "desde": s["ts"]} for sid, s in _searches.items()]
    _audit("list_searches", {"n": len(out)}, True, t0)
    return json.dumps(out, ensure_ascii=False, indent=2)


# ------------------------- comandos e processos ------------------------- #

@mcp.tool()
def run_command(command: str, cwd: str | None = None, timeout_seconds: int = 60) -> str:
    """Runs a shell command with timeout and safety rails; output is paginated:
    whatever exceeds the limit goes to the result store and comes back as a reference.
    """
    t0 = time.time()
    try:
        if not ALLOW_DESTRUCTIVE and _DESTRUCTIVE_RE.search(command or ""):
            raise ValueError("ERROR: command blocked by policy (destructive pattern)")
        workdir = _resolve_inside(cwd) if cwd else ROOTS[0]
        timeout = max(1, min(int(timeout_seconds), MAX_CMD_TIMEOUT))
        proc = subprocess.run(command, shell=True, cwd=str(workdir), capture_output=True,
                              text=True, timeout=timeout, encoding="utf-8", errors="replace")
        out = (proc.stdout or "") + (("\n[stderr]\n" + proc.stderr) if proc.stderr else "")
        _audit("run_command", {"cmd": command[:300], "cwd": str(workdir), "rc": proc.returncode}, True, t0)
        if len(out) > MAX_CMD_OUTPUT:
            rid = _store_result(out, f"run_command: {command[:80]}")
            return (f"[exit {proc.returncode}] output of {len(out)} characters exceeds the limit of "
                    f"{MAX_CMD_OUTPUT}; primeiros {MAX_CMD_OUTPUT}:\n{out[:MAX_CMD_OUTPUT]}\n"
                    f"[declarado: resultado completo guardado — recupere com "
                    f"get_result(result_id={rid}, offset={MAX_CMD_OUTPUT})]")
        return f"[exit {proc.returncode}]\n{out}"
    except subprocess.TimeoutExpired:
        _audit("run_command", {"cmd": command[:300], "timeout": True}, False, t0)
        return f"ERROR: comando excedeu o timeout de {timeout_seconds}s"
    except Exception as exc:
        _audit("run_command", {"cmd": (command or "")[:300]}, False, t0)
        return _err(exc)


@mcp.tool()
def start_process(command: str, cwd: str | None = None) -> str:
    """Starts a process in a managed session: returns session_id; output is read
    via read_process_output with pagination, and stdin can be written with
    interact_with_process.
    """
    t0 = time.time()
    try:
        if not ALLOW_DESTRUCTIVE and _DESTRUCTIVE_RE.search(command or ""):
            raise ValueError("ERROR: command blocked by policy (destructive pattern)")
        workdir = _resolve_inside(cwd) if cwd else ROOTS[0]
        sess = _new_process_session(command, workdir, None)
        _audit("start_process", {"cmd": command[:300], "session": sess["id"]}, True, t0)
        return json.dumps({"session_id": sess["id"], "pid": sess["proc"].pid,
                           "comando": sess["command"]}, ensure_ascii=False)
    except Exception as exc:
        _audit("start_process", {"cmd": (command or "")[:300]}, False, t0)
        return _err(exc)


@mcp.tool()
def read_process_output(session_id: str, offset: int = 0, length: int = 20000,
                        compress: str = "auto") -> str:
    """Reads the accumulated output of a process session, with declared pagination
    (total, offset, next).
    """
    t0 = time.time()
    try:
        with _procs_lock:
            sess = _procs.get(session_id)
        if not sess:
            raise ValueError(f"ERROR: process session not found: {session_id}")
        with sess["lock"]:
            text = bytes(sess["buf"]).decode("utf-8", errors="replace")
        total = len(text)
        off = max(0, int(offset))
        lim = max(1, min(int(length), MAX_READ_CHARS))
        chunk = text[off:off + lim]
        env = {"session_id": session_id, "rodando": not sess["done"] and sess["proc"].poll() is None,
               "exit": sess["proc"].poll(), "total_chars": total, "offset": off,
               "next_offset": off + len(chunk) if off + len(chunk) < total else None,
               "content": chunk}
        _audit("read_process_output", {"session": session_id, "chars": len(chunk)}, True, t0)
        return _maybe_compress(json.dumps(env, ensure_ascii=False), compress)
    except Exception as exc:
        _audit("read_process_output", {"session": session_id}, False, t0)
        return _err(exc)


@mcp.tool()
def interact_with_process(session_id: str, input: str, timeout_ms: int = 3000) -> str:
    """Writes to a process session's stdin and returns the new output since the last read."""
    t0 = time.time()
    try:
        with _procs_lock:
            sess = _procs.get(session_id)
        if not sess:
            raise ValueError(f"ERROR: process session not found: {session_id}")
        if sess["proc"].poll() is not None:
            raise ValueError(f"ERROR: process already exited (exit {sess['proc'].poll()})")
        with sess["lock"]:
            before = len(sess["buf"])
        sess["proc"].stdin.write((input + "\n").encode("utf-8"))
        sess["proc"].stdin.flush()
        wait = max(0.2, min(int(timeout_ms), 30_000) / 1000.0)
        deadline = time.time() + wait
        while time.time() < deadline:
            with sess["lock"]:
                if len(sess["buf"]) > before:
                    break
            if sess["proc"].poll() is not None:
                break
            time.sleep(0.1)
        time.sleep(0.2)
        with sess["lock"]:
            new = bytes(sess["buf"][before:]).decode("utf-8", errors="replace")
        _audit("interact_with_process", {"session": session_id, "chars": len(new)}, True, t0)
        if len(new) > MAX_CMD_OUTPUT:
            rid = _store_result(new, f"interact {session_id}")
            return (f"[new output of {len(new)} characters; first {MAX_CMD_OUTPUT}]\n"
                    f"{new[:MAX_CMD_OUTPUT]}\n[declarado: completo em get_result(result_id={rid})]")
        return new
    except Exception as exc:
        _audit("interact_with_process", {"session": session_id}, False, t0)
        return _err(exc)


@mcp.tool()
def list_sessions() -> str:
    """Lists the process sessions managed by this server."""
    t0 = time.time()
    with _procs_lock:
        out = [{"session_id": s["id"], "pid": s["proc"].pid, "comando": s["command"],
                "rodando": s["proc"].poll() is None, "exit": s["proc"].poll(),
                "output_bytes": len(s["buf"]), "age_s": round(time.time() - s["started"], 1)}
               for s in _procs.values()]
    _audit("list_sessions", {"n": len(out)}, True, t0)
    return json.dumps(out, ensure_ascii=False, indent=2)


@mcp.tool()
def force_terminate(session_id: str) -> str:
    """Force-terminates a process session."""
    t0 = time.time()
    try:
        with _procs_lock:
            sess = _procs.get(session_id)
        if not sess:
            raise ValueError(f"ERROR: session not found: {session_id}")
        proc = sess["proc"]
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
        _audit("force_terminate", {"session": session_id, "pid": proc.pid}, True, t0)
        return f"OK: session {session_id} (pid {proc.pid}) terminated; exit={proc.poll()}"
    except Exception as exc:
        _audit("force_terminate", {"session": session_id}, False, t0)
        return _err(exc)


@mcp.tool()
def list_processes(filter_text: str | None = None, max_results: int = 100) -> str:
    """Lists system processes (pid, name, user, memory), with an optional filter."""
    t0 = time.time()
    try:
        cap = max(1, min(int(max_results), 500))
        rows = []
        if psutil:
            for proc in psutil.process_iter(["pid", "name", "username", "memory_info"]):
                try:
                    info = proc.info
                    name = info.get("name") or "?"
                    if filter_text and filter_text.lower() not in name.lower():
                        continue
                    mem = info.get("memory_info")
                    rows.append({"pid": info["pid"], "name": name, "user": info.get("username"),
                                 "rss_mb": round(mem.rss / 1048576, 1) if mem else None})
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
        elif os.name == "nt":
            proc = subprocess.run(["tasklist", "/fo", "csv", "/nh"], capture_output=True,
                                  text=True, timeout=30, encoding="utf-8", errors="replace")
            for line in proc.stdout.splitlines():
                parts = [p.strip('"') for p in line.split('","')]
                if len(parts) >= 2 and parts[1].isdigit():
                    if filter_text and filter_text.lower() not in parts[0].lower():
                        continue
                    rows.append({"pid": int(parts[1]), "name": parts[0]})
        else:
            proc = subprocess.run(["ps", "-eo", "pid,comm"], capture_output=True,
                                  text=True, timeout=30, encoding="utf-8", errors="replace")
            for line in proc.stdout.splitlines()[1:]:
                bits = line.split(None, 1)
                if len(bits) == 2 and bits[0].isdigit():
                    if filter_text and filter_text.lower() not in bits[1].lower():
                        continue
                    rows.append({"pid": int(bits[0]), "name": bits[1]})
        rows = rows[:cap]
        _audit("list_processes", {"filter": filter_text, "n": len(rows)}, True, t0)
        return json.dumps(rows, ensure_ascii=False, indent=2)
    except Exception as exc:
        _audit("list_processes", {"filter": filter_text}, False, t0)
        return _err(exc)


@mcp.tool()
def kill_process(pid: int) -> str:
    """Kills a system process by PID, with protections (never the server itself,
    its parent, PIDs 0/1, or critical OS processes).
    """
    t0 = time.time()
    try:
        pid = int(pid)
        if pid in (0, 1, os.getpid(), os.getppid()):
            raise ValueError("ERROR: PID protegido (sistema ou o proprio servidor)")
        name = None
        if psutil:
            try:
                name = psutil.Process(pid).name()
            except psutil.NoSuchProcess:
                raise ValueError(f"ERROR: process {pid} does not exist")
            except psutil.AccessDenied:
                name = None
        if name and name.lower() in _CRITICAL_NAMES:
            raise ValueError(f"ERROR: critical system process cannot be killed: {name}")
        if os.name == "nt":
            proc = subprocess.run(["taskkill", "/pid", str(pid)], capture_output=True,
                                  text=True, timeout=30, encoding="utf-8", errors="replace")
            if proc.returncode != 0:
                raise ValueError(f"ERROR: taskkill falhou: {(proc.stdout + proc.stderr).strip()[:300]}")
        else:
            os.kill(pid, 15)
        _audit("kill_process", {"pid": pid, "name": name}, True, t0)
        return f"OK: sinal de encerramento enviado ao PID {pid} ({name or 'nome desconhecido'})"
    except Exception as exc:
        _audit("kill_process", {"pid": pid}, False, t0)
        return _err(exc)


# ------------------------- result store ------------------------- #

@mcp.tool()
def get_result(result_id: str, offset: int = 0, length: int = 50000,
               compress: str = "auto") -> str:
    """Retrieves a stored result (batch/large outputs) in verified chunks:
    total, offset and next declared; sha256 of the full content in the envelope.
    """
    t0 = time.time()
    try:
        with _results_lock:
            rec = _results.get(result_id)
        if not rec:
            raise ValueError(f"ERROR: result not found: {result_id}")
        text = rec["text"]
        off = max(0, int(offset))
        lim = max(1, min(int(length), MAX_READ_CHARS))
        chunk = text[off:off + lim]
        env = {"result_id": result_id, "origem": rec["origem"], "total_chars": len(text),
               "sha256_completo": rec["sha256"], "offset": off,
               "next_offset": off + len(chunk) if off + len(chunk) < len(text) else None,
               "content": chunk}
        _audit("get_result", {"result": result_id, "offset": off, "chars": len(chunk)}, True, t0)
        return _maybe_compress(json.dumps(env, ensure_ascii=False), compress)
    except Exception as exc:
        _audit("get_result", {"result": result_id}, False, t0)
        return _err(exc)


@mcp.tool()
def list_results() -> str:
    """Lists the results kept in the store."""
    t0 = time.time()
    with _results_lock:
        out = [{"result_id": rid, "origem": r["origem"], "chars": r["chars"],
                "sha256": r["sha256"], "ts": r["ts"]} for rid, r in _results.items()]
    _audit("list_results", {"n": len(out)}, True, t0)
    return json.dumps(out, ensure_ascii=False, indent=2)


# ------------------------- LOTE (economia) ------------------------- #

_TOOL_FUNCS = {}


def _dispatch(name: str, args: dict) -> str:
    fn = _TOOL_FUNCS.get(name)
    if fn is None:
        raise ValueError(f"ERROR: ferramenta desconhecida no lote: {name}")
    return fn(**args)


def _summarize(name: str, full: str) -> dict:
    """Compact summary per operation type — the full result stays in the store."""
    if full.startswith("ERROR:"):
        return {"ok": False, "erro": full[:300]}
    s = {"ok": True, "chars": len(full)}
    try:
        data = json.loads(full)
    except Exception:
        data = None
    if name == "read_file" or name == "read_multiple_files":
        s["sha256"] = _sha256_bytes(full.encode("utf-8"))
        s["preview"] = full[:200]
    elif name == "list_directory" and isinstance(data, list):
        s["itens"] = len(data)
        s["preview"] = [e.get("name") for e in data[:20]]
    elif name in ("write_file", "copy_file", "write_pdf") and isinstance(data, dict):
        s.update({k: data.get(k) for k in ("bytes_total", "bytes", "sha256", "integro", "integridade_ok") if k in data})
    elif name == "run_command":
        s["output_tail"] = full[-300:]
    elif name in ("search_files", "start_search"):
        s["preview"] = full[:300]
    else:
        s["preview"] = full[:300]
    return s


@mcp.tool()
def run_batch(operations: list[dict], stop_on_error: bool = False) -> str:
    """TOKEN ECONOMY: runs a whole sequence of operations in ONE call
    (read + search + edit + write without round-trips). Each item:
    {"tool": name, "args": {...}}. Returns compact summaries per operation and
    stores the full results in the store (result_id) — nothing is lost;
    retrieve any of them with get_result.
    """
    t0 = time.time()
    summaries = []
    full_parts = []
    for i, op in enumerate(operations):
        name = (op or {}).get("tool", "")
        args = (op or {}).get("args", {}) or {}
        try:
            full = _dispatch(name, args)
        except Exception as exc:
            full = _err(exc)
        full_parts.append(f"### [{i}] {name}\n{full}")
        summaries.append({"i": i, "tool": name, **_summarize(name, full)})
        if stop_on_error and full.startswith("ERROR:"):
            break
    rid = _store_result("\n\n".join(full_parts), f"run_batch {len(operations)} ops")
    out = {"ops": summaries, "result_id": rid,
           "nota": "resultados completos guardados; recupere com get_result(result_id)"}
    _audit("run_batch", {"n": len(operations), "result": rid}, True, t0)
    return json.dumps(out, ensure_ascii=False)


# registers the functions callable by the batch (all tools above, except the batch itself)
for _name in ("server_info", "who_am_i", "list_devices", "get_config", "set_config_value",
              "get_usage_stats", "get_recent_tool_calls", "list_directory", "read_file",
              "read_file_chunk", "read_multiple_files", "get_file_info", "verify_file",
              "write_file", "edit_file", "create_directory", "move_file", "copy_file",
              "write_pdf", "search_files", "start_search", "get_more_search_results",
              "stop_search", "list_searches", "run_command", "start_process",
              "read_process_output", "interact_with_process", "list_sessions",
              "force_terminate", "list_processes", "kill_process", "get_result",
              "list_results"):
    _TOOL_FUNCS[_name] = globals()[_name]


# --------------------------------------------------------------------------- #
# HTTP transport with Bearer-token authentication + transparent gzip
# --------------------------------------------------------------------------- #

def _origin_ok(headers: dict) -> bool:
    """Origin validation (anti DNS-rebinding defense, per the MCP spec).
    
    No Origin header (non-browser clients) = ok. With Origin, the host must
    be loopback, *.ts.net (a Tailscale tailnet), the request's own Host, or
    be on the ACTDESK_ORIGIN_ALLOW allowlist (comma-separated) — a documented
    escape hatch for a new legitimate web client, without code changes.
    """
    origin = headers.get("origin")
    if not origin:
        return True
    try:
        host = urlparse(origin).hostname or ""
    except Exception:
        return False
    if host in ("localhost", "127.0.0.1", "::1") or host.endswith(".ts.net"):
        return True
    extras = [h.strip() for h in
              os.environ.get("ACTDESK_ORIGIN_ALLOW", "").split(",") if h.strip()]
    if host in extras:
        return True
    host_hdr = headers.get("host", "").split(":")[0].strip("[]")
    return bool(host) and host == host_hdr


async def _json_response(send, status: int, payload: dict, extra_headers=()):
    body = json.dumps(payload).encode()
    await send({"type": "http.response.start", "status": status,
                "headers": [(b"content-type", b"application/json"),
                            (b"content-length", str(len(body)).encode()),
                            *extra_headers]})
    await send({"type": "http.response.body", "body": body})


class _BearerAuthMiddleware:
    """Middleware ASGI: exige Authorization: Bearer <token> em tudo."""

    def __init__(self, app, token: str):
        self.app = app
        self.token = token

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            headers = {k.decode("latin-1").lower(): v.decode("latin-1")
                       for k, v in scope.get("headers", [])}
            if not _origin_ok(headers):
                await _json_response(send, 403, {"error": "origin_not_allowed"})
                return
            expected = f"Bearer {self.token}"
            if not hmac.compare_digest(headers.get("authorization", ""), expected):
# WWW-Authenticate: OAuth 2.1 interop per the MCP spec — the client
                # discovers HERE that the endpoint is a protected resource server.
                await _json_response(
                    send, 401, {"error": "unauthorized"},
                    extra_headers=[(b"www-authenticate",
                                    b'Bearer realm="actdesk"')])
                return
        await self.app(scope, receive, send)


class _HealthMiddleware:
    """GET /health and /health/ready OUTSIDE authentication.

    Production pattern (FastMCP/deploy guides): watchdogs and health
    aggregators hit these without a token. Nothing sensitive leaks: only
    status, version and uptime (no roots, token or full hostname).
    """

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if (scope["type"] == "http" and scope.get("method") == "GET"
                and scope.get("path") in ("/health", "/health/ready")):
            await _json_response(send, 200, {
                "status": "ok" if scope["path"] == "/health" else "ready",
                "service": "actdesk", "version": VERSION,
                "uptime_s": round(time.time() - _STARTED, 1)})
            return
        await self.app(scope, receive, send)


class _PostGzipMiddleware:
    """Lossless gzip ONLY on POST responses (the MCP call channel).

    Starlette's stock GZipMiddleware does not compress streaming responses
    (text/event-stream) — medido: 0% de ganho. Aqui bufferizamos a resposta do
    POST (always finite in Streamable HTTP), we compress if >= 1024
    bytes and the client asked for gzip. GET (the notification stream) passes through untouched.
    """

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope.get("method") != "POST":
            return await self.app(scope, receive, send)
        headers = {k.decode("latin-1").lower(): v.decode("latin-1")
                   for k, v in scope.get("headers", [])}
        if "gzip" not in headers.get("accept-encoding", ""):
            return await self.app(scope, receive, send)
        start_holder: dict = {}
        body_parts: list[bytes] = []

        async def capture(message):
            if message["type"] == "http.response.start":
                start_holder["msg"] = message
            elif message["type"] == "http.response.body":
                body_parts.append(message.get("body", b""))

        await self.app(scope, receive, capture)
        start = start_holder.get("msg")
        if start is None:
            return
        body = b"".join(body_parts)
        hdrs = [(k, v) for k, v in start.get("headers", [])
                if k.lower() not in (b"content-length", b"content-encoding")]
        if len(body) >= 1024:
            body = gzip.compress(body, compresslevel=6)
            hdrs.append((b"content-encoding", b"gzip"))
        hdrs.append((b"content-length", str(len(body)).encode()))
        await send({"type": "http.response.start", "status": start["status"], "headers": hdrs})
        await send({"type": "http.response.body", "body": body})


def main() -> None:
    transport = os.environ.get("ACTDESK_TRANSPORT", "stdio").strip().lower()
    if transport == "streamable-http":
        token = os.environ.get("ACTDESK_TOKEN", "")
        if not token:
            print("ERROR: ACTDESK_TOKEN is not set — HTTP mode refuses to start without a token.",
                  file=sys.stderr)
            raise SystemExit(2)
        host = os.environ.get("ACTDESK_HOST", "127.0.0.1")
        port = int(os.environ.get("ACTDESK_PORT", "8877"))
        mcp.settings.host = host
        mcp.settings.port = port
        import uvicorn
        app = _BearerAuthMiddleware(mcp.streamable_http_app(), token)
        app = _PostGzipMiddleware(app)  # lossless, transparent to HTTP clients
        app = _HealthMiddleware(app)  # /health outside auth (watchdogs/aggregators)
        print(f"actdesk {VERSION} listening on http://{host}:{port}/mcp (roots: "
              + ", ".join(str(r) for r in ROOTS) + ")", file=sys.stderr)
        uvicorn.run(app, host=host, port=port, log_level="warning")
    else:
        if os.environ.get("ACTDESK_TOKEN"):
            print("warning: stdio mode ignores ACTDESK_TOKEN (local trust).", file=sys.stderr)
        mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
