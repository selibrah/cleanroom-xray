#!/usr/bin/env python3
"""CleanRoom X-Ray v2.1 — Local 1-Shot Direct Report Receiver.

Zero-dependency Python 3 stdlib receiver that accepts exactly ONE sanitized
JSON report over a temporary Cloudflare quick tunnel (or 127.0.0.1 in
--local-only test mode), saves it with 0600 permissions, verifies SHA-256,
and shuts down immediately. Zero PII, zero cloud storage.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import threading
import time
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

MAX_UPLOAD_BYTES = 5 * 1024 * 1024
MAX_BAD_ATTEMPTS = 5
DEFAULT_SITE_URL = "https://selibrah.github.io/cleanroom-xray/"
DEFAULT_OUT_DIR = "~/Downloads/cleanroom_received"
DEFAULT_TIMEOUT_SEC = 7200
TUNNEL_URL_RE = re.compile(r"https://[a-z0-9-]+\.trycloudflare\.com", re.IGNORECASE)
LOCAL_ORIGIN_RE = re.compile(r"^http://(?:127\.0\.0\.1|localhost)(?::(\d{1,5}))?$")


def utc_now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def utc_stamp_compact() -> str:
    return datetime.now(UTC).strftime("%Y%m%d_%H%M%SZ")


def is_allowed_origin(origin: str) -> bool:
    if not origin:
        return False
    if origin == "https://selibrah.github.io":
        return True
    match = LOCAL_ORIGIN_RE.match(origin)
    if not match:
        return False
    port_str = match.group(1)
    if port_str is None:
        return True
    port_num = int(port_str)
    return 1 <= port_num <= 65535


def reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant not allowed: {token}")


def atomic_write_bytes(target: Path, data: bytes, mode: int = 0o600) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.parent / f".{target.name}.{secrets.token_hex(6)}.tmp"
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(str(tmp), str(target))
        os.chmod(str(target), mode)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def atomic_write_json(target: Path, payload: dict[str, Any], mode: int = 0o600) -> None:
    encoded = (json.dumps(payload, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    atomic_write_bytes(target, encoded, mode=mode)


class ReceiverState:
    def __init__(
        self,
        *,
        token: str,
        out_dir: Path,
        port: int,
        site_url: str,
        state_file: Path | None,
    ) -> None:
        self.token = token
        self.token_bytes = token.encode("utf-8")
        self.token_sha256 = hashlib.sha256(self.token_bytes).hexdigest()
        self.out_dir = out_dir
        self.port = port
        self.site_url = site_url.rstrip("/") + "/"
        self.state_file = state_file
        self.lock = threading.Lock()
        self.shutdown_event = threading.Event()
        self.received = False
        self.bad_attempts = 0
        self.locked_out = False
        self.tunnel_url: str | None = None
        self.share_url: str | None = None
        self.status = "starting"
        self.saved_file: str | None = None
        self.saved_sha256: str | None = None
        self.saved_bytes: int | None = None
        self.exit_reason = "running"

    def write_state_locked(self) -> None:
        if self.state_file is None:
            return
        meta = {
            "url": self.share_url,
            "tunnel_url": self.tunnel_url,
            "port": self.port,
            "token_sha256": self.token_sha256,
            "status": self.status,
            "saved_file": self.saved_file,
            "saved_sha256": self.saved_sha256,
            "bytes": self.saved_bytes,
            "updated_at": utc_now_iso(),
        }
        atomic_write_json(self.state_file, meta, mode=0o600)

    def write_state(self) -> None:
        with self.lock:
            self.write_state_locked()


def make_handler(state: ReceiverState) -> type[BaseHTTPRequestHandler]:
    class DropHandler(BaseHTTPRequestHandler):
        server_version = "CleanRoomDrop/1"
        sys_version = ""

        def log_message(self, format: str, *args: Any) -> None:
            status = args[1] if len(args) > 1 else "-"
            sys.stderr.write(
                f"[{utc_now_iso()}] {self.command} {self.path.split('?', 1)[0]} -> {status}\n"
            )
            sys.stderr.flush()

        def _send_security_and_cors(self, origin: str) -> None:
            self.send_header("Vary", "Origin")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            if is_allowed_origin(origin):
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Access-Control-Allow-Methods", "POST, OPTIONS")
                self.send_header(
                    "Access-Control-Allow-Headers", "Content-Type, X-CleanRoom-Token"
                )
                self.send_header("Access-Control-Max-Age", "600")

        def _send_json(
            self, status_code: int, payload: dict[str, Any], origin: str
        ) -> None:
            body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            self.send_response(status_code)
            self._send_security_and_cors(origin)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            self.wfile.flush()

        def do_OPTIONS(self) -> None:
            origin = self.headers.get("Origin", "").strip()
            path = self.path.split("?", 1)[0]
            if path not in ("/upload", "/submit"):
                self.send_response(404)
                self._send_security_and_cors(origin)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if origin and not is_allowed_origin(origin):
                self._send_json(403, {"ok": False, "error": "origin_denied"}, "")
                return
            self.send_response(204)
            self._send_security_and_cors(origin)
            self.send_header("Content-Length", "0")
            self.end_headers()
            self.wfile.flush()

        def do_GET(self) -> None:
            origin = self.headers.get("Origin", "").strip()
            path = self.path.split("?", 1)[0]
            if path == "/health":
                self._send_json(200, {"ok": True, "mode": "1-shot"}, origin)
                return
            self._send_json(404, {"ok": False, "error": "not_found"}, origin)

        def do_POST(self) -> None:
            origin = self.headers.get("Origin", "").strip()
            path = self.path.split("?", 1)[0]
            if path not in ("/upload", "/submit"):
                self._send_json(404, {"ok": False, "error": "not_found"}, origin)
                return
            if origin and not is_allowed_origin(origin):
                self._send_json(403, {"ok": False, "error": "origin_denied"}, "")
                return

            with state.lock:
                if state.received or state.locked_out:
                    self._send_json(410, {"ok": False, "error": "closed"}, origin)
                    return

            supplied = self.headers.get("X-CleanRoom-Token", "")
            token_ok = hmac.compare_digest(supplied.encode("utf-8"), state.token_bytes)
            if not token_ok:
                trigger_lockout = False
                with state.lock:
                    state.bad_attempts += 1
                    if state.bad_attempts >= MAX_BAD_ATTEMPTS:
                        state.locked_out = True
                        state.status = "lockout"
                        state.exit_reason = "lockout"
                        state.write_state_locked()
                        trigger_lockout = True
                self._send_json(403, {"ok": False, "error": "forbidden"}, origin)
                if trigger_lockout:
                    state.shutdown_event.set()
                return

            raw_len = self.headers.get("Content-Length")
            if raw_len is None:
                self._send_json(411, {"ok": False, "error": "length_required"}, origin)
                return
            try:
                content_length = int(raw_len)
            except ValueError:
                self._send_json(400, {"ok": False, "error": "bad_length"}, origin)
                return

            if content_length <= 0:
                self._send_json(400, {"ok": False, "error": "empty_body"}, origin)
                return
            if content_length > MAX_UPLOAD_BYTES:
                self._send_json(
                    413, {"ok": False, "error": "payload_too_large"}, origin
                )
                return

            raw_bytes = self.rfile.read(content_length)
            if len(raw_bytes) != content_length:
                self._send_json(400, {"ok": False, "error": "truncated_body"}, origin)
                return

            try:
                decoded = raw_bytes.decode("utf-8")
                parsed = json.loads(decoded, parse_constant=reject_json_constant)
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
                self._send_json(400, {"ok": False, "error": "invalid_json"}, origin)
                return

            if not isinstance(parsed, dict):
                self._send_json(
                    400, {"ok": False, "error": "expected_json_object"}, origin
                )
                return

            with state.lock:
                if state.received or state.locked_out:
                    self._send_json(410, {"ok": False, "error": "closed"}, origin)
                    return
                state.received = True

            try:
                state.out_dir.mkdir(parents=True, exist_ok=True)
                os.chmod(str(state.out_dir), 0o700)
                dest = state.out_dir / f"cleanroom_report_{utc_stamp_compact()}.json"
                if dest.exists():
                    dest = (
                        state.out_dir
                        / f"cleanroom_report_{utc_stamp_compact()}_{secrets.token_hex(3)}.json"
                    )
                atomic_write_bytes(dest, raw_bytes, mode=0o600)
            except OSError:
                with state.lock:
                    state.received = False
                self._send_json(500, {"ok": False, "error": "write_failed"}, origin)
                return

            digest = hashlib.sha256(raw_bytes).hexdigest()
            with state.lock:
                state.saved_file = str(dest)
                state.saved_sha256 = digest
                state.saved_bytes = len(raw_bytes)
                state.status = "received"
                state.exit_reason = "received"
                state.write_state_locked()

            self._send_json(
                200,
                {
                    "ok": True,
                    "sha256": digest,
                    "bytes": len(raw_bytes),
                    "closed": True,
                },
                origin,
            )
            state.shutdown_event.set()

    return DropHandler


def start_cloudflared(
    port: int, startup_timeout: float = 45.0
) -> tuple[subprocess.Popen[str], str]:
    binary = shutil.which("cloudflared")
    if not binary:
        raise RuntimeError("cloudflared binary not found in PATH")

    proc = subprocess.Popen(
        [
            binary,
            "tunnel",
            "--url",
            f"http://127.0.0.1:{port}",
            "--no-autoupdate",
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    )

    found_url: list[str] = []
    ready = threading.Event()
    recent_lines: list[str] = []

    def reader() -> None:
        assert proc.stdout is not None
        with contextlib.suppress(OSError, ValueError):
            for line in proc.stdout:
                stripped = line.rstrip("\r\n")
                if len(recent_lines) < 40:
                    recent_lines.append(stripped)
                else:
                    recent_lines.pop(0)
                    recent_lines.append(stripped)
                if not ready.is_set():
                    match = TUNNEL_URL_RE.search(stripped)
                    if match:
                        found_url.append(match.group(0).lower())
                        ready.set()

    thread = threading.Thread(target=reader, daemon=True)
    thread.start()

    deadline = time.monotonic() + startup_timeout
    while time.monotonic() < deadline:
        if ready.wait(timeout=0.25):
            return proc, found_url[0]
        if proc.poll() is not None:
            break

    stop_process(proc)
    tail = "\n".join(recent_lines[-8:])
    raise RuntimeError(f"Failed to obtain trycloudflare URL from cloudflared.\n{tail}")


def stop_process(proc: subprocess.Popen[str] | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    try:
        proc.terminate()
        proc.wait(timeout=3.0)
    except subprocess.TimeoutExpired:
        proc.kill()
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            pass
    except OSError:
        pass


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="CleanRoom X-Ray v2.1 — Local 1-Shot Direct Report Receiver"
    )
    parser.add_argument(
        "--out-dir",
        default=DEFAULT_OUT_DIR,
        help="Directory to save the single received JSON report (default: ~/Downloads/cleanroom_received)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=0,
        help="Localhost port to bind on 127.0.0.1 (default: 0 = auto)",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=DEFAULT_TIMEOUT_SEC,
        help="Auto-shutdown timeout in seconds (default: 7200)",
    )
    parser.add_argument(
        "--local-only",
        action="store_true",
        help="Skip cloudflared and expose http://127.0.0.1:<port> for local testing",
    )
    parser.add_argument(
        "--site-url",
        default=DEFAULT_SITE_URL,
        help="Frontend site base URL for generated #drop= link",
    )
    parser.add_argument(
        "--state-file",
        default=None,
        help="Optional JSON path to write atomic startup/completion metadata",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    out_dir = Path(os.path.expanduser(args.out_dir)).resolve()
    state_file = (
        Path(os.path.expanduser(args.state_file)).resolve() if args.state_file else None
    )
    token = secrets.token_urlsafe(32)

    state = ReceiverState(
        token=token,
        out_dir=out_dir,
        port=args.port,
        site_url=args.site_url,
        state_file=state_file,
    )

    httpd = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(state))
    httpd.daemon_threads = True
    bound_port = int(httpd.server_address[1])
    state.port = bound_port

    server_thread = threading.Thread(
        target=httpd.serve_forever, kwargs={"poll_interval": 0.2}, daemon=True
    )
    server_thread.start()

    tunnel_proc: subprocess.Popen[str] | None = None

    def handle_signal(signum: int, _frame: Any) -> None:
        with state.lock:
            if state.exit_reason == "running":
                state.exit_reason = f"signal_{signum}"
        state.shutdown_event.set()

    signal.signal(signal.SIGINT, handle_signal)
    signal.signal(signal.SIGTERM, handle_signal)

    try:
        if args.local_only:
            tunnel_url = f"http://127.0.0.1:{bound_port}"
        else:
            tunnel_proc, tunnel_url = start_cloudflared(bound_port)

        share_url = f"{state.site_url}#drop={tunnel_url}&t={token}"
        with state.lock:
            state.tunnel_url = tunnel_url
            state.share_url = share_url
            state.status = "listening"
            state.write_state_locked()

        print(f"READY {share_url}", flush=True)
        print(
            f"LISTENING http://127.0.0.1:{bound_port} (1-shot, timeout={args.timeout}s)",
            flush=True,
        )

        triggered = state.shutdown_event.wait(timeout=max(1, args.timeout))
        if not triggered:
            with state.lock:
                if state.exit_reason == "running":
                    state.exit_reason = "timeout"
                    state.status = "timeout"
                    state.write_state_locked()
        else:
            # Brief grace period so the final 200/403 HTTP response finishes flushing.
            time.sleep(0.15)
            with state.lock:
                if state.status == "listening":
                    state.status = "stopped"
                    state.write_state_locked()

        if state.exit_reason == "received":
            print(
                f"RECEIVED {state.saved_file} sha256={state.saved_sha256} bytes={state.saved_bytes}",
                flush=True,
            )
            return 0
        if state.exit_reason == "lockout":
            print(
                "LOCKOUT too many invalid token attempts; shutting down.",
                file=sys.stderr,
                flush=True,
            )
            return 2
        if state.exit_reason == "timeout":
            print("TIMEOUT no report received; shutting down.", flush=True)
            return 0
        print(f"STOPPED reason={state.exit_reason}", flush=True)
        return 0
    finally:
        with contextlib.suppress(OSError):
            httpd.shutdown()
        with contextlib.suppress(OSError):
            httpd.server_close()
        stop_process(tunnel_proc)
        server_thread.join(timeout=2.0)


if __name__ == "__main__":
    raise SystemExit(main())
