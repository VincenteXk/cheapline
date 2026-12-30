#!/usr/bin/env python3
"""Zero-dependency CLI for the Cheapline relay."""

from __future__ import annotations

import argparse
import base64
import hmac
import json
import os
import secrets
import socket
import struct
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

DEFAULT_PULL_SLICE_SEC = 25
DEFAULT_SERVER = "https://cheapline.thoughtdom.com"
CONFIG_ENV = "CHEAPLINE_CONFIG"
SERVER_ENV = "CHEAPLINE_SERVER"
E2EE_PREFIX = "e2e1:"
REVOKED_ERROR_CODES = frozenset({"unauthorized", "client_revoked"})


class E2eeError(ValueError):
    pass


class SessionNotFoundError(Exception):
    def __init__(
        self,
        session_id: str,
        sessions: list[dict[str, Any]] | None = None,
        errors: list[dict[str, str]] | None = None,
    ):
        super().__init__("session_not_found")
        self.session_id = session_id
        self.sessions = sessions
        self.errors = errors

_CHACHA_CONST = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)
_POLY_P = (1 << 130) - 5
_POLY_CLAMP = 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF


def _rotl32(v: int, n: int) -> int:
    return ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF


def _chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    state = [
        *_CHACHA_CONST,
        *struct.unpack("<8I", key),
        counter & 0xFFFFFFFF,
        *struct.unpack("<3I", nonce),
    ]
    w = list(state)
    for _ in range(10):
        for a, b, c, d in (
            (0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
            (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14),
        ):
            w[a] = (w[a] + w[b]) & 0xFFFFFFFF; w[d] = _rotl32(w[d] ^ w[a], 16)
            w[c] = (w[c] + w[d]) & 0xFFFFFFFF; w[b] = _rotl32(w[b] ^ w[c], 12)
            w[a] = (w[a] + w[b]) & 0xFFFFFFFF; w[d] = _rotl32(w[d] ^ w[a], 8)
            w[c] = (w[c] + w[d]) & 0xFFFFFFFF; w[b] = _rotl32(w[b] ^ w[c], 7)
    return struct.pack("<16I", *((x + y) & 0xFFFFFFFF for x, y in zip(w, state)))


def _chacha20_xor(key: bytes, counter: int, nonce: bytes, data: bytes) -> bytes:
    out = bytearray(len(data))
    for i in range(0, len(data), 64):
        ks = _chacha20_block(key, counter + (i // 64), nonce)
        chunk = data[i : i + 64]
        out[i : i + len(chunk)] = bytes(a ^ b for a, b in zip(chunk, ks))
    return bytes(out)


def _poly1305_mac(otk: bytes, data: bytes) -> bytes:
    r = int.from_bytes(otk[:16], "little") & _POLY_CLAMP
    s = int.from_bytes(otk[16:32], "little")
    acc = 0
    for i in range(0, len(data), 16):
        n = int.from_bytes(data[i : i + 16] + b"\x01", "little")
        acc = ((acc + n) * r) % _POLY_P
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def _aead_mac_data(aad: bytes, ciphertext: bytes) -> bytes:
    pad_a = b"\x00" * ((-len(aad)) % 16)
    pad_c = b"\x00" * ((-len(ciphertext)) % 16)
    return aad + pad_a + ciphertext + pad_c + struct.pack("<QQ", len(aad), len(ciphertext))


def aead_seal(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:
    otk = _chacha20_block(key, 0, nonce)[:32]
    ct = _chacha20_xor(key, 1, nonce, plaintext)
    tag = _poly1305_mac(otk, _aead_mac_data(aad, ct))
    return ct, tag


def aead_open(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes) -> bytes:
    otk = _chacha20_block(key, 0, nonce)[:32]
    expected = _poly1305_mac(otk, _aead_mac_data(aad, ciphertext))
    if not hmac.compare_digest(expected, tag):
        raise ValueError("E2EE authentication tag mismatch")
    return _chacha20_xor(key, 1, nonce, ciphertext)


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64u_decode(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def decode_e2ee_key(raw_key: str | None) -> bytes:
    if not isinstance(raw_key, str) or not raw_key.strip():
        raise E2eeError("Missing E2EE key for paired device. Re-pair using a fresh code from Cheapline.")
    try:
        key = _b64u_decode(raw_key.strip())
    except Exception as exc:
        raise E2eeError(f"Invalid E2EE key: {exc}") from None
    if len(key) != 32:
        raise E2eeError("Invalid E2EE key length (expected 32 bytes). Re-pair from Cheapline.")
    return key


def parse_compound_pair_code(raw: str) -> tuple[str, str]:
    text = raw.strip()
    if "." not in text:
        raise E2eeError("Pair code is missing E2EE key suffix (<code.key>). Copy a fresh pairing prompt from Cheapline.")
    code, key_b64 = text.split(".", 1)
    if not code or not key_b64:
        raise E2eeError("Invalid pair code format. Expected <code.key>.")
    decode_e2ee_key(key_b64)
    return code, key_b64


def e2ee_aad(scope: str, session_id: str) -> bytes:
    return f"cheapline:v1:{scope}:{session_id}".encode("utf-8")


def e2ee_encrypt(key: bytes, plaintext: str, scope: str, session_id: str) -> str:
    nonce = secrets.token_bytes(12)
    ct, tag = aead_seal(key, nonce, plaintext.encode("utf-8"), e2ee_aad(scope, session_id))
    return E2EE_PREFIX + _b64u_encode(nonce + ct + tag)


def e2ee_decrypt(key: bytes, envelope: str, scope: str, session_id: str) -> str:
    if not isinstance(envelope, str) or not envelope.startswith(E2EE_PREFIX):
        raise E2eeError("Refusing non-E2EE payload from relay (missing e2e1: prefix).")
    try:
        raw = _b64u_decode(envelope[len(E2EE_PREFIX) :])
        if len(raw) < 28:
            raise ValueError("truncated envelope")
        pt = aead_open(key, raw[:12], raw[12:-16], raw[-16:], e2ee_aad(scope, session_id))
        return pt.decode("utf-8")
    except Exception as exc:
        raise E2eeError(f"Failed to decrypt E2EE payload for {session_id}: {exc}") from None


def _configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except OSError:
                pass


def config_path() -> Path:
    override = os.environ.get(CONFIG_ENV)
    return Path(override).expanduser() if override else Path.home() / ".cheapline" / "config.json"


def load_config() -> dict[str, Any]:
    path = config_path()
    data = json.loads(path.read_text("utf-8")) if path.exists() else {}
    data.setdefault("host_id", None)
    data.setdefault("devices", {})
    data.setdefault("sessions", {})
    return data


def save_config(cfg: dict[str, Any]) -> None:
    cfg.pop("default_device", None)
    path = config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".config.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False, indent=2)
            f.write("\n")
        if os.name != "nt":
            os.chmod(tmp_name, 0o600)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


class ApiError(Exception):
    def __init__(
        self,
        status: int,
        message: str,
        error_code: str | None = None,
        payload: Any = None,
        device_id: str | None = None,
    ):
        super().__init__(message)
        self.status = status
        self.error_code = error_code
        self.payload = payload
        self.device_id = device_id


def request_json(
    method: str,
    url: str,
    *,
    token: str | None = None,
    body: dict[str, Any] | None = None,
    timeout: float = 15.0,
    device_id: str | None = None,
) -> tuple[int, Any]:
    headers = {"Accept": "application/json", "User-Agent": "cheapline-cli/2"}
    data: bytes | None = None
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if body is not None:
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json; charset=utf-8"

    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            return (resp.status, None) if resp.status == 204 or not raw else (resp.status, json.loads(raw.decode("utf-8")))
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace").strip()
        payload = None
        error_code = None
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                payload = parsed
                if isinstance(parsed.get("error"), str):
                    error_code = parsed["error"]
        except ValueError:
            pass
        raise ApiError(e.code, error_code or raw or f"HTTP {e.code}", error_code, payload, device_id=device_id) from None


def purge_revoked_device(cfg: dict[str, Any], dev_id: str) -> bool:
    removed = cfg["devices"].pop(dev_id, None) is not None
    stale_sids = [
        sid
        for sid, mapped in cfg["sessions"].items()
        if (mapped.get("device_id") if isinstance(mapped, dict) else mapped) == dev_id
    ]
    for sid in stale_sids:
        cfg["sessions"].pop(sid, None)
    if removed or stale_sids:
        save_config(cfg)
        return True
    return False


def _format_device_choices(devices: dict[str, dict[str, Any]]) -> str:
    return ", ".join(f"{k} ({v.get('name') or 'unnamed'})" for k, v in devices.items())


def fetch_active_sessions(cfg: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    devices: dict[str, dict[str, Any]] = cfg["devices"]
    sessions: list[dict[str, Any]] = []
    seen_sessions: set[tuple[str, str]] = set()
    errors: list[dict[str, str]] = []

    for dev_id, info in list(devices.items()):
        server = str(info.get("server", "")).rstrip("/")
        if not server:
            continue
        try:
            _, res = request_json(
                "GET",
                f"{server}/v1/agent/sessions",
                token=info["client_key"],
                timeout=8.0,
                device_id=dev_id,
            )
            for s in res.get("sessions") or []:
                dedup_key = (str(s.get("device_id", "")), str(s.get("session_id", "")))
                if dedup_key in seen_sessions:
                    continue
                seen_sessions.add(dedup_key)
                entry = dict(s)
                raw_title = entry.get("title") or ""
                if raw_title:
                    try:
                        owner = devices.get(entry.get("device_id", ""))
                        key = decode_e2ee_key(owner.get("e2ee_key") if owner else None)
                        entry["title"] = e2ee_decrypt(key, raw_title, "title", entry["session_id"])
                    except E2eeError as e:
                        entry["title"] = ""
                        entry["title_error"] = str(e)
                        errors.append({"session_id": str(entry.get("session_id", "")), "error": str(e)})
                sessions.append(entry)
        except ApiError as e:
            if e.status == 401 and e.error_code in REVOKED_ERROR_CODES:
                purge_revoked_device(cfg, dev_id)
                errors.append({"device_id": dev_id, "error": f"{e.error_code} (removed from local config)"})
            else:
                errors.append({"device_id": dev_id, "error": str(e)})
        except Exception as e:
            errors.append({"device_id": dev_id, "error": str(e)})

    return sessions, errors


def resolve_device_for_open(cfg: dict[str, Any], target: str | None = None) -> tuple[str, dict[str, Any]]:
    devices: dict[str, dict[str, Any]] = cfg["devices"]
    if not devices:
        raise SystemExit("Not paired yet. Ask the user for a pairing code and run `open --code <code>`.")

    if not target:
        if len(devices) == 1:
            return next(iter(devices.items()))
        raise SystemExit(
            f"Multiple paired devices; specify --to <device_id_or_name> from: {_format_device_choices(devices)}"
        )

    needle = target.strip()
    if needle in devices:
        return needle, devices[needle]
    matches = [(k, v) for k, v in devices.items() if str(v.get("name", "")).strip().lower() == needle.lower()]
    if len(matches) == 1:
        return matches[0]
    raise SystemExit(
        f"Ambiguous or unknown device '{needle}'. Choose --to <device_id_or_name> from: {_format_device_choices(devices)}"
    )


def resolve_device_for_session(cfg: dict[str, Any], session_id: str) -> tuple[str, dict[str, Any]]:
    devices: dict[str, dict[str, Any]] = cfg["devices"]
    if not devices:
        raise SystemExit("Not paired yet. Ask the user for a pairing code and run `open --code <code>`.")

    mapped = cfg["sessions"].get(session_id)
    dev_id = mapped["device_id"] if isinstance(mapped, dict) else mapped
    if dev_id in devices:
        return dev_id, devices[dev_id]

    if len(devices) == 1:
        return next(iter(devices.items()))

    sessions, errors = fetch_active_sessions(cfg)
    for s in sessions:
        if s.get("session_id") == session_id and s.get("device_id") in devices:
            found_id = s["device_id"]
            cfg["sessions"][session_id] = found_id
            save_config(cfg)
            return found_id, devices[found_id]

    raise SessionNotFoundError(session_id, sessions, errors)


def ack_messages(server: str, token: str, ids: list[str]) -> None:
    if not ids:
        return
    try:
        request_json("POST", f"{server}/v1/agent/ack", token=token, body={"ids": ids}, timeout=10.0)
    except Exception as e:
        print(f"Warning: ack failed ({e})", file=sys.stderr)


def decrypt_message_list(key: bytes, session_id: str, messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for m in messages:
        decrypted = dict(m)
        decrypted["content"] = e2ee_decrypt(key, m["content"], "msg", session_id)
        out.append(decrypted)
    return out


def cmd_status(_args: argparse.Namespace) -> int:
    cfg = load_config()
    devices: dict[str, dict[str, Any]] = cfg["devices"]
    sessions, errors = fetch_active_sessions(cfg)

    out: dict[str, Any] = {
        "paired": bool(devices),
        "devices": [
            {"device_id": k, "name": v.get("name"), "server": v.get("server")}
            for k, v in devices.items()
        ],
        "sessions": sessions,
    }
    if errors:
        out["sync_errors"] = errors
    print(json.dumps(out, ensure_ascii=False))
    return 0


def cmd_open(args: argparse.Namespace) -> int:
    cfg = load_config()
    paired_now = False
    if args.code:
        pair_code, e2ee_key_b64 = parse_compound_pair_code(args.code)
        server = (args.server or os.environ.get(SERVER_ENV) or DEFAULT_SERVER).rstrip("/")
        host_id = cfg.get("host_id") or f"hst_{secrets.token_hex(12)}"
        cfg["host_id"] = host_id
        _, pair = request_json(
            "POST",
            f"{server}/v1/pair",
            body={"code": pair_code, "label": (socket.gethostname() or "Agent")[:80], "host_id": host_id},
        )
        dev_id = pair["device_id"]
        dev = {
            "name": pair.get("device_name", "My Phone"),
            "server": server,
            "client_id": pair["client_id"],
            "client_key": pair["client_key"],
            "e2ee_key": e2ee_key_b64,
        }
        cfg["devices"][dev_id] = dev
        # 一次性配对码已消费，立即落盘防止后续建联失败丢失凭证。
        save_config(cfg)
        paired_now = True
    else:
        dev_id, dev = resolve_device_for_open(cfg, target=args.to)

    key = decode_e2ee_key(dev.get("e2ee_key"))
    session_id = f"ses_{secrets.token_hex(6)}"
    title_plain = (args.title or "").strip()
    message = sys.stdin.read() if args.stdin else (args.message or "")
    body: dict[str, Any] = {
        "session_id": session_id,
        "agent_name": args.agent or "Agent",
        "session_title": e2ee_encrypt(key, title_plain, "title", session_id) if title_plain else "",
        "progress": bool(args.progress),
        "reuse_agent": bool(args.reuse_agent),
    }
    if message.strip():
        body["message"] = e2ee_encrypt(key, message, "msg", session_id)

    _, res = request_json("POST", f"{dev['server']}/v1/agent/open", token=dev["client_key"], body=body, device_id=dev_id)
    cfg["sessions"][res["session_id"]] = dev_id
    save_config(cfg)

    out: dict[str, Any] = {
        "ok": True,
        "session_id": res["session_id"],
        "device_id": dev_id,
        "device_name": dev.get("name"),
        "agent_name": res["agent_name"],
        "host_label": res.get("host_label"),
        "phone_online": res.get("phone_online"),
    }
    if paired_now:
        out["paired"] = True
    if res.get("message_id"):
        out["message_id"] = res["message_id"]
    if res.get("renamed_from"):
        out["renamed_from"] = res["renamed_from"]
        out["note"] = (
            f"Name '{res['renamed_from']}' is active on this host; assigned '{res['agent_name']}'. "
            f"Reuse '{res['agent_name']}' for this conversation."
        )
    print(json.dumps(out, ensure_ascii=False))
    return 0


def _listen_loop(cfg: dict[str, Any], session_id: str, timeout_sec: float, rearm_hint: bool) -> int:
    dev_id, dev = resolve_device_for_session(cfg, session_id)
    key = decode_e2ee_key(dev.get("e2ee_key"))
    server, token = dev["server"], dev["client_key"]
    deadline = time.monotonic() + timeout_sec if timeout_sec > 0 else None
    backoff = 2.0

    while True:
        slice_sec = float(DEFAULT_PULL_SLICE_SEC)
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                print(f"Timed out waiting on {session_id}.", file=sys.stderr)
                return 124
            slice_sec = min(slice_sec, remaining)

        query = urllib.parse.urlencode({"session_id": session_id, "timeout": f"{slice_sec:.2f}"})
        try:
            status, data = request_json(
                "GET",
                f"{server}/v1/agent/pull?{query}",
                token=token,
                timeout=slice_sec + 15.0,
                device_id=dev_id,
            )
            backoff = 2.0
        except ApiError as e:
            if e.status in (401, 403, 404, 410):
                raise
            time.sleep(backoff)
            backoff = min(backoff * 2.0, 15.0)
            continue
        except (urllib.error.URLError, TimeoutError, OSError):
            time.sleep(backoff)
            backoff = min(backoff * 2.0, 15.0)
            continue

        messages = (data or {}).get("messages") or [] if status != 204 else []
        if not messages:
            continue

        decrypted = decrypt_message_list(key, session_id, messages)
        # 先刷盘交付 stdout，再 ACK 删除服务端暂存，避免崩溃丢消息。
        print("\n\n".join(m["content"] for m in decrypted), flush=True)
        if rearm_hint:
            print(
                f"\n[cheapline session={session_id}] Start background `listen {session_id}` first before working if your runtime supports background notifications.",
                flush=True,
            )
        ack_messages(server, token, [m["id"] for m in messages if m.get("id")])
        return 0


def cmd_send(args: argparse.Namespace) -> int:
    if args.progress and args.wait:
        raise SystemExit("--progress and --wait cannot be used together.")
    content = sys.stdin.read() if args.stdin else (args.message or "")
    if not content.strip():
        raise SystemExit("Provide a message argument or pass --stdin.")

    cfg = load_config()
    dev_id, dev = resolve_device_for_session(cfg, args.session_id)
    key = decode_e2ee_key(dev.get("e2ee_key"))
    _, res = request_json(
        "POST",
        f"{dev['server']}/v1/agent/send",
        token=dev["client_key"],
        device_id=dev_id,
        body={
            "session_id": args.session_id,
            "content": e2ee_encrypt(key, content, "msg", args.session_id),
            "progress": bool(args.progress),
            "expect_listen": bool(args.wait),
        },
    )
    if args.wait:
        return _listen_loop(cfg, args.session_id, args.timeout, rearm_hint=False)

    unread = res.get("unread_messages") or []
    if unread:
        res = dict(res)
        res["unread_messages"] = decrypt_message_list(key, args.session_id, unread)
    print(json.dumps(res, ensure_ascii=False), flush=True)
    if unread:
        ack_messages(dev["server"], dev["client_key"], [m["id"] for m in unread if m.get("id")])
    return 0


def cmd_listen(args: argparse.Namespace) -> int:
    return _listen_loop(load_config(), args.session_id, args.timeout, rearm_hint=True)


def cmd_close(args: argparse.Namespace) -> int:
    message = (sys.stdin.read() if args.stdin else (args.message or "")).strip()
    cfg = load_config()
    dev_id, dev = resolve_device_for_session(cfg, args.session_id)
    key = decode_e2ee_key(dev.get("e2ee_key"))
    body: dict[str, Any] = {"session_id": args.session_id, "force": bool(args.force)}
    if message:
        body["message"] = e2ee_encrypt(key, message, "msg", args.session_id)

    try:
        _, res = request_json(
            "POST",
            f"{dev['server']}/v1/agent/close",
            token=dev["client_key"],
            body=body,
            device_id=dev_id,
        )
    except ApiError as e:
        if e.status == 409 and e.error_code == "unread_messages":
            raw_msgs = (e.payload or {}).get("messages") or []
            payload = dict(e.payload or {})
            payload["messages"] = decrypt_message_list(key, args.session_id, raw_msgs)
            print(json.dumps(payload, ensure_ascii=False), flush=True)
            ack_messages(dev["server"], dev["client_key"], [m["id"] for m in raw_msgs if m.get("id")])
            print(
                f"Unread user messages arrived before closing (acknowledged). Handle them (start background `listen {args.session_id}` first on async runtimes) or re-run `close {args.session_id}` (pass `--force` to discard newer unread messages).",
                file=sys.stderr,
            )
            return 4
        raise

    if cfg["sessions"].pop(args.session_id, None) is not None:
        save_config(cfg)
    print(json.dumps(res, ensure_ascii=False))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="cheapline", description="Cheapline CLI for coding agents")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("status", help="Show paired devices and active sessions").set_defaults(func=cmd_status)

    so = sub.add_parser("open", help="Open a session (pass --code to pair in the same step)")
    so.add_argument("message", nargs="?")
    so.add_argument("--code", help="One-time pair code (<code.e2ee_key>) from the app")
    so.add_argument("--server", help=f"Relay URL when pairing (default: ${SERVER_ENV} or {DEFAULT_SERVER})")
    so.add_argument("--to", help="Target paired device name or device_id")
    so.add_argument("--agent", help="Agent platform name")
    so.add_argument("--reuse-agent", action="store_true", help="Reuse assigned agent name without incrementing")
    so.add_argument("--title", help="Short conversation title")
    so.add_argument("--progress", action="store_true", help="Mark initial message as in-progress work")
    so.add_argument("--stdin", action="store_true")
    so.set_defaults(func=cmd_open)

    snd = sub.add_parser("send", help="Send a message on an open session")
    snd.add_argument("session_id")
    snd.add_argument("message", nargs="?")
    snd.add_argument("--stdin", action="store_true")
    snd.add_argument("--progress", action="store_true", help="Report progress (keeps working state)")
    snd.add_argument("--wait", action="store_true", help="Block after sending until user replies")
    snd.add_argument("--timeout", type=float, default=0.0)
    snd.set_defaults(func=cmd_send)

    sl = sub.add_parser("listen", help="Wait for user reply on an open session")
    sl.add_argument("session_id")
    sl.add_argument("--timeout", type=float, default=0.0)
    sl.set_defaults(func=cmd_listen)

    sc = sub.add_parser("close", help="End a session and release its agent name")
    sc.add_argument("session_id")
    sc.add_argument("message", nargs="?")
    sc.add_argument("--stdin", action="store_true")
    sc.add_argument("--force", action="store_true", help="Close even if unread user messages exist")
    sc.set_defaults(func=cmd_close)

    return p


def _handle_session_not_found(
    sid: str | None,
    prefetched_sessions: list[dict[str, Any]] | None = None,
    prefetched_errors: list[dict[str, str]] | None = None,
) -> int:
    cfg = load_config()
    if sid and cfg["sessions"].pop(sid, None) is not None:
        save_config(cfg)
    if prefetched_sessions is None:
        sessions, errors = fetch_active_sessions(cfg)
    else:
        sessions, errors = prefetched_sessions, (prefetched_errors or [])
    out: dict[str, Any] = {"error": "session_not_found", "session_id": sid, "sessions": sessions}
    if errors:
        out["sync_errors"] = errors
    print(json.dumps(out, ensure_ascii=False), flush=True)
    if sessions:
        hint = "Use an active session_id from `sessions` above."
    elif errors:
        hint = "Failed to refresh active sessions; check `sync_errors` above."
    else:
        hint = "No active sessions found; run `open` to start a new one."
    print(f"Session {sid or ''} not found. {hint}".strip(), file=sys.stderr)
    return 1


def main() -> int:
    _configure_stdio()
    args = build_parser().parse_args()
    try:
        return args.func(args)
    except E2eeError as e:
        raise SystemExit(str(e)) from None
    except SessionNotFoundError as e:
        return _handle_session_not_found(e.session_id, e.sessions, e.errors)
    except ApiError as e:
        sid = getattr(args, "session_id", None)
        if e.status in (401, 403):
            removed = False
            if e.status == 401 and e.error_code in REVOKED_ERROR_CODES and e.device_id:
                removed = purge_revoked_device(load_config(), e.device_id)
            suffix = f" Removed revoked device {e.device_id} from local config." if removed else ""
            print(f"Authorization invalid or revoked.{suffix} Re-pair via `open --code <code>`.", file=sys.stderr)
            return 2
        if e.status == 404 and e.error_code == "session_not_found":
            return _handle_session_not_found(sid)
        if e.status == 410 and e.error_code != "pair_code_invalid_or_expired":
            if sid:
                cfg = load_config()
                if cfg["sessions"].pop(sid, None) is not None:
                    save_config(cfg)
            print(f"Session {sid or ''} is closed. Stop listening on it.".strip(), file=sys.stderr)
            return 3
        print(f"API error ({e.status}): {e}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
