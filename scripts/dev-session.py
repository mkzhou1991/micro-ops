#!/usr/bin/env python3
"""Developer bootstrap/login helper for local MicroOps API testing.

This script is a test utility only. It stores the session cookie and TOTP
secret under a caller-supplied local state path (use an ignored directory such
as .tmp/) and never prints secrets. Do not use against production.
"""
import argparse
import base64
import hashlib
import hmac
import http.cookiejar
import json
import os
import struct
import sys
import time
import urllib.error
import urllib.request


def totp(secret: str) -> str:
    secret = secret.strip().replace(" ", "").upper()
    key = base64.b32decode(secret + "=" * ((8 - len(secret) % 8) % 8))
    counter = int(time.time()) // 30
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 15
    value = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1000000
    return f"{value:06d}"


def request(opener, base, method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        base.rstrip("/") + path,
        data=data,
        method=method,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
    )
    try:
        with opener.open(req, timeout=20) as resp:
            raw = resp.read().decode()
            return resp.status, json.loads(raw) if raw else None
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode()
        try:
            payload = json.loads(raw)
        except Exception:
            payload = {"error": {"code": f"http_{exc.code}", "message": raw[:300]}}
        return exc.code, payload


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", default=os.environ.get("MICROMGR_URL", "http://127.0.0.1:8080"))
    parser.add_argument("--state", default=".tmp/dev-session.json")
    parser.add_argument("--username", default=os.environ.get("MICROMGR_ADMIN_USER", "admin"))
    parser.add_argument("--password", default=os.environ.get("MICROMGR_ADMIN_PASSWORD", ""))
    parser.add_argument("--setup-token", default=os.environ.get("MICROMGR_SETUP_TOKEN", ""))
    parser.add_argument("--no-create", action="store_true", help="only login; never initialize")
    args = parser.parse_args()
    if not args.password:
        print("password is required (MICROMGR_ADMIN_PASSWORD or --password)", file=sys.stderr)
        return 2
    os.makedirs(os.path.dirname(os.path.abspath(args.state)), exist_ok=True)
    state = {}
    if os.path.exists(args.state):
        try:
            state = json.load(open(args.state, encoding="utf-8"))
        except Exception:
            state = {}
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))

    code, status = request(opener, args.url, "GET", "/api/v1/setup/status")
    if code != 200:
        print(f"setup/status failed: {code} {status}", file=sys.stderr)
        return 1
    initialized = bool(status.get("initialized"))
    recovery_codes = []
    if not initialized:
        if args.no_create:
            print("server is not initialized and --no-create was given", file=sys.stderr)
            return 1
        if not args.setup_token:
            print("setup token is required for first-run initialization", file=sys.stderr)
            return 2
        code, init = request(opener, args.url, "POST", "/api/v1/setup/init", {
            "setup_token": args.setup_token,
            "username": args.username,
            "display_name": "平台管理员",
            "email": "admin@microops.local",
            "password": args.password,
        })
        if code not in (200, 201):
            print(f"setup/init failed: {code} {init}", file=sys.stderr)
            return 1
        state["totp_secret"] = init["totp_secret"]
        code, verified = verify_with_retry(opener, args.url, init["challenge"], init["totp_secret"])
        if code not in (200, 201):
            print(f"setup 2fa verification failed: {code} {verified}", file=sys.stderr)
            return 1
    else:
        if not state.get("totp_secret"):
            print(f"{args.state} has no saved TOTP secret; cannot log in non-interactively", file=sys.stderr)
            return 2
        code, login = request(opener, args.url, "POST", "/api/v1/auth/login", {
            "username": args.username,
            "password": args.password,
        })
        if code != 200:
            print(f"login failed: {code} {login}", file=sys.stderr)
            return 1
        code, verified = verify_with_retry(opener, args.url, login["challenge"], state["totp_secret"])
        if code not in (200, 201):
            print(f"login 2fa verification failed: {code} {verified}", file=sys.stderr)
            return 1
    cookie = None
    for c in jar:
        if c.name == "micromgr_session":
            cookie = c.value
    if not cookie:
        print("no session cookie received", file=sys.stderr)
        return 1
    state.update({
        "base_url": args.url,
        "username": args.username,
        "totp_secret": state.get("totp_secret"),
        "csrf_token": verified.get("csrf_token"),
        "cookie": cookie,
        "user": verified.get("user"),
    })
    if verified.get("recovery_codes"):
        recovery_codes = verified["recovery_codes"]
    tmp = args.state + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(state, fh, ensure_ascii=False, indent=2)
    os.replace(tmp, args.state)
    print(json.dumps({
        "ok": True,
        "base_url": args.url,
        "username": state["user"].get("username"),
        "role": state["user"].get("role"),
        "state": os.path.abspath(args.state),
        "recovery_codes_issued": len(recovery_codes),
    }, ensure_ascii=False))
    return 0


def verify_with_retry(opener, base, challenge, secret):
    """Submit a TOTP code; replay protection rejects the same 30s step, so a
    rapid second login waits for the next step before retrying once."""
    last_code, last_payload = 0, None
    for attempt in range(2):
        code, payload = request(opener, base, "POST", "/api/v1/auth/2fa/verify", {
            "challenge": challenge,
            "code": totp(secret),
        })
        last_code, last_payload = code, payload
        if code in (200, 201):
            return code, payload
        msg = ""
        if isinstance(payload, dict):
            msg = str(payload.get("error", {}).get("message", ""))
        if attempt == 0 and code == 401 and ("已使用" in msg or "replay" in msg.lower()):
            time.sleep(31 - (int(time.time()) % 30))
            continue
        break
    return last_code, last_payload


if __name__ == "__main__":
    raise SystemExit(main())
