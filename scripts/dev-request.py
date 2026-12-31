#!/usr/bin/env python3
"""Call a local MicroOps API using the developer session state file."""
import argparse
import json
import sys
import urllib.error
import urllib.request


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--state", default=".tmp/dev-session.json")
    ap.add_argument("method")
    ap.add_argument("path")
    ap.add_argument("body", nargs="?")
    ap.add_argument("--raw", action="store_true", help="print the response body without pretty JSON")
    args = ap.parse_args()
    state = json.load(open(args.state, encoding="utf-8"))
    method = args.method.upper()
    headers = {"Accept": "application/json", "Cookie": "micromgr_session=" + state["cookie"]}
    if method not in ("GET", "HEAD"):
        headers["X-CSRF-Token"] = state["csrf_token"]
        headers["Content-Type"] = "application/json"
    data = None
    if args.body is not None:
        body = args.body
        if body.startswith("@"):
            body = open(body[1:], encoding="utf-8").read()
        data = body.encode()
    req = urllib.request.Request(state["base_url"] + args.path, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=90) as resp:
            raw = resp.read().decode("utf-8", "replace")
            if args.raw:
                sys.stdout.write(raw)
            else:
                try:
                    print(json.dumps(json.loads(raw), ensure_ascii=False, indent=2))
                except Exception:
                    sys.stdout.write(raw)
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", "replace")
        print("HTTP", exc.code, file=sys.stderr)
        try:
            print(json.dumps(json.loads(raw), ensure_ascii=False, indent=2))
        except Exception:
            print(raw)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
