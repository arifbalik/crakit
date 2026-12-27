#!/usr/bin/env python3
"""Feed redacted Traefik JSON access logs on stdin into Alderson (/v1/score) in shadow mode.

Zero third-party dependencies (Python 3 stdlib only). Never blocks proxy traffic and never
forwards redacted headers (Authorization, Cookie, Set-Cookie). Alerts remain advisory
(auto_submit: false).
"""

import argparse
import json
import sys
import urllib.error
import urllib.parse
import urllib.request

SKIP_HEADERS = {"authorization", "cookie", "set-cookie"}


def validate_http_url(url: str, label: str) -> str:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"{label} must be a valid http:// or https:// URL: {url!r}")
    return url


def extract_event(entry: dict, tenant_id: str) -> dict | None:
    if not isinstance(entry, dict):
        return None
    method = str(entry.get("RequestMethod") or "").strip()
    path = str(entry.get("RequestPath") or "").strip()
    proto = str(entry.get("RequestProtocol") or "HTTP/1.1").strip()
    if not method or not path:
        return None

    lines = [f"{method} {path} {proto}"]
    host = str(entry.get("RequestHost") or "").strip()
    if host:
        lines.append(f"Host: {host}")

    # Traefik access logs redact Authorization/Cookie/Set-Cookie; skip them unconditionally.
    for key, val in entry.items():
        if not key.startswith("request_"):
            continue
        hdr_name = key[len("request_"):]
        if hdr_name.lower() in SKIP_HEADERS or hdr_name.lower() == "host":
            continue
        val_str = str(val).strip()
        if not val_str or val_str == "REDACTED":
            continue
        lines.append(f"{hdr_name}: {val_str}")

    entity_id = str(entry.get("ClientHost") or entry.get("request_X-Forwarded-For") or "anon").split(",")[0].strip()
    event: dict = {
        "raw": "\n".join(lines),
        "entity_id": entity_id or "anon",
        "tenant_id": tenant_id,
        "surface": "http",
        "format": "ocsf",
    }
    status = entry.get("DownstreamStatus")
    if isinstance(status, int) and 100 <= status <= 599:
        event["http_status"] = status
    return event


def post_json(url: str, payload: bytes, content_type: str, timeout: float) -> tuple[int, bytes]:
    req = urllib.request.Request(
        url,
        data=payload,
        headers={"Content-Type": content_type},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.status, resp.read()


def main() -> int:
    parser = argparse.ArgumentParser(description="Shadow-mode Traefik JSON log forwarder for Alderson.")
    parser.add_argument("--url", default="http://127.0.0.1:8080/v1/score", help="Alderson /v1/score endpoint.")
    parser.add_argument("--tenant", default="crakit", help="Tenant identifier passed to Alderson.")
    parser.add_argument("--victorialogs-url", default="", help="Optional VictoriaLogs /insert/jsonline endpoint.")
    parser.add_argument("--timeout", type=float, default=5.0, help="HTTP request timeout in seconds.")
    parser.add_argument("--only-alerts", action="store_true", help="Print only non-allow findings to stdout.")
    args = parser.parse_args()

    try:
        score_url = validate_http_url(args.url, "--url")
        vl_url = validate_http_url(args.victorialogs_url, "--victorialogs-url") if args.victorialogs_url else ""
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    sent = 0
    errors = 0
    for lineno, line in enumerate(sys.stdin, start=1):
        line = line.strip()
        if not line:
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            # Skip non-JSON lines (e.g. Traefik startup/info log lines) when piped directly.
            continue

        event = extract_event(entry, args.tenant)
        if event is None:
            continue

        try:
            _, body = post_json(score_url, json.dumps(event).encode("utf-8"), "application/json", args.timeout)
            verdict = json.loads(body.decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            errors += 1
            print(f"WARN line {lineno}: alderson score failed: {exc}", file=sys.stderr)
            continue

        sent += 1
        tier = str(verdict.get("tier") or verdict.get("action") or "").lower()
        severity_id = verdict.get("severity_id")
        is_alert = (tier not in ("", "allow", "benign")) or (isinstance(severity_id, int) and severity_id >= 2)

        record = {
            "_msg": f"alderson shadow verdict for {event['entity_id']}",
            "service": "alderson-shadow",
            "mode": "shadow",
            "auto_submit": False,
            "entity_id": event["entity_id"],
            "verdict": verdict,
        }
        if is_alert or not args.only_alerts:
            print(json.dumps(record, separators=(",", ":")), flush=True)

        if vl_url and is_alert:
            try:
                post_json(
                    vl_url,
                    (json.dumps(record, separators=(",", ":")) + "\n").encode("utf-8"),
                    "application/stream+json",
                    args.timeout,
                )
            except (urllib.error.URLError, TimeoutError) as exc:
                errors += 1
                print(f"WARN line {lineno}: victorialogs insert failed: {exc}", file=sys.stderr)

    print(f"Processed {sent} events ({errors} errors).", file=sys.stderr)
    return 0 if errors == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
