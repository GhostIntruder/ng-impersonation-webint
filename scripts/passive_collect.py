#!/usr/bin/env python3
"""
Passive WEBINT evidence collector.

Strictly queries public third-party intelligence/metadata APIs:
  - urlscan.io Search & Result API (passive historical scan metadata)
  - Google DNS-over-HTTPS (current public DNS resolution state)
  - RDAP (IP/network registration records via rdap.org)
  - CertSpotter / crt.sh (Certificate Transparency logs)

Never connects directly to any suspected malicious or phishing host.
Saves raw responses and computes SHA-256 hashes for evidence integrity.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import pathlib
import sys
import urllib.error
import urllib.parse
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
RAW_DIR = ROOT / "evidence" / "raw"
MANIFEST_PATH = ROOT / "evidence" / "manifest.json"
HEADERS = {"User-Agent": "Passive-WEBINT-Research/1.0 (defensive-osint-study)"}


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_manifest() -> list[dict]:
    if MANIFEST_PATH.exists():
        return json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    return []


def save_manifest(entries: list[dict]) -> None:
    MANIFEST_PATH.parent.mkdir(parents=True, exist_ok=True)
    MANIFEST_PATH.write_text(json.dumps(entries, indent=2), encoding="utf-8")


def fetch_and_archive(label: str, url: str, timeout: int = 25) -> dict | None:
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    req = urllib.request.Request(url, headers=HEADERS)
    ts = utc_now()
    safe_name = "".join(c if c.isalnum() or c in "-_." else "_" for c in label)
    out_path = RAW_DIR / f"{safe_name}.json"

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            status = resp.status
    except urllib.error.HTTPError as exc:
        print(f"[ERR] {label}: HTTP {exc.code} {exc.reason} ({url})")
        return None
    except Exception as exc:
        print(f"[ERR] {label}: {exc} ({url})")
        return None

    out_path.write_bytes(raw)
    digest = sha256_bytes(raw)

    entries = [e for e in load_manifest() if e.get("label") != label]
    entries.append(
        {
            "label": label,
            "source_url": url,
            "collected_utc": ts,
            "http_status": status,
            "bytes": len(raw),
            "sha256": digest,
            "local_path": str(out_path.relative_to(ROOT)).replace("\\", "/"),
        }
    )
    entries.sort(key=lambda x: x["label"])
    save_manifest(entries)

    try:
        return json.loads(raw.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        print(f"[WARN] {label}: saved non-JSON response ({len(raw)} bytes)")
        return None


def summarize_urlscan(label: str, query: str, size: int = 50) -> None:
    encoded = urllib.parse.quote(query, safe="")
    url = f"https://urlscan.io/api/v1/search/?q={encoded}&size={size}"
    data = fetch_and_archive(label, url)
    if not data:
        return
    results = data.get("results", [])
    print(f"\n=== {label} | query={query!r} | total={data.get('total')} | returned={len(results)} ===")
    for item in results[:25]:
        task = item.get("task", {})
        page = item.get("page", {})
        stats = item.get("stats", {})
        title = str(page.get("title", "")).replace("\n", " ").strip()[:65]
        print(
            f"  {task.get('time','')} | {page.get('domain','')} | {page.get('url','')[:90]} | "
            f"ip={page.get('ip','')} | asn={page.get('asn','')} | "
            f"status={page.get('status','')} | uniqIPs={stats.get('uniqIPs','')} | "
            f"title={title!r} | id={item.get('_id','')}"
        )


def run_discovery() -> None:
    queries = [
        ("urlscan_nfsp_ng", "domain:nfsp.ng", 50),
        ("urlscan_nersi_url", "page.url:nersi", 50),
        ("urlscan_nersi_title", "page.title:NERSI", 50),
        ("urlscan_txt_web333", "domain:txt-web333.github.io", 50),
        ("urlscan_relief_fund_ng", 'page.url:relief-fund OR page.url:fg-grant OR page.url:nersi-relief', 50),
        ("urlscan_ip_102_68_85_213", "ip:102.68.85.213", 50),
        ("urlscan_fmhapr", "fmhapr", 30),
        ("urlscan_nigeria_grant", 'page.title:"Nigeria" AND (page.title:"Grant" OR page.title:"Relief" OR page.title:"Disbursement")', 50),
    ]
    for label, q, size in queries:
        summarize_urlscan(label, q, size)


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "fetch":
        fetch_and_archive(sys.argv[2], sys.argv[3])
    else:
        run_discovery()
