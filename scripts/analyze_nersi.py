#!/usr/bin/env python3
"""
Reads archived urlscan search JSONs, pulls passive result metadata JSONs for
key NERSI-related scans (never contacting target hosts), and extracts shared
domains, resource hashes, redirect chains, and potential pivot indicators.
"""

from __future__ import annotations

import json
import pathlib
import sys
import time
from collections import Counter, defaultdict

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import passive_collect as pc  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent
RAW = ROOT / "evidence" / "raw"


def collect_unique_candidates() -> dict[str, dict]:
    candidates: dict[str, dict] = {}
    for fname in [
        "urlscan_nersi_url.json",
        "urlscan_nersi_title.json",
        "urlscan_txt_web333.json",
        "urlscan_relief_fund_ng.json",
    ]:
        fpath = RAW / fname
        if not fpath.exists():
            continue
        data = json.loads(fpath.read_text(encoding="utf-8"))
        for item in data.get("results", []):
            domain = item.get("page", {}).get("domain", "")
            uid = item.get("_id", "")
            ts = item.get("task", {}).get("time", "")
            url = item.get("page", {}).get("url", "")
            title = str(item.get("page", {}).get("title", "")).strip()
            print(f"[{fname}] {ts} | {domain} | {url} | title={title!r} | id={uid}")
            key = domain
            if key not in candidates or ts > candidates[key]["time"]:
                candidates[key] = {
                    "id": uid,
                    "domain": domain,
                    "url": url,
                    "time": ts,
                    "title": title,
                    "ip": item.get("page", {}).get("ip", ""),
                    "asn": item.get("page", {}).get("asn", ""),
                    "status": item.get("page", {}).get("status", ""),
                }
    print(f"\n--- Unique domains across search files: {len(candidates)} ---")
    for k, v in sorted(candidates.items()):
        print(f"  {k} ({v['time']}) -> {v['id']} | {v['title']!r}")
    return candidates


def fetch_result_details(candidates: dict[str, dict]) -> None:
    print("\n--- Fetching passive urlscan result JSONs ---")
    hash_to_domains: dict[str, set[str]] = defaultdict(set)
    req_domain_to_sources: dict[str, set[str]] = defaultdict(set)
    link_domain_to_sources: dict[str, set[str]] = defaultdict(set)

    summary_rows = []
    for domain, info in sorted(candidates.items()):
        uid = info["id"]
        label = f"result_{domain}_{uid[:8]}"
        out_path = RAW / f"{''.join(c if c.isalnum() or c in '-_.' else '_' for c in label)}.json"
        if out_path.exists():
            res = json.loads(out_path.read_text(encoding="utf-8"))
        else:
            res = pc.fetch_and_archive(label, f"https://urlscan.io/api/v1/result/{uid}/")
            time.sleep(0.4)
        if not res:
            continue

        lists = res.get("lists", {})
        page = res.get("page", {})
        verdicts = res.get("verdicts", {}).get("overall", {})
        meta_hash = page.get("title", "")
        hashes = lists.get("hashes", [])
        domains = lists.get("domains", [])
        link_domains = lists.get("linkDomains", [])
        ips = lists.get("ips", [])
        urls = lists.get("urls", [])
        task = res.get("task", {})
        redirects = []
        for req_entry in res.get("data", {}).get("requests", [])[:5]:
            rr = req_entry.get("request", {})
            if rr.get("redirectResponse"):
                redirects.append(
                    f"{rr.get('redirectResponse', {}).get('url', '')} -> {rr.get('request', {}).get('url', '')}"
                )

        # Find favicon hash if present
        fav_hashes = []
        for req_entry in res.get("data", {}).get("requests", []):
            r_url = req_entry.get("request", {}).get("request", {}).get("url", "")
            resp = req_entry.get("response", {})
            if "favicon" in r_url.lower() and resp.get("hash"):
                fav_hashes.append(f"{r_url} ({resp.get('hash')[:16]})")

        summary_rows.append(
            {
                "domain": domain,
                "scan_id": uid,
                "scan_time": info["time"],
                "submitted_url": task.get("url", ""),
                "final_url": page.get("url", ""),
                "title": meta_hash,
                "ip": page.get("ip", ""),
                "asn": page.get("asn", ""),
                "asnname": page.get("asnname", ""),
                "country": page.get("country", ""),
                "server": page.get("server", ""),
                "status": page.get("status", ""),
                "verdict_score": verdicts.get("score", 0),
                "verdict_malicious": verdicts.get("malicious", False),
                "verdict_categories": verdicts.get("categories", []),
                "tags": task.get("tags", []),
                "contacted_domains": domains,
                "link_domains": link_domains,
                "ips": ips,
                "num_hashes": len(hashes),
                "sample_urls_count": len(urls),
                "favicon_hashes": fav_hashes,
            }
        )
        for h in hashes:
            hash_to_domains[h].add(domain)
        for d in domains:
            req_domain_to_sources[d].add(domain)
        for ld in link_domains:
            link_domain_to_sources[ld].add(domain)

    out_summary = ROOT / "evidence" / "result_summary.json"
    out_summary.write_text(json.dumps(summary_rows, indent=2), encoding="utf-8")

    print("\n--- Per-Domain Key Summary ---")
    for r in summary_rows:
        print(
            f"\n* {r['domain']} ({r['scan_time']}) | status={r['status']} | "
            f"ip={r['ip']} ({r['asn']} {r['asnname']}) | malicious={r['verdict_malicious']} score={r['verdict_score']}"
        )
        print(f"  submitted: {r['submitted_url']}")
        print(f"  final:     {r['final_url']}")
        print(f"  title:     {r['title']!r}")
        print(f"  contacted: {r['contacted_domains']}")
        print(f"  links:     {r['link_domains']}")
        if r["verdict_categories"]:
            print(f"  categories:{r['verdict_categories']}")
        if r["tags"]:
            print(f"  tags:      {r['tags']}")

    print("\n--- Shared Contacted Domains (appearing on >=2 scanned domains) ---")
    for d, srcs in sorted(req_domain_to_sources.items(), key=lambda x: (-len(x[1]), x[0])):
        if len(srcs) >= 2:
            print(f"  {d} -> {len(srcs)} domains: {sorted(srcs)}")

    print("\n--- Shared Link Domains (appearing on >=2 scanned domains) ---")
    for d, srcs in sorted(link_domain_to_sources.items(), key=lambda x: (-len(x[1]), x[0])):
        if len(srcs) >= 2:
            print(f"  {d} -> {len(srcs)} domains: {sorted(srcs)}")

    print("\n--- Shared Resource Hashes (appearing on >=3 scanned domains) ---")
    for h, srcs in sorted(hash_to_domains.items(), key=lambda x: (-len(x[1]), x[0])):
        if len(srcs) >= 3:
            print(f"  {h[:20]}... -> {len(srcs)} domains: {sorted(srcs)}")


if __name__ == "__main__":
    cands = collect_unique_candidates()
    fetch_result_details(cands)
