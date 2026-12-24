#!/usr/bin/env python3
"""
Second-stage passive WEBINT pivot script:
  1. Dumps all unique NERSI-cluster observations from saved urlscan search JSONs.
  2. Pivots on parent/custom domains via urlscan.io search API (to spot multi-brand lure kits).
  3. Searches urlscan.io for related Nigerian fintech/grant disbursement templates.
  4. Queries RDAP (registration dates, registrars, status, nameservers) for custom domains.
  5. Queries Google DoH for current live/sinkholed/NXDOMAIN status of every domain.
  6. Queries public GitHub REST API for account/repo creation metadata of *.github.io nodes
     (strictly passive metadata; does NOT clone, fetch HTML, or execute any code).
"""

from __future__ import annotations

import json
import pathlib
import sys
import time
import urllib.parse

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import passive_collect as pc  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent
RAW = ROOT / "evidence" / "raw"

PARENT_DOMAINS = [
    "967f.xyz",
    "1r25.xyz",
    "46rf1.top",
    "h5page.xyz",
    "hjxgb.top",
    "getlnk.site",
    "nfsp.ng",
    "truly1-iure21.cfd",
    "truly2-ullam26.cfd",
    "nersi-ai.com",
]

GITHUB_NODES = [
    ("ime-wq", "nersi-fund"),
    ("txt-web333", "fg"),
    ("rehx01", "nersi"),
    ("texy3", "fg-50k"),
]


def dump_all_nersi_rows() -> list[dict]:
    seen_ids: set[str] = set()
    rows: list[dict] = []
    for fname in [
        "urlscan_nersi_url.json",
        "urlscan_nersi_title.json",
        "urlscan_txt_web333.json",
        "urlscan_relief_fund_ng.json",
        "urlscan_nfsp_ng.json",
    ]:
        fpath = RAW / fname
        if not fpath.exists():
            continue
        data = json.loads(fpath.read_text(encoding="utf-8"))
        for item in data.get("results", []):
            uid = item.get("_id", "")
            if uid in seen_ids:
                continue
            seen_ids.add(uid)
            task = item.get("task", {})
            page = item.get("page", {})
            stats = item.get("stats", {})
            rows.append(
                {
                    "scan_id": uid,
                    "scan_time": task.get("time", ""),
                    "domain": page.get("domain", ""),
                    "url": page.get("url", ""),
                    "title": str(page.get("title", "")).strip(),
                    "ip": page.get("ip", ""),
                    "asn": page.get("asn", ""),
                    "asnname": page.get("asnname", ""),
                    "country": page.get("country", ""),
                    "server": page.get("server", ""),
                    "status": page.get("status", ""),
                    "uniq_ips": stats.get("uniqIPs", ""),
                    "source_query": fname,
                    "result_url": item.get("result", ""),
                }
            )
    rows.sort(key=lambda r: r["scan_time"], reverse=True)
    out = ROOT / "evidence" / "all_seed_scans.json"
    out.write_text(json.dumps(rows, indent=2), encoding="utf-8")
    print(f"Saved {len(rows)} unique seed scans to {out}")
    domains = sorted({r["domain"] for r in rows})
    print(f"Unique domains ({len(domains)}):")
    for d in domains:
        d_rows = [r for r in rows if r["domain"] == d]
        print(
            f"  {d:42s} | scans={len(d_rows):2d} | "
            f"first={d_rows[-1]['scan_time'][:10]} | last={d_rows[0]['scan_time'][:10]} | "
            f"status={d_rows[0]['status']} | title={d_rows[0]['title']!r}"
        )
    return rows


def pivot_parent_domains() -> None:
    print("\n=== PARENT DOMAIN PIVOTS (urlscan.io) ===")
    for dom in ["967f.xyz", "1r25.xyz", "46rf1.top", "h5page.xyz", "hjxgb.top", "getlnk.site"]:
        pc.summarize_urlscan(f"pivot_{dom}", f"domain:{dom}", size=50)
        time.sleep(0.4)


def pivot_lure_templates() -> None:
    print("\n=== MULTI-BRAND LURE TEMPLATE PIVOTS (urlscan.io) ===")
    queries = [
        ("pivot_opay_relief", 'page.title:"OPay" AND (page.title:"Relief" OR page.title:"50,000" OR page.title:"Grant")'),
        ("pivot_moniepoint_relief", 'page.title:"Moniepoint" AND (page.title:"Relief" OR page.title:"50,000" OR page.title:"Grant" OR page.title:"Bonus")'),
        ("pivot_palmpay_relief", 'page.title:"PalmPay" AND (page.title:"Relief" OR page.title:"50,000" OR page.title:"Grant" OR page.title:"Bonus")'),
        ("pivot_fg_50000", 'page.title:"50,000" AND (page.title:"DISBURSEMENT" OR page.title:"Palliative" OR page.title:"Relief")'),
        ("pivot_batch_b_disburse", 'page.title:"DISBURSEMENT (Batch" OR page.title:"DECEMBER DISBURSEMENT"'),
    ]
    for label, q in queries:
        pc.summarize_urlscan(label, q, size=50)
        time.sleep(0.4)


def query_rdap() -> None:
    print("\n=== RDAP LOOKUPS ===")
    rdap_summary = []
    for dom in PARENT_DOMAINS:
        data = pc.fetch_and_archive(f"rdap_domain_{dom}", f"https://rdap.org/domain/{dom}")
        if not data:
            continue
        events = {e.get("eventAction"): e.get("eventDate") for e in data.get("events", [])}
        registrar = ""
        for ent in data.get("entities", []):
            if "registrar" in ent.get("roles", []):
                vcard = ent.get("vcardArray", [])
                if len(vcard) == 2:
                    for item in vcard[1]:
                        if item[0] == "fn":
                            registrar = item[3]
                            break
        ns = [n.get("ldhName", "") for n in data.get("nameservers", [])]
        row = {
            "domain": dom,
            "registration": events.get("registration", ""),
            "last_changed": events.get("last changed", ""),
            "expiration": events.get("expiration", ""),
            "status": data.get("status", []),
            "registrar": registrar,
            "nameservers": ns,
        }
        rdap_summary.append(row)
        print(
            f"  {dom:22s} | reg={row['registration'][:10]} | exp={row['expiration'][:10]} | "
            f"registrar={registrar!r} | status={row['status']} | ns={ns}"
        )
        time.sleep(0.4)
    (ROOT / "evidence" / "rdap_summary.json").write_text(
        json.dumps(rdap_summary, indent=2), encoding="utf-8"
    )


def query_dns(domains: list[str]) -> None:
    print("\n=== CURRENT DNS STATUS (Google DoH) ===")
    dns_rows = []
    for dom in sorted(set(domains)):
        if dom in ("",):
            continue
        rec = {"domain": dom, "A": None, "status_code": None, "answers": [], "cname": []}
        data = pc.fetch_and_archive(
            f"dns_a_{dom}", f"https://dns.google/resolve?name={urllib.parse.quote(dom)}&type=A"
        )
        if data:
            rec["status_code"] = data.get("Status")
            for ans in data.get("Answer", []):
                if ans.get("type") == 1:
                    rec["answers"].append(ans.get("data"))
                elif ans.get("type") == 5:
                    rec["cname"].append(ans.get("data"))
        dns_rows.append(rec)
        # RFC DNS status: 0=NOERROR, 2=SERVFAIL, 3=NXDOMAIN
        status_name = {0: "NOERROR", 2: "SERVFAIL", 3: "NXDOMAIN"}.get(
            rec["status_code"], str(rec["status_code"])
        )
        print(f"  {dom:42s} | {status_name:8s} | A={rec['answers']} | CNAME={rec['cname']}")
        time.sleep(0.15)
    (ROOT / "evidence" / "dns_summary.json").write_text(
        json.dumps(dns_rows, indent=2), encoding="utf-8"
    )


def query_github_metadata() -> None:
    print("\n=== GITHUB PAGES ACCOUNT & REPO METADATA (PASSIVE) ===")
    gh_rows = []
    for user, repo in GITHUB_NODES:
        u_data = pc.fetch_and_archive(f"gh_user_{user}", f"https://api.github.com/users/{user}")
        r_data = pc.fetch_and_archive(f"gh_repo_{user}_{repo}", f"https://api.github.com/repos/{user}/{repo}")
        row = {
            "user": user,
            "repo": repo,
            "user_exists": u_data is not None,
            "user_created_at": u_data.get("created_at") if u_data else None,
            "user_updated_at": u_data.get("updated_at") if u_data else None,
            "public_repos": u_data.get("public_repos") if u_data else None,
            "followers": u_data.get("followers") if u_data else None,
            "repo_exists": r_data is not None,
            "repo_created_at": r_data.get("created_at") if r_data else None,
            "repo_pushed_at": r_data.get("pushed_at") if r_data else None,
            "repo_updated_at": r_data.get("updated_at") if r_data else None,
            "repo_default_branch": r_data.get("default_branch") if r_data else None,
            "repo_size_kb": r_data.get("size") if r_data else None,
        }
        gh_rows.append(row)
        print(
            f"  {user}/{repo:12s} | user_created={row['user_created_at']} | repos={row['public_repos']} | "
            f"repo_created={row['repo_created_at']} | repo_pushed={row['repo_pushed_at']} | size={row['repo_size_kb']}KB"
        )
        time.sleep(0.3)
    (ROOT / "evidence" / "github_metadata_summary.json").write_text(
        json.dumps(gh_rows, indent=2), encoding="utf-8"
    )


if __name__ == "__main__":
    seed_rows = dump_all_nersi_rows()
    pivot_parent_domains()
    pivot_lure_templates()
    query_rdap()
    all_doms = sorted({r["domain"] for r in seed_rows})
    query_dns(all_doms)
    query_github_metadata()
