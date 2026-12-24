#!/usr/bin/env python3
"""
Builds indicators.csv from verified passive evidence JSONs and verifies every
SHA-256 hash recorded in evidence/manifest.json.
"""

from __future__ import annotations

import csv
import hashlib
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
RAW = ROOT / "evidence" / "raw"
MANIFEST = ROOT / "evidence" / "manifest.json"
OUT_CSV = ROOT / "indicators.csv"


def verify_manifest() -> tuple[int, int]:
    entries = json.loads(MANIFEST.read_text(encoding="utf-8"))
    ok = 0
    bad = 0
    for e in entries:
        p = ROOT / e["local_path"]
        if not p.exists():
            print(f"[MISSING] {e['local_path']}")
            bad += 1
            continue
        actual = hashlib.sha256(p.read_bytes()).hexdigest()
        if actual != e["sha256"]:
            print(f"[HASH MISMATCH] {e['local_path']}")
            bad += 1
        else:
            ok += 1
    print(f"Manifest integrity check: {ok} OK, {bad} FAILED (total {len(entries)})")
    if bad:
        sys.exit(1)
    return ok, bad


def load_scans() -> list[dict]:
    seen: set[str] = set()
    rows: list[dict] = []
    for fname in [
        "urlscan_nersi_url.json",
        "urlscan_nersi_title.json",
        "urlscan_txt_web333.json",
        "urlscan_relief_fund_ng.json",
        "urlscan_nfsp_ng.json",
        "pivot_getlnk.site.json",
        "pivot_opay_relief.json",
        "pivot_fg_50000.json",
        "pivot_batch_b_disburse.json",
        "pivot_fg_50k_cash.json",
        "pivot_opayreliefnig.json",
        "pivot_xmassupport.json",
    ]:
        fpath = RAW / fname
        if not fpath.exists():
            continue
        data = json.loads(fpath.read_text(encoding="utf-8"))
        for item in data.get("results", []):
            uid = item.get("_id", "")
            if uid in seen:
                continue
            seen.add(uid)
            task = item.get("task", {})
            page = item.get("page", {})
            rows.append(
                {
                    "scan_id": uid,
                    "time": task.get("time", ""),
                    "domain": page.get("domain", ""),
                    "url": page.get("url", ""),
                    "title": str(page.get("title", "")).strip(),
                    "ip": page.get("ip", ""),
                    "asn": page.get("asn", ""),
                    "status": page.get("status", ""),
                }
            )
    return rows


def load_dns() -> dict[str, dict]:
    dns_map: dict[str, dict] = {}
    for p in sorted(RAW.glob("dns_a_*.json")):
        dom = p.stem[len("dns_a_"):]
        d = json.loads(p.read_text(encoding="utf-8"))
        st = {0: "NOERROR", 2: "SERVFAIL", 3: "NXDOMAIN"}.get(d.get("Status"), str(d.get("Status")))
        a_recs = [a.get("data") for a in d.get("Answer", []) if a.get("type") == 1]
        cnames = [a.get("data") for a in d.get("Answer", []) if a.get("type") == 5]
        dns_map[dom] = {"status": st, "A": ";".join(a_recs), "CNAME": ";".join(cnames)}
    return dns_map


def load_rdap() -> dict[str, dict]:
    rdap_map: dict[str, dict] = {}
    for p in sorted(RAW.glob("rdap_domain_*.json")):
        dom = p.stem[len("rdap_domain_"):]
        data = json.loads(p.read_text(encoding="utf-8"))
        events = {e.get("eventAction"): e.get("eventDate", "") for e in data.get("events", [])}
        registrar = ""
        for ent in data.get("entities", []):
            if "registrar" in ent.get("roles", []):
                vc = ent.get("vcardArray", [])
                if len(vc) == 2:
                    for it in vc[1]:
                        if it[0] == "fn":
                            registrar = it[3]
                            break
        ns = [n.get("ldhName", "") for n in data.get("nameservers", [])]
        rdap_map[dom] = {
            "reg_date": events.get("registration", "")[:10],
            "registrar": registrar,
            "rdap_status": ";".join(data.get("status", [])),
            "ns": ";".join(ns),
        }
    return rdap_map


CLASSIFICATION = {
    "fg-nersi.pages.dev": ("Confirmed Lure (NERSI)", "CF Pages / getlnk.site", "High", "Linked via urlscan pivot domain:getlnk.site; removed (NXDOMAIN as of 2026-12-24)"),
    "fgn-nersi.pages.dev": ("Confirmed Lure (NERSI)", "CF Pages / getlnk.site", "High", "Linked via urlscan pivot domain:getlnk.site; resolves NOERROR"),
    "nersi-batch-2.pages.dev": ("Confirmed Lure (NERSI)", "CF Pages / getlnk.site", "High", "Linked via urlscan pivot domain:getlnk.site; Batch B title variant"),
    "getlnk.site": ("Shared Link Shortener", "CF Pages / getlnk.site", "High", "Path /fg-nersi-n50k returned 404; urlscan linked to 3 CF Pages lure domains"),
    "nersi-50k.pages.dev": ("Confirmed Lure (NERSI)", "CF Pages (Batch B)", "Medium", "Batch B title template match; removed (NXDOMAIN as of 2026-12-24)"),
    "nersi-50k-2.pages.dev": ("Confirmed Lure (NERSI)", "CF Pages (Dec Refresh)", "Medium", "DECEMBER DISBURSEMENT title refresh; resolves NOERROR"),
    "nersi-nig.pages.dev": ("Confirmed Lure (NERSI)", "CF Pages (FG NERSI)", "Medium", "8 scans Dec 10-23; resolves NOERROR"),
    "nersi.pages.dev": ("Confirmed Lure (NERSI)", "CF Pages (FG NERSI)", "Medium", "Exact title match; resolves NOERROR"),
    "opayrelief.967f.xyz": ("Confirmed Lure (OPay+NERSI)", "Aged-Domain / OPay", "High", "Query ?s=wa indicates WhatsApp lure; urlscan links to opayreliefnig.pages.dev; parent reg 2026-05-29 (Alibaba/HiChina)"),
    "opayreliefnig.pages.dev": ("Confirmed Lure (OPay+NERSI)", "Aged-Domain / OPay", "High", "Linked from opayrelief.967f.xyz in urlscan; removed (NXDOMAIN as of 2026-12-24)"),
    "opaycashrelief.pages.dev": ("Confirmed Lure (OPay+NERSI)", "CF Pages / OPay", "Medium", "13 scans Dec 8-17 (incl. /ng/ & /about); removed (NXDOMAIN as of 2026-12-24)"),
    "opayrelieffund.pages.dev": ("Confirmed Lure (OPay+NERSI)", "CF Pages / OPay", "Medium", "Identical OPay NERSI title; removed (NXDOMAIN as of 2026-12-24)"),
    "nersi.1r25.xyz": ("Confirmed Lure (NERSI)", "Aged-Domain (.xyz/.top)", "High", "Parent reg 2026-06-02 (Chengdu West Dimension); behind Cloudflare; resolves NOERROR"),
    "nersi.46rf1.top": ("Confirmed Lure (NERSI)", "Aged-Domain (.xyz/.top)", "High", "Parent reg 2026-05-26 (Chengdu West Dimension); behind Cloudflare; resolves NOERROR"),
    "nersi.h5page.xyz": ("Confirmed Lure (NERSI)", "Aged-Domain (.xyz/.top)", "High", "Parent reg 2026-06-04 (Alibaba/HiChina); behind Cloudflare; resolves NOERROR"),
    "nersi.hjxgb.top": ("Confirmed Lure (NERSI)", "Aged-Domain (.xyz/.top)", "High", "Parent reg 2026-05-21 (Hefei Juming); registrar client hold (domains-hold.com); NXDOMAIN"),
    "ime-wq.github.io": ("Confirmed Lure (NERSI)", "GitHub Pages", "High", "Scanned 2026-12-24T11:34Z; account created 2026-12-17; repo ime-wq/nersi-fund returns 404 (DNS wildcard still NOERROR)"),
    "txt-web333.github.io": ("Confirmed Lure (NERSI)", "GitHub Pages", "High", "6 scans Dec 5-16; account created 2026-12-02T12:10Z; repo txt-web333/fg created 68s later, pushed 2026-12-17"),
    "rehx01.github.io": ("Confirmed Lure (NERSI)", "GitHub Pages", "Medium", "Account rehx01 returns 404 on GitHub API (likely removed/suspended); wildcard DNS still NOERROR"),
    "texy3.github.io": ("Confirmed Lure (NERSI)", "GitHub Pages", "Medium", "Account texy3 returns 404 on GitHub API (likely removed/suspended); wildcard DNS still NOERROR"),
    "fg-50k-cash.github.io": ("Confirmed Lure (NERSI)", "GitHub Pages (Batch B)", "Medium", "404 on Nov 24 & 28 -> live Nov 30 -> Batch B title Dec 1; GitHub API status unconfirmed (rate-limited HTTP 403)"),
    "fg-nersi-batch-50k-transfer.blogspot.com": ("Confirmed Lure (NERSI)", "Blogspot", "Medium", "Exact title match on 2026-12-02; Blogspot CNAME always resolves NOERROR"),
    "online-nersi-fg-50k.blogspot.com": ("Confirmed Lure (NERSI)", "Blogspot", "Medium", "Exact title match on 2026-12-10; Blogspot CNAME always resolves NOERROR"),
    "nersi-fg-transfer.blogspot.com": ("Removed Lure (NERSI)", "Blogspot", "Medium", "7 scans Nov 28-Dec 17; HTTP 404 'Blog nicht gefunden.' on Dec 17; CNAME still NOERROR"),
    "end-of-year.xmassupport.online": ("Related Seasonal Lure (OPay)", "OPay Seasonal Variant", "Medium", "Parent xmassupport.online reg 2026-12-11 (Namecheap); same-day deploy; OPay N50k Christmas lure; resolves NOERROR"),
    "e-verifyid.co.za.nfsp.ng": ("Separate Prior Campaign (NFSP)", "Historical / Host Africa", "High", "Disowned domain nfsp.ng (FMYD advisory); HTTP 500 on /verifynationalID/; NXDOMAIN; shared IP 102.68.85.213 caution"),
    "nersi-ai.com": ("False Positive (Unrelated)", "Excluded", "High", "Acronym collision: 'NERSI - AI Platform for Evidence-Based Trading'; reg 2026-12-16 (Dynadot)"),
    "truly1-iure21.cfd": ("Unverified / Likely Separate TDS", "Excluded (Insufficient Link)", "Low", "Matched query string &on=NERSI only; blank title; NXDOMAIN"),
    "truly2-ullam26.cfd": ("Unverified / Likely Separate TDS", "Excluded (Insufficient Link)", "Low", "Matched query string &on=NERSI only; reg 2026-12-22 (Dynadot); NOERROR with no A record"),
    "www.relief.elite-claim.space.link-trim.com": ("Related Variant (Batch B Relief)", "Nested Subdomain / Non-CF", "Medium", "Title 'Batch B N50,000 CASH RELIEF FUND FOR ALL CITIZENS, NO BVN REQUIRED'; AS19318 InterServer (64.20.37.26); parent link-trim.com reg 2024-11-11; resolves NOERROR"),
}

PARENT_MAP = {
    "opayrelief.967f.xyz": "967f.xyz",
    "nersi.1r25.xyz": "1r25.xyz",
    "nersi.46rf1.top": "46rf1.top",
    "nersi.h5page.xyz": "h5page.xyz",
    "nersi.hjxgb.top": "hjxgb.top",
    "getlnk.site": "getlnk.site",
    "end-of-year.xmassupport.online": "xmassupport.online",
    "nersi-ai.com": "nersi-ai.com",
    "truly2-ullam26.cfd": "truly2-ullam26.cfd",
    "www.relief.elite-claim.space.link-trim.com": "link-trim.com",
}


def main() -> None:
    verify_manifest()
    scans = load_scans()
    dns_map = load_dns()
    rdap_map = load_rdap()

    by_dom: dict[str, list[dict]] = {}
    for s in scans:
        by_dom.setdefault(s["domain"], []).append(s)

    fieldnames = [
        "domain",
        "classification",
        "cluster",
        "confidence",
        "scan_count",
        "first_seen_utc",
        "last_seen_utc",
        "sample_title",
        "last_http_status",
        "last_asn",
        "dns_status_2026_12_24",
        "dns_a_or_cname",
        "parent_domain",
        "parent_reg_date",
        "parent_registrar",
        "parent_rdap_status",
        "notes",
    ]

    rows_out = []
    for dom in sorted(by_dom.keys()):
        d_scans = sorted(by_dom[dom], key=lambda x: x["time"])
        cls, cluster, conf, notes = CLASSIFICATION.get(
            dom, ("Unclassified", "Review", "Low", "")
        )
        dns = dns_map.get(dom, {"status": "NOT_CHECKED", "A": "", "CNAME": ""})
        parent = PARENT_MAP.get(dom, "")
        rdap = rdap_map.get(parent, {"reg_date": "", "registrar": "", "rdap_status": ""})
        addr = dns["A"] or dns["CNAME"]
        # Use most informative title (prefer non-404 if available)
        titles = [x["title"] for x in d_scans if x["title"]]
        sample_title = titles[-1] if titles else ""

        rows_out.append(
            {
                "domain": dom,
                "classification": cls,
                "cluster": cluster,
                "confidence": conf,
                "scan_count": len(d_scans),
                "first_seen_utc": d_scans[0]["time"],
                "last_seen_utc": d_scans[-1]["time"],
                "sample_title": sample_title,
                "last_http_status": d_scans[-1]["status"],
                "last_asn": d_scans[-1]["asn"],
                "dns_status_2026_12_24": dns["status"],
                "dns_a_or_cname": addr,
                "parent_domain": parent,
                "parent_reg_date": rdap["reg_date"],
                "parent_registrar": rdap["registrar"],
                "parent_rdap_status": rdap["rdap_status"],
                "notes": notes,
            }
        )

    with OUT_CSV.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(rows_out)

    print(f"Wrote {len(rows_out)} indicators across {len(scans)} unique urlscan records to {OUT_CSV}")
    # Quick summary counts
    from collections import Counter
    cls_counts = Counter(r["classification"] for r in rows_out)
    for k, v in sorted(cls_counts.items()):
        print(f"  {k}: {v}")
    active_lures = [
        r for r in rows_out
        if ("Lure" in r["classification"] or "Shortener" in r["classification"])
        and r["dns_status_2026_12_24"] == "NOERROR"
    ]
    nx_lures = [
        r for r in rows_out
        if ("Lure" in r["classification"] or "Shortener" in r["classification"])
        and r["dns_status_2026_12_24"] == "NXDOMAIN"
    ]
    print(f"Lure/Shortener DNS NOERROR: {len(active_lures)} | NXDOMAIN: {len(nx_lures)}")


if __name__ == "__main__":
    main()
