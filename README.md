# Nigeria Grant & Fintech Impersonation Infrastructure — Passive WEBINT Study

**Analyst:** Omonivie Cynthia Jatto  
**Collection Date:** 2026-12-24 (UTC)  
**Scope:** Strictly passive, open-source infrastructure investigation (non-election)  
**Disclosure:** Prior commercial OSINT/WEBINT engagements remain under NDA. This repository is a self-directed, public-source portfolio investigation demonstrating passive pivoting, clustering, false-positive filtering, and evidence-integrity practices.

---

## Executive Snapshot

Between **2026-11-24 and 2026-12-24**, public threat-intelligence telemetry documented a **multi-platform impersonation wave** exploiting Nigeria's legitimate **₦50,000 NERSI** cash-relief programme (*National Emergency Relief and Stabilisation Intervention*)—for which Nigeria's Federal Ministry of Information (`fmino.gov.ng`) and Federal Ministry of Humanitarian Affairs (`fmhapr.gov.ng`) explicitly confirm **there is no public registration portal**.

Using strictly passive pivots (`urlscan.io` Search API, RDAP, Google DoH DNS, and public GitHub metadata—zero active connections to suspect hosts), this study analyzed **75 unique historical scan records across 30 domains** and established:

| Metric | Count |
| --- | --- |
| Total unique domains reviewed | **30** |
| Confirmed / related NERSI, OPay, or Batch B lure domains + shortener | **26** |
| Separate prior campaign reviewed (`nfsp.ng` / Host Africa) | **1** |
| Excluded false positives / unverified TDS matches | **3** |
| Confirmed lure / shortener domains still resolving `NOERROR` (2026-12-24) | **20** *(note: includes platform wildcard DNS)* |
| Confirmed lure domains removed (`NXDOMAIN`, 2026-12-24) | **6** |
| Raw API evidence captures hashed (SHA-256) | **65** |

### Key Analytical Highlights
1. **Direct Infrastructure Pivot (`getlnk[.]site`):** Newly registered Cloudflare-backed shortener `getlnk[.]site` (reg. `2026-12-02`) links directly to **3 separate `*.pages.dev` lure hosts** (`fg-nersi`, `nersi-batch-2`, `fgn-nersi`).
2. **Direct Cross-Ecosystem Pivot (`opayrelief[.]967f[.]xyz` → `opayreliefnig[.]pages[.]dev`):** Passive `urlscan.io` pivoting directly connected the aged `.xyz` WhatsApp-tagged lure (`?s=wa`) to a now-removed Cloudflare Pages host (`NXDOMAIN`).
3. **14-Day Aged-Domain Registration Cluster:** All **5** custom `.xyz`/`.top` parent domains (`hjxgb[.]top`, `46rf1[.]top`, `967f[.]xyz`, `1r25[.]xyz`, `h5page[.]xyz`) were registered within a **14-day window (2026-05-21 to 2026-06-04)** across 3 registrars, placed behind Cloudflare, and activated on `nersi.*` / `opayrelief.*` subdomains six months later. `hjxgb[.]top` is currently under registrar **`client hold`**.
4. **False-Positive & Wildcard-DNS Discipline:** Explicitly excludes acronym collision `nersi-ai[.]com`, separates unconfirmed query-string matches (`truly1-iure21[.]cfd`, `truly2-ullam26[.]cfd`), cautions against shared-IP guilt-by-association on `102.68.85.213` (`nfsp[.]ng`), and distinguishes `NOERROR` wildcard DNS on suspended GitHub/Blogspot accounts from genuinely live infrastructure.

---

## Repository Structure

| Path | Description |
| --- | --- |
| [`REPORT.md`](./REPORT.md) | Full WEBINT investigation brief, Mermaid link-analysis graph, timeline, findings, and Trust & Safety recommendations |
| [`METHODOLOGY.md`](./METHODOLOGY.md) | Passive collection policy, confidence rubric, analytical guardrails, and known limitations |
| [`indicators.csv`](./indicators.csv) | Machine-readable table of all 30 reviewed domains, classifications, DNS state, RDAP metadata, and notes |
| [`evidence/manifest.json`](./evidence/manifest.json) | SHA-256 chain-of-custody manifest covering all raw API captures |
| [`evidence/raw/`](./evidence/raw/) | Immutable third-party API JSON snapshots |
| [`scripts/`](./scripts/) | Reproducible Python scripts for passive collection, pivoting, CSV generation, and hash verification |

## Reproduce & Verify Evidence Integrity

```bash
python scripts/build_indicators.py
```

This verifies every SHA-256 digest in `evidence/manifest.json` against `evidence/raw/` and deterministically rebuilds `indicators.csv`.
