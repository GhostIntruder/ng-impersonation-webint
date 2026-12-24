# Methodology, OpSec & Analytical Standards

This document defines the collection constraints, analytical rubric, verification rules, and ethical boundaries used for this self-directed WEBINT portfolio investigation.

## 1. Scope & Disclosure

- **Purpose:** Public-source portfolio sample demonstrating repeatable OSINT/WEBINT collection, pivoting, clustering, false-positive filtering, and intelligence reporting.
- **Prior work:** Commercial OSINT/WEBINT engagements conducted for prior employers/clients remain under NDA and are excluded from this repository.
- **Collection window:** Passive metadata snapshot collected on **2026-12-24 (UTC)**. Historical scan timestamps span **2026-11-24 to 2026-12-24 (UTC)**.

## 2. Strictly Passive Collection & OpSec

No suspected malicious, phishing, or impersonation host was contacted directly during collection. All telemetry was retrieved from third-party public metadata APIs:

| Source | Data Collected | Active Contact with Target? |
| --- | --- | --- |
| `urlscan.io` Search API (`/api/v1/search/`) | Historical scan timestamps, page titles, URLs, observed IPs/ASNs, HTTP status codes, and linked-domain pivot hits | No |
| `rdap.org` (RDAP) | Domain registration/expiration dates, registrar names, EPP status codes, and authoritative nameservers | No |
| Google DNS-over-HTTPS (`dns.google/resolve`) | Current `A` and `CNAME` DNS resolution state (`NOERROR`, `NXDOMAIN`) | No |
| GitHub Public REST API (`api.github.com`) | Account existence, `created_at`, `public_repos`, repository creation/push timestamps (no source cloned or executed) | No |
| Public official advisories | Ground-truth baseline for NERSI (`fmino.gov.ng`, `fmhapr.gov.ng`) and prior `nfsp.ng` disavowal notices | No |

## 3. Evidence Preservation & Reproducibility

Every raw API response saved under `evidence/raw/` is recorded in `evidence/manifest.json` with:
- Exact source query URL
- Collection timestamp (UTC, ISO-8601)
- HTTP status code and byte size
- **SHA-256 digest** of the raw bytes

Running `python scripts/build_indicators.py` verifies all SHA-256 hashes before regenerating `indicators.csv`. Any tampered or missing file causes the script to fail with a non-zero exit code.

## 4. Analytical Confidence & Link-Attribution Rubric

Inspired by standard intelligence tradecraft, each indicator is scored separately on **classification** and **confidence**:

| Confidence | Criteria |
| --- | --- |
| **High** | Corroborated by **2+ independent technical pivots** (e.g., direct `urlscan.io` cross-domain link + RDAP registration cluster, or official government disavowal + DNS/hosting record). |
| **Medium** | Exact lure-template or title match across historical scans on matching hosting ecosystems, without a direct cross-domain redirect/link record. |
| **Low** | Single ambiguous signal (e.g., query-string match only, acronym collision, or rate-limited API check). **Never** merged into confirmed campaign counts without stronger evidence. |

### Key Analytical Guardrails Applied
1. **Shared Hosting != Attribution:** Co-located domains on the same IP (e.g., `102.68.85.213` on AS327813, or Cloudflare/GitHub/Blogspot shared anycast IPs) are **never** attributed to the same operator solely by IP address.
2. **Wildcard DNS != Live Site:** `NOERROR` responses for `*.github.io` and `*.blogspot.com` resolve to platform wildcard/CNAME infrastructure even after an account or blog is deleted. Platform API or HTTP status checks are required to confirm takedown.
3. **Registrar Region != Operator Nationality:** Aged domains registered through Chinese registrars are widely resold on global bulk-domain, traffic-arbitrage, and TDS markets. This report documents the registrar cluster as an **infrastructure pattern**, not a geographic attribution claim.
4. **Rate Limits != Takedowns:** HTTP `403` rate-limit responses from the unauthenticated GitHub API are documented explicitly as *unconfirmed*, never misclassified as `404` account removals.

## 5. Ethics & Harm Minimization

- **Defanging:** Suspect domains in narrative prose are defanged where appropriate (`hxxps://`, `[.]`) inside `REPORT.md`; raw machine-readable values remain in `indicators.csv` strictly for defensive ingestion/blocklisting.
- **No PII:** No victim data, private-individual social profiles, or credentials were collected, requested, or published.
- **Defensive purpose only:** All outputs are intended for Trust & Safety teams, registrars, hosting abuse desks, fact-checkers, and security practitioners.

## 6. Known Limitations

- `urlscan.io` `/api/v1/result/<uuid>/` returned `HTTP 403` without an API key during collection, preventing automated extraction of full DOM HTML, favicon hashes, and third-party ad-network script IDs (e.g., Monetag/AdSense tags). Future work with an authenticated API key or isolated sandbox would enable code-level template hashing to determine whether the lures perform credential harvesting, WhatsApp chain-sharing, ad-arbitrage redirection, or a hybrid flow.
- `crt.sh` returned `HTTP 502` on wildcard queries during the collection window; Certificate Transparency correlation is deferred as a recommended follow-up step.
- Unauthenticated GitHub API calls hit the 60 req/hr limit on the final 3 requests (`ime-wq` re-check and `fg-50k-cash`).
