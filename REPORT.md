# Passive WEBINT Investigation: Multi-Platform Impersonation of Nigeria's NERSI ₦50,000 Relief Programme

**Author:** Omonivie Cynthia Jatto  
**Date:** 2026-12-24 (UTC)  
**Classification:** Public / Defensive OSINT Study (TLP:CLEAR)  
**Primary Dataset:** 75 unique `urlscan.io` records, 10 domain RDAP records (+ 1 IP RDAP record), 30 Google DoH DNS checks, public GitHub REST metadata, and 65 SHA-256-hashed raw captures.

---

## 1. Executive Summary

Between **2026-11-24 and 2026-12-24**, threat actors or traffic-monetization operators ran a sustained, multi-platform impersonation wave abusing the name of Nigeria's **National Emergency Relief and Stabilisation Intervention (NERSI)**—a legitimate Federal Government ₦50,000 cash-relief programme administered by the Federal Ministry of Humanitarian Affairs and Poverty Reduction (`fmhapr.gov.ng`).

According to official guidance published by Nigeria's **Federal Ministry of Information and National Orientation (`fmino.gov.ng`)**, NERSI has **no public application portal or registration form**: beneficiaries are selected automatically from the National Social Register and notified via SMS through five authorized digital financial service providers (ALAT by Wema Bank `*945*23#`, MoMo PSB `*671*0#`, NairaGram `*726*00#`, OPay `*955*20#`, and Moniepoint `*5573*27#`), with an official helpline of `0700-022-2222`.

Every third-party web portal advertising an online "FG NERSI ₦50,000 DISBURSEMENT" or "OPay ₦50,000 NERSI Relief Support Funds" claim is therefore unauthorized. This investigation maps **26 confirmed or closely related lure/distribution domains**, documents **two direct cross-domain technical pivots**, identifies a **14-day aged-domain registration cluster**, tracks **platform takedown resilience and DNS survival**, and filters out **3 unrelated or unconfirmed false positives**—all strictly passively, without making a single request to a suspect host.

---

## 2. Official Baseline vs. Lure Taxonomy

| Attribute | Official NERSI Channel (`fmino.gov.ng` / `fmhapr.gov.ng`) | Observed Lure Ecosystem |
| --- | --- | --- |
| Application portal | **None** (automatic selection from National Social Register) | Public web portals hosted on `.pages.dev`, `.github.io`, `.blogspot.com`, `.xyz`, `.top`, `.online`, nested `.com` |
| Official domains | `.gov.ng` ministries & verified partner apps/shortcodes | Free PaaS/blogging hosts and newly/bulk-registered non-`.gov.ng` TLDs |
| Payment/consent flow | Provider SMS + official USSD shortcodes | WhatsApp-seeded URLs (e.g., `?s=wa`), urgency refreshes (`Batch B`, `DECEMBER DISBURSEMENT`, `NO BVN REQUIRED`) |
| Official helpline | `0700-022-2222` / `Nersi@fmhapr.gov.ng` | Unauthorized brand co-opting (Federal Government + **OPay** seasonal/relief branding) |

---

## 3. Infrastructure Link Analysis

```mermaid
flowchart LR
    subgraph Shortener["Shared Distribution Pivot"]
        G["getlnk[.]site/fg-nersi-n50k\n(Reg 2026-12-02, Cloudflare)"]
    end

    subgraph CFPages["Cloudflare Pages Cluster"]
        CF1["fg-nersi[.]pages[.]dev\n[NXDOMAIN]"]
        CF2["nersi-batch-2[.]pages[.]dev\n[Batch B | NOERROR]"]
        CF3["fgn-nersi[.]pages[.]dev\n[NOERROR]"]
        CF4["nersi-nig[.]pages[.]dev\n[8 scans | NOERROR]"]
        CF5["nersi-50k-2[.]pages[.]dev\n[Dec refresh | NOERROR]"]
        CF6["nersi-50k[.]pages[.]dev\n[Batch B | NXDOMAIN]"]
        CF7["nersi[.]pages[.]dev\n[NOERROR]"]
    end

    subgraph Aged["Aged-Domain Cluster (Reg 2026-05-21 to 2026-06-04)"]
        A1["opayrelief[.]967f[.]xyz/?s=wa\n(HiChina | NOERROR)"]
        A2["nersi[.]h5page[.]xyz\n(HiChina | NOERROR)"]
        A3["nersi[.]1r25[.]xyz\n(West.cn | NOERROR)"]
        A4["nersi[.]46rf1[.]top\n(West.cn | NOERROR)"]
        A5["nersi[.]hjxgb[.]top\n(Juming | CLIENT HOLD)"]
    end

    subgraph OPay["OPay Co-Branded Cluster"]
        O1["opayreliefnig[.]pages[.]dev\n[NXDOMAIN]"]
        O2["opaycashrelief[.]pages[.]dev\n[13 scans | NXDOMAIN]"]
        O3["opayrelieffund[.]pages[.]dev\n[NXDOMAIN]"]
        O4["end-of-year[.]xmassupport[.]online\n(Namecheap 2026-12-11 | NOERROR)"]
    end

    subgraph GHPages["GitHub Pages Cluster"]
        GH1["ime-wq[.]github[.]io/nersi-fund/\n(2026-12-24 | repo 404)"]
        GH2["txt-web333[.]github[.]io/fg/\n(acct 2026-12-02 | live)"]
        GH3["rehx01[.]github[.]io/nersi/\n(acct 404)"]
        GH4["texy3[.]github[.]io/fg-50k/\n(acct 404)"]
        GH5["fg-50k-cash[.]github[.]io/fg-50k/\n(Batch B | API 403)"]
    end

    subgraph Blog["Blogspot Cluster"]
        B1["nersi-fg-transfer[.]blogspot[.]com\n[HTTP 404]"]
        B2["fg-nersi-batch-50k-transfer[.]blogspot[.]com\n[NOERROR]"]
        B3["online-nersi-fg-50k[.]blogspot[.]com\n[NOERROR]"]
    end

    subgraph Separate["Excluded / Separate"]
        S1["nersi-ai[.]com\n(False Positive)"]
        S2["truly1-iure21[.]cfd\ntruly2-ullam26[.]cfd\n(Unverified TDS)"]
        S3["e-verifyid[.]co[.]za[.]nfsp[.]ng\n(Prior NFSP Campaign | NXDOMAIN)"]
    end

    G -->|"urlscan direct link"| CF1
    G -->|"urlscan direct link"| CF2
    G -->|"urlscan direct link"| CF3
    A1 -->|"urlscan direct link"| O1

    CF2 -.->|"Batch B title"| CF6
    CF2 -.->|"Batch B title"| GH5
    A1 -.->|"OPay NERSI title"| O2
    A1 -.->|"OPay NERSI title"| O3
    O2 -.->|"OPay ₦50k theme"| O4

    classDef dead stroke-dasharray: 5 5
    class CF1,CF6,O1,O2,O3,A5,B1,S3 dead
```

*Solid arrows denote **direct technical links** observed in `urlscan.io` pivot queries. Dashed arrows denote **thematic/template correlation** (Medium confidence). Dashed-border nodes are confirmed removed, `NXDOMAIN`, `client hold`, or HTTP `404`.*

---

## 4. Core Findings

### Finding 1 — Direct Cross-Domain Distribution Pivot (`getlnk[.]site`)
- **Evidence:** `urlscan.io` pivot query `domain:getlnk.site` returned `getlnk[.]site/fg-nersi-n50k` (registered `2026-12-02` via Cloudflare, Inc., returning `404 Link Not Found` at scan time `2026-12-02T08:00:14Z`) alongside **three separate `*.pages.dev` lure hosts**:
  - `fg-nersi[.]pages[.]dev` (scanned Dec 4–6; now **`NXDOMAIN`**)
  - `nersi-batch-2[.]pages[.]dev` (scanned Dec 10; still **`NOERROR`**)
  - `fgn-nersi[.]pages[.]dev` (scanned Dec 10; still **`NOERROR`**)
- **Assessment (High Confidence):** All three Cloudflare Pages sites were distributed through a shared shortener domain. Using a disposable redirect layer allows operators to rotate landing pages as individual `*.pages.dev` subdomains are taken down—directly visible in the survival of `nersi-batch-2` and `fgn-nersi` after `fg-nersi` went `NXDOMAIN`.

### Finding 2 — Direct Pivot Connecting Aged `.xyz` Domain to OPay-Branded Lure (`opayrelief[.]967f[.]xyz`)
- **Evidence:** `urlscan.io` pivot query `domain:opayreliefnig.pages.dev` returned `opayrelief[.]967f[.]xyz/?s=wa` (first scanned `2026-11-29T09:16:48Z`, rescanned `2026-12-23T06:48:45Z`), directly linking the custom `.xyz` subdomain to `opayreliefnig[.]pages[.]dev` (scanned Nov 30 – Dec 2; now **`NXDOMAIN`**).
- **Distribution Signal:** The query parameter **`?s=wa`** is consistent with source-tracking for **WhatsApp** broadcast distribution, corroborating independent Nigerian fact-checking reports on WhatsApp-seeded relief lures.
- **Seasonal Expansion:** A brand pivot on `page.title:"OPay"` uncovered `end-of-year[.]xmassupport[.]online` (`"🎉 ₦50,000 FROM OPay FOR CHRISTMAS & END-OF-YEAR CELEBRATION."`), registered **2026-12-11** via Namecheap and scanned live the **same day** (`2026-12-11T23:44:48Z`), illustrating rapid seasonal-lure adaptation (Medium confidence link to core NERSI wave; shared brand and ₦50,000 anchor).

### Finding 3 — 14-Day Aged-Domain Registration Cluster Behind Cloudflare
All five custom `.xyz` / `.top` parent domains serving NERSI/OPay lures share a remarkably tight RDAP registration window (**14 days**, 2026-05-21 to 2026-06-04), followed by ~6 months of dormancy before active lure deployment in late November / December 2026:

| Subdomain | Parent | Registered (UTC) | Registrar | Nameservers | RDAP Status | DNS (2026-12-24) |
| --- | --- | --- | --- | --- | --- | --- |
| `nersi[.]hjxgb[.]top` | `hjxgb[.]top` | `2026-05-21` | Hefei Juming Network Tech (`合肥聚名网络科技有限公司`) | `ns1/ns2.domains-hold.com` | **`client hold`** | **`NXDOMAIN`** |
| `nersi[.]46rf1[.]top` | `46rf1[.]top` | `2026-05-26` | Chengdu West Dimension (`成都西维数码科技有限公司`) | Cloudflare (`mario`/`sarah`) | `active` | `NOERROR` |
| `opayrelief[.]967f[.]xyz` | `967f[.]xyz` | `2026-05-29` | Alibaba Cloud / HiChina (`www.net.cn`) | Cloudflare (`louis`/`mary`) | `active` | `NOERROR` |
| `nersi[.]1r25[.]xyz` | `1r25[.]xyz` | `2026-06-02` | Chengdu West Dimension Digital Tech | Cloudflare (`dara`/`max`) | `active` | `NOERROR` |
| `nersi[.]h5page[.]xyz` | `h5page[.]xyz` | `2026-06-04` | Alibaba Cloud / HiChina (`www.net.cn`) | Cloudflare (`ram`/`surina`) | `active` | `NOERROR` |

- **Analytical Caveat:** Bulk-registered aged domains from these registrars are routinely used in **shared ad-arbitrage, traffic-distribution (TDS), and multi-region scam rental infrastructure**. This finding is **High confidence** as an *infrastructure-sourcing cluster*, but **does not** attribute operator nationality or identity.
- **Takedown Observation:** `hjxgb[.]top` demonstrates effective registrar-level abuse intervention (`client hold` + DNS parking to `domains-hold.com`), whereas the four sibling domains remain `active`.

### Finding 4 — GitHub Pages Staging-to-Iteration Lifecycle & Rapid Account Churn
Passive GitHub API metadata reveals rapid throwaway-account deployment:
- **`txt-web333`:** Account created `2026-12-02T12:10:06Z` → repo `txt-web333/fg` created **68 seconds later** (`12:11:14Z`, 7 public repos total, last pushed `2026-12-17T17:56:30Z`, 587 KB).
- **`ime-wq`:** Account created `2026-12-17T06:52:51Z` (2 public repos) → `ime-wq[.]github[.]io/nersi-fund/` scanned **2026-12-24T11:34:33Z** (`HTTP 200`, title `FG NERSI ₦50,000 DISBURSEMENT`) → repo `ime-wq/nersi-fund` returned **`HTTP 404`** within roughly **1 hour** of the scan (deleted, renamed, or made private).
- **`rehx01` & `texy3`:** Both accounts return **`HTTP 404`** on the GitHub API (consistent with suspension or deletion).
- **`fg-50k-cash`:** Historical `urlscan.io` telemetry captures **real-time staging and title iteration**: `HTTP 404 Site not found` on **Nov 24 & Nov 28** → live `HTTP 200` (`FG NERSI ₦50,000 DISBURSEMENT`) on **Nov 30** → title updated to **`(Batch B)`** on **Dec 1**. *(Note: Current GitHub API state is **unconfirmed** due to unauthenticated `HTTP 403` rate limiting—not assumed `404`.)*

### Finding 5 — Asymmetric Takedown Survival & Variant Evolution
Across the **26** confirmed/related lure and shortener domains:
- **Cloudflare Pages takedowns (partial):** **5 of 10** `*.pages.dev` hosts (`fg-nersi`, `nersi-50k`, `opaycashrelief`, `opayrelieffund`, and `opayreliefnig`) now resolve **`NXDOMAIN`**, while **5** (`fgn-nersi`, `nersi-batch-2`, `nersi-nig`, `nersi-50k-2`, `nersi`) remain `NOERROR`. Notably, **all 3** OPay-named `*.pages.dev` sites were removed—suggesting faster brand-driven abuse reporting for **OPay** than for generic `FG NERSI` names.
- **Alternative hosting outlier:** `www[.]relief[.]elite-claim[.]space[.]link-trim[.]com` (`"Batch B ₦50,000 CASH RELIEF FUND FOR ALL CITIZENS, NO BVN REQUIRED"`) operates outside Cloudflare on **AS19318 (InterServer)** (`64.20.37.26`) using multi-level subdomain nesting under `link-trim[.]com` (reg. `2024-11-11`). The **"NO BVN REQUIRED"** phrase directly counters public anti-fraud warnings about BVN harvesting.
- **Content-lifecycle refresh:** Titles progressed from generic (`FG NERSI ₦50,000 DISBURSEMENT`) → scarcity framing (`Batch B`) → calendar framing (`DECEMBER DISBURSEMENT` on Dec 19, `opay` Christmas bonus on Dec 11).

---

## 5. False-Positive Control & Analyst Traps Documented

Separating signal from noise is the defining failure mode of automated OSINT workflows. Four concrete traps were identified and handled explicitly:

1. **Acronym Collision — `nersi-ai[.]com` (Excluded, High Confidence):** Matched `page.url:nersi` and `page.title:NERSI`, registered `2026-12-16` (Dynadot), behind Cloudflare. Page title is **`"NERSI — AI Platform for Evidence-Based Trading"`**—completely unrelated to Nigeria's welfare intervention.
2. **Query-String Noise — `truly1-iure21[.]cfd` & `truly2-ullam26[.]cfd` (Excluded, Low Confidence):** Matched `page.url:nersi` solely because of URL parameter **`&on=NERSI`** (blank page titles; `truly2-ullam26[.]cfd` registered `2026-12-22` via Dynadot). Insufficient evidence to link to the grant-lure cluster; likely separate ad/TDS routing.
3. **Wildcard DNS False-Active Trap — GitHub Pages & Blogspot:** `rehx01[.]github[.]io`, `texy3[.]github[.]io`, `ime-wq[.]github[.]io`, and `nersi-fg-transfer[.]blogspot[.]com` **all still return DNS `NOERROR`** because they point to shared platform anycast/CNAME infrastructure (`185.199.108-111.153` / `blogspot.l.googleusercontent.com`). Relying on DNS alone would falsely count **already-removed** sites as live.
4. **Shared-Hosting IP Trap — Prior `nfsp[.]ng` Campaign (`102.68.85.213`, AS327813):** The separate historical campaign on `nfsp[.]ng` (disowned by Nigeria's Federal Ministry of Youth Development; subdomain `e-verifyid[.]co[.]za[.]nfsp[.]ng/verifynationalID/` logged `HTTP 500` on Nov 26 before going `NXDOMAIN`) shared IP `102.68.85.213` (Host Africa) with unrelated-by-evidence hosts such as `verifynin[.]ng`. **No attribution** is made to co-hosted sites solely on shared hosting IP.

---

## 6. Campaign Timeline (UTC)

| Date | Milestone |
| --- | --- |
| `2024-11-11` | `link-trim[.]com` registered (later observed hosting a `Batch B` nested-subdomain lure) |
| `2026-05-21` to `2026-06-04` | 5 custom `.xyz`/`.top` parent domains bulk-registered across 3 registrars (`hjxgb[.]top`, `46rf1[.]top`, `967f[.]xyz`, `1r25[.]xyz`, `h5page[.]xyz`) |
| `2026-11-24` & `2026-11-28` | `fg-50k-cash[.]github[.]io` observed `404 Site not found` (pre-deployment staging) |
| `2026-11-25` to `2026-11-27` | Prior separate `e-verifyid[.]co[.]za[.]nfsp[.]ng` campaign scanned on AS327813 (subsequently `NXDOMAIN`) |
| `2026-11-28` | `nersi-fg-transfer[.]blogspot[.]com` first observed (removed by `2026-12-17`) |
| `2026-11-29` | `opayrelief[.]967f[.]xyz/?s=wa` first scanned (OPay+NERSI co-branded WhatsApp lure) |
| `2026-11-30` to `2026-12-01` | `fg-50k-cash[.]github[.]io` goes live and iterates title to `(Batch B)` |
| `2026-12-02` | `getlnk[.]site` registered; `txt-web333` account + `txt-web333/fg` repo created 68s apart; `1r25[.]xyz`, `h5page[.]xyz`, `hjxgb[.]top` activated |
| `2026-12-04` to `2026-12-10` | `getlnk[.]site`-linked `*.pages.dev` wave (`fg-nersi`, `nersi-batch-2`, `fgn-nersi`) + `Batch B` title rollout |
| `2026-12-09` | Non-Cloudflare outlier `www[.]relief[.]elite-claim[.]space[.]link-trim[.]com` (`NO BVN REQUIRED`) observed |
| `2026-12-11` | `xmassupport[.]online` registered and deployed same day (`OPay` Christmas ₦50,000 lure) |
| `2026-12-17` | `ime-wq` GitHub account created; `txt-web333/fg` last pushed; `nersi-fg-transfer[.]blogspot[.]com` returns `404` |
| `2026-12-19` | `nersi-50k-2[.]pages[.]dev` observed with refreshed `DECEMBER DISBURSEMENT` title |
| `2026-12-23` to `2026-12-24` | `opayrelief[.]967f[.]xyz/?s=wa`, `nersi-nig[.]pages[.]dev`, and `ime-wq[.]github[.]io/nersi-fund/` still actively scanned |

---

## 7. Actionable Defensive & Trust & Safety Recommendations

1. **Registrar Escalation (Cluster-Level):** Submit coordinated abuse reports referencing the `2026-05-21` to `2026-06-04` cluster (`46rf1[.]top`, `967f[.]xyz`, `1r25[.]xyz`, `h5page[.]xyz`) citing `hjxgb[.]top` as precedent for `client hold`.
2. **Hosting / PaaS Abuse Takedowns:** Prioritize the **5 still-resolving `*.pages.dev` hosts** (`fgn-nersi`, `nersi-batch-2`, `nersi-nig`, `nersi-50k-2`, `nersi`), active repo `txt-web333/fg`, active Blogspot nodes (`fg-nersi-batch-50k-transfer`, `online-nersi-fg-50k`), and `getlnk[.]site` (cutting the redirect layer disrupts multiple downstream hosts simultaneously).
3. **Brand Protection Parity:** OPay-themed `*.pages.dev` lures showed notably higher removal rates (`3/3 NXDOMAIN`) than government-only `FG NERSI` names (`2/7 NXDOMAIN`). Automated monitoring for `NERSI` + `50,000` + `DISBURSEMENT` / `Batch B` strings—paired with ngCERT/FMHAPR notice channels—would close this gap.
4. **Follow-Up Investigation (Next Stage):** With an authenticated `urlscan.io` API key or isolated headless sandbox, extract DOM templates, favicon hashes, outbound redirect hops, and ad-network/form endpoints to classify whether active nodes perform credential/PII harvesting, WhatsApp chain-sharing, or ad-arbitrage redirection.
