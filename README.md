# Passive WEBINT Investigation: NERSI and OPay Impersonation Infrastructure

**Collection date:** 24 December 2026 (UTC)  
**Scope:** Public-source, passive WEBINT research in a non-election context.

I put this investigation together to document suspicious websites and the infrastructure connected to them. The focus is on websites using the name of Nigeria’s ₦50,000 National Emergency Relief and Stabilisation Intervention (NERSI), along with OPay branding.

The work uses historical `urlscan.io` records, RDAP, public DNS-over-HTTPS responses and public GitHub metadata. I did not visit or interact with the suspected websites directly.

## What I reviewed

- 75 unique historical `urlscan.io` records
- 30 domains reviewed
- 65 raw API responses preserved and checked with SHA-256
- Domain registration details, DNS responses and public GitHub account/repository metadata

The indicator table separates domains linked to the observed lures from a separate earlier campaign and unrelated or unconfirmed matches. The report explains how those decisions were made.

## Main observations

- A `getlnk[.]site` shortener was observed in URL scan records alongside three NERSI-themed Cloudflare Pages destinations.
- A separate shortener, `gifmi[.]site`, was recorded with an OPay-branded NERSI destination on Cloudflare Pages. This is not evidence that the similarly branded `opayrelief[.]967f[.]xyz` domain directly redirected to that destination.
- Five custom `.xyz` and `.top` parent domains in the NERSI/OPay set were registered within a 14-day period in May and June 2026.
- Historical scans show changes in page titles and hosting across the collection period.
- DNS responses alone do not confirm that a website is live. The report treats platform wildcard DNS and API rate limits carefully.

## Files

- [`REPORT.md`](./REPORT.md): findings, link analysis, timeline and defensive recommendations.
- [`METHODOLOGY.md`](./METHODOLOGY.md): collection approach, confidence assessment and limitations.
- [`SOURCES.md`](./SOURCES.md): official NERSI references and public data sources.
- [`indicators.csv`](./indicators.csv): the 30 reviewed domains and their classifications.
- [`evidence/manifest.json`](./evidence/manifest.json): SHA-256 records for the raw API captures.
- [`evidence/raw/`](./evidence/raw/): preserved raw API responses.
- [`scripts/`](./scripts/): scripts used to collect and analyse public metadata and rebuild the indicator table.

## Check the evidence

Run:

```bash
python scripts/build_indicators.py
```

The script checks the SHA-256 values in the manifest and rebuilds `indicators.csv` from the saved evidence.

## Scope and limits

This is a passive, public-source investigation. It does not identify the people behind the domains, prove that every related site was operated by the same person or group, or establish what data a visitor may have been asked to submit. The findings are based on the records listed in this repository and the collection date above.
