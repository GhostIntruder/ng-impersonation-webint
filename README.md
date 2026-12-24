# Passive WEBINT Investigation: NERSI and OPay Impersonation Infrastructure

**Collection date:** 24 December 2026 (UTC)  
**Scope:** Public-source, passive WEBINT research in a non-election context.

This investigation documents suspicious websites and infrastructure connected to Nigeria's ₦50,000 National Emergency Relief and Stabilisation Intervention (NERSI), including pages using OPay branding.

The work reviewed historical `urlscan.io` records, RDAP, public DNS-over-HTTPS responses and public GitHub metadata. I did not visit or interact with the suspected websites directly.

## What I reviewed

- 75 unique historical `urlscan.io` records
- 30 domains reviewed
- 65 raw API responses preserved and checked with SHA-256
- Domain registration details, DNS responses and public GitHub account/repository metadata

## Main observations

- A `getlnk[.]site` shortener was observed in URL scan records alongside three NERSI-themed Cloudflare Pages destinations.
- A separate shortener, `gifmi[.]site`, was recorded with an OPay-branded NERSI destination on Cloudflare Pages. The evidence does not establish that the similarly branded `opayrelief[.]967f[.]xyz` domain directly redirected to that destination.
- Five custom `.xyz` and `.top` parent domains in the NERSI/OPay set were registered within a 14-day period in May and June 2026.
- Historical scans show changes in page titles and hosting across the collection period.
- DNS responses alone do not confirm that a website is live. The report treats platform wildcard DNS and API rate limits carefully.

## Project files

- [`REPORT.md`](./REPORT.md): findings, link analysis, timeline, exclusions and limitations.
- [`METHODOLOGY.md`](./METHODOLOGY.md): collection approach, confidence assessment, evidence handling and limitations.
- [`SOURCES.md`](./SOURCES.md): official NERSI references and technical data sources.

## Scope and limits

This is a passive, public-source investigation. It does not identify the people behind the domains, prove that every related site was operated by the same person or group, or establish what data a visitor may have been asked to submit. The findings are based on the records reviewed during the collection period.
