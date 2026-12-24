# Methodology

## Scope

This is a self-directed WEBINT investigation using public information. I reviewed websites and infrastructure connected to NERSI- and OPay-branded ₦50,000 relief claims. The collection window for the saved metadata was 24 December 2026 (UTC), with historical URL scan records dating from 24 November to 24 December 2026.

I did not make direct requests to the suspected websites, submit forms, create accounts, or attempt to access private information.

## Sources used

| Source | What I used it for |
| --- | --- |
| `urlscan.io` public search records | Historical URLs, page titles, scan times, observed destinations and hosting details |
| RDAP | Domain registration dates, registrar details, nameservers and domain status |
| Google DNS-over-HTTPS | DNS answers recorded during the collection window |
| GitHub public API | Public account and repository metadata |
| Official government pages | Checking the programme details and public warnings about fake registration links |

The source links and the official NERSI baseline are listed in [`SOURCES.md`](./SOURCES.md).

## How I assessed links

I treated a relationship as stronger when a saved URL scan record showed a source URL and a different destination URL in the same scan. Similar page titles, shared hosting, domain registration dates or matching words were treated as supporting context, not proof of a direct redirect or common ownership.

I kept separate:

- domains with observed NERSI or OPay relief content;
- shortener domains recorded as sources for those pages;
- a separate earlier campaign included for context;
- unrelated or unconfirmed search matches.

A domain appearing in a search result was not enough on its own to include it as part of the same activity.

## Confidence

- **High:** A relationship is supported by a direct source-to-destination record or by more than one distinct technical observation.
- **Medium:** The relationship is supported by matching page content, timing or infrastructure, but there is no direct source-to-destination record.
- **Low / unconfirmed:** The match is based on a single ambiguous signal. It is kept separate from stronger findings.

Confidence applies to the specific relationship described. It does not identify an operator or prove that multiple sites have the same owner.

## Evidence handling

Raw API responses are saved under `evidence/raw/`. The manifest records each file’s source URL, collection time, HTTP status, byte count and SHA-256 digest. Run `python scripts/build_indicators.py` to check the saved digests and rebuild the CSV.

The manifest verifies that the saved files have not changed since the manifest was created. It does not independently prove that the original source data was accurate.

## Important limitations

- A DNS `NOERROR` response does not prove that a website is available or serving the same content. Some platforms use shared or wildcard DNS.
- An `NXDOMAIN` response only describes the DNS result at the time checked. It does not explain why a name stopped resolving.
- A GitHub API `403` response can be caused by rate limiting. It is not evidence that an account or repository was removed.
- Public scan metadata does not show every page interaction or establish whether a form collected credentials or personal information.
- Shared IP addresses, registrars or hosting providers do not prove common ownership.
- This work does not attribute the activity to a person, organisation or country.

## Safety

The investigation used public metadata and avoided direct interaction with suspected sites. No victim information, passwords, authentication tokens or private account data were intentionally collected. Domains are defanged in the report. Raw records are retained so that the analysis can be checked against the source captures.
