# Passive WEBINT Investigation: NERSI and OPay Impersonation Infrastructure

**Collection date:** 24 December 2026 (UTC)  
**Classification:** Public, defensive OSINT research  
**Dataset:** 75 unique `urlscan.io` records, 30 reviewed domains, 30 DNS checks and 65 preserved raw API captures.

## 1. What I looked into

I reviewed a group of websites using the name of Nigeria’s National Emergency Relief and Stabilisation Intervention (NERSI), a Federal Government ₦50,000 relief programme. Some of the pages also used OPay branding.

The official government guidance says beneficiaries are selected from verified records. There is no public application or registration process, and people should not pay anyone or use a registration link to receive the support. The official references are listed in [`SOURCES.md`](./SOURCES.md).

I used historical URL scan records, domain registration data, public DNS responses and public GitHub metadata. I did not visit or interact with the suspected websites directly.

The review covered 30 domains. The saved records include 26 domains classified as confirmed or related NERSI/OPay lure or distribution infrastructure, one separate earlier campaign included for context, and three unrelated or unconfirmed matches. These classifications describe the available evidence, not the identity of whoever operated the sites.

## 2. Main findings

### Finding 1: A shortener was recorded with three NERSI-themed Cloudflare Pages destinations

The `urlscan.io` records for `getlnk[.]site` include scans where the source URL on that domain and the destination page URL are different. Three NERSI-themed Cloudflare Pages destinations appear in the related records:

- `fg-nersi[.]pages[.]dev`
- `nersi-batch-2[.]pages[.]dev`
- `fgn-nersi[.]pages[.]dev`

The saved scans show the pages at different points in the collection period. This supports a relationship between the shortener and those destinations in the observed scans. It does not establish who controlled them or whether every user received the same destination.

### Finding 2: A separate shortener was recorded with an OPay-branded NERSI page

A saved scan in `pivot_opayreliefnig.json` records a source URL on `gifmi[.]site` and a destination at `opayreliefnig[.]pages[.]dev`. The destination page title was **OPay ₦50,000 NERSI Relief Support Funds**.

This is the direct source-to-destination relationship shown by that record. The similarly named `opayrelief[.]967f[.]xyz` domain was also observed with OPay/NERSI wording and the query parameter `?s=wa`, but the evidence in this dataset does not show that it directly redirected to `opayreliefnig[.]pages[.]dev`. I have kept those observations separate.

The `?s=wa` parameter may be a source tag, but the parameter alone does not prove that the link was distributed through WhatsApp.

### Finding 3: Five custom parent domains were registered within 14 days

The parent domains `hjxgb[.]top`, `46rf1[.]top`, `967f[.]xyz`, `1r25[.]xyz` and `h5page[.]xyz` have RDAP registration dates between 21 May and 4 June 2026. Their related subdomains were later observed with NERSI or OPay-themed pages.

The dates are close together, but that alone does not prove common ownership or coordination. I have treated this as an infrastructure pattern rather than an attribution finding.

### Finding 4: Public GitHub metadata and historical scans show page changes

The saved records show:

- The `txt-web333` GitHub account and its `fg` repository were created close together in time.
- Historical scans of `fg-50k-cash[.]github[.]io` show an earlier not-found page, followed by a page titled **FG NERSI ₦50,000 DISBURSEMENT**, and later a **Batch B** title.
- A scan on 24 December recorded `ime-wq[.]github[.]io/nersi-fund/` serving a NERSI-themed page. The related repository API check returned `404` in the saved metadata. That response does not by itself explain whether the repository was deleted, renamed or made private.
- Other GitHub API checks returned `403` due to rate limiting. Those results are not treated as account removals.

These records show changes in public page and repository metadata. They do not establish the identity of the account operators.

### Finding 5: DNS and hosting status need to be read carefully

The DNS checks recorded 19 `NOERROR` responses and 6 `NXDOMAIN` responses for the relevant lure/shortener set represented in the generated indicator table. These are DNS results from the collection date, not a count of confirmed live or removed websites.

Some platforms use shared DNS infrastructure. A GitHub Pages or Blogspot hostname can continue to resolve even when a particular page or account is no longer available. A separate platform-level check is needed before describing a page as removed.

The saved records also show a prior `nfsp[.]ng`-related campaign on shared hosting. I have not linked unrelated sites to that campaign just because they used the same IP address.

## 3. Link analysis

The diagram shows the two source-to-destination relationships supported by the saved URL scan records. Other relationships in the investigation are based on shared page themes, timing or infrastructure and should not be read as direct redirects.

```mermaid
flowchart LR
    G["getlnk[.]site"] --> C1["fg-nersi[.]pages[.]dev"]
    G --> C2["nersi-batch-2[.]pages[.]dev"]
    G --> C3["fgn-nersi[.]pages[.]dev"]
    F["gifmi[.]site"] --> O["opayreliefnig[.]pages[.]dev"]
    X["opayrelief[.]967f[.]xyz/?s=wa"] -. "Similar OPay/NERSI theme" .-> O
```

The dotted line is a thematic relationship only. It is not a confirmed redirect.

## 4. Timeline

| Date | Observation |
| --- | --- |
| 21 May–4 June 2026 | Five custom `.xyz` and `.top` parent domains were registered. |
| 24–28 November 2026 | Historical scans recorded an early not-found state for `fg-50k-cash[.]github[.]io`. |
| 29 November 2026 | `opayrelief[.]967f[.]xyz/?s=wa` appeared in a historical scan. |
| 30 November–1 December 2026 | `fg-50k-cash[.]github[.]io` was recorded with a NERSI page and later a Batch B title. |
| 2 December 2026 | `getlnk[.]site` and the `txt-web333` GitHub account/repository appeared in the collected records. |
| 4–10 December 2026 | NERSI-themed Cloudflare Pages destinations were recorded in scans associated with `getlnk[.]site`. |
| 11 December 2026 | An OPay-themed Christmas/relief page was scanned on `xmassupport[.]online`. |
| 19 December 2026 | A NERSI December-disbursement title was recorded on `nersi-50k-2[.]pages[.]dev`. |
| 23–24 December 2026 | Further scans recorded OPay/NERSI-themed pages and the `ime-wq` GitHub Pages destination. |

## 5. Exclusions and checks

I kept three matches out of the confirmed/related set:

- `nersi-ai[.]com` used the NERSI term but its page title described an AI trading platform. The name match was not enough to connect it to the relief claims.
- `truly1-iure21[.]cfd` and `truly2-ullam26[.]cfd` matched a search through a URL parameter, without enough supporting page content to link them to this activity.
- Shared IP addresses and platform DNS responses were not treated as proof that sites had the same operator or were still serving the same page.

These checks matter because a keyword match or shared hosting record can make unrelated infrastructure look connected when it is not.

## 6. What this means for Trust & Safety teams

The records give platforms, registrars and monitoring teams a starting point for checking the listed URLs and related infrastructure. The shortener-to-destination records may help prioritise review of the distribution layer, while the aged-domain pattern and changing page titles may help with future monitoring.

Any abuse report should include the original scan records and the relevant URLs, and should distinguish direct source-to-destination evidence from similarity-based associations. The public records in this project are not a substitute for a platform's own investigation.

## 7. Limitations

This investigation does not establish who created or controlled the domains, whether all related pages belong to one campaign, or whether any particular page collected passwords, BVNs, PINs or other personal information. The saved metadata does not include a full review of page forms or all redirect behaviour. DNS results and public API errors are time-specific.

The raw captures and their SHA-256 manifest are included so the work can be checked. The hashes confirm the integrity of the saved copies, not the accuracy of every conclusion drawn from them.
