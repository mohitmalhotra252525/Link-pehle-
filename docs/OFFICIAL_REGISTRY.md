# Official Registry: evidence list

File: `app/src/main/resources/registry/official_registry.txt` (format lp-registry/1, version 2026.12.29-1)

Rules used for every entry:
- VERIFIED needs at least one official SOURCE (COMPANY_WEBSITE, OFFICIAL_ANNOUNCEMENT or REGULATOR_NOTICE) that was read on the checked date.
- PUBLIC_CORROBORATION (search results, news, third-party profiles) never verifies an entry.
- Subdomains are listed only when seen as a link or name on an official page.
- Homepage presence alone is noted, but ownership is taken from the operator statement when the page has one.
- Anything not confirmed stays PENDING. Domains are not guessed.

Checked date for all entries: 2026-12-29.

## Coverage

| Priority | Company | Status | Primary domain | Legacy / other |
|---|---|---|---|---|
| 1 | State Bank of India | VERIFIED | sbi.bank.in | sbi.co.in, onlinesbi.sbi (LEGACY) |
| 2 | HDFC Bank | VERIFIED | hdfc.bank.in | hdfcbank.com (LEGACY) |
| 3 | IRCTC | VERIFIED | irctc.co.in | irctc.com NOT approved |
| 4 | Amazon India | PENDING | amazon.in | Operator statement not re-read |
| 5 | Flipkart | VERIFIED | flipkart.com | affiliate.flipkart.com NOT approved |
| 6 | Paytm (One97 Communications Limited) | VERIFIED | paytm.com | business/tocom/connectplus only seen in search, NOT approved |
| 7 | Axis Bank Limited | VERIFIED | axis.bank.in | axisbank.com (LEGACY, redirect per filing) |
| 8 | ICICI Bank | VERIFIED | icici.bank.in | icicibank.com NOT added (no redirect page read) |
| 9 | PhonePe Limited | VERIFIED | phonepe.com | none |
| 10 | Google LLC | VERIFIED | google.com | pay.google.com NOT approved (Google Pay is under other Indian entities) |
| 11 | Microsoft Corporation | VERIFIED | microsoft.com | Paid-service entity for India not added |
| 12 | Apple Inc. | VERIFIED | apple.com | Regional entities (e.g. Apple Distribution International) NOT added |

## Evidence per entry

- **SBI**: https://sbi.bank.in/ (COMPANY_WEBSITE); https://sbi.co.in/redirect/ (OFFICIAL_ANNOUNCEMENT, migration notice); https://onlinesbi.sbi/ (COMPANY_WEBSITE, links to *.sbi.bank.in). Subdomains seen: onlinesbi, retail, yonoretail, yonobusiness. Weakness: the legacy evidence is partly secondary; the RBI circular was not re-read, so it is not used as a source.
- **HDFC Bank**: https://www.hdfc.bank.in/ , https://www.hdfc.bank.in/important-messages/all-new-website , https://www.hdfc.bank.in/now-hdfc-bank (all COMPANY_WEBSITE). Subdomain: now (NetBanking). hdfcbank.com is LEGACY.
- **IRCTC**: https://www.irctc.co.in/nget/train-search (footer: www.irctc.co.in, designed and hosted by CRIS). Corroboration only: irctctourism.com about page (PUBLIC_CORROBORATION). Weakness: a single official source.
- **Amazon India**: PENDING. The Conditions of Use page was seen only in a search result and the re-fetch failed. Not used for identity decisions.
- **Flipkart**: https://seller.flipkart.com/seller-blog/terms-of-use (names Flipkart Internet Private Limited as owner of www.flipkart.com and seller.flipkart.com); https://www.flipkart.com/.
- **Paytm**: https://paytm.com/company/terms-and-conditions (names One97 Communications Limited as operator of paytm.com).
- **Axis Bank**: BSE filing AXIS/CO/CS/380/2025-26, 31 Oct 2025 (OFFICIAL_ANNOUNCEMENT): website changed from www.axisbank.com to www.axis.bank.in, with automatic redirect. https://www.axis.bank.in/ (COMPANY_WEBSITE). Subdomains seen as homepage links: application, leap, juno.
- **ICICI Bank**: https://www.icici.bank.in/ (COMPANY_WEBSITE). Subdomain seen: retailnetbanking (block-card link). Legal entity name not on the page read, so the display name "ICICI Bank" is used.
- **PhonePe**: https://www.phonepe.com/terms-conditions/general/ (names PhonePe Limited, Bengaluru registered office, and www.phonepe.com as the website).
- **Google**: https://policies.google.com/terms (service provider: Google LLC, and "Google" means Google LLC and its affiliates).
- **Microsoft**: https://www.microsoft.com/en-in/servicesagreement, section 10(d): Microsoft Corporation is the contracting entity for free Services in Asia. Sections 4 name support.microsoft.com and learn.microsoft.com. Limitation: paid Services in India are contracted with Microsoft Regional Sales Pte Ltd (Singapore), which is not added.
- **Apple**: https://www.apple.com/legal/internet-services/terms/site.html ("The Site is the property of Apple Inc.").

## Not used as evidence

Search snippets, news articles, company-profile sites (for example thecompanycheck.com), Wikipedia, LinkedIn, and blogs. They can suggest where to look but cannot verify an entry.

## Known limits

- The registry covers 12 brands. Other brands are not checked by the identity engine.
- Production records come from official pages only. Tests use FIXTURE records with `.example` domains and invented companies, and are labelled as fixtures.
- Entries expire after `valid_until` (2027-06-30). They must be re-checked before the registry is updated.
- A signed registry update needs a trusted public key embedded in the app. EMBEDDED_TRUSTED_KEYS is currently empty, so signed updates are refused in this build.
