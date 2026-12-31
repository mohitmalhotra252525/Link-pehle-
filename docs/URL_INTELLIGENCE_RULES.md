# URL Intelligence Engine: detection rules (Phase 1)

This document lists every deterministic rule the engine uses. Code: `app/src/main/java/com/linkpehle/intel/`.
Tests: `app/src/test/java/com/linkpehle/intel/` (rules) and `core/` (Phase 0 behaviour kept).

## Ground rules

- The engine reads link **text only**. It makes **no network requests**, no DNS lookups, no sockets.
- It never runs website JavaScript, downloads files, opens links, or follows redirects.
- Decoded (percent-encoded) content is **inspected**, never followed or trusted.
- Output is **observations with evidence**. A signal is one of two levels:
  - `NOTE` (INFO): neutral fact shown for transparency.
  - `REVIEW`: worth checking before opening. Never phrased as proof of intent.
- No safety score, percentage, or confidence value exists in the model.
- Anything not checked is listed under "Not checked", never shown as clean.
- Overall outcome: `REVIEW_SIGNALS` (any REVIEW), `OBSERVATIONS_ONLY` (only notes), `NO_LOCAL_SIGNALS`
  (meaning: no local signal found, **not** "safe"), or `INVALID` / `NOT_A_LINK` / `UNSUPPORTED_SCHEME`.
- Unknown and new domains are never labelled as scams. A new domain with no other signal gives `NO_LOCAL_SIGNALS`.
- HTTPS is not treated as proof of safety, and a brand name in a URL is never treated as proof of ownership.

## A. Parsing (`UrlParser`)

| Rule | Result |
|---|---|
| Input longer than 2048 characters | INVALID (not analysed) |
| ASCII control characters (< 0x20, 0x7F) | INVALID |
| No `scheme:` at all | NOT_A_LINK |
| Scheme other than `http`/`https` (`intent:`, `javascript:`, `ftp:`, ...) | UNSUPPORTED_SCHEME, REVIEW |
| `http:`/`https:` without `//` | INVALID |
| Port not a number, or outside 1–65535 | INVALID |
| Empty host, unclosed `[` for IPv6 | INVALID |
| Userinfo (`user:pass@`) | REVIEW "credentials in link"; username and password are hidden everywhere |
| Backslash ending the authority | REVIEW (browsers may read it as `/`) |
| Port other than 80/443 | NOTE |
| `http://` | REVIEW "not encrypted" (kept from Phase 0; a fact, not a danger verdict) |

## B. Domain structure (`PublicSuffixList`, `UrlIntelligence`)

- The **Public Suffix List** is bundled at `app/src/main/resources/psl/public_suffix_list.dat`
  (version in the file header, currently `2026-12-23`). Both ICANN and PRIVATE sections are used.
- Algorithm: standard PSL matching (exact rules, `*.` wildcards, `!` exceptions, default `*`).
- **Registrable domain** = public suffix plus one label. `irctc.co.in.example.com` → `example.com`.
- **Public-suffix look-alike** (REVIEW): a multi-label public suffix sits directly in front of the registered
  domain, e.g. `co.in` in `irctc.co.in.example.com`. The registered domain is still the part right before the suffix.
- **Login-related subdomain** (NOTE): labels such as `login`, `signin`, `secure`, `verify`, `kyc`, `otp`, ...
  Real sites use these words too.
- **Many subdomain levels** (NOTE): 4 or more. **Many hyphens** (NOTE): 4 or more in the registered label.

## C. International and character analysis

- **Punycode** `xn--` labels (NOTE). Readable form is shown. If a label cannot be decoded: REVIEW.
- **Non-ASCII (IDN)** domain (NOTE). IDNs are common and are not warnings by themselves.
- **Mixed scripts in one label** (REVIEW), e.g. Latin + Cyrillic in `pаypal`.
- **Look-alike letters** (REVIEW): characters mapped to Latin by `Registries.confusableToLatin` (partial list:
  Cyrillic, Greek, dotless i, script g). Comparison is done on a "skeleton" of the label; the label is still shown as-is.
- **Compatibility forms** (REVIEW): fullwidth or other forms that NFKC changes in the host.
- **Invisible / format / bidi / control / private-use characters** in the host (REVIEW); elsewhere in the URL (NOTE).
  They are stripped for analysis only.
- **Unusual dot characters** (`。` `．` `｡`) in the host (REVIEW). **Percent-encoded host** (REVIEW; domain analysis skipped).
- **Invalid hostnames** (INVALID): empty labels, a label starting or ending with `-`, labels over 63 characters,
  names over 253 characters, characters outside letters/digits/`-`/`_`/non-ASCII.

## D. Encoding and obfuscation (`UrlIntelligence.encodingChecks`)

- **Heavy percent-encoding** (NOTE): 25 or more `%XX` sequences. Common in non-English search terms.
- **Nested encoding** (NOTE): decoding changes the text at least twice (up to 3 layers inspected).
- **Hidden web address inside the path** (REVIEW): a decoded layer of the path contains `http(s)://host` with a different host.
- Decoding uses valid UTF-8 only. Invalid sequences stay as typed.

## E. IP addresses (`IpAddresses`)

- Strict IPv4 (4 decimal parts, no leading zeros) and IPv6 (with `::` and embedded IPv4) are parsed without DNS.
- **Obfuscated IPv4** (`3232235777`, `0xC0A80101`, `0300.0250.0.01`) is read the way browsers read it.
  Flagged REVIEW as an unusual form. The address it resolves to is classified as normal.
- Ranges:
  - REVIEW: private (10/8, 172.16/12, 192.168/16, fc00::/7), loopback (127/8, ::1), link-local (169.254/16, fe80::/10).
  - NOTE: public address (the public-IP note says it is not a warning by itself).
  - NOTE: shared (100.64/10), benchmarking (198.18/15), documentation, multicast, reserved, unspecified.
- IPv4-mapped IPv6 (`::ffff:a.b.c.d`) is classified by its IPv4 part.

## F. Shorteners (`Registries.shortenerDomains`)

- Matched on the registered domain (or host). Destination is always **UNKNOWN** in Phase 1 (`DestinationStatus.UNKNOWN`).
- NOTE only. Shorteners are often legitimate.

## G. Query parameters (`UrlIntelligence.queryChecks`)

- **Sensitive names** (REVIEW), exact or containing: `pass`, `pwd`, `pin`, `mpin`, `otp`, `cvv`, `session`, `auth`,
  `token`, `password`, `secret`, `aadhaar`, ... Only the **name and length** are reported. The value is masked in
  `displayUrl` and `normalizedUrl`.
- **Redirect-style parameters** (`next`, `url`, `redirect`, `continue`, `return`, ...) whose value is a web address:
  REVIEW if the target's registered domain differs from the link's, NOTE if it is the same site. The target is listed
  but **not visited**.
- Strong redirect names with no URL value: NOTE.
- **Web address inside an ordinary parameter**: NOTE.
- Long parameter value (over 300 characters): NOTE, value not shown. Over 25 parameters or over 1000 characters: NOTE.

## H. Brand names (`Registries.brandOfficialDomains`)

- A brand token is matched as a **whole label** (split on `.` and `-`) of the host, excluding the public suffix.
  Look-alike letters are folded first. Digits `0`→`o` and `1`→`l` are also folded (noted in the evidence).
- Only the **host** is checked, never the path or query.
- REVIEW only when the registered domain is **not** one of that brand's official domains.
  One signal per brand. Official domains or their subdomains never trigger it.
- The wording says the name "does not show who owns the site".
- The registry is a starter list (15 brands). It must be reviewed and extended before release.

## Known limitations (false positives and negatives)

- **False negatives:** the engine cannot detect a malicious site whose text looks ordinary. Reputation, page content,
  DNS, certificates, domain age, and redirect destinations are not checked in Phase 1.
- **Brand list is partial** and English-centric. A brand not in the registry is not checked.
- **Confusables table is partial.** Some look-alike characters from other alphabets are not mapped.
  `I` (capital i) vs `l` is not folded.
- **False positives:** legitimate sign-in and sharing flows use redirect parameters; legitimate multi-script or
  IDN names may trigger a mixed-script or look-alike REVIEW; some legitimate hosts use IP addresses or unusual ports.
- **Private-IP REVIEW** can fire for local-network admin pages that are legitimate.
- **PSL is a snapshot** bundled in the APK. It must be updated periodically. The version is shown in every report.
- Hindi translations are short titles only; explanations are English.

## Updating data

1. Replace `app/src/main/resources/psl/public_suffix_list.dat` with a newer copy from https://publicsuffix.org/list/public_suffix_list.dat.
   Keep the `// VERSION:` header. Run the tests.
2. Edit `Registries.kt` (shorteners, brands, sensitive names, redirect names, confusables). Add a test for each change.
3. Update this document when a rule changes.
