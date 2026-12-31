# Universal Link Analysis (Phase 2.1)

Package: `com.linkpehle.universal`. Any http/https link enters the pipeline. A domain that is not in the
company registry is analysed with every check that is possible, and every check that is not possible is
listed as unavailable (never as clean).

## Layers and their real status

| Layer | Code | Status in this build |
|---|---|---|
| A. URL intelligence | `intel/` (Phase 1) | Working. Reused. Every REVIEW signal becomes a Finding. |
| B. Website identity | `intel/identity/` (Phase 2) | Working for the 5 registry companies only. |
| C. Threat intelligence | `ThreatIntel.kt` | Interface only. `NoThreatProvider` reports UNAVAILABLE. No real provider is integrated. |
| D. Redirects | `RedirectInspector.kt` | Target rules and chain analysis are working and tested. **No live fetching exists.** A chain is analysed only if a caller supplies one. |
| E. Page behaviour | `PageBehaviour.kt` | Static analysis of supplied HTML is working. **No page is ever fetched by the app.** Scripts are never run. |
| F. AI reasoning | `AiLayer.kt` | Redactor and output validator are working. AI is disabled (`NoAiExplainer`). No provider. |

## Verdicts

Evaluated by `VerdictEngine.decide` (first matching rule wins):

1. **Confirmed Threat**: a confirmed threat source lists the exact destination. Nothing else overrides this.
2. **Suspicious**: registry impersonation evidence, or two or more independent indicator groups.
3. **Verified / Expected**: registry-official domain or approved subdomain, and no indicator groups.
4. **No Known Threat**: no indicator groups, and at least one completed threat check was clean.
5. **Needs Verification**: everything else. This includes unknown domains, a single indicator, and cases with no completed check.

Indicator groups are independent: identity impersonation, URL deception, weak reputation listing,
redirect concern, page concern. Login and payment forms are informational only and form no group.

No percentages or safety scores exist anywhere in the model.

## Threat intelligence rules

- Results are `Listed`, `Clean` or `Unavailable`. Only `Listed` with scope `EXACT_URL` from a
  `CONFIRMED_SOURCE` provider counts as confirmed. Anything else is a weak signal.
- A provider that sends the URL to a third party is skipped unless `consentToExternalLookup` is true.
- A provider that throws is recorded as unavailable, and its message is not stored.

## Redirect rules (for the future isolated fetcher)

- Only http and https. No credentials in the URL. Only ports 80 and 443.
- Blocked: localhost, `.localhost`, `.local`, `.internal`, single-label hosts, `metadata` names,
  and non-public IP literals.
- `isBlockedAddress` covers loopback, private, link-local (169.254/16, including the metadata address),
  shared space 100.64/10, unique-local fc00::/7, multicast and unspecified. It must run on every
  resolved DNS address before connecting, to protect against DNS rebinding.
- Maximum 5 redirects. Loops, cross-domain changes and https-to-http downgrades are reported.

**What is missing before live inspection can be claimed:** an isolated scanning service (not a Vercel
function), DNS resolution with the address checks above, connection pinning, timeouts, a response size
limit, a MIME type allow-list, and no script execution. None of these exist yet.

## Signed registry (`intel/identity/SignedRegistry.kt`)

- Algorithm: ECDSA P-256 with SHA-256 (`SHA256withECDSA`). Chosen because Ed25519 is not available on
  Android API 26 (minSdk).
- The signature covers `LP-REGISTRY-SIG/1`, the version, the payload length and the exact payload bytes.
- Trusted keys are embedded in `EMBEDDED_TRUSTED_KEYS`. **This build embeds none**, so every signed
  update is refused (fail closed). No production signing key exists yet.
- The app holds no private key. `sign()` exists for the publisher side and is used only by tests.
- Checks in order: trusted key exists, signature present, version format, signature valid, UTF-8,
  registry parse, signed version equals REGISTRY_VERSION, no rollback, then `RegistryUpdater` rules.
- A refused update never changes the current registry.
- No download service exists.

## Privacy

- No submission to any service in this build.
- The report masks sensitive URL parameters (Phase 1).
- AI input passes through `AiRedactor` (emails, phone numbers, card-like numbers, OTP and password pairs,
  URL query values). AI output passes through `AiOutputValidator` (no unsupported "confirmed", "official",
  "redirect checked", "page contains" or safety claims; no percentages).

## Fixtures

Test-only fixtures are in `app/src/test/java/com/linkpehle/universal/FixtureProviders.kt`. They are
labelled FIXTURE, are never wired into the app, and are never presented as real threat intelligence.
