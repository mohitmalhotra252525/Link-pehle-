# Backend: Google Web Risk lookup (Vercel)

File: `api/check.js` (Vercel serverless function, no npm dependencies).

## What it does
- Accepts `POST /api/check` with JSON: `{ "url": "https://...", "consent": true }`.
- Sends only that one URL to Google Web Risk `uris.search` (threat types: MALWARE, SOCIAL_ENGINEERING, UNWANTED_SOFTWARE).
- Returns `LISTED`, `NOT_LISTED`, or `UNAVAILABLE`. It never returns "safe".

## What it does not do
- It does not open, fetch, or follow the submitted URL. Redirect inspection and page analysis need a separate isolated service.
- It does not log the URL.
- It does not send anything to Google unless `consent` is `true`.

## Setup (once)
1. Vercel dashboard → project → **Settings → Environment Variables**.
2. Add `WEB_RISK_API_KEY` with the Web Risk API key. Choose Production (and Preview if needed).
3. Redeploy. Key code mein, GitHub mein, ya chat mein kabhi nahi jaani chahiye.
4. In Google Cloud, restrict the key to the **Web Risk API** only.

## Test (after deploy)
```
curl -X POST https://<your-vercel-domain>/api/check \
  -H "Content-Type: application/json" \
  -d '{"url":"https://example.com/","consent":true}'
```
Without the key it returns `503 UNAVAILABLE` with `server_not_configured`. That is expected.

## Limits and open items
- No rate limiting yet. Add it before public use to protect the Web Risk quota.
- The Android app does not call this endpoint yet. The consent screen has to come first.
- Google terms require the advisory notice (already in the response) and the attribution text when a warning is shown.
- The Web Risk key was never tested live in this session because no key was available here. Run the curl test above after setup.
