// Link Pehle: proxy to the isolated scanner service (Cloud Run).
// The browser never sees the scanner token. It stays in Vercel env vars.
// Required env vars (set in Vercel, never in the repo):
//   SCANNER_URL    e.g. https://link-pehle-scanner-645473297577.asia-south1.run.app
//   SCANNER_TOKEN  same value as the Cloud Run scanner-token secret
// Privacy: consent=true is required. The URL is not logged.

const MAX_URL_LENGTH = 2048;
const TIMEOUT_MS = 20000;

function json(res, status, payload) {
  res.status(status).setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Cache-Control", "no-store");
  res.send(JSON.stringify(payload));
}

async function readBody(req) {
  if (req.body && typeof req.body === "object") return req.body;
  if (typeof req.body === "string" && req.body.length) {
    try { return JSON.parse(req.body); } catch { return null; }
  }
  return {};
}

function unavailable(res, reason) {
  return json(res, 503, {
    status: "UNAVAILABLE",
    provider: "Link Pehle scanner",
    reason,
    message: "The scan could not be completed. This is not a safety result.",
  });
}

module.exports = async function handler(req, res) {
  if (req.method !== "POST") {
    return json(res, 405, { error: "method_not_allowed", allowed: ["POST"] });
  }
  const body = await readBody(req);
  if (body === null) return json(res, 400, { error: "body_not_json" });
  if (body.consent !== true) {
    return json(res, 400, {
      error: "consent_required",
      message: "The user must agree before the link is sent for scanning.",
    });
  }
  if (typeof body.url !== "string" || body.url.length === 0 || body.url.length > MAX_URL_LENGTH) {
    return json(res, 400, { error: "url_invalid_length" });
  }

  const scannerUrl = process.env.SCANNER_URL;
  const token = process.env.SCANNER_TOKEN;
  if (!scannerUrl || !token) return unavailable(res, "server_not_configured");

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  let upstream;
  try {
    upstream = await fetch(`${scannerUrl.replace(/\/$/, "")}/scan`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Scanner-Token": token },
      body: JSON.stringify({ url: body.url, consent: true }),
      signal: controller.signal,
    });
  } catch {
    clearTimeout(timer);
    return unavailable(res, "scanner_unreachable");
  }
  clearTimeout(timer);

  if (!upstream.ok) return unavailable(res, `scanner_http_${upstream.status}`);
  const data = await upstream.json().catch(() => null);
  if (!data || typeof data.verdict !== "string") return unavailable(res, "scanner_bad_response");
  return json(res, 200, data);
};
