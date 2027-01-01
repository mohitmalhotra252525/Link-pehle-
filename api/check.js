// Link Pehle: Google Web Risk Lookup endpoint (Vercel serverless function).
//
// What it does: sends ONE URL to Google Web Risk uris.search and returns the result.
// What it does NOT do: it never opens, fetches, or follows the submitted URL.
//
// Privacy rules enforced here:
//  - The caller must send consent=true. Without it nothing is sent to Google.
//  - Only http and https URLs are accepted (max 2048 characters).
//  - The URL is never written to logs.
//  - The API key comes only from the WEB_RISK_API_KEY environment variable.
//
// Response is always honest: LISTED, NOT_LISTED, or UNAVAILABLE (never "safe").

const WEB_RISK_ENDPOINT = "https://webrisk.googleapis.com/v1/uris:search";
const THREAT_TYPES = ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"];
const MAX_URL_LENGTH = 2048;
const TIMEOUT_MS = 5000;

function validateUrl(raw) {
  if (typeof raw !== "string" || raw.length === 0 || raw.length > MAX_URL_LENGTH) {
    return { ok: false, error: "url_invalid_length" };
  }
  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    return { ok: false, error: "url_unparseable" };
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { ok: false, error: "url_scheme_not_allowed" };
  }
  return { ok: true, url: parsed.toString() };
}

async function readBody(req) {
  if (req.body && typeof req.body === "object") return req.body;
  if (typeof req.body === "string" && req.body.length) {
    try {
      return JSON.parse(req.body);
    } catch {
      return null;
    }
  }
  return {};
}

function json(res, status, payload) {
  res.status(status).setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Cache-Control", "no-store");
  res.send(JSON.stringify(payload));
}

module.exports = async function handler(req, res) {
  if (req.method !== "POST") {
    return json(res, 405, { error: "method_not_allowed", allowed: ["POST"] });
  }

  const body = await readBody(req);
  if (body === null) {
    return json(res, 400, { error: "body_not_json" });
  }

  if (body.consent !== true) {
    return json(res, 400, {
      error: "consent_required",
      message: "The user must agree before the link is sent to Google Web Risk.",
    });
  }

  const check = validateUrl(body.url);
  if (!check.ok) {
    return json(res, 400, { error: check.error });
  }

  const apiKey = process.env.WEB_RISK_API_KEY;
  if (!apiKey) {
    return json(res, 503, {
      status: "UNAVAILABLE",
      provider: "Google Web Risk",
      reason: "server_not_configured",
      message: "Threat check is not configured. This is not a safety result.",
    });
  }

  const params = new URLSearchParams({ uri: check.url, key: apiKey });
  for (const t of THREAT_TYPES) params.append("threatTypes", t);

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  let upstream;
  try {
    upstream = await fetch(`${WEB_RISK_ENDPOINT}?${params.toString()}`, {
      method: "GET",
      signal: controller.signal,
    });
  } catch {
    clearTimeout(timer);
    return json(res, 503, {
      status: "UNAVAILABLE",
      provider: "Google Web Risk",
      reason: "provider_unreachable",
      message: "The threat check could not be completed. This is not a safety result.",
    });
  }
  clearTimeout(timer);

  if (!upstream.ok) {
    // Do not echo Google's error body, it may contain details about the key.
    return json(res, 503, {
      status: "UNAVAILABLE",
      provider: "Google Web Risk",
      reason: `provider_http_${upstream.status}`,
      message: "The threat check could not be completed. This is not a safety result.",
    });
  }

  const data = await upstream.json().catch(() => ({}));
  const types = data && data.threat && Array.isArray(data.threat.threatTypes)
    ? data.threat.threatTypes
    : [];
  const checkedAt = new Date().toISOString();

  if (types.length > 0) {
    return json(res, 200, {
      status: "LISTED",
      provider: "Google Web Risk",
      threatTypes: types,
      expireTime: data.expireTime || null,
      checkedAt,
      notice:
        "Advisory provided by Google. Google works to provide the most accurate and up-to-date information about unsafe web resources, but cannot guarantee that its information is comprehensive and error-free.",
    });
  }

  return json(res, 200, {
    status: "NOT_LISTED",
    provider: "Google Web Risk",
    threatTypes: [],
    checkedAt,
    meaning:
      "Not on Google's list at this time. This does not prove the site is safe.",
  });
};
