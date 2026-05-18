// Local Express server: serves the VM-creation UI and proxies API calls to
// the CloudPe / Virtuozzo OpenStack endpoints so the browser doesn't hit CORS.
//
// Security: real X-Auth-Token / X-Subject-Token values never reach the
// browser. The proxy keeps them in an in-memory session map and exchanges
// them for opaque "sess_*" identifiers that the browser uses instead.

import express from "express";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

const PORT = process.env.PORT || 8888;
const app = express();

app.use(express.json({ limit: "2mb" }));
app.use(express.static(path.join(__dirname, "public")));

// ─── token session store ──────────────────────────────────────────────────
// sessionId (sess_*)  →  { token, expiresAt }
const SESSION_TTL_MS = 24 * 60 * 60 * 1000; // 24h
const tokenStore = new Map();

function newSessionId() {
  return "sess_" + crypto.randomBytes(24).toString("hex");
}
function putToken(token) {
  const id = newSessionId();
  tokenStore.set(id, { token, expiresAt: Date.now() + SESSION_TTL_MS });
  return id;
}
function getToken(id) {
  if (typeof id !== "string" || !id.startsWith("sess_")) return null;
  const entry = tokenStore.get(id);
  if (!entry) return null;
  if (entry.expiresAt < Date.now()) { tokenStore.delete(id); return null; }
  return entry.token;
}
function dropToken(id) { if (typeof id === "string") tokenStore.delete(id); }

// Periodic GC of expired entries.
setInterval(() => {
  const now = Date.now();
  for (const [id, e] of tokenStore) if (e.expiresAt < now) tokenStore.delete(id);
}, 60 * 60 * 1000).unref();

// ─── CORS proxy ────────────────────────────────────────────────────────────
// POST /api/proxy with JSON envelope: { method, url, headers?, body? }
// Returns: { status, headers, body } where body is the raw response text.
// If the caller passes X-Auth-Token = "sess_*", the proxy swaps it for the
// real token before forwarding. If the upstream response contains an
// X-Subject-Token header, that real token is stored server-side and only
// the session id is returned to the browser.
app.post("/api/proxy", async (req, res) => {
  const { method, url, headers = {}, body = null } = req.body || {};
  if (!method || !url) {
    return res.status(400).json({ error: "Bad envelope: expected { method, url, headers?, body? }" });
  }
  if (!/^https:\/\/[^/]+\//.test(url)) {
    return res.status(400).json({ error: "Only https:// URLs are allowed." });
  }

  // Swap session id → real token for any auth header the client sent.
  const outHeaders = { Accept: "application/json" };
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === "x-auth-token") {
      const real = getToken(v);
      if (!real) return res.status(401).json({ error: "Session expired or invalid. Please sign in again." });
      outHeaders[k] = real;
    } else {
      outHeaders[k] = v;
    }
  }

  let payload;
  if (body !== null && body !== undefined) {
    payload = typeof body === "string" ? body : JSON.stringify(body);
    if (!Object.keys(outHeaders).some(k => k.toLowerCase() === "content-type")) {
      outHeaders["Content-Type"] = "application/json";
    }
  }

  try {
    const upstream = await fetch(url, {
      method: method.toUpperCase(),
      headers: outHeaders,
      body: payload,
    });
    const text = await upstream.text();
    const respHeaders = {};
    upstream.headers.forEach((v, k) => { respHeaders[k.toLowerCase()] = v; });

    // If upstream issued a token, replace it with an opaque session id.
    if (respHeaders["x-subject-token"]) {
      respHeaders["x-subject-token"] = putToken(respHeaders["x-subject-token"]);
    }

    res.json({ status: upstream.status, headers: respHeaders, body: text });
  } catch (err) {
    res.status(502).json({ error: `Upstream fetch failed: ${err.message}` });
  }
});

// Optional explicit sign-out endpoint — drops the server-side token.
app.post("/api/sign-out", (req, res) => {
  dropToken(req.body && req.body.session);
  res.json({ ok: true });
});

app.listen(PORT, () => {
  console.log(`CloudPe VM UI → http://localhost:${PORT}/`);
});
