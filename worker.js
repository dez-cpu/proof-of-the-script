const PUBLIC = new Set(["redacted-a.invalid", "redacted-b.invalid"]);
const RESERVED = new Set(["owner", "abuse", "postmaster"]);
const HOUR = 60 * 60 * 1000;
const QUARTER = 15 * 60 * 1000;
const LIMIT = 10;

function cors() {
  return {
    "access-control-allow-origin": "*",
    "access-control-allow-methods": "GET, POST, OPTIONS",
    "access-control-allow-headers": "content-type",
  };
}
function vipList(env) {
  return String(env.VIP_DOMAINS || "")
    .split(",")
    .map((item) => item.trim().toLowerCase())
    .filter(Boolean);
}
function allowed(env) {
  return new Set([...PUBLIC, ...vipList(env)]);
}
function parseAddress(raw, env) {
  const address = String(raw || "").toLowerCase().trim();
  const at = address.lastIndexOf("@");
  if (at < 1) return null;
  const local = address.slice(0, at);
  const domain = address.slice(at + 1);
  if (!allowed(env).has(domain) || RESERVED.has(local)) return null;
  if (!/^[a-z0-9](?:[a-z0-9._-]{0,38}[a-z0-9])?$/.test(local)) return null;
  return { address, domain, vip: !PUBLIC.has(domain) };
}
function passwordOk(given, env) {
  const expected = String(env.VIP_PASSWORD || "");
  const attempt = String(given || "");
  if (!expected || attempt.length !== expected.length) return false;
  let mismatch = 0;
  for (let i = 0; i < expected.length; i++) mismatch |= expected.charCodeAt(i) ^ attempt.charCodeAt(i);
  return mismatch === 0;
}
async function human(token, env) {
  const secret = String(env.TURNSTILE_SECRET || "").trim();
  if (!token) return { ok: false, reason: "missing-token" };
  if (!secret) return { ok: false, reason: "missing-secret" };
  const body = new URLSearchParams();
  body.set("secret", secret);
  body.set("response", token);
  const response = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", { method: "POST", body });
  const data = await response.json().catch(() => ({}));
  if (data.success === true) return { ok: true };
  const reason = Array.isArray(data["error-codes"]) && data["error-codes"][0] ? data["error-codes"][0] : "rejected";
  return { ok: false, reason };
}
async function ready(env) {
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS claims (
    mailbox TEXT PRIMARY KEY,
    token TEXT NOT NULL,
    expires_at INTEGER NOT NULL
  )`).run();
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS creates (
    ip TEXT NOT NULL,
    created_at INTEGER NOT NULL
  )`).run();
}
async function ipKey(ip) {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode("salt|" + (ip || "unknown")),
  );
  return [...new Uint8Array(digest)].slice(0, 16).map((byte) => byte.toString(16).padStart(2, "0")).join("");
}
async function sweep(env) {
  const now = Date.now();
  await env.DB.prepare(
    `DELETE FROM letters WHERE mailbox IN (SELECT mailbox FROM claims WHERE expires_at <= ?)`,
  ).bind(now).run();
  await env.DB.prepare(`DELETE FROM claims WHERE expires_at <= ?`).bind(now).run();
  await env.DB.prepare(
    `DELETE FROM letters WHERE received_at < ? AND mailbox NOT IN (SELECT mailbox FROM claims)`,
  ).bind(now - HOUR).run();
  await env.DB.prepare(`DELETE FROM creates WHERE created_at <= ?`).bind(now - HOUR).run();
}

export default {
  async email(message, env) {
    const parsed = parseAddress(message.to, env);
    if (!parsed) return;
    await ready(env);
    await sweep(env);
    const active = await env.DB.prepare(
      `SELECT 1 FROM claims WHERE mailbox = ? AND expires_at > ?`,
    ).bind(parsed.address, Date.now()).first();
    if (!active) return;
    const raw = await new Response(message.raw).text();
    const body = raw.split(/\r?\n\r?\n/).slice(1).join("\n\n").slice(0, 100000);
    await env.DB.prepare(
      `INSERT INTO letters (id, mailbox, sender, subject, body, received_at)
       VALUES (?, ?, ?, ?, ?, ?)`,
    ).bind(
      crypto.randomUUID(),
      parsed.address,
      message.from || "",
      message.headers.get("subject") || "(no subject)",
      body,
      Date.now(),
    ).run();
  },
  async fetch(request, env) {
    const url = new URL(request.url);
    const headers = cors();
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers });
    await ready(env);
    await sweep(env);
    if (url.pathname === "/unlock" && request.method === "POST") {
      const payload = await request.json().catch(() => ({}));
      const check = await human(payload.token, env);
      if (!check.ok) return Response.json({ error: "captcha", reason: check.reason }, { status: 401, headers });
      if (!passwordOk(payload.password, env)) return Response.json({ error: "vip" }, { status: 403, headers });
      return Response.json({ domains: vipList(env) }, { headers });
    }
    if (url.pathname === "/claim" && request.method === "POST") {
      const payload = await request.json().catch(() => ({}));
      const parsed = parseAddress(payload.address, env);
      if (!parsed) return Response.json({ error: "bad address" }, { status: 400, headers });
      if (parsed.vip && !passwordOk(payload.password, env)) {
        return Response.json({ error: "vip" }, { status: 403, headers });
      }
      const check = await human(payload.token, env);
      if (!check.ok) return Response.json({ error: "captcha", reason: check.reason }, { status: 401, headers });
      const ip = await ipKey(request.headers.get("CF-Connecting-IP"));
      const now = Date.now();
      const used = await env.DB.prepare(
        `SELECT COUNT(*) AS n FROM creates WHERE ip = ? AND created_at > ?`,
      ).bind(ip, now - HOUR).first();
      if (Number(used && used.n) >= LIMIT) {
        return Response.json({ error: "limit" }, { status: 429, headers });
      }
      const token = crypto.randomUUID();
      const expiresAt = now + (parsed.vip ? QUARTER : HOUR);
      await env.DB.prepare(
        `INSERT INTO claims (mailbox, token, expires_at) VALUES (?, ?, ?)
         ON CONFLICT(mailbox) DO UPDATE SET token = excluded.token, expires_at = excluded.expires_at
         WHERE claims.expires_at <= ?`,
      ).bind(parsed.address, token, expiresAt, now).run();
      const row = await env.DB.prepare(
        `SELECT token, expires_at FROM claims WHERE mailbox = ?`,
      ).bind(parsed.address).first();
      if (!row || row.token !== token) return Response.json({ error: "taken" }, { status: 409, headers });
      await env.DB.prepare(`INSERT INTO creates (ip, created_at) VALUES (?, ?)`).bind(ip, now).run();
      await env.DB.prepare(`DELETE FROM letters WHERE mailbox = ? AND received_at < ?`).bind(parsed.address, now).run();
      return Response.json({ token, expiresAt: row.expires_at }, { headers });
    }
    if (url.pathname === "/inbox") {
      const parsed = parseAddress(url.searchParams.get("address"), env);
      const token = url.searchParams.get("token") || "";
      if (!parsed) return Response.json({ letters: [] }, { headers });
      const row = await env.DB.prepare(
        `SELECT token, expires_at FROM claims WHERE mailbox = ?`,
      ).bind(parsed.address).first();
      if (!row || row.token !== token || row.expires_at <= Date.now()) {
        return Response.json({ error: "reserved" }, { status: 403, headers });
      }
      const { results } = await env.DB.prepare(
        `SELECT id, sender, subject, body, received_at FROM letters
         WHERE mailbox = ? AND received_at >= ?
         ORDER BY received_at DESC LIMIT 50`,
      ).bind(parsed.address, row.expires_at - (parsed.vip ? QUARTER : HOUR)).all();
      return Response.json({ letters: results || [] }, { headers });
    }
    return Response.json({ ok: true }, { headers });
  },
  async scheduled(event, env, ctx) {
    await ready(env);
    await sweep(env);
  },
};
