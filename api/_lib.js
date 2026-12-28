// Shared helpers for the API: Upstash Redis over REST, users, sessions and roles.
import crypto from "node:crypto";

const URL_ = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
const TOKEN = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;
export const ADMIN_USER = (process.env.ADMIN_USER || "admin").trim().toLowerCase();
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "";
export const ROLES = { viewer: 1, editor: 2, admin: 3 };
export const hasDb = () => !!(URL_ && TOKEN);
const SESSION_DAYS = 30;

export async function redis(cmds) {
  const r = await fetch(URL_ + "/pipeline", {
    method: "POST",
    headers: { Authorization: "Bearer " + TOKEN, "Content-Type": "application/json" },
    body: JSON.stringify(cmds),
  });
  if (!r.ok) throw new Error("redis " + r.status);
  const out = await r.json();
  for (const x of out) if (x.error) throw new Error("redis " + x.error);
  return out.map(x => x.result);
}
export const hashToObj = arr => { const o = {}; for (let i = 0; i + 1 < (arr || []).length; i += 2) { try { o[arr[i]] = JSON.parse(arr[i + 1]); } catch {} } return o; };

export function safeEqual(a, b) {
  const x = Buffer.from(String(a)), y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}
export function hashPassword(pass, salt = crypto.randomBytes(16).toString("hex")) {
  return { salt, hash: crypto.scryptSync(String(pass), salt, 64).toString("hex") };
}
export const checkPassword = (pass, u) => !!(u && u.salt && u.hash) && safeEqual(hashPassword(pass, u.salt).hash, u.hash);
export const cleanUser = s => String(s || "").trim().toLowerCase();

export async function getUser(name) {
  name = cleanUser(name);
  if (name === ADMIN_USER && ADMIN_PASSWORD) return { user: ADMIN_USER, name: process.env.ADMIN_NAME || ADMIN_USER.toUpperCase(), role: "admin", builtin: true };
  const [v] = await redis([["HGET", "bl:users", name]]);
  return v ? { ...JSON.parse(v), user: name } : null;
}
export async function login(name, pass) {
  name = cleanUser(name);
  const failKey = "bl:fail:" + name;
  const [fails] = await redis([["GET", failKey]]);
  if (+fails >= 10) return { error: "locked" };
  let ok = false, u = null;
  const [v] = await redis([["HGET", "bl:users", name]]);
  const stored = v ? { ...JSON.parse(v), user: name } : null;
  if (name === ADMIN_USER && ADMIN_PASSWORD) {
    // built-in admin: the password from Vercel settings, until the admin sets a new one on the site
    u = await getUser(name); ok = stored?.hash ? checkPassword(pass, stored) : safeEqual(pass, ADMIN_PASSWORD);
  } else if (stored) { u = stored; ok = checkPassword(pass, u); }
  if (!ok) { await redis([["INCR", failKey], ["EXPIRE", failKey, 900]]); return { error: "bad_login" }; }
  const token = crypto.randomBytes(32).toString("hex");
  await redis([["SET", "bl:sess:" + token, name, "EX", SESSION_DAYS * 86400], ["DEL", failKey]]);
  return { token, user: u.user, name: u.name || u.user, role: u.role };
}
// The current user from the Authorization header. Role is read fresh, so a change applies at once.
export async function me(req) {
  const m = /^Bearer ([a-f0-9]{64})$/.exec(String(req.headers.authorization || ""));
  if (!m) return null;
  const [name] = await redis([["GET", "bl:sess:" + m[1]]]);
  if (!name) return null;
  const u = await getUser(name);
  if (!u || !ROLES[u.role]) return null;
  return { user: u.user, name: u.name || u.user, role: u.role, token: m[1] };
}
export const can = (u, role) => !!u && ROLES[u.role] >= ROLES[role];
export const body = req => typeof req.body === "string" ? JSON.parse(req.body || "{}") : (req.body || {});
export function guard(res) {
  res.setHeader("Cache-Control", "no-store");
  if (!hasDb()) { res.status(503).json({ error: "no_database", message: "Connect an Upstash Redis database to this project in Vercel Storage." }); return false; }
  return true;
}
