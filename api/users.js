// Admin only. GET -> list users. POST {op:"save", user, name, role, password?} / {op:"del", user}
import { guard, me, can, redis, hashToObj, hashPassword, cleanUser, ROLES, ADMIN_USER, body } from "./_lib.js";

export default async function handler(req, res) {
  if (!guard(res)) return;
  try {
    const u = await me(req);
    if (!u) return res.status(401).json({ error: "signed_out" });
    if (!can(u, "admin")) return res.status(403).json({ error: "admins_only" });
    if (req.method === "GET") {
      const [all] = await redis([["HGETALL", "bl:users"]]);
      const list = Object.entries(hashToObj(all)).filter(([user]) => user !== ADMIN_USER).map(([user, v]) => ({ user, name: v.name || "", role: v.role, created: v.created || 0, by: v.by || "" }));
      list.sort((a, b) => a.user.localeCompare(b.user));
      return res.status(200).json({ users: list, builtin: ADMIN_USER, me: u.user });
    }
    if (req.method !== "POST") return res.status(405).json({ error: "method" });
    const b = body(req), name = cleanUser(b.user);
    if (!/^[a-z0-9._@-]{2,40}$/.test(name)) return res.status(400).json({ error: "bad_user", message: "Username: 2-40 letters, digits, . _ - @" });
    if (name === ADMIN_USER) return res.status(400).json({ error: "builtin", message: "The built-in admin is set in Vercel settings." });
    if (b.op === "del") {
      if (name === u.user) return res.status(400).json({ error: "self", message: "You cannot delete your own account." });
      await redis([["HDEL", "bl:users", name]]);
      return res.status(200).json({ ok: true });
    }
    if (b.op !== "save") return res.status(400).json({ error: "bad_op" });
    if (!ROLES[b.role]) return res.status(400).json({ error: "bad_role" });
    if (name === u.user && b.role !== "admin") return res.status(400).json({ error: "self", message: "You cannot remove your own admin role." });
    const [cur] = await redis([["HGET", "bl:users", name]]);
    const old = cur ? JSON.parse(cur) : null;
    const pass = String(b.password || "");
    if (!old && pass.length < 6) return res.status(400).json({ error: "bad_password", message: "Password: at least 6 characters." });
    if (pass && pass.length < 6) return res.status(400).json({ error: "bad_password", message: "Password: at least 6 characters." });
    const rec = { ...(old || {}), name: String(b.name || "").slice(0, 80), role: b.role, created: old?.created || Date.now(), by: old?.by || u.user };
    if (pass) Object.assign(rec, hashPassword(pass));
    await redis([["HSET", "bl:users", name, JSON.stringify(rec)]]);
    return res.status(200).json({ ok: true, created: !old });
  } catch (e) { return res.status(500).json({ error: "server", message: String(e.message || e) }); }
}
