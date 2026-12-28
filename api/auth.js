// POST {op:"login", user, pass} -> {token,user,name,role}; POST {op:"logout"}; GET -> current user
import { guard, login, me, redis, body, getUser, checkPassword, hashPassword, safeEqual, ADMIN_USER } from "./_lib.js";

export default async function handler(req, res) {
  if (!guard(res)) return;
  try {
    if (req.method === "GET") { const u = await me(req); return u ? res.status(200).json({ user: u.user, name: u.name, role: u.role }) : res.status(401).json({ error: "signed_out" }); }
    if (req.method !== "POST") return res.status(405).json({ error: "method" });
    const b = body(req);
    if (b.op === "login") {
      const r = await login(b.user, String(b.pass || ""));
      if (r.error) return res.status(r.error === "locked" ? 429 : 401).json(r);
      return res.status(200).json(r);
    }
    if (b.op === "password") {
      // change your own password: needs the current one
      const u = await me(req); if (!u) return res.status(401).json({ error: "signed_out" });
      const nw = String(b.new || ""); if (nw.length < 6) return res.status(400).json({ error: "bad_password", message: "At least 6 characters." });
      const [v] = await redis([["HGET", "bl:users", u.user]]); const rec = v ? JSON.parse(v) : {};
      const okOld = rec.hash ? checkPassword(String(b.old || ""), rec) : (u.user === ADMIN_USER && safeEqual(String(b.old || ""), process.env.ADMIN_PASSWORD || ""));
      if (!okOld) return res.status(401).json({ error: "bad_login", message: "Current password is wrong." });
      Object.assign(rec, hashPassword(nw), { role: rec.role || u.role, name: rec.name || u.name, created: rec.created || Date.now() });
      await redis([["HSET", "bl:users", u.user, JSON.stringify(rec)]]);
      return res.status(200).json({ ok: true });
    }
    if (b.op === "logout") { const u = await me(req); if (u) await redis([["DEL", "bl:sess:" + u.token]]); return res.status(200).json({ ok: true }); }
    return res.status(400).json({ error: "bad_op" });
  } catch (e) { return res.status(500).json({ error: "server", message: String(e.message || e) }); }
}
