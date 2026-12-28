// GET  -> all shared data (viewer, editor or admin)
// POST {op:"put"|"del", kind:"days"|"orders"|"meta", id, value} (editor or admin)
// Data has no expiry: it stays until someone with edit rights deletes it.
import { guard, me, can, redis, hashToObj, body } from "./_lib.js";

const KINDS = { days: "bl:days", orders: "bl:orders", meta: "bl:meta" };
const MAX = 900 * 1024; // Upstash accepts requests up to 1 MB

export default async function handler(req, res) {
  if (!guard(res)) return;
  try {
    const u = await me(req);
    if (!u) return res.status(401).json({ error: "signed_out" });
    if (req.method === "GET") {
      const [d, o, m] = (await redis([["HGETALL", KINDS.days], ["HGETALL", KINDS.orders], ["HGETALL", KINDS.meta]])).map(hashToObj);
      return res.status(200).json({ days: d, orders: o, meta: m, me: { user: u.user, name: u.name, role: u.role } });
    }
    if (req.method !== "POST") return res.status(405).json({ error: "method" });
    if (!can(u, "editor")) return res.status(403).json({ error: "read_only" });
    const b = body(req), key = KINDS[b.kind], id = String(b.id || "");
    if (!key || !id || id.length > 200) return res.status(400).json({ error: "bad_request" });
    if (b.op === "put") {
      const json = JSON.stringify(b.value ?? null);
      if (json.length > MAX) return res.status(413).json({ error: "too_large" });
      await redis([["HSET", key, id, json]]);
    } else if (b.op === "del") await redis([["HDEL", key, id]]);
    else return res.status(400).json({ error: "bad_op" });
    return res.status(200).json({ ok: true });
  } catch (e) { return res.status(500).json({ error: "server", message: String(e.message || e) }); }
}
