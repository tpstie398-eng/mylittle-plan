import { getStore } from "@netlify/blobs";
import { timingSafeEqual } from "node:crypto";

export const config = { path: "/api/db" };

const J = (o, s = 200) =>
  new Response(JSON.stringify(o), {
    status: s,
    headers: { "content-type": "application/json", "cache-control": "no-store" },
  });

const same = (a, b) => {
  a = String(a || "");
  b = String(b || "");
  return a.length > 0 && a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b));
};

export default async (req) => {
  if (req.method !== "POST") return J({ error: "method" }, 405);
  const raw = await req.text();
  if (raw.length > 2000000) return J({ error: "too_large" }, 413);
  let b;
  try { b = JSON.parse(raw); } catch { return J({ error: "bad_json" }, 400); }
  if (b.op === "ping") return J({ ok: true });

  const m = /^accounts\/([0-9a-f]{32})(\/media\/([A-Za-z0-9_]{1,60}))?$/.exec(String(b.path || ""));
  if (!m) return J({ error: "bad_path" }, 400);

  const store = getStore("little-plan");
  const mainKey = "accounts/" + m[1];
  const acc = await store.get(mainKey, { type: "json" });
  const authed = !!acc && same(req.headers.get("x-auth"), acc.hash);
  const d = b.data;

  // Ảnh (media): chỉ chủ tài khoản đã xác thực mới đọc/ghi được
  if (m[2]) {
    if (!authed) return J({ error: "auth" }, 403);
    const key = String(b.path);
    if (b.op === "get") {
      const v = await store.get(key, { type: "json" });
      return J({ exists: !!v, data: v || null });
    }
    if (b.op === "set" && d && typeof d.v === "string" && d.v.length <= 400000) {
      await store.setJSON(key, { v: d.v });
      return J({ ok: true });
    }
    return J({ error: "bad_op" }, 400);
  }

  // Hồ sơ tài khoản
  if (b.op === "get") {
    if (!acc) return J({ exists: false });
    // Chưa xác thực: chỉ trả tên và salt, không trả mã băm mật khẩu hay dữ liệu
    return J({ exists: true, data: authed ? acc : { name: acc.name, salt: acc.salt } });
  }

  if (b.op === "set" && !acc) {
    const ok = d && typeof d.name === "string" && d.name.length <= 40 &&
      typeof d.salt === "string" && d.salt.length <= 64 && /^[0-9a-f]{64}$/.test(d.hash || "");
    if (!ok) return J({ error: "bad_data" }, 400);
    await store.setJSON(mainKey, { name: d.name, salt: d.salt, hash: d.hash, core: "", at: 0 });
    return J({ ok: true });
  }

  if ((b.op === "set" || b.op === "update") && authed && d && typeof d.core === "string" && d.core.length <= 1500000) {
    await store.setJSON(mainKey, { ...acc, core: d.core, at: +d.at || 0 });
    return J({ ok: true });
  }

  return J({ error: "denied" }, 403);
};
