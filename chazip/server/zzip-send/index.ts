// zzip-send: «Στείλε με link» back end for Zzip.
//
// The server only ever sees ciphertext. Zzip encrypts the files locally with a
// random key; the key lives in the URL fragment (#id.key), which browsers never
// send to a server. This function only hands out short-lived signed Storage URLs
// for the private bucket "zzip-send" and counts downloads.
//
//   POST /create   {size, expiresIn, maxDownloads} -> {id, uploadUrl, deleteToken, expiresAt}
//   POST /meta     {id}                            -> {size, expiresAt, remaining, ready}
//   POST /download {id}                            -> {url, size, expiresAt, remaining}
//   GET  /meta?id=, GET /download?id=  (old form, kept for Zzip ≤ 2.7 and old pages;
//                                       the id ends up in request logs, so prefer POST)
//   POST /delete   {id, deleteToken}               -> {ok}
//   POST /purge  (header x-zzip-purge: secret)     -> {removed}   (pg_cron, every 15 min)
//
// verify_jwt is false (recipients are anonymous); every input is validated here.
// The table public.zzip_send has RLS on and no policies; only the service role
// (this function) reads or writes it, through SQL functions that only
// service_role may execute (see docs/linksend-design.md for the exact SQL).
// Real object sizes come from storage.objects, so the declared size is enforced
// (download refuses a mismatch; purge kills such links and removes the object).
import { createClient } from "jsr:@supabase/supabase-js@2";

const BUCKET = "zzip-send";
// Free plan: Storage's global upload limit is 50 MB, so a ciphertext may not be
// larger. On a paid plan raise this, the bucket's file_size_limit and Zzip's
// core.SendMaxCipher together (e.g. to 100 MiB + overhead).
const MAX_SIZE = 50 * 1024 * 1024;
const QUOTA = 800 * 1024 * 1024; // all live links together (free plan: 1 GB Storage)
// One IP hash may hold at most this many declared bytes in live links, so a few
// addresses cannot fill QUOTA for everyone (2.8).
const IP_QUOTA = 150 * 1024 * 1024;
// Large links live shorter: above LARGE_SIZE the expiry is capped to
// LARGE_MAX_EXPIRES (a 7-day request becomes 2 days; the reply's expiresAt says so).
const LARGE_SIZE = 10 * 1024 * 1024;
const LARGE_MAX_EXPIRES = 2 * 86400;
const MAX_BODY = 4096; // bytes of a JSON request body
const RATE_PER_HOUR = 20; // creates per IP hash per hour
const EXPIRES = [3600, 86400, 7 * 86400];
// The IP hash changes every UTC day, so the per-IP sum looks at the hashes of
// every day a live link can have been made on (today + the longest expiry).
const IP_DAYS = Math.ceil(Math.max(...EXPIRES) / 86400) + 1;
const DOWNLOADS = [1, 3, 10];
const DOWNLOAD_URL_TTL = 120; // seconds a signed download URL stays valid
// Origins of the recipient pages (web/send, web/msg on GitHub Pages). meta and
// download refuse (403) any request whose Origin header is not listed; requests
// without Origin (Zzip itself, curl) are not affected. An empty list would mean
// "any origin" (old behaviour) and is not meant for production.
const PAGE_ORIGINS: string[] = ["https://prantalosz-alt.github.io"];

const ID_RE = /^[A-Za-z0-9_-]{16}$/;
const TOKEN_RE = /^[A-Za-z0-9_-]{43}$/;

const sb = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!, {
  auth: { persistSession: false },
});

const b64url = (b: Uint8Array) => btoa(String.fromCharCode(...b)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const rand = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const hex = (b: ArrayBuffer) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
const sha256 = async (s: string) => hex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)));

function cors(req: Request, publicRoute: boolean): Record<string, string> {
  if (!publicRoute) return {};
  const origin = req.headers.get("origin") ?? "";
  const h: Record<string, string> = {
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "apikey, content-type, x-client-info, authorization",
    "Access-Control-Max-Age": "600",
    "Vary": "Origin",
  };
  if (PAGE_ORIGINS.length === 0) h["Access-Control-Allow-Origin"] = "*";
  else if (PAGE_ORIGINS.includes(origin)) h["Access-Control-Allow-Origin"] = origin;
  return h;
}

// originAllowed: no Origin header (Zzip, server-to-server) or a listed page origin.
// A foreign site's page cannot read the answers anyway (CORS), but a "simple" GET
// would still be sent and could use up a download; this refuses it before that.
function originAllowed(req: Request): boolean {
  const origin = req.headers.get("origin");
  if (origin === null) return true;
  return PAGE_ORIGINS.length === 0 || PAGE_ORIGINS.includes(origin);
}

function json(status: number, body: unknown, extra: Record<string, string> = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json",
      "cache-control": "no-store",
      "referrer-policy": "no-referrer",
      "x-content-type-options": "nosniff",
      ...extra,
    },
  });
}

// clientIP: the address Supabase's edge saw. Measured on this project with
// spoofed headers through pg_net (docs/linksend-design.md): Cloudflare sets
// cf-connecting-ip to the real peer and rejects requests that bring their own
// (error 1000); X-Forwarded-For is rebuilt by the platform as
// "<peer>,<peer>, <internal hop>" (a client's XFF is dropped), so its LAST entry
// is an internal proxy, not the client; true-client-ip passes through unchecked
// and x-real-ip is absent. So: cf-connecting-ip, else the first XFF entry.
// IPv6 addresses count per /64 (one user usually owns a whole /64).
function clientIP(req: Request): string {
  const ip = (req.headers.get("cf-connecting-ip") ?? "").trim() ||
    (req.headers.get("x-forwarded-for") ?? "").split(",")[0].trim() || "?";
  if (!ip.includes(":")) return ip;
  const [head, tail] = ip.split("::");
  const parts = head ? head.split(":") : [];
  if (tail !== undefined) {
    const rest = tail ? tail.split(":") : [];
    while (parts.length + rest.length < 8) parts.push("0");
    parts.push(...rest);
  }
  return parts.slice(0, 4).map((x) => x.toLowerCase().replace(/^0+(?=.)/, "")).join(":") + "::/64";
}

// ipHashes: the client's IP is never stored; only a salted hash that changes
// daily. [0] is today's hash (stored with a new link); the rest are the hashes
// the same IP had on the previous IP_DAYS-1 days (only used to sum its live bytes).
async function ipHashes(req: Request): Promise<string[]> {
  const salt = await sha256("zzip-send ip " + Deno.env.get("SUPABASE_SERVICE_ROLE_KEY"));
  const ip = clientIP(req);
  const now = Date.now();
  const out: string[] = [];
  for (let i = 0; i < IP_DAYS; i++) {
    const day = new Date(now - i * 86400_000).toISOString().slice(0, 10);
    out.push((await sha256(salt + "|" + day + "|" + ip)).slice(0, 32));
  }
  return out;
}

// sameHex compares two hex digests in constant time.
function sameHex(a: string, b: string): boolean {
  if (a.length !== b.length || a.length === 0) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}

// readBody reads at most MAX_BODY bytes: a declared Content-Length above it is
// refused before reading, and a body without one is read as a stream and cut
// off at MAX_BODY + 1 bytes.
async function readBody(req: Request): Promise<Record<string, unknown>> {
  const cl = req.headers.get("content-length");
  if (cl !== null && (!/^\d{1,10}$/.test(cl.trim()) || Number(cl) > MAX_BODY)) throw new Error("body");
  if (!req.body) throw new Error("body");
  const reader = req.body.getReader();
  const buf = new Uint8Array(MAX_BODY + 1);
  let n = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (n + value.length > MAX_BODY) {
      reader.cancel().catch(() => {});
      throw new Error("body");
    }
    buf.set(value, n);
    n += value.length;
  }
  let t: string;
  try {
    t = new TextDecoder("utf-8", { fatal: true }).decode(buf.subarray(0, n));
  } catch {
    throw new Error("body"); // not UTF-8
  }
  const v = JSON.parse(t);
  if (typeof v !== "object" || v === null || Array.isArray(v)) throw new Error("body");
  return v;
}

// purge (SQL zzip_send_purge) kills links whose object has the wrong size,
// forgets rows once their upload URL is dead (created + 2 h 15 min) and the
// rate-limit hour has passed, and lists objects without a live row: those are
// removed here through the Storage API.
async function purge(limit: number): Promise<number> {
  const { data, error } = await sb.rpc("zzip_send_purge", { p_limit: limit });
  if (error) throw error;
  const ids = ((data ?? []) as unknown[])
    .map((x) => typeof x === "string" ? x : String((x as Record<string, unknown>)?.zzip_send_purge ?? ""))
    .filter((x) => ID_RE.test(x));
  if (ids.length) {
    const { error: e } = await sb.storage.from(BUCKET).remove(ids);
    if (e) throw e;
  }
  return ids.length;
}

async function purgeAllowed(req: Request): Promise<boolean> {
  const got = req.headers.get("x-zzip-purge") ?? "";
  if (got.length < 32 || got.length > 256) return false;
  const { data, error } = await sb.rpc("zzip_send_purge_key_hash");
  if (error || typeof data !== "string") return false;
  return sameHex(await sha256(got), data);
}

// uploaded reports the stored object's real size, or -1 when nothing was uploaded yet.
async function uploaded(id: string): Promise<number> {
  const { data, error } = await sb.rpc("zzip_send_object_size", { p_id: id });
  if (error) throw error;
  return data === null || data === undefined ? -1 : Number(data);
}

async function create(req: Request) {
  const b = await readBody(req);
  const size = Number(b.size), maxDownloads = Number(b.maxDownloads);
  let expiresIn = Number(b.expiresIn);
  if (!Number.isInteger(size) || size < 32 || size > MAX_SIZE) return json(413, { error: "size" });
  if (!EXPIRES.includes(expiresIn) || !DOWNLOADS.includes(maxDownloads)) return json(400, { error: "params" });
  if (size > LARGE_SIZE && expiresIn > LARGE_MAX_EXPIRES) expiresIn = LARGE_MAX_EXPIRES;

  purge(20).catch(() => {}); // lazy clean-up besides pg_cron

  const id = b64url(rand(12));
  const deleteToken = b64url(rand(32));
  const hashes = await ipHashes(req);
  // SQL in server/zzip-send/migration-2.8.sql (zzip_send_create_v3).
  const { data: res, error } = await sb.rpc("zzip_send_create_v3", {
    p_id: id,
    p_expires_in: expiresIn,
    p_max: maxDownloads,
    p_size: size,
    p_token_hash: await sha256(deleteToken),
    p_ip_hash: hashes[0],
    p_ip_hashes: hashes,
    p_rate: RATE_PER_HOUR,
    p_quota: QUOTA,
    p_ip_quota: IP_QUOTA,
    p_large_size: LARGE_SIZE,
    p_large_max_expires: LARGE_MAX_EXPIRES,
  });
  if (error) throw error;
  if (res === "rate") return json(429, { error: "rate" });
  if (res === "quota") return json(507, { error: "quota" });
  // 507 too, so Zzip ≤ 2.7 shows "space is full, try later" (it is, for this sender).
  if (res === "ipquota") return json(507, { error: "ipquota" });
  if (res !== "ok") throw new Error("create: " + res);

  const { data: up, error: e2 } = await sb.storage.from(BUCKET).createSignedUploadUrl(id);
  if (e2 || !up) {
    await sb.from("zzip_send").delete().eq("id", id);
    throw e2 ?? new Error("upload url");
  }
  const expiresAt = new Date(Date.now() + expiresIn * 1000).toISOString();
  return json(200, { id, uploadUrl: up.signedUrl, deleteToken, expiresAt });
}

async function meta(req: Request, id: string) {
  const h = cors(req, true);
  const { data, error } = await sb.from("zzip_send")
    .select("size, expires, max_downloads, downloads").eq("id", id).maybeSingle();
  if (error) throw error;
  if (!data || new Date(data.expires) <= new Date()) return json(404, { error: "gone" }, h);
  const remaining = Math.max(0, data.max_downloads - data.downloads);
  if (remaining === 0) return json(404, { error: "gone" }, h);
  return json(200, { size: data.size, expiresAt: data.expires, remaining, ready: (await uploaded(id)) >= 0 }, h);
}

async function download(req: Request, id: string) {
  const h = cors(req, true);
  const got = await uploaded(id);
  if (got < 0) {
    const { data } = await sb.from("zzip_send").select("id").eq("id", id).maybeSingle();
    return data ? json(409, { error: "not ready" }, h) : json(404, { error: "gone" }, h);
  }
  // Atomic: counts the download only while one is left and the link is live.
  const { data, error } = await sb.rpc("zzip_send_take", { p_id: id });
  if (error) throw error;
  const row = Array.isArray(data) ? data[0] : data;
  if (!row) return json(404, { error: "gone" }, h);
  if (got !== Number(row.size)) {
    // Not what the sender declared: refuse it and remove it.
    await sb.storage.from(BUCKET).remove([id]);
    await sb.from("zzip_send").update({ expires: new Date().toISOString() }).eq("id", id);
    return json(404, { error: "gone" }, h);
  }
  const { data: s, error: e2 } = await sb.storage.from(BUCKET).createSignedUrl(id, DOWNLOAD_URL_TTL);
  if (e2 || !s) throw e2 ?? new Error("signed url");
  return json(200, { url: s.signedUrl, size: row.size, expiresAt: row.expires, remaining: row.remaining }, h);
}

async function del(req: Request) {
  const b = await readBody(req);
  const id = String(b.id ?? ""), tok = String(b.deleteToken ?? "");
  if (!ID_RE.test(id) || !TOKEN_RE.test(tok)) return json(400, { error: "params" });
  const { data, error } = await sb.from("zzip_send").select("delete_token_hash").eq("id", id).maybeSingle();
  if (error) throw error;
  if (!data) return json(200, { ok: true }); // already gone
  if (!sameHex(await sha256(tok), String(data.delete_token_hash))) return json(403, { error: "token" });
  await sb.storage.from(BUCKET).remove([id]);
  // Keep the row (expired) for the rate limit; purge forgets it later.
  await sb.from("zzip_send").update({ expires: new Date().toISOString() }).eq("id", id);
  return json(200, { ok: true });
}

Deno.serve(async (req) => {
  const url = new URL(req.url);
  const route = url.pathname.split("/").pop() ?? "";
  try {
    const pub = route === "meta" || route === "download";
    if (pub && !originAllowed(req)) return json(403, { error: "origin" });
    if (req.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: cors(req, pub) });
    }
    if (pub && (req.method === "GET" || req.method === "POST")) {
      // POST {id} keeps the id out of URLs (and so out of request logs);
      // GET ?id= stays for old clients and pages.
      const id = req.method === "POST" ? String((await readBody(req)).id ?? "") : url.searchParams.get("id") ?? "";
      if (!ID_RE.test(id)) return json(400, { error: "id" }, cors(req, true));
      return route === "meta" ? await meta(req, id) : await download(req, id);
    }
    if (req.method === "POST" && route === "create") return await create(req);
    if (req.method === "POST" && route === "delete") return await del(req);
    if (req.method === "POST" && route === "purge") {
      if (!(await purgeAllowed(req))) return json(403, { error: "forbidden" });
      return json(200, { removed: await purge(200) });
    }
    return json(404, { error: "route" });
  } catch (e) {
    console.error("zzip-send", route, e instanceof Error ? e.message : String(e));
    const body = e instanceof SyntaxError || (e instanceof Error && e.message === "body")
      ? [400, { error: "body" }] as const : [500, { error: "server" }] as const;
    return json(body[0], body[1], route === "meta" || route === "download" ? cors(req, true) : {});
  }
});
