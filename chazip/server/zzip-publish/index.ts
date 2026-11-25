// zzip-publish: copies a signed Zzip release from the GitHub repository
// prantalosz-alt/zzip-releases into the public Storage bucket "zzip-updates".
//
// It trusts nothing it downloads: latest.json must carry a valid Ed25519
// signature by one of the Zzip update keys (the same keys the app checks), the
// exe must match the signed size and SHA-256, and the version must be newer than
// what the bucket already has. So calling it needs no secret: the worst a caller
// can do is make it publish a release that is already genuine.
import { createClient } from "jsr:@supabase/supabase-js@2";

const REPO = "prantalosz-alt/zzip-releases";
const BUCKET = "zzip-updates";
const KEYS = [
  "8YfUk6GyreXSyo0b35v9vG0O9fFqXEA4JsqGiYARCEo=",
  "qp/BY543JnL5rBehfBblizcf85WEQVuKDqkqcBJIyvY=",
];
const CONTEXT = new TextEncoder().encode("zzip-update-v1\n");
const MAX_EXE = 60 << 20;
const VERSION_RE = /^(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})$/;

type Manifest = { version: string; file: string; sha256: string; size: number; expires?: string };

const b64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const hex = (b: ArrayBuffer) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

async function verify(text: string): Promise<Manifest> {
  const sm = JSON.parse(text);
  const raw = b64(sm.manifest);
  const sig = b64(sm.sig);
  const msg = new Uint8Array(CONTEXT.length + raw.length);
  msg.set(CONTEXT);
  msg.set(raw, CONTEXT.length);
  let ok = false;
  for (const k of KEYS) {
    const key = await crypto.subtle.importKey("raw", b64(k), { name: "Ed25519" }, false, ["verify"]);
    if (await crypto.subtle.verify({ name: "Ed25519" }, key, sig, msg)) ok = true;
  }
  if (!ok) throw new Error("bad signature");
  const m: Manifest = JSON.parse(new TextDecoder().decode(raw));
  if (!VERSION_RE.test(m.version) || m.file !== `Zzip-${m.version}.exe` || !/^[0-9a-f]{64}$/.test(m.sha256) ||
      !(m.size > 0 && m.size <= MAX_EXE)) throw new Error("bad manifest");
  return m;
}

function newer(a: string, b: string): boolean {
  const x = a.split(".").map(Number), y = b.split(".").map(Number);
  for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] > y[i];
  return false;
}

async function fetchLimited(url: string, max: number): Promise<Uint8Array> {
  const r = await fetch(url, { redirect: "follow" });
  if (!r.ok || !r.body) throw new Error(`download failed (${r.status})`);
  const parts: Uint8Array[] = [];
  let n = 0;
  for await (const c of r.body) {
    n += c.length;
    if (n > max) throw new Error("too big");
    parts.push(c);
  }
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

Deno.serve(async (req) => {
  try {
    const version = new URL(req.url).searchParams.get("version") ?? "";
    if (!VERSION_RE.test(version)) return json(400, { ok: false, error: "version" });
    const base = `https://github.com/${REPO}/releases/download/v${version}/`;

    const manifestText = new TextDecoder().decode(await fetchLimited(base + "latest.json", 64 << 10));
    const m = await verify(manifestText);
    if (m.version !== version) return json(400, { ok: false, error: "version mismatch" });

    const sb = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
    const cur = await sb.storage.from(BUCKET).download("latest.json");
    if (cur.data) {
      try {
        const have = await verify(await cur.data.text());
        if (!newer(m.version, have.version)) return json(409, { ok: false, error: "not newer", current: have.version });
      } catch { /* unsigned or broken: replace it */ }
    }

    const exe = await fetchLimited(base + m.file, MAX_EXE);
    if (exe.length !== m.size || hex(await crypto.subtle.digest("SHA-256", exe)) !== m.sha256) {
      return json(400, { ok: false, error: "exe does not match the signed manifest" });
    }
    // exe first, then the manifest that points to it
    let up = await sb.storage.from(BUCKET).upload(m.file, exe, { upsert: true, contentType: "application/octet-stream", cacheControl: "31536000" });
    if (up.error) throw up.error;
    up = await sb.storage.from(BUCKET).upload("latest.json", new TextEncoder().encode(manifestText), { upsert: true, contentType: "application/json", cacheControl: "60" });
    if (up.error) throw up.error;
    return json(200, { ok: true, published: m.version, size: m.size });
  } catch (e) {
    return json(500, { ok: false, error: String((e as Error)?.message ?? e) });
  }
});
