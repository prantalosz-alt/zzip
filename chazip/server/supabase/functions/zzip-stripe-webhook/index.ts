// Stripe → Zzip Pro licence key → email (Brevo).
// Secrets: STRIPE_SECRET_KEY, STRIPE_WEBHOOK_SECRET, ZZIP_LICENSE_PRIVATE_KEY (base64 Ed25519 seed),
//          BREVO_API_KEY, SENDER_EMAIL. SUPABASE_URL / SUPABASE_SERVICE_ROLE_KEY are provided by Supabase.
import Stripe from "npm:stripe@16.12.0";
import nacl from "npm:tweetnacl@1.0.3";
import { createClient } from "npm:@supabase/supabase-js@2.45.4";

const stripe = new Stripe(Deno.env.get("STRIPE_SECRET_KEY")!, { apiVersion: "2024-06-20" });
const cryptoProvider = Stripe.createSubtleCryptoProvider();
const db = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);

const PREFIX = "ZZIP-LIC-1.";
const GRACE_DAYS = 7;

function b64url(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function signLicense(email: string, exp: number, id: string): string {
  const seed = Uint8Array.from(atob(Deno.env.get("ZZIP_LICENSE_PRIVATE_KEY")!), (c) => c.charCodeAt(0));
  const keys = nacl.sign.keyPair.fromSeed(seed);
  const payload = b64url(new TextEncoder().encode(JSON.stringify({ email, plan: "year", exp, id })));
  const sig = nacl.sign.detached(new TextEncoder().encode(PREFIX + payload), keys.secretKey);
  return PREFIX + payload + "." + b64url(sig);
}

async function sendEmail(to: string, key: string, exp: number) {
  const until = new Date(exp * 1000).toLocaleDateString("el-GR");
  const html = `<div style="font-family:Segoe UI,Arial,sans-serif;max-width:560px">
    <h2>Ευχαριστούμε για την αγορά του Zzip Pro</h2>
    <p>Η άδειά σου ισχύει έως <b>${until}</b> και ανανεώνεται αυτόματα κάθε χρόνο.</p>
    <p>Στο Zzip: <b>Σχετικά → Εισαγωγή κλειδιού άδειας</b> και επικόλλησε:</p>
    <pre style="white-space:pre-wrap;word-break:break-all;background:#f3f5fa;padding:12px;border-radius:8px">${key}</pre>
    <p style="color:#64748b">Το κλειδί δεν δίνει πρόσβαση στα αρχεία σου· οι κωδικοί σου δεν φεύγουν ποτέ από τον υπολογιστή σου.</p>
    <p>— Zac Prada, Zzip</p></div>`;
  const res = await fetch("https://api.brevo.com/v3/smtp/email", {
    method: "POST",
    headers: { "api-key": Deno.env.get("BREVO_API_KEY")!, "content-type": "application/json" },
    body: JSON.stringify({
      sender: { name: "Zzip", email: Deno.env.get("SENDER_EMAIL")! },
      to: [{ email: to }],
      subject: "Το κλειδί άδειας Zzip Pro",
      htmlContent: html,
    }),
  });
  if (!res.ok) throw new Error(`brevo ${res.status}: ${await res.text()}`);
}

Deno.serve(async (req) => {
  if (req.method !== "POST") return new Response("method not allowed", { status: 405 });
  const body = await req.text();
  let event: Stripe.Event;
  try {
    event = await stripe.webhooks.constructEventAsync(
      body, req.headers.get("stripe-signature") ?? "", Deno.env.get("STRIPE_WEBHOOK_SECRET")!, undefined, cryptoProvider,
    );
  } catch (_e) {
    return new Response("bad signature", { status: 400 });
  }
  if (event.type !== "invoice.paid") return new Response("ignored", { status: 200 });

  const inv = event.data.object as Stripe.Invoice;
  const email = inv.customer_email;
  const periodEnd = inv.lines?.data?.[0]?.period?.end ?? Math.floor(Date.now() / 1000) + 365 * 86400;
  if (!email) return new Response("no email", { status: 200 });
  const exp = periodEnd + GRACE_DAYS * 86400;

  // idempotent: Stripe may deliver the same event more than once
  const { data: existing } = await db.from("zzip_licenses").select("license_key, emailed_at").eq("invoice_id", inv.id).maybeSingle();
  let key = existing?.license_key as string | undefined;
  if (!key) {
    key = signLicense(email, exp, inv.id);
    const { error } = await db.from("zzip_licenses").insert({
      invoice_id: inv.id, email, license_key: key, expires_at: new Date(exp * 1000).toISOString(),
    });
    if (error) return new Response("db error", { status: 500 }); // Stripe retries
  }
  if (!existing?.emailed_at) {
    try {
      await sendEmail(email, key, exp);
      await db.from("zzip_licenses").update({ emailed_at: new Date().toISOString() }).eq("invoice_id", inv.id);
    } catch (e) {
      console.error(e);
      return new Response("email failed", { status: 500 }); // Stripe retries later
    }
  }
  return new Response("ok", { status: 200 });
});
