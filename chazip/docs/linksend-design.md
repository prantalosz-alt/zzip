# «Στείλε με link» (Zzip 2.1.0)

The user picks files; Zzip encrypts them locally with a fresh random key,
uploads **only ciphertext** to Supabase, and gives a link

    https://<page>/#<id>.<key>

`id` = 16 base64url chars (96 random bits, chosen by the server), `key` = 43
base64url chars (32 random bytes, chosen by Zzip). The key is in the URL
fragment, which browsers never send to any server; the page reads it, then
removes it from the address bar with `history.replaceState`.

Choices: expiry 1 h / 24 h / 7 days, downloads 1 / 3 / 10 — whichever comes first.

## Files

| File | Role |
| --- | --- |
| `core/linksend.go` | format (encrypt/decrypt), packing (single file or stored .zip), link parsing, HTTP client |
| `core/linksend_test.go` | round trip, chunk boundaries, tampering, zip, **node/WebCrypto cross-check of the page's own code**, CSP hashes, client against a fake server |
| `sendui_windows.go` | «Στείλε με link» dialog and «Άνοιγμα link» (receive in Zzip) |
| `shareui_windows.go` | the two buttons on the «Κοινή χρήση» page |
| `server/zzip-send/index.ts` | Supabase edge function (deployed as `zzip-send`, verify_jwt = false) |
| `web/send/index.html` | static recipient page; inline JS/CSS only, CSP by hashes |

## Format (version 2; version 1 is still read)

```
fixed  = "ZZSEND" | 0x02 | 20 (log2 chunk) | prefix (8 random) | metaLen (u32 BE)
metaCt = AES-256-GCM(key, nonce = prefix | FFFFFFFF, aad = fixed, metaJSON padded with spaces to 256n)
header = fixed | metaCt
chunk i = AES-256-GCM(key, nonce = prefix | BE32(i), aad = header | BE32(i) | final(0/1), plaintext)
```

* **Content padding (version 2, Zzip 2.4):** the encrypted stream is the content
  followed by `pad` zero bytes, so the stored object, the upload and the size the
  page shows reveal only a bucket: `SendPaddedSize(n)` = the next power of two
  from 1 KiB up to 1 MiB, then the next whole MiB. The real length is `size` in the
  encrypted meta, `pad` next to it; both readers (Go `SendDecrypt`, the page's
  `decrypt`) check `cipherSize(header, size + pad)` and strip the padding.
  Version 1 links (0x01, no `pad`, made before 2.4) still decode; a version 1 link
  with `pad` ≠ 0 is refused. Cost: up to 2× for small files, < 1 MiB above 1 MiB;
  `SendMaxPlain` is 49 MiB so the padded object stays under the 50 MB limit.
  Still visible: the bucket, the meta length (padded to 256 bytes) and timing.
* Plaintext chunks are exactly 1 MiB except the last (0..1 MiB, final = 1). An
  empty stream is one empty final chunk (16-byte tag).
* Truncation, extension, reordering, swapping chunks between links and any
  header change all fail authentication. The total size is also checked against
  the size in the (authenticated) meta.
* AES-GCM, not XChaCha20-Poly1305, because WebCrypto has only AES-GCM. Random
  96-bit nonces are not used: the nonce is a random 64-bit prefix plus a counter
  and every key encrypts exactly one stream, so nonces never repeat.
* meta JSON: `{"kind":"file"|"zip","name":…,"size":…,"files":[{name,size}],"pad":…}`.
  Several files are packed as a **standard stored .zip** (sizes and CRC in the
  local headers, no data descriptors, UTF-8 flag for Greek names, duplicate
  names become «x (2).txt»), so the browser just saves it as a .zip.
* Names (single file, zip entries and the meta) are sanitised identically on
  both sides (Go `SafeSendName`, page `safeName`; `TestSendJSInterop` runs both
  on ~50 tricky names), with core.safeJoin/isReservedWin's rules but repairing
  instead of refusing: control (Cc), format (Cf: bidi overrides such as
  U+202E, zero-width, BOM), line/paragraph separators, private use (Co),
  surrogates and U+FFFD become `_`; base name only; `<>:"/\|?*` → `_`;
  trailing dots/spaces removed; ≤120 characters keeping the extension;
  Windows device names (CON, PRN, AUX, NUL, COM0-9, LPT0-9, COM¹²³, CONIN$,
  CONOUT$ — also `aux.txt`, `COM1.tar.gz` and NFKC look-alikes like `ｃｏｎ`)
  get a `_` prefix; a name whose NFKC form ends in a dot or space gets a `_`
  suffix. Zip entries pass the same function (then « (2)» de-duplication),
  and `TestSendPackReservedNames` checks every entry passes core.safeJoin.
* Programs and scripts (`.exe .scr .com .bat .cmd .ps1 .psm1 .vbs .vbe .js .jse
  .wsf .wsh .hta .msi .msp .lnk .url .reg .cpl .jar .pif`, also inside a .zip)
  trigger «Προσοχή: εκτελέσιμο αρχείο»: the page does not auto-save them (the
  user must press «Αποθήκευση παρ' όλα αυτά»); Zzip asks Yes/No (default No).

## Server (Supabase project `jvdjxywtpztyvzovbssj`)

Deployed objects (nothing else in the project was changed):

* bucket `zzip-send`: **private**, `file_size_limit` 52428800 (50 MiB),
  `allowed_mime_types` = `{application/octet-stream}`. No storage policies:
  only the function's service role reads/writes; clients get signed URLs.
* table `public.zzip_send` (RLS enabled, no policies, privileges revoked from
  anon/authenticated) and SQL functions executable only by `service_role`
  (the hardening below adds three more and turns `zzip_send_create` into
  SECURITY DEFINER):
  `zzip_send_create` (per-IP-hash rate limit + global quota + insert, under an
  advisory lock) and `zzip_send_take` (atomic `update … where downloads <
  max_downloads and expires > now() returning`). Migration `zzip_send`:

```sql
create table public.zzip_send (
  id text primary key check (id ~ '^[A-Za-z0-9_-]{16}$'),
  created timestamptz not null default now(),
  expires timestamptz not null,
  max_downloads int not null check (max_downloads in (1, 3, 10)),
  downloads int not null default 0 check (downloads >= 0),
  size bigint not null check (size > 0 and size <= 52428800),
  delete_token_hash text not null,
  ip_hash text not null
);
create index zzip_send_expires_idx on public.zzip_send (expires);
create index zzip_send_ip_idx on public.zzip_send (ip_hash, created);
alter table public.zzip_send enable row level security;
revoke all on public.zzip_send from anon, authenticated;

create function public.zzip_send_create(p_id text, p_expires_in int, p_max int, p_size bigint,
  p_token_hash text, p_ip_hash text, p_rate int, p_quota bigint)
returns text language plpgsql security invoker set search_path = '' as $$
begin
  perform pg_advisory_xact_lock(hashtext('zzip_send_create'));
  if (select count(*) from public.zzip_send where ip_hash = p_ip_hash and created > now() - interval '1 hour') >= p_rate then
    return 'rate';
  end if;
  if (select coalesce(sum(size), 0) from public.zzip_send where expires > now()) + p_size > p_quota then
    return 'quota';
  end if;
  insert into public.zzip_send (id, expires, max_downloads, size, delete_token_hash, ip_hash)
  values (p_id, now() + make_interval(secs => p_expires_in), p_max, p_size, p_token_hash, p_ip_hash);
  return 'ok';
end $$;

create function public.zzip_send_take(p_id text)
returns table (size bigint, expires timestamptz, remaining int)
language sql security invoker set search_path = '' as $$
  update public.zzip_send z
     set downloads = z.downloads + 1,
         expires = case when z.downloads + 1 >= z.max_downloads
                        then least(z.expires, now() + interval '15 minutes') else z.expires end
   where z.id = p_id and z.downloads < z.max_downloads and z.expires > now()
  returning z.size, z.expires, z.max_downloads - z.downloads;
$$;

revoke all on function public.zzip_send_create(text, int, int, bigint, text, text, int, bigint) from public, anon, authenticated;
revoke all on function public.zzip_send_take(text) from public, anon, authenticated;
grant execute on function public.zzip_send_create(text, int, int, bigint, text, text, int, bigint) to service_role;
grant execute on function public.zzip_send_take(text) to service_role;

insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('zzip-send', 'zzip-send', false, 52428800, array['application/octet-stream']);
```

* pg_cron job `zzip-send-purge` (`*/15 * * * *`; now sends the Vault secret,
  see «Hardening»): `net.http_post` to
  `…/functions/v1/zzip-send/purge`. Purging goes through the function because
  Storage objects must be deleted with the Storage API, not SQL. The function
  also purges lazily (20 at a time) on every `create`.

### API (`https://jvdjxywtpztyvzovbssj.supabase.co/functions/v1/zzip-send/…`)

| Call | Result |
| --- | --- |
| `POST /create {size, expiresIn, maxDownloads}` | `{id, uploadUrl, deleteToken, expiresAt}`; 413 too big, 429 rate (20/h per IP hash), 507 `quota` global (800 MiB live) or 507 `ipquota` (150 MiB live per IP hash, 2.8). Above 10 MiB the expiry is capped to 2 days (2.8; `expiresAt` tells the real one) |
| `PUT uploadUrl` (Storage, signed, `upsert=false`: one upload only) | — |
| `POST /meta {id}` (2.8; old form `GET /meta?id=` kept) | `{size, expiresAt, remaining, ready}` or 404 |
| `POST /download {id}` (2.8; old form `GET /download?id=` kept) | counts one download atomically → `{url (signed, 120 s), size, expiresAt, remaining}`; 409 not uploaded yet; 404 gone. If the stored object's size differs from the declared size it is deleted. |
| `POST /delete {id, deleteToken}` | removes the object, expires the row; 403 wrong token |
| `POST /purge` (header `x-zzip-purge`) | 403 without the secret; kills links whose object has the wrong size, removes objects with no live row, forgets rows after created + 2 h 15 min and expiry + 1 h |

* The **last** download sets `expires = least(expires, now()+15 min)` instead of
  deleting at once — the recipient still has to fetch the signed URL. Cron
  then deletes the object.
* IPs are never stored: `ip_hash = sha256(secret-derived salt | UTC day | IP)`,
  IP from `cf-connecting-ip` (IPv6 counted per /64) — see «Hardening / M8».
* The delete token is stored only as SHA-256; it stays in the sender's dialog
  memory (closing the dialog forgets it — then the link just expires).
* CORS: `meta`/`download` answer `PAGE_ORIGINS` (constant in `index.ts`,
  since 2.8 `["https://prantalosz-alt.github.io"]`); a request with any other
  `Origin` gets 403 before anything is counted; requests without `Origin`
  (Zzip, curl) are unaffected. `create`/`delete`/`purge` send no CORS headers
  (Zzip is not a browser).
* Requests carry the **publishable** key `sb_publishable_…` as `apikey`
  (public by design). The function does its own validation (strict regexes for
  id and token, allow-listed expiry/download values, 4 KB JSON bodies — since 2.8 a larger
  `Content-Length` is refused before reading and a body without one is read as a
  stream and cut at 4097 bytes).
* Zzip only PUTs/GETs to signed URLs that are HTTPS on the same project host
  and under `/storage/v1/object/{upload/sign,sign}/zzip-send/<id>`.

### Size limit

The project is on the **Free plan**: Storage's global per-file limit is 50 MB
and a bucket can't exceed it. So the ciphertext limit is 50 MiB
(`core.SendMaxCipher`, `MAX_SIZE` in the function, the bucket and the table
check); plaintext up to 49.75 MiB (`core.SendMaxPlain`). To get the planned
100 MB: upgrade, raise the global limit, then raise all four together.

## Recipient page and hosting

Supabase **cannot** host the page: the docs state that Edge Functions rewrite
`text/html` GET responses to `text/plain` ("HTML content is not supported") and
that Storage returns HTML files as plain text "for security". So
`web/send/index.html` is ready for **GitHub Pages** (or any static host);
`sendPageURL` in `sendui_windows.go` is a constant
(`https://prantalosz-alt.github.io/zzip-send/` — placeholder until hosted).
`PAGE_ORIGINS` holds that origin since 2.8; change it there if the host changes.

The page: no external resources, no analytics; CSP (meta tag)
`default-src 'none'; script-src 'sha256-…'; style-src 'sha256-…';
connect-src https://jvdjxywtpztyvzovbssj.supabase.co; img-src data:;
base-uri 'none'; form-action 'none'` and `referrer` = `no-referrer`. After **any**
edit of its `<script>` or `<style>`, recompute the two hashes
(`TestSendPageCSP` prints the expected value). GitHub Pages can't send headers,
so `frame-ancestors` is not available (meta CSP ignores it).

The page refuses a `size` from `meta` or `download` that is not an integer
from 1 byte to 50 MiB («μη έγκυρο μέγεθος»). After a decryption error the
ciphertext stays in memory and «Δοκίμασε ξανά την αποκρυπτογράφηση» only
decrypts again; only after a network failure does the retry call `/download`
again, and the page says that this uses up one more download.

Flow: read `location.hash` → `replaceState` → `GET meta` → user clicks →
`GET download` → fetch the signed URL (streamed into a preallocated buffer with
progress) → decrypt in memory (≤50 MiB) → `Blob` → `<a download>` with the
original name (or `….zip`). «Αποθήκευση ξανά» re-saves from memory without
using another download.

Zzip users can receive without the page: «Κοινή χρήση → Άνοιγμα link…»
downloads, decrypts, asks where to save, and marks the file with
Mark-of-the-Web like a browser would: a temp file in the target folder gets
`Zone.Identifier` (`ZoneId=3`, `ReferrerUrl`/`HostUrl` = the page origin,
never the key) **before** the content is written, then it is renamed onto the
chosen name. If the volume has no alternate streams (FAT/exFAT) Zzip says so
in Greek (no SmartScreen / Protected View warning will come).

## Memory

Sending: a single file is read into a buffer of exactly its size; several
files are streamed into a zip buffer reserved up front (CRC pass, then copy,
which must see the same bytes); the ciphertext buffer is reserved with
`SendCipherSize` and the plaintext dropped before the upload. Measured peak
RSS for a 48 MiB two-file send (pack + encrypt, Linux test binary, including
the test's own 48 MiB of file-writing garbage): 158 MB, i.e. about 2.3× the
payload for Zzip's own buffers.

## Threat notes

* Whoever has the full link can open the files until it expires (said in the UI).
* The server sees sizes, times and IP (only hashed in the table; Supabase's own
  logs still record requests).
* A download is counted when the signed URL is issued; if the recipient's
  transfer then fails, that download is used up.
* Anyone can call `/create` (rate limit, 150 MiB live per IP hash, 2-day
  cap above 10 MiB and the global quota bound the abuse; free storage is 1 GB).
  Someone with many addresses can still fill the global quota (≈6 addresses ×
  150 MiB); that is the remaining limit of an anonymous service.
* The page is code delivered by its host each time: whoever controls the host
  (GitHub account) could serve a page that leaks the key. Zzip's own
  «Άνοιγμα link» doesn't depend on the page.

## Hardening after the security review (M6, M7, M8, L5, L6, L7)

Supabase changes (migration `zzip_send_v2_hardening`, function `zzip-send`
version 3, cron job re-created; nothing else touched):

```sql
-- L7: random secret for /purge, kept in Vault (never in the cron command text)
select vault.create_secret(encode(extensions.gen_random_bytes(32), 'hex'), 'zzip_send_purge', 'zzip-send: secret header for /purge');

create function public.zzip_send_purge_key_hash()
returns text language sql stable security definer set search_path = '' as $$
  select encode(extensions.digest(decrypted_secret, 'sha256'), 'hex')
    from vault.decrypted_secrets where name = 'zzip_send_purge'
$$;

-- M6: the real size of a link's object (null = not uploaded yet)
create function public.zzip_send_object_size(p_id text)
returns bigint language sql stable security definer set search_path = '' as $$
  select (o.metadata->>'size')::bigint from storage.objects o
   where o.bucket_id = 'zzip-send' and o.name = p_id
$$;

-- M6: quota from the real stored bytes + links whose upload URL may still be used
create or replace function public.zzip_send_create(p_id text, p_expires_in int, p_max int, p_size bigint,
  p_token_hash text, p_ip_hash text, p_rate int, p_quota bigint)
returns text language plpgsql security definer set search_path = '' as $$
declare used bigint;
begin
  perform pg_advisory_xact_lock(hashtext('zzip_send_create'));
  if (select count(*) from public.zzip_send where ip_hash = p_ip_hash and created > now() - interval '1 hour') >= p_rate then
    return 'rate';
  end if;
  select coalesce(sum(coalesce((o.metadata->>'size')::bigint, 0)), 0) into used
    from storage.objects o where o.bucket_id = 'zzip-send';
  used := used + (select coalesce(sum(z.size), 0) from public.zzip_send z
                   where z.created > now() - interval '2 hours 15 minutes'
                     and not exists (select 1 from storage.objects o where o.bucket_id = 'zzip-send' and o.name = z.id));
  if used + p_size > p_quota then
    return 'quota';
  end if;
  insert into public.zzip_send (id, expires, max_downloads, size, delete_token_hash, ip_hash)
  values (p_id, now() + make_interval(secs => p_expires_in), p_max, p_size, p_token_hash, p_ip_hash);
  return 'ok';
end $$;

-- M6/M7: purge bookkeeping. Returns the object names to remove (through the Storage API).
create function public.zzip_send_purge(p_limit int)
returns setof text language plpgsql security definer set search_path = '' as $$
begin
  update public.zzip_send z set expires = now()
    from storage.objects o
   where o.bucket_id = 'zzip-send' and o.name = z.id and z.expires > now()
     and o.metadata->>'size' is not null and (o.metadata->>'size')::bigint <> z.size;
  delete from public.zzip_send
   where expires < now() - interval '1 hour' and created < now() - interval '2 hours 15 minutes';
  return query
    select o.name from storage.objects o
      left join public.zzip_send z on z.id = o.name
     where o.bucket_id = 'zzip-send'
       and (z.id is null or z.expires <= now()
            or (o.metadata->>'size' is null and o.created_at < now() - interval '1 hour'))
     limit p_limit;
end $$;

-- execute: service_role only (revoked from public, anon, authenticated) for all four

select cron.unschedule('zzip-send-purge');
select cron.schedule('zzip-send-purge', '*/15 * * * *', $c$
  select net.http_post(
    url := 'https://jvdjxywtpztyvzovbssj.supabase.co/functions/v1/zzip-send/purge',
    headers := jsonb_build_object('content-type', 'application/json',
      'x-zzip-purge', (select decrypted_secret from vault.decrypted_secrets where name = 'zzip_send_purge')),
    body := '{}'::jsonb)
$c$);
```

**M6 (declared size not enforced).** `postgres` does have TRIGGER privilege on
`storage.objects`, but the Storage docs say to treat the `storage` schema as
read-only ("refrain from making any alterations… could clash with our future
updates"), and a failing trigger there would break every upload in this
project (including the `zzip-updates` bucket). So **no trigger**; instead:
the global quota is computed from the real bytes in `storage.objects` (plus
links whose 2 h upload URL is still usable), `/download` reads the real size
(`zzip_send_object_size`) and refuses + deletes a mismatch, and every purge
(15 min) kills links whose object size differs and deletes the object. The
bucket limit (50 MiB) still caps a single object. Tested in a rolled-back
transaction: a mismatched object killed its link and was listed for removal,
an orphan object was listed, and the quota counted the real bytes.

**M7 (rows vs upload URL).** Rows are kept until created + 2 h 15 min (upload
URL lifetime 2 h + margin) *and* expiry + 1 h; objects without a live row
(orphans, late uploads, expired links) are removed by purge.

**M8 (client IP).** Measured with pg_net from the database host (one vantage
point, 2026-11-20): without extra headers the function saw
`x-forwarded-for: <peer>,<peer>, 99.83.99.150` and `cf-connecting-ip: <peer>`.
With a spoofed `X-Forwarded-For: 6.6.6.6, 1.1.1.1` the platform dropped the
client's value (same XFF as before; the spoofed create got the same `ip_hash`);
the **rightmost** entry is an internal hop that changes between requests
(99.82.163.73/.74), so it must not be used. A client-supplied
`CF-Connecting-IP` is rejected by Cloudflare (HTTP 403, "error code: 1000"),
`True-Client-IP` passes through unchanged (spoofable), `X-Real-IP` is absent.
So the function uses `cf-connecting-ip`, falling back to the first XFF entry,
and counts IPv6 per /64.

**L7 (/purge secret).** 32 random bytes (hex) in Vault secret
`zzip_send_purge`; the cron job reads it at run time and sends it as
`x-zzip-purge`; the function compares SHA-256 of the header with
`zzip_send_purge_key_hash()` in constant time (`sameHex`). The delete token is
now compared the same way. (`create_edge_function_secret` needs the value typed
by a person in the dashboard, so Vault was used.) Tested: no header → 403,
wrong header → 403, the cron's header → 200.

**L5 / L6**: see «Format» (names) and «Recipient page» (Zone.Identifier first,
then content, then rename; FAT/exFAT warning).

## 2.8 hardening (local; migration not applied)

Code in `server/zzip-send/index.ts`, SQL in `server/zzip-send/migration-2.8.sql`
(adds `zzip_send_create_v3`; the old `zzip_send_create` stays until the new
function version is deployed, then is dropped). Rollout: migration → deploy →
drop old function.

* **Per-IP bytes.** `create` refuses (507 `ipquota`) when the caller's IP hash
  already holds 150 MiB of live links (declared sizes; a mismatched object kills
  its link, see M6). The IP hash changes every UTC day, so the function sends
  the hashes of today and the previous 7 days (`IP_DAYS` = longest expiry + 1)
  and SQL sums `ip_hash = any(...)`. Only today's hash is stored, as before;
  nothing new is kept about the IP. Zzip ≤ 2.7 shows its "space is full, try
  later" text for the 507.
* **Large links live shorter.** Above 10 MiB (ciphertext) a 7-day request is
  capped to 2 days (no new value for the app; the returned `expiresAt` is the
  real one, and Zzip already shows that). SQL refuses an over-long expiry too.
* **Body size.** `Content-Length` > 4096 → 400 before reading; otherwise the
  body is streamed and cut at 4097 bytes; invalid UTF-8 → 400.
* **CORS / Origin.** Default `PAGE_ORIGINS = ["https://prantalosz-alt.github.io"]`;
  foreign `Origin` → 403 on `meta`/`download` (also for OPTIONS), so a foreign
  page cannot even burn a download with a simple GET. No `Origin` → allowed.
* **id out of URLs.** `POST /meta` and `POST /download` with `{"id": "…"}`.
  The GET forms stay for old Zzip versions and old pages, but they put the id
  into Supabase's request logs. **The pages (`web/send/index.html`,
  `web/msg/index.html`) must switch to POST** — `fetch(API + "/" + route,
  {method: "POST", headers: {apikey, "content-type": "application/json"},
  body: JSON.stringify({id}), …})`; the preflight is allowed for the page origin.
  Zzip itself (`core/linksend.go` `SendMetaInfo`/`SendReceive`,
  `core/securemsg.go`) should move to `postJSON` too in a later version; after
  old clients have aged out, the GET forms can be removed.
