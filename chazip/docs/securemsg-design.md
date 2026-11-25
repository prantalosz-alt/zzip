# «Ασφαλές μήνυμα» (Zzip 2.6.0)

A small window to write an e-mail (subject, text, attachments) and send it through
any webmail or mail program by copy-paste. Two modes:

* **A · «Ο παραλήπτης έχει Zzip»**: contacts, `EncryptTextTo` (v4 hybrid PQ when every
  recipient has a signed ML-KEM key, otherwise v3). Output: the existing armored block.
* **B · «Ο παραλήπτης δεν έχει Zzip»**: a password. Output: a link to a static page
  that decrypts in the recipient's browser (`web/msg/index.html`, served at
  `https://prantalosz-alt.github.io/zzip-send/m/`). The recipient can answer
  «κλειδωμένα» with the same password; Zzip opens the answer.

## Files

| File | Role |
| --- | --- |
| `core/securemsg.go` | zzip-msg v1 format, KDF floor, inner payload, padding, links, mode A wrapper |
| `core/passphrase.go`, `core/wordlist/eff_large.txt`, `core/wordlist/LICENSE-EFF.txt` | 6-word diceware generator (EFF large list, CC BY 3.0 US) |
| `core/securemsg_test.go`, `core/securemsg_fuzz_test.go` | round trip, AAD/tamper, floor, entropy, link limits, fuzz |
| `core/securemsg_page_test.go` | node: page core vs Go (both directions), hash-wasm vs `x/crypto/argon2`, CSP hashes; Playwright page test |
| `web/msg/index.html` | recipient page (inline hash-wasm Argon2 + app script, CSP by hashes) |
| `web/msg/vendor/` | the exact hash-wasm 4.13.0 `argon2.umd.min.js` inlined in the page, its MIT licence |
| `web/msg/test/page.spec.js`, `compose.spec.js`, `bench.js` | Playwright page test (mobile screenshots), the Gmail/Outlook button on fixtures, Argon2 timing table |
| `securemsg_ui.go` (+ tests) | pure Go: e-mail text, CF_HTML, hotkey parsing, the thread table, limits shown in the UI |
| `securemsgui_windows.go` | the composer, «Άνοιγμα απάντησης», hotkey thread, clipboard (text + HTML), extension glue |
| `extension/compose.js`, `sw.js`, `popup.*`, `manifest.json` | the experimental «🔒 Zzip» button in Gmail / Outlook |
| `core/autofill.go`, `autofill_windows.go` | native host ops `compose` / `composeResult` (`core/securemsg_compose_test.go`) |
| `tools/packext/main.go` | release guard: `optional_host_permissions` allowed only as exactly the three mail origins, with `compose.js` |

Server: **no change** to `server/zzip-send` (see «Server mode» below).

## Decisions

| Question | Decision |
| --- | --- |
| Cipher (mode B) | AES-256-GCM (WebCrypto, no JS crypto code), random 96-bit nonce, **fresh key per message** (fresh 128-bit salt → fresh Argon2 output). One key encrypts one plaintext, so nonce reuse cannot happen. |
| KDF (mode B) | Argon2id v1.3. **Generated passphrase: written m = 128 MiB, t = 3, p = 1**; **floor: m ≥ 64 MiB, t ≥ 3, p = 1**; ceiling m ≤ 256 MiB, t ≤ 8 (protects phones from a hostile link). **Typed password** (header flag `own-pw`, bit3): **exactly m = 1 GiB, t = 4, p = 4** (`MsgOwnParams`, the archives' `MaxParams`), nothing else is accepted, so a crafted link cannot ask for 1 GiB × 8 passes. Measured below. |
| Argon2 in the browser | hash-wasm 4.13.0 (MIT), its `argon2.umd.min.js` inlined verbatim in the page: nothing is loaded at run time. `wasm-unsafe-eval` in the CSP is needed for `WebAssembly.compile` (it does not allow JS `eval`). Output equals Go `x/crypto/argon2.IDKey` on fixed and random vectors (`TestMsgArgon2HashWasm`). |
| Passphrase | 6 words from the EFF large wordlist (7776 words minus the 4 hyphenated ones = 7772, `crypto/rand`, uniform): **77.54 bits**. English, lower case, joined with «-»: typed on any phone keyboard without switching to Greek, no accents, survives SMS. A Greek list was rejected: no wordlist with a clear licence, and accents/final sigma make typing errors likely. |
| Own password | Only after an explicit «Θα γράψω δικό μου κωδικό» with a warning, and it must still score `StrengthBits` ≥ 70 (`MsgPasswordOK`). Such a message carries `own-pw` and costs 1 GiB/t4/p4 (`MsgSealParams(true)`): opening it needs 1 GB of memory, so the composer says, under the checkbox and in the warning, that the recipient needs a computer or a strong phone; the page's «memory» error tells the reader to open the link on a computer. The generated phrase is credited its exact 77.5 bits (StrengthBits undercounts word lists); «generated» means exactly 6 list words (`isGeneratedShape`), and is only a check on what the composer shows. |
| Password normalisation | `CanonMsgPassword`: trim ASCII spaces/tabs/CR/LF/NBSP, Unicode NFC; if what is left is ≥ 4 Latin words separated by spaces, tabs, «-», «_», «.», «·», no-break spaces, «–» or «—» (separators may also trail, e.g. a final «.»), it becomes lower case joined with «-». So «Abacus Dried …» typed on a phone (auto-capital, spaces) opens a message locked with «abacus-dried-…». **Greek keyboard:** if the input is only Greek letters (and «;», the Q key) between separators, it is mapped back key by key with the Greek layout table (`msgGreekKeys`; accented vowels like plain ones), and used only if the result has the 6-word shape: «ωελωετ-θνςινδ-…» opens as «velvet-unwind-…». The page has no word list, so the test is the shape, not list membership; a typed own password of exactly 6 pure-Greek words is therefore also mapped, the same way when sealing and opening. Otherwise a wrong password with Greek letters (on a message without `own-pw`) shows «Μήπως γράφεις με ελληνικό πληκτρολόγιο; Ο κωδικός είναι με λατινικά.», in the page and in «Άνοιγμα απάντησης»; the page's help under the password says the same. Identical in Go and JS (`TestMsgJSInterop` checks every key of the table). |
| Thread passwords | **Memory only**, never on disk, not even DPAPI-sealed: a sealed copy would outlive the session, and «sealed with the session key» is only readable while the session key is in memory anyway, i.e. it buys nothing over memory. The table (thread id → password as `[]byte`, `own` bit, subject) is wiped on every lock path (panic key, Win+L / sleep, idle lock, «Κλείδωμα όλων», session end) because it registers itself as an in-memory viewer (`memViewer`), and at exit. At most 50 threads. A sent message is remembered only on the UI thread, and not at all if the composer closed or a lock came (`lockGen` changed) while it was being sealed; an opened one likewise. `own` comes from the composer's checkbox for a sent message and from the header's `own-pw` for an opened one, and an answer in the thread uses `MsgSealParams(own)` (also own when the remembered password does not look generated), so a typed password never drops to 128 MiB. «Άνοιγμα απάντησης» tries only the remembered passwords whose `own` matches the header (each own try is 1 GiB and seconds), checks for «Άκυρο» between tries, and stops at the first that opens. |
| Small vs server | Inline fragment when the padded inner payload is ≤ 4096 bytes (link ≤ ~5.6 KB). Otherwise server mode (attachments, long texts). |
| Attachments | Packed inside the encrypted payload up to **25 MiB** together (`MsgMaxPacked`). Larger (up to 49 MiB, the «Στείλε με link» limit) switch automatically to «Στείλε με link»: they are uploaded as a normal ZZSEND link (random key) and that link **travels inside the locked message**, so it is protected by the password / the contacts' keys like the text. Max 20 files. |
| Mode A size | The armored block is pasted into the mail: inner payload ≤ 48 KiB (≈ 66 KB of text). Larger attachments → «Στείλε με link» inside the block as above. |
| «Λήξη», «Μία ανάγνωση» | Server mode only (the existing zzip-send flow: 1 h / 24 h / 7 d; one read = `maxDownloads` 1, otherwise 10). An inline link is the ciphertext itself: it cannot expire or be revoked; the composer says so. |
| Hotkey | Ctrl+Alt+M by default; Ctrl+Alt+Shift+M or off. See «Hotkey». |
| Extension button | Experimental, **off by default** on both sides (see «Gmail / Outlook»). |

## zzip-msg v1 (mode B)

All integers big-endian.

```
off len field
  0   5 magic   "ZZMSG"
  5   1 version 1
  6   1 mode    1 = password (other values reserved)
  7   1 kdf     1 = Argon2id v1.3 (0x13)
  8   4 m       memory in KiB, whole MiB, 65536 … 262144 (own-pw: exactly 1048576)
 12   1 t       iterations, 3 … 8 (own-pw: exactly 4)
 13   1 p       lanes, exactly 1 (own-pw: exactly 4)
 14   1 flags   bit0 reply · bit1 server-held · bit2 one-read · bit3 own-pw · others 0
 15   1 0       reserved, must be 0
 16   4 expires unix seconds the sender chose (server-held only; else 0)
 20  16 salt    random
 36  12 nonce   random
 48   4 ctLen   = len(padded inner) + 16
 52   … ciphertext
header = bytes 0 … 51 (52 bytes); blob length must be exactly 52 + ctLen
```

* `key = Argon2id(CanonMsgPassword(pw) as UTF-8, salt, t, m, p, 32 bytes)`.
* `ciphertext = AES-256-GCM(key, nonce, aad = header, padded inner)`.
* Everything in the header — version, mode, KDF and its parameters, flags, expiry,
  salt, nonce and length — is the AAD, so any change fails authentication. The
  readers additionally refuse (before any KDF work) unknown versions/modes/KDFs,
  parameters outside [floor, ceiling], unknown flag bits, a non-zero reserved byte,
  a length that is not a padding bucket + 16, an inline link with the server-held flag
  and a server object without it. The ceiling stops a link from making a phone
  allocate gigabytes; the floor stops a writer (or attacker-made reply) from using a
  KDF too cheap for the threat model.
* **Inner payload** (also used, unpadded by the bucket rule's minimum, in mode A):

  ```
  u32 jsonLen | JSON | attachment bytes, in order | zero padding to the bucket
  JSON = {"v":1, "th":<thread id, 16 bytes base64url>, "ts":<unix>, "s":<subject>,
          "b":<body>, "a":[{"n":<name>,"z":<size>}…], "l":{"u":<ZZSEND link>,"f":[{"name","size"}],"e":<unix>}}
  ```

  Strict decoding: `v` = 1, the sizes in `a` add up exactly to the bytes after the JSON,
  the padding is all zero, `th` is 16 bytes, `l.u` (if any) is exactly a
  `https://prantalosz-alt.github.io/zzip-send/#<id>.<key>` link. Unknown JSON fields are
  ignored (forward compatibility). Subject ≤ 300 characters, body ≤ 1 MiB, ≤ 20
  attachments, names sanitised by `SafeSendName` / the page's `safeName` (the same
  function the send page uses; `TestMsgJSInterop` runs both).
* **Padding buckets** (`MsgPaddedSize`): 512, 1024, 2048, 4096 … (powers of two) up to
  1 MiB, then whole MiB. The blob, the link and the server see only the bucket.
* **Pasted links** (`ParseMsgLink`, «Άνοιγμα απάντησης»): quoted-printable soft breaks
  («=» at a line end) and «=3D» are undone, and an Outlook Safe Links URL
  (`…safelinks.protection.outlook.com/?url=…`) is replaced by its decoded `url=`
  (`%23` → `#`) before the link is looked for.
* **Links**: `https://prantalosz-alt.github.io/zzip-send/m/#m1.<base64url blob>`
  (inline, padded inner ≤ 4096, link ≤ 5 601 characters) or `…/m/#s1.<id>` (server,
  `id` = the zzip-send id). The page reads `location.hash` once and removes it at once
  with `history.replaceState` (before anything else runs); browsers do not send the
  fragment to GitHub and the page sends `no-referrer`. That does not make the link
  private: mail link-wrappers (Gmail's redirect, Outlook Safe Links), the browser
  history and whatever the link is pasted into can see it whole. What they see is only
  the locked message, which the password still protects; but for a one-read message
  whoever sees the link can use up the single read (the `#s1.<id>` names the server
  object). For `#s1.` the page sends the id to the zzip-send server (Supabase) and
  downloads the locked blob from there. The page's footer says this in short Greek, for
  both kinds.
  A fragment longer than 8 000 characters is refused unread.
* **Replies** (made by the page): the same password, a fresh salt and nonce, the
  incoming message's KDF parameters (already within [floor, ceiling], or exactly
  1 GiB/t4/p4), `flags = reply` plus the incoming `own-pw` bit,
  the same `th`, subject «Re: …», inline only (about 4 000 bytes: ~4 000 Latin or ~2 000 Greek
  characters; the page shows how much of the link the answer fills); the page
  refuses a longer answer instead of falling back to the server (the page cannot create
  server links: `/create` has no CORS, by design).

### Why the lower KDF is safe for this format only

The Windows KDF floor (Argon2id 1 GiB, t = 4) protects **human-chosen** passwords on
archives that may be attacked for years. A phone browser cannot do that: hash-wasm is
single-threaded, and 1 GiB of WASM memory fails outright on many phones. zzip-msg
compensates with entropy instead of memory: the password is machine-generated
(77.5 bits). A typed password (≥ 70 bits by the estimator, behind an explicit
override) does **not** get the lighter cost: it is sealed with the archives' 1 GiB/t4/p4
and flagged `own-pw`, and such a message opens only on a computer or a strong phone.

Attack cost (offline: the inline link *is* the ciphertext, so assume the attacker has
it). One guess = one Argon2id(128 MiB, t = 3). A current high-end GPU (24 GB,
~1 TB/s) is memory-bandwidth bound at roughly ≤ 1 000 guesses/s (each pass reads two
and writes one 1 KiB block per block: ~1.2 GB of traffic per guess); renting one costs
about $0.40/hour, i.e. ~9·10⁶ guesses per dollar.

| Secret | Expected guesses | GPU-years | Cost |
| --- | --- | --- | --- |
| generated, 77.5 bits | 2^76.5 ≈ 1.1·10²³ | ≈ 3·10¹² | ≈ $10¹⁶ |
| typed, ≥ 70 bits (estimator), 1 GiB/t4/p4 | 2^69 ≈ 5.9·10²⁰ | ≈ 2·10¹¹ (≈ 10× slower per guess) | ≈ $6·10¹⁴ |
| at the floor (64 MiB), 77.5 bits | half the above | ≈ 1.5·10¹² | ≈ $5·10¹⁵ |
| *for comparison:* a 40-bit password | 5.5·10¹¹ | 17 | ≈ $60 000 |

Even a 1 000× cheaper ASIC leaves the 77.5-bit case at ~$10¹³. The 70-bit typed case
relies on `StrengthBits`, an estimator; that is why typed passwords need the override
and get the 1 GiB cost (one guess ≈ 1 GiB × 4 passes: about 10× the traffic of
128 MiB × 3, and 8× the memory per parallel guess).
This floor applies **only to zzip-msg**; archives, text armor (`EncryptText`) and every
other password format keep the Windows floor (`zz_kdffloor_test.go` is untouched).

### Argon2 timing (headless Chromium 153, hash-wasm 4.13.0, p = 1)

Measured by `web/msg/test/bench.js` on this machine (Intel Xeon @ 2.30 GHz, one
thread; the 2.6 build machine), best of three, milliseconds:

| m | t = 2 | t = 3 |
| --- | --- | --- |
| 64 MiB | 177 | 227 |
| 128 MiB | 371 | 436 |
| 256 MiB | 667 | 1 101 |

Phone extrapolation (assumptions, not measured: a mid-range 2023–2024 Android phone
(Cortex-A78/A715 class) or an iPhone 11-class device runs single-threaded memory-bound
WASM 3–5× slower than this Xeon core, and the browser tab may allocate ≥ 256 MiB):

| m, t = 3 | desktop | mid-range phone (×3 … ×5) |
| --- | --- | --- |
| 64 MiB | 0.23 s | 0.7 … 1.2 s |
| **128 MiB (written)** | **0.44 s** | **1.3 … 2.2 s** |
| 256 MiB | 1.1 s | 3.3 … 5.5 s, and allocation failures on 3–4 GB phones |

128 MiB / t = 3 is the largest candidate inside the 2–3 s target with margin;
256 MiB misses it and risks out-of-memory tabs. If the 128 MiB allocation fails the
page says «Η συσκευή δεν έχει αρκετή μνήμη…» (open on a computer) instead of hanging.

## Mode A («έχει Zzip»)

`SealMsgTo(content, recipients, sender)` = `EncryptTextTo("ZZIP-MSG/1\n" + inner)`
(the inner payload padded like mode B). `OpenMsgText` recognises the prefix after
`DecryptTextShared`; the «Κείμενο / email» page shows such a message in the message
viewer (subject, text, attachments with «Αποθήκευση…», and the attachments link with
«Λήψη»). Zzip 2.5 shows the raw payload: recipients need 2.6. The sender's signature
and the contact verification work exactly as for text.

## Server mode

The zzip-msg blob is uploaded unchanged through the existing zzip-send flow
(`SendClient.SendUpload`: `/create` with the size, expiry and downloads, then PUT to the
signed URL). The server stores opaque bytes, as for files: it never sees the password,
the key or the plaintext, and it cannot tell a message from a file apart from the size
bucket. The page uses `/meta` (expiry, opens left) and `/download` (counts one open);
both already answer any origin (`PAGE_ORIGINS` empty). **No new route or metadata is
needed**, so nothing is deployed on Supabase. «Μία ανάγνωση» = `maxDownloads` 1: the
page downloads the object only after the password is typed and keeps it in memory, so a
wrong password can be retried without spending the one read; closing the tab before
the right password spends it (the page says so before downloading).

## Recipient page (`web/msg/index.html`)

* Same look as the send page (palette, card, buttons, dark mode), `lang="el"`.
* CSP (meta): `default-src 'none'; script-src 'sha256-…' 'sha256-…' 'wasm-unsafe-eval';
  style-src 'sha256-…'; connect-src https://jvdjxywtpztyvzovbssj.supabase.co;
  img-src data:; base-uri 'none'; form-action 'none'` + `referrer no-referrer`,
  `robots noindex`. No external resource, no analytics, no fonts.
  (`frame-ancestors` cannot be set from a meta tag and GitHub Pages sets no headers: a
  framing site would still need the fragment, which it cannot read.)
* Flow: fragment read and cleared → header checked (no KDF yet) → password field →
  Argon2 + AES-GCM → subject, text (`textContent`, never HTML), sender's date,
  attachments with «Αποθήκευση» buttons (names via `safeName`; programs and scripts need
  a second, explicit click with a warning, as on the send page), an attachments link
  (only if it is exactly a zzip-send link) opens the send page in a new tab
  (`noopener`, `noreferrer`).
* «Απάντηση κλειδωμένα»: text box → «Κλείδωμα απάντησης» → the reply link with
  «Αντιγραφή» (clipboard API, with a selected read-only field as fallback) and a
  ready sentence to paste in the reply e-mail.
* «Κλείσιμο μηνύματος» wipes the decrypted DOM, the blob URLs and the key.
* Accessibility: every input has a label, status messages are in an `aria-live`
  region, focus moves to the result, 44 px touch targets, 16 px inputs (no iOS zoom),
  `autocapitalize="none"` / `autocomplete="off"` / `spellcheck="false"` on the password,
  reduced-motion respected, works at 320 px width.

## Composer (Windows)

Opens from the «Κείμενο / email» page (header button «Ασφαλές μήνυμα…»), the tray
menu and the hotkey. Fields: the two modes; contacts (mode A, multi-select); the
passphrase (mode B) with «Νέος», «Αντιγραφή κωδικού» (secure clipboard, 2 min) and
the hint «Στείλε τον κωδικό από άλλο κανάλι (SMS/τηλέφωνο), όχι στο ίδιο email»;
subject; text; attachments; «Λήξη» and «Μία ανάγνωση» (enabled only when the message
will go through the server, with the reason shown). «Αντιγραφή για email» puts on the
clipboard, in one go, plain text **and** CF_HTML (a button-like link for Gmail /
Outlook / Thunderbird; the plain text for plain editors), excluded from Win+V history
and cloud clipboard like every Zzip secret copy, cleared after 10 minutes if unchanged.
The password is never on the clipboard together with the link.

«Άνοιγμα απάντησης…»: paste a reply link (or a whole e-mail containing one, or a mode A
block); Zzip finds the link, tries the passwords of the threads in memory (Argon2 per
thread, ~0.3 s each in Go) and otherwise asks for the password.

Free vs Pro: making a message is Pro (as «Κλείδωμα μηνύματος»); opening replies is free.

### Hotkey

Setting `SecureMsgHotkey`: `ctrl+alt+m` (default), `ctrl+alt+shift+m`, `off`
(`ParseMsgHotkey`). Registered with `RegisterHotKey` on its own thread (like the
panic key, id 2). Conflicts: (1) Windows refuses a combination another program holds:
the composer shows «Η συντόμευση … χρησιμοποιείται ήδη από άλλο πρόγραμμα» and offers
the alternative; (2) `MsgHotkeyConflict` refuses the panic key (Ctrl+Alt+Z) and
well-known system/Office combinations; (3) Ctrl+Alt = AltGr: on a keyboard layout that types a character with AltGr+M, a global
Ctrl+Alt+M would swallow that character (Greek and US layouts have nothing there); such
users pick Ctrl+Alt+Shift+M. The choice lives in the composer («Συντόμευση»), so the shared
settings dialog is not touched.

## Gmail / Outlook button (experimental, off by default)

* Zzip side: setting «Κουμπί στο Gmail/Outlook (πειραματικό)» (`SecureMsgMailButton`,
  default off) in the composer. It works only while «Ενεργή συμπλήρωση σε Chrome, Edge
  και Brave» is on (the native host and its pipe are that feature's).
* Extension side: `optional_host_permissions` for `https://mail.google.com/*`,
  `https://outlook.live.com/*`, `https://outlook.office.com/*`; nothing at install time.
  The popup's switch asks for them (a user gesture) and registers `compose.js` with
  `chrome.scripting.registerContentScripts`; switching it off unregisters and removes
  the permissions. No remote code (MV3, `script-src 'self'`).
* `compose.js` finds compose bodies (`[contenteditable=true][role=textbox]` inside a
  Gmail compose (`.M9`, `[role=dialog]`) or an Outlook compose region) and their
  toolbar (Gmail: the row with the «Αποστολή/Send» button `.btC`/`[data-tooltip]`;
  Outlook: `[data-testid=ComposeSendButton]` / `button[aria-label^=Send|Αποστολή]`).
  When either is not found, **no button** appears. The button is a real `<button>` with
  an accessible name. Its click handler ignores untrusted events (`e.isTrusted`), so the
  mail page's own scripts cannot press it. Click → the draft's plain text (`innerText`, ≤ 32 000 chars) goes
  to the service worker → native host `{"op":"compose"}` → Zzip opens the composer
  prefilled and answers with a ticket; the worker polls `{"op":"composeResult"}` every
  1.5 s (each call is a short native message, so the existing 5–20 s pipe timeouts
  hold) for up to 10 minutes. When the user presses «Βάλ' το στο email» in Zzip, the
  result (the e-mail text + link) comes back; the script asks `confirm()` «Να
  αντικατασταθεί το κείμενο…;» and replaces the draft with text and a real `<a>`
  built with DOM APIs (no HTML from outside is inserted). Nothing is sent anywhere but
  to Zzip. The worker accepts these messages only from tabs on the three origins and
  checks the sender tab's URL itself.
* Why experimental: Gmail and Outlook change their DOM without notice; selectors are
  tested only against fixtures (`web/msg/test/compose.spec.js`), not against the live
  sites.

## Known limitations

* A message locked with a typed password needs 1 GB of memory to open: many phones
  cannot open it (the page then says to use a computer). The generated passphrase
  opens everywhere.
* Every lock path (panic key, Win+L / sleep, idle lock, «Κλείδωμα όλων») closes the
  composer **without keeping the draft**, and forgets the thread passwords: replies to
  older messages then need the password typed once.
* The browser button asks Zzip once per page load whether it is on; if Zzip was not
  running then, reload the mail page.
* Expiry and one-read exist only for server messages; an inline link is the ciphertext
  and lives as long as the e-mail does (its protection is the passphrase alone).
* The 🔒 in the e-mail text needs an emoji font on the recipient's side (all current
  mail apps have one).

## Verification

* Go: `TestMsg*` (round trip with/without attachments, every header byte flipped,
  ciphertext/tag flipped, truncated/extended, wrong password, floor/ceiling, flags,
  padding, link limits, inline/server parsing, passphrase entropy and uniformity,
  canonicalisation, mode A), `FuzzMsgDecode` (60 s), `TestMsgJSInterop` (node: Go →
  page core, page core → Go, names, canon), `TestMsgArgon2HashWasm`, `TestMsgPageCSP`.
* Playwright (`TestMsgPagePlaywright` → `web/msg/test/page.spec.js`): inline and server
  messages from Go open in the page; the page's reply link opens in Go; wrong password;
  tampered fragment; oversized fragment; mobile screenshots `/tmp/msg-page-*.png`.
* Composer previews `/tmp/screen-securemsg*.png` (`TestPreviewSecureMsg`).

## Deploy (after review)

* GitHub Pages: copy `web/msg/index.html` to `m/index.html` in the `zzip-send` Pages
  repository (next to the send page's `index.html`). Nothing else (the vendor file is
  already inline).
* Supabase: nothing.
* Extension: ship the new `extension/` folder (version bump is part of the release).

### Results (2026-11-22, this machine)

All green: `gofmt`, `go vet` (Linux and `GOOS=windows`), `go test -p 1 ./...`, the
Windows build, `deadcode` (Windows: nothing new). `FuzzMsgDecode`: 2 × 60 s, ~0.8 M
executions each, no failure. Playwright: inline unlock with the real 128 MiB parameters
took ~0.7 s in the page (desktop, including AES-GCM and rendering). The largest inline
body is 4 032 bytes → a 5 601-character link. Chromium on Linux needs a UTF-8 locale
(`LANG=C.UTF-8`) to keep Greek download names; the tests set it.

