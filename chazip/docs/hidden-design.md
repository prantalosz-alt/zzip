# Hidden part (plausible deniability), Zzip 2.2.0

A deniable archive holds two payloads under two passwords: the decoy (outer) and an
optional hidden one. Someone holding only the decoy password cannot tell whether a hidden
payload exists. Every deniable archive looks alike.

## Layout
    "ZZIP" 5 1 | mem u32 | time u32 | threads u8 | chunk u32      (19 bytes, same for all)
    slot 0 (136) | slot 1 (136)                                    (random order)
    outer ciphertext (O bytes)
    tail region (R bytes): hidden ciphertext (H <= R) + random, or R random bytes
- Slot = salt 32 | nonce 24 | sealed 80. Sealed (XChaCha20-Poly1305, key = Argon2id(password,
  salt), AD = first 19 bytes || salt || nonce) = file key 32 | chunk-nonce prefix 16 |
  ciphertext length 8 | where 8 (0 = right after the header, else = the tail length R).
  An unused slot is 136 random bytes: indistinguishable from a used one without its password.
- Payload ciphertext = the usual tar -> zstd -> 1 MiB XChaCha20-Poly1305 chunks, with
  AD = first 19 bytes || own salt || own nonce (never the other slot, so either part can be
  rewritten without touching the other).
- R = max(256 KiB, O rounded up to 64 KiB), fixed at creation, ALWAYS present. With or
  without a hidden part, the same outer files give the same total size; the hidden part must
  fit in R (else ErrHiddenTooBig). No plaintext field differs between the two cases.
- Creation always makes two temporary parts the same way; without a hidden part the second
  one is an empty archive under a random key nobody keeps (it then sits in the tail, where
  it is indistinguishable from random). So the steps and temporary files on disk are the
  same with or without a hidden part.

## Size overhead
total = 291 bytes + O + max(256 KiB, O rounded up to 64 KiB): about twice the decoy; at
least 256 KiB more for small files (a 10 KB decoy gives a ~266 KB file). Any reserve that is
a fixed function of O leaks nothing (it is computed the same way with or without a hidden
part), so the reserve was shrunk from 2.2's test builds (max(2 MiB, O rounded to 1 MiB))
to this; the price is a smaller hidden capacity for small decoys (at most ~R).

## Deniable format for every archive (setting)
`Params.Deniable = true` makes `Create` (and so every password lock, "Κλείδωμα") write v5
decoy-only archives. Then deniable archives are common on that computer, and one with a
hidden part does not stand out by its format. Cost: the size overhead above.

## Opening
List/Extract/ExtractEntry/ReadEntry take either password. Argon2id always runs for BOTH
slots, then the slot that opens is used, so the time does not say which slot matched (the
AEAD checks are microseconds). A wrong password gives the usual ErrWrongPassword.

## Editing
ReplaceChecked / ReplaceEntryBytes rewrite only the part the password opened, into a new
file: the other slot keeps its bytes and position, and the other region keeps every byte
(when editing the decoy: the whole tail region R, hidden or random, is copied verbatim; when
editing the hidden part: the decoy ciphertext is copied verbatim and the new hidden
ciphertext must still fit in R). So editing the decoy never destroys a hidden part, and does
the same thing whether or not one exists. After a decoy edit R is no longer f(O); this shows
only that the archive was edited, which happens to every deniable archive.

## Limits (to tell users)
- Two copies of the same archive taken at different times reveal edits of the hidden part:
  cloud version history (OneDrive, Dropbox, Google Drive), Windows "Previous versions" /
  shadow copies, backups, a copy sent by e-mail. With only the decoy password one can see
  that between the two copies the decoy slot and decoy bytes stayed the same while the
  other slot and the tail changed, which happens only when the hidden part was edited.
  (Editing the decoy changes the decoy slot and bytes and keeps the rest.) This cannot be
  avoided without the hidden password. The UI warns when a deniable archive is in a cloud
  folder (it already knows the cloud folders: insideCloud in cloud.go) and advises keeping
  deniable archives out of folders that keep versions.
The file system, recent-file lists, Office, thumbnails etc. can still reveal that hidden files
were opened (see the traces cleaning); deniability covers the archive file only. Shared
(identity) archives cannot be deniable.
