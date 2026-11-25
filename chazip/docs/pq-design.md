# Post-quantum sharing (format v4), Zzip 2.2.0

Hybrid like Signal PQXDH / Apple PQ3: a file stays secret unless BOTH X25519 and
ML-KEM-768 (FIPS 203, Go `crypto/mlkem`) are broken. Signatures stay Ed25519 (not
post-quantum: a future quantum attacker could forge a sender signature, but could not read
the file).

## Keys
- Identity gains `KEMSeed` (64-byte ML-KEM-768 seed, `"kem"` in the encrypted identity
  JSON). It is derived as HKDF-SHA256(SignSeed, "zzip ML-KEM-768 seed v1"), never from the
  X25519 key (Shor recovers X25519 private keys, not a SHA-512 preimage). Being derived,
  every copy/backup of an identity gets the SAME ML-KEM key, so an old backup restored later
  still opens v4 files sent to it.
- Migration: an identity without "kem" gets it on load (`Upgraded = true`);
  `Identity.SaveUpgraded(path, pw)` keeps the old file as `path.bak` while the file is
  replaced atomically (fsync before the rename), and destroys the `.bak` (overwritten) as soon
  as the new file opens with the password (`Save` does that whenever a `.bak` exists).
- Contacts gain `KEM` (1184-byte encapsulation key, `"kem"`).
- Invite v4: `ZZIP-CONTACT:4:name:x25519:ed25519:mlkem:sig:check`, sig = Ed25519 by the
  invite's own signing key over "zzip ML-KEM-768 key v1\0" || mlkem. A v4 code whose
  signature does not verify is refused. v3 codes (2.2 test builds, no signature) are still
  read, but their ML-KEM key is "unsigned" (`Contact.KEMSigned()` false) and is never used to
  encrypt or in the v2 safety number. v2 codes: no ML-KEM key. Size caps: whole code <= 4096
  characters, each field bounded, the ML-KEM key must parse.
- A known contact's newer code (`UpgradeContact`) must have the same X25519 and Ed25519 keys,
  and its ML-KEM key must be signed by the Ed25519 key STORED for the contact: otherwise
  refused (`ErrKEMUnsigned`). So someone who knows a contact's public keys cannot attach their
  own ML-KEM key to them.

## Archive v4 header
`ZZIP` 4 3 | chunk u32 | prefix 16 | eph X25519 32 | sender Ed25519 32 | n | n stanzas.
Stanza (2376 bytes): recipient X25519 pub 32 | recipient ML-KEM ek 1184 | ML-KEM ct 1088 |
nonce 24 | sealed file key 48. The ek is kept so any recipient can re-encrypt an edited
file to the same people.

wrap key = HKDF-SHA256(ikm = X25519(eph, pub) || ML-KEM shared,
salt = SHA-256(transcript), info = "zzip v4 hybrid file key"),
transcript = "zzip v4" || 4 || eph || sender Ed25519 || pub || SHA-256(ek) || ct.
The file key is sealed with XChaCha20-Poly1305, AD = pub || SHA-256(ek). Body, chunking and
the Ed25519 trailer signature are as in v3.

## Choosing v4 or v3
`NewEncryptWriterTo` / `CreateShared` / `EncryptTextTo` keep their signatures. The
recipients' ML-KEM keys come from the sender's own identity and contacts: if EVERY
recipient has one, the file is v4, otherwise v3 (whole file). `SharedPQ(contacts)` and
`Identity.SharedPQFor(recipients)` tell the caller beforehand. v3 files, v2 invites and old
identities are read forever.

## Editing shared files
An edited v4 file is re-encrypted with the ML-KEM keys the editor has STORED for each
recipient (own contacts); the keys in the file are used only for recipients the editor does
not know. A stored key that differs from the file's stops the save
(`*RecipientKeyChangedError`). Emergency envelopes (`SealEmergencyEnvelope`) are always v4;
a contact without a signed ML-KEM key gives `ErrEnvelopeNotPQ` unless the caller explicitly
allows a v3 envelope (`SealEmergencyEnvelopeOpt`).

## Safety numbers v2
When you have the contact's SIGNED ML-KEM key, the number covers X25519 + Ed25519 + ML-KEM
keys (Signal-style iterated SHA-512 with version bytes 0,2); otherwise the v1 number (X25519 +
Ed25519). `ContactSafetyNumberV` returns the number and its version, so the screen can say
which one is compared. If the two people see different versions (one has only an older code
of the other), they compare `ContactSafetyNumberV1` (always v1) and exchange new codes. A
contact whose ML-KEM key arrives or changes later has to be verified again.

## Invites v5 and adding contacts (2.4)
- Invite v5: `ZZIP-CONTACT:5:name:x25519:ed25519:mlkem:kemsig:sig:check`. `sig` = Ed25519
  by the invite's own signing key over `"zzip contact invite v5\0" || 5 || len16(name) name
  || len16(x25519) x25519 || len16(ed25519) ed25519 || len16(mlkem) mlkem || len16(kemsig)
  kemsig`: the WHOLE body. `kemsig` stays (stored contacts keep using `KEMSigned()`). v4,
  v3 and v2 codes are still read (`Contact.InviteVersion`). ~1.94 k characters: still one
  QR code at level L.
- What the signature proves: the code was not changed after its owner made it (name
  included). It does NOT prove possession of the X25519 private key (X25519 cannot sign), so
  an attacker can still sign a code holding someone else's PUBLIC X25519 key. That case is
  caught by the merge rules, not by the signature:
- `ClassifyInvite(existing, inv)` (and `Identity.ClassifyInvite`, which also refuses the
  user's own keys) returns `NewContact`, `SameKeysRename`, `KeyRotation` or `Conflict`;
  `ApplyInvite` applies it to a copy of the list. Rules:
  - a stored X25519, Ed25519 or ML-KEM key that comes with a DIFFERENT other key is a
    `Conflict` (pentest #1: Bob's X25519 key + Mallory's signing key used to replace Bob's
    signing key: Mallory's files showed as "Bob", Bob's as "unknown", files to Bob fell back
    to v3);
  - same X25519 + Ed25519: `SameKeysRename` (Renamed / KEMUpgraded / Unchanged). A new,
    signed ML-KEM key is taken only if none was signed before (a different signed key under
    the same signing key is a `Conflict`: Zzip derives it from the signing key); an
    unsigned one is refused (`ErrKEMUnsigned`). `KEM` and `KEMSig` are always copied
    together;
  - none of the keys known, but the name of an existing contact (NFC, case-folded):
    `KeyRotation`, applied only after the user confirms «τα κλειδιά άλλαξαν»;
  - a rename onto ANOTHER contact's name: `Conflict` (names stay unique);
  - **look-alike names (2.4, rev24):** a name whose *skeleton* (`confusable.go`: NFKC,
    diacritics removed, invisible characters and spaces removed, Greek/Cyrillic letters
    that look Latin mapped to them, lower case) equals an existing contact's, without
    being the same name, is a `Conflict` «Το όνομα μοιάζει με την επαφή «X»…», for a new
    invite and for a rename alike. Decision: Conflict, NOT KeyRotation: confirming a
    «key change» would replace the real «Bob» with «Βob» (Greek Beta) — exactly the
    impersonation the check is for. A genuinely different person is asked for an invite
    with a name that stands apart;
  - **signed names (2.4, rev24):** a contact whose name came from a v5 code (the name is
    signed; stored as `Contact.SignedName`) is never renamed by a pre-v5 code, whose
    name nobody signed: `Conflict`.
- **Policy for Verified:** the safety number covers keys, not names. A pure rename of a
  verified contact (pentest #2: Bob renamed himself "Alice" and stayed "Alice ✓") therefore
  CLEARS Verified, as does any key change (rotation, new ML-KEM key). The UI says what
  changed and opens the safety-number dialog.

## Design only (not implemented): format v6, recipient privacy (x1 #2)
What v3/v4 headers show to anyone holding the file, without any key: each recipient's
X25519 public key (and, v4, the ML-KEM key) in clear in its stanza, the sender's Ed25519
key in clear, the number of recipients, and the trailer signature (verifiable by anyone with
a candidate sender key). So a shared file says who sent it to whom, to anyone who has
everybody's invites (they are public).

v6 would hide all of it:
- **Anonymous stanzas.** A stanza = ML-KEM ciphertext (1088) || nonce 24 || sealed file key
  48, nothing else. The wrap key keeps the v4 hybrid KDF, with the recipient's keys in the
  transcript only (not in the stanza). The reader tries EACH stanza with its own keys
  (X25519 with the header's ephemeral key, ML-KEM decapsulation of the stanza's ct): the
  first AEAD that opens is its stanza. ML-KEM decapsulation is implicit-rejection, so a
  wrong stanza costs a full decapsulation and simply fails.
- **Fixed recipient count.** Always MaxRecipients (6) stanzas, the unused ones random
  bytes of the same length, in random order: the count is hidden too.
- **Sender inside the encryption.** The first encrypted chunk starts with a sender block:
  sender Ed25519 key 32 || sender X25519 key 32 || ML-KEM key hash 32. The Ed25519
  signature moves from the clear trailer into the last encrypted chunk (signature over the
  transcript hash of the header and every chunk's ciphertext), so only recipients can
  check (or even see) who signed. Signing what is encrypted, inside the encryption, also
  needs the signature to cover the recipient set (the transcript), so a recipient cannot
  re-encrypt the same signed content to someone else and pass it off as sent by the
  sender ("surreptitious forwarding").
- **Re-encryption on edit** needs the recipients' keys, which are no longer in the file:
  they go into the encrypted sender block too (a recipient list, 6 × (32 + SHA-256 of
  ek)), and the editor fills in ML-KEM keys from its own contacts; recipients it does not
  know make the edit impossible (today their ek is copied from the file).

Cost:
- Opening: up to 6 ML-KEM decapsulations + 6 X25519 + 6 AEAD opens per identity in the
  keyring (today: one), ~1 ms; negligible for files, noticeable only for bulk scans
  (`Inspect`, the «Τα αρχεία μου» page), which could no longer list recipients or sender
  without decrypting.
- Size: fixed 6 stanzas = 6 × 1160 bytes ≈ 7 KiB per file (v4 with one recipient ≈ 2.4 KiB).
- `Inspect` / `ArchiveInfo.Recipients` / `Signer`, the "from: X" shown before opening,
  `SignerKey` (approve the sender before decrypting) and `ErrOtherSigner` all move after
  decryption: the approval step becomes "decrypt, then check the sender before showing or
  saving anything", which every caller has to follow.
- Editing files of people the editor does not know becomes impossible (see above).
- A new format: older Zzip cannot open v6; v3/v4 must be read forever. Emergency envelopes
  and EncryptTextTo would follow.
