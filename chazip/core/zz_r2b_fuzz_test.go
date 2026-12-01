package core

// Round-2 fuzzing (authorized defensive hardening). New fuzz targets for the
// untrusted-input parsers that lacked one:
//   - FuzzReadHeaderR2  : readHeader / readHeaderV2 / readHeaderDeniable (pre-AEAD file header)
//   - FuzzSafeJoinR2    : safeJoin (tar entry name -> path), pure, pre-AEAD
//   - FuzzTarExtractR2  : archive/tar reader + safeJoin over raw tar bytes (tar extractor surface)
//   - FuzzParseSendLinkR2: ParseSendLink (untrusted link text), pre-AEAD
//   - FuzzSendDecryptR2 : SendDecrypt header/bounds + meta JSON (AEAD-gated: seeded with a real key)
//
// Run one at a time, e.g.:
//   go test -fuzz=FuzzReadHeaderR2 -fuzztime=90s -run=^$ ./core

import (
	"archive/tar"
	"bytes"
	"encoding/binary"
	"path/filepath"
	"strings"
	"testing"
)

// FuzzReadHeaderR2 feeds arbitrary bytes to readHeader (which dispatches to the v1,
// shared v3/v4, and deniable v5 header parsers). This is pre-AEAD: the bytes come
// straight from an untrusted file. Invariants: never panic; a header that parses must
// be internally consistent (chunk size, KDF floor, recipient count).
func FuzzReadHeaderR2(f *testing.F) {
	if h, err := newHeader(fast); err == nil {
		f.Add(h.raw)
		f.Add(h.raw[:len(h.raw)-1]) // truncated
	}
	// skeletons so the fuzzer reaches each dispatch branch quickly
	mk := func(v, kdf byte, n int) []byte {
		b := append([]byte(Magic), v, kdf)
		b = append(b, make([]byte, n)...)
		return b
	}
	f.Add(mk(Version, kdfArgon2id, headerLen))
	f.Add(mk(VersionShared, kdfX25519, 256))
	f.Add(mk(VersionPQ, kdfHybrid, 4096))
	f.Add(mk(VersionDeniable, kdfArgon2id, denHeaderLen))
	f.Add([]byte("ZZIP"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		// bound the input so a giant slice is not mistaken for "excessive memory":
		// the real caller reads from a file, but the parser must still be safe.
		if len(data) > 1<<20 {
			return
		}
		h, err := readHeader(bytes.NewReader(data))
		if err != nil {
			return
		}
		if h.chunk != ChunkSize {
			t.Fatalf("accepted chunk=%d", h.chunk)
		}
		switch h.version {
		case Version, VersionDeniable:
			if err := checkParams(h.params); err != nil {
				t.Fatalf("accepted params below floor/invalid: %+v", h.params)
			}
		case VersionShared, VersionPQ:
			if len(h.recip) == 0 || len(h.recip) > MaxRecipients {
				t.Fatalf("shared header with %d recipients", len(h.recip))
			}
			if len(h.eph) != 32 {
				t.Fatalf("eph len %d", len(h.eph))
			}
		default:
			t.Fatalf("unknown version %d accepted", h.version)
		}
	})
}

// FuzzSafeJoinR2 fuzzes the pure path-sanitiser used for every tar entry name. A name
// that is accepted must resolve to a path strictly inside dest (no traversal, no
// absolute escape) and must never be the dest itself.
func FuzzSafeJoinR2(f *testing.F) {
	seeds := []string{
		"a/b/c.txt", "../etc/passwd", "/abs", "a/../../b", "con.txt",
		"a\\b", "name.", "name ", "a/‮exe.txt", strings.Repeat("a", 5000),
		"", ".", "..", "./x", "a//b", "a/./b", "nul", "COM1.dat",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	dest := filepath.Clean(t_tmpDest)
	f.Fuzz(func(t *testing.T, name string) {
		got, err := safeJoin(dest, name)
		if err != nil {
			return
		}
		clean := filepath.Clean(got)
		prefix := dest + string(filepath.Separator)
		if !strings.HasPrefix(clean, prefix) {
			t.Fatalf("escaped dest: name=%q -> %q", name, got)
		}
		if clean == dest {
			t.Fatalf("resolved to dest itself: name=%q", name)
		}
		for _, part := range strings.Split(strings.TrimPrefix(clean, prefix), string(filepath.Separator)) {
			if part == ".." {
				t.Fatalf("traversal survived: name=%q -> %q", name, got)
			}
		}
	})
}

const t_tmpDest = "/tmp/zzip-fuzz-dest"

// FuzzTarExtractR2 runs the standard-library tar reader plus safeJoin over raw bytes,
// mirroring exactly what extract()/ListEntries do with the (post-AEAD, post-zstd) tar
// stream: iterate entries, cap their number, and reject unsafe names. Invariant: the
// loop always terminates within MaxEntries+1 and never panics. (Memory/looping on a
// hostile tar is the thing under test.)
func FuzzTarExtractR2(f *testing.F) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	tw.WriteHeader(&tar.Header{Name: "dir/", Typeflag: tar.TypeDir, Mode: 0o755})
	tw.WriteHeader(&tar.Header{Name: "dir/a.txt", Typeflag: tar.TypeReg, Mode: 0o644, Size: 3})
	tw.Write([]byte("abc"))
	tw.Close()
	f.Add(buf.Bytes())
	f.Add([]byte{})
	f.Add(bytes.Repeat([]byte{0}, 1024))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			return
		}
		tr := tar.NewReader(bytes.NewReader(data))
		entries := 0
		for {
			h, err := tr.Next()
			if err != nil {
				break
			}
			if entries++; entries > MaxEntries {
				break // ErrTooMany in the real code
			}
			if _, err := safeJoin(filepath.Clean(t_tmpDest), h.Name); err != nil {
				continue
			}
		}
	})
}

// FuzzParseSendLinkR2 fuzzes the untrusted link-text parser. If it accepts, the key is
// exactly 32 bytes and the id matches the server-id shape.
func FuzzParseSendLinkR2(f *testing.F) {
	k := make([]byte, 32)
	f.Add(SendLinkURL("https://x.example/s", "AbCdEfGh12345_-Z", k))
	f.Add("AbCdEfGh12345_-Z." + strings.Repeat("A", 43))
	f.Add("#.#.#")
	f.Add("")
	f.Add("no-dot-here")
	f.Fuzz(func(t *testing.T, s string) {
		id, key, err := ParseSendLink(s)
		if err != nil {
			return
		}
		if len(key) != 32 {
			t.Fatalf("accepted key of %d bytes", len(key))
		}
		if !sendIDRe.MatchString(id) {
			t.Fatalf("accepted id %q", id)
		}
	})
}

// FuzzSendDecryptR2 fuzzes SendDecrypt with a FIXED known key, so both the pre-AEAD
// header checks (magic/version/length bounds) and, for anything that forges the AEAD
// tag (astronomically unlikely but seeded so the JSON path is reachable), the meta
// JSON + size arithmetic are exercised. Invariant: never panic; a plaintext handed
// back has exactly meta.Size bytes and a sanitised name.
func FuzzSendDecryptR2(f *testing.F) {
	key := bytes.Repeat([]byte{7}, 32)
	var good bytes.Buffer
	if err := SendEncrypt(&good, key, SendMeta{Kind: "file", Name: "a.txt", Size: 3}, bytes.NewReader([]byte("abc"))); err == nil {
		f.Add(good.Bytes())
		b := good.Bytes()
		if len(b) > 20 {
			cp := append([]byte{}, b...)
			cp[18] ^= 0xFF // corrupt the declared meta length region
			f.Add(cp)
		}
	}
	f.Add([]byte("ZZSEND"))
	f.Add(append([]byte("ZZSEND"), make([]byte, 64)...))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			return
		}
		meta, plain, err := SendDecrypt(data, key)
		if err != nil {
			return
		}
		if int64(len(plain)) != meta.Size {
			t.Fatalf("plain=%d meta.Size=%d", len(plain), meta.Size)
		}
		if meta.Name != SafeSendName(meta.Name, meta.Kind) {
			t.Fatalf("unsanitised name %q", meta.Name)
		}
		if meta.Pad != 0 {
			t.Fatalf("pad not stripped: %d", meta.Pad)
		}
	})
}

var _ = binary.BigEndian
