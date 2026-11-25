package core

// Memory hygiene of the encrypt/decrypt paths. What Zzip zeroes itself, after use:
//   - every buffer it allocates for plaintext: the chunk buffers of encWriter and
//     decReader, ctxCopy's and copyWipe's copy buffers, entry data read into memory;
//   - working keys: Argon2 outputs and file keys right after the cipher is made, the
//     key inside each XChaCha20-Poly1305 object (wipeAEAD) once the stream is finished
//     or abandoned, the per-recipient wrap keys of shared files, the Ed25519 signing key
//     copy of a shared-file writer;
//   - copies are made with copyWipe, never io.Copy, on plaintext: io.Copy into
//     io.Discard uses a process-wide sync.Pool of buffers, and io.Copy allocates a 32 KiB
//     buffer that is never cleared.
// What it cannot zero (honestly): the history/window buffers inside the zstd encoder
// and decoder (klauspost/compress; released on Close, but not cleared, and some are
// pooled inside the library), archive/tar's small internal header buffers, the ML-KEM
// decapsulation key inside crypto/mlkem (opaque), and copies the Go runtime makes
// while growing slices or moving goroutine stacks. Those stay in RAM until reused;
// the session keyring (keyring.go) is what keeps passwords out of ordinary memory.

import (
	"crypto/cipher"
	"io"
)

// copyWipe copies src to dst through its own buffer, cleared when done. It never uses
// dst's ReadFrom or src's WriteTo (they may use unzeroed or pooled buffers).
func copyWipe(dst io.Writer, src io.Reader) (int64, error) {
	buf := make([]byte, 64<<10)
	defer clear(buf)
	var total int64
	for {
		n, err := src.Read(buf)
		if n > 0 {
			w, werr := dst.Write(buf[:n])
			total += int64(w)
			if werr != nil {
				return total, werr
			}
			if w != n {
				return total, io.ErrShortWrite
			}
		}
		if err == io.EOF {
			return total, nil
		}
		if err != nil {
			return total, err
		}
	}
}

// wiper is implemented by Zzip's encrypting writers and decrypting readers: Wipe zeroes
// their buffers and key at once (an abandoned stream, after an error).
type wiper interface{ Wipe() }

// wipe calls Wipe on x if it has one.
func wipe(x any) {
	if w, ok := x.(wiper); ok {
		w.Wipe()
	}
}

// Wipe zeroes the plaintext still buffered and the key (the writer is unusable after).
func (e *encWriter) Wipe() {
	clear(e.buf[:cap(e.buf)])
	e.buf = e.buf[:0]
	if a, ok := e.aead.(cipher.AEAD); ok && e.owned {
		wipeAEAD(a)
	}
	e.closed = true
}

// Wipe zeroes the decrypted chunk still buffered and the key (the reader then fails).
func (d *decReader) Wipe() {
	clear(d.plain[:cap(d.plain)])
	d.plain, d.out = nil, nil
	if a, ok := d.aead.(cipher.AEAD); ok && d.owned {
		wipeAEAD(a)
	}
	if d.err == nil {
		d.err = io.ErrClosedPipe
	}
	d.done = false
}
