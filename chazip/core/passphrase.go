package core

// Machine-generated passphrases for «Ασφαλές μήνυμα» (docs/securemsg-design.md):
// 6 words from the EFF large wordlist (7776 = 6^5 words, CC BY 3.0 US, see
// wordlist/LICENSE-EFF.txt; the 4 hyphenated ones left out), chosen uniformly with
// crypto/rand: 6·log2(7772) ≈ 77.5 bits.

import (
	"crypto/rand"
	_ "embed"
	"math"
	"math/big"
	"strings"
	"sync"
)

//go:embed wordlist/eff_large.txt
var effLargeRaw string

// MsgPassphraseWords is how many words a generated passphrase has.
const MsgPassphraseWords = 6

var (
	effOnce  sync.Once
	effWords []string
	effSet   map[string]bool
)

func effList() []string {
	effOnce.Do(func() {
		// The 4 hyphenated words (drop-down, felt-tip, t-shirt, yo-yo) are left out: the
		// words are joined with "-", so they would make the phrase ambiguous.
		// 7772 words: 6·log2(7772) ≈ 77.54 bits.
		for _, w := range strings.Fields(effLargeRaw) {
			if !strings.Contains(w, "-") {
				effWords = append(effWords, w)
			}
		}
		effSet = make(map[string]bool, len(effWords))
		for _, w := range effWords {
			effSet[w] = true
		}
	})
	return effWords
}

// MsgPassphraseBits is the exact entropy of a generated passphrase.
func MsgPassphraseBits() float64 {
	return MsgPassphraseWords * math.Log2(float64(len(effList())))
}

// GenerateMsgPassphrase returns 6 random EFF words joined with "-" (already in
// CanonMsgPassword form).
func GenerateMsgPassphrase() (string, error) {
	words := effList()
	n := big.NewInt(int64(len(words)))
	out := make([]string, MsgPassphraseWords)
	for i := range out {
		k, err := rand.Int(rand.Reader, n)
		if err != nil {
			return "", err
		}
		out[i] = words[k.Int64()]
	}
	return strings.Join(out, "-"), nil
}

// isGeneratedShape reports whether canon (a CanonMsgPassword result) has the shape of
// a generated passphrase: exactly MsgPassphraseWords words, all of the list. It is
// only a check on what the composer shows; whether a message used a typed password is
// remembered with its thread (MsgFlagOwnPw), never guessed from this.
func isGeneratedShape(canon string) bool {
	effList()
	parts := strings.Split(canon, "-")
	if len(parts) != MsgPassphraseWords {
		return false
	}
	for _, p := range parts {
		if !effSet[p] {
			return false
		}
	}
	return true
}
