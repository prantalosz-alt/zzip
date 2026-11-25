package main

// Licensing: 3-month free trial, then Zzip Pro at 24,99€ per year.
//
// A licence key is signed with Ed25519 by the payment server (Stripe → Supabase);
// the app only holds the public key, so keys cannot be forged. Whatever the licence
// state, unlocking your own files ALWAYS works: only creating new locks is limited.

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// versionTag is kept in the exe as plain text; the release tool checks it (it must equal
// core.VersionMarker(version)). Change ONLY this line for a new version.
const versionTag = "ZZIP-VERSION:2.6.2;"

// appVersion is a var only so test builds can set it with -ldflags -X.
var appVersion = strings.TrimSuffix(strings.TrimPrefix(versionTag, "ZZIP-VERSION:"), ";")

const (
	// freeEdition: since 1.1 Zzip is free forever (no trial, no payment, no expiry).
	// Set to false in a later paid version.
	freeEdition  = true
	versionDate  = "20/11/2026"
	appAuthor    = "Zac Prada"
	priceText    = "24,99€ / έτος"
	trialDays    = 90
	licensePrefx = "ZZIP-LIC-1."
	// Stripe Payment Link (subscription 24,99€/year). Replace with the real link.
	buyURL = "https://buy.stripe.com/REPLACE_WITH_YOUR_PAYMENT_LINK"
)

// licensePub verifies licence signatures (its private half lives only on the server).
var licensePub, _ = base64.StdEncoding.DecodeString("z92o+c+M+/a2BbD/TgiAY3sLL9w5tuubQMnbPTP4S/8=")

type License struct {
	Email   string `json:"email"`
	Plan    string `json:"plan"`
	Expires int64  `json:"exp"` // unix seconds
	ID      string `json:"id"`
}

var errBadLicense = errors.New("Το κλειδί άδειας δεν είναι έγκυρο (έλεγξε ότι το αντέγραψες ολόκληρο)")

// parseLicense checks the signature and returns the licence (expired ones included).
func parseLicense(key string) (License, error) {
	key = strings.Join(strings.Fields(key), "")
	i := strings.Index(key, licensePrefx)
	if i < 0 {
		return License{}, errBadLicense
	}
	parts := strings.Split(key[i+len(licensePrefx):], ".")
	if len(parts) != 2 {
		return License{}, errBadLicense
	}
	payload, err1 := base64.RawURLEncoding.DecodeString(parts[0])
	sig, err2 := base64.RawURLEncoding.DecodeString(parts[1])
	if err1 != nil || err2 != nil || len(licensePub) != ed25519.PublicKeySize ||
		!ed25519.Verify(licensePub, []byte(licensePrefx+parts[0]), sig) {
		return License{}, errBadLicense
	}
	var l License
	if json.Unmarshal(payload, &l) != nil || l.Expires == 0 {
		return License{}, errBadLicense
	}
	return l, nil
}

type licStatus struct {
	Licensed bool
	License  License
	TrialEnd time.Time
	Expired  bool // trial over and no valid licence: creating new locks needs Pro
}

func licenseStatus(now time.Time, trialStart time.Time, key string) licStatus {
	st := licStatus{TrialEnd: trialStart.AddDate(0, 0, trialDays)}
	if l, err := parseLicense(key); err == nil {
		st.License = l
		if now.Unix() <= l.Expires {
			st.Licensed = true
			return st
		}
	}
	st.Expired = now.After(st.TrialEnd)
	return st
}

func (s licStatus) text(now time.Time) string {
	switch {
	case s.Licensed:
		return "Zzip Pro · ενεργό έως " + time.Unix(s.License.Expires, 0).Format("02/01/2006") + " · " + s.License.Email
	case s.Expired && s.License.Email != "":
		return "Η συνδρομή έληξε στις " + time.Unix(s.License.Expires, 0).Format("02/01/2006") + ". Ανανέωσε για να κλειδώνεις νέα αρχεία."
	case s.Expired:
		return "Η δωρεάν δοκιμή έληξε. Το ξεκλείδωμα των αρχείων σου δουλεύει πάντα· για νέο κλείδωμα χρειάζεται Zzip Pro."
	default:
		days := int(s.TrialEnd.Sub(now).Hours()/24) + 1
		return "Δωρεάν δοκιμή · απομένουν " + itoa(days) + " ημέρες"
	}
}

func itoa(n int) string {
	if n < 0 {
		n = 0
	}
	b := []byte{}
	for {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
		if n == 0 {
			return string(b)
		}
	}
}
