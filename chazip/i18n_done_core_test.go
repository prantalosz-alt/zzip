package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"chazip/core"
)

// The guards of the package boundary: the Greek that core produces (i18n_core.go
// explains how it reaches the screen).
//
// core cannot call T, so the shared guards of i18n_test.go do not fit it: there is no
// T/Tf/Tn call in core to read a key out of, and core's Greek sits in errors.New, in
// exported constants and in msg/msgf/msgn. The two tests below do for core what
// TestI18nNoStrayGreek and TestCatalogueCovers do for a UI file: they read every
// Greek string literal out of core's source and demand a translation for it. A new
// message in core, or a changed word in an old one, therefore fails here until its
// English lands in i18n_en_core.go.
func init() { i18nDone = append(i18nDone, "i18n_core.go") }

// coreGreekNotText: the Greek string literals of core that are data, not language.
// Each one must stay Greek in every build, which is why it is listed here instead of
// being translated.
var coreGreekNotText = map[string]string{
	// core/archive.go: the weak-password lists. They are Greek words and Greek
	// keyboard walks that a password is checked against, not text anyone reads.
	"κωδικος": "weak-password list", "κωδικός": "weak-password list",
	"αγαπη": "weak-password list", "αγάπη": "weak-password list",
	"ελλαδα": "weak-password list", "ελλάδα": "weak-password list",
	";ςερτυθιοπ": "keyboard walk", "ασδφγηξκλ": "keyboard walk", "ζχψωβνμ": "keyboard walk",
	"αβγδεζηθικλμνξοπρστυφχψω": "the Greek alphabet, as a password pattern",
	"aeiouyαεηιουωάέήίόύώϊϋΐΰ": "the vowels, for the password-shape check",

	// core/schedule.go: the names the tasks are registered under in Windows Task
	// Scheduler. Translating one would orphan the task already registered.
	`Zzip\Καθαρισμός`:          "Task Scheduler task name (an id)",
	`Zzip\Αντίγραφα ασφαλείας`: "Task Scheduler task name (an id)",

	// core/pwned.go matches this inside a url.Error to tell an unsafe redirect from a
	// network failure; core/update.go produces it. A translation would break the match.
	"ανασφαλής": "matched inside an error, never shown",

	// core/backup_restore.go: the fallback NAME of the folder a restore writes into,
	// not a message. It is part of a path on disk.
	"Αντίγραφο": "default restore folder name",
}

// coreGreekKeys reads every Greek string literal of core's non-test files, folding a
// chain of «+» into the one string it builds, and leaves out the data above.
func coreGreekKeys(t *testing.T) map[string]string { // key -> where
	t.Helper()
	files, err := filepath.Glob(filepath.Join("core", "*.go"))
	if err != nil || len(files) == 0 {
		t.Fatalf("core/*.go: %v (%d files)", err, len(files))
	}
	keys := map[string]string{}
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		done := map[token.Pos]bool{}
		var fold func(ast.Expr) (string, bool)
		fold = func(e ast.Expr) (string, bool) {
			switch x := e.(type) {
			case *ast.BasicLit:
				if x.Kind == token.STRING {
					v, err := strconv.Unquote(x.Value)
					return v, err == nil
				}
			case *ast.BinaryExpr:
				if x.Op == token.ADD {
					l, ok1 := fold(x.X)
					r, ok2 := fold(x.Y)
					if ok1 && ok2 {
						return l + r, true
					}
				}
			}
			return "", false
		}
		var mark func(ast.Expr)
		mark = func(e ast.Expr) {
			switch x := e.(type) {
			case *ast.BinaryExpr:
				mark(x.X)
				mark(x.Y)
			case *ast.BasicLit:
				done[x.Pos()] = true
			}
		}
		add := func(s string, pos token.Pos) {
			if !hasGreekRunes(s) {
				return
			}
			if _, ok := coreGreekNotText[s]; ok {
				return
			}
			if len(s) > 400 && strings.Contains(s, "the be to of") {
				return // core/archive.go: the common-word list of the password check
			}
			if _, seen := keys[s]; !seen {
				keys[s] = fset.Position(pos).String()
			}
		}
		// «a» + «b» first, so the key is the whole sentence and not its halves
		ast.Inspect(f, func(n ast.Node) bool {
			be, ok := n.(*ast.BinaryExpr)
			if !ok || be.Op != token.ADD || done[be.Pos()] {
				return true
			}
			if s, ok := fold(be); ok {
				add(s, be.Pos())
				mark(be)
				return false
			}
			return true
		})
		ast.Inspect(f, func(n ast.Node) bool {
			b, ok := n.(*ast.BasicLit)
			if !ok || b.Kind != token.STRING || done[b.Pos()] {
				return true
			}
			if v, err := strconv.Unquote(b.Value); err == nil {
				add(v, b.Pos())
			}
			return true
		})
	}
	return keys
}

// TestCoreCatalogueCovers: every Greek string core can show resolves in every shipped
// language, and the resolved text has no Greek left in it.
func TestCoreCatalogueCovers(t *testing.T) {
	keys := coreGreekKeys(t)
	if len(keys) < 500 {
		t.Fatalf("only %d Greek strings found in core: the scan is broken, not the catalogue", len(keys))
	}
	old := curLang()
	defer setLang(old)
	for _, l := range shippedLangs {
		setLang(l)
		missing := 0
		for k, where := range keys {
			got := T(k)
			if got == k {
				t.Errorf("%s: %s has no %s translation for %q", where, langMetas[l].Tag, langMetas[l].Tag, short(k))
				missing++
				continue
			}
			if hasGreekRunes(got) {
				t.Errorf("%s: %s translation of %q still has Greek: %q", where, langMetas[l].Tag, short(k), short(got))
			}
		}
		if missing == 0 {
			t.Logf("core: %s %d/%d strings translated", langMetas[l].Tag, len(keys), len(keys))
		}
	}
	setLang(langEL)
	for k := range keys {
		if T(k) != k {
			t.Errorf("Greek must be the identity: %q became %q", short(k), short(T(k)))
		}
	}
}

// coreSentinels: the error values core exports. Their text is the catalogue key, and
// the four that fmt.Errorf fills in at init («… τα %d MB») have the finished text as
// the key, so this is also what keeps those in step with the constants they use.
func coreSentinels() []error {
	return []error{
		core.ErrTooMany, core.ErrNoSpace, core.ErrCancelled, core.ErrUnsafeName,
		core.ErrBKWrongPassword, core.ErrBKNotRepo, core.ErrBKLocked, core.ErrBKBusy,
		core.ErrBKReading, core.ErrBKForeignKey, core.ErrBKMissing, core.ErrBKCorrupt,
		core.ErrBKDiskFull, core.ErrBKTooBig,
		core.ErrKDFBelowFloor, core.ErrNotArchive, core.ErrWrongPassword, core.ErrCorrupt,
		core.ErrTruncated, core.ErrShortPassword, core.ErrOtherSigner, core.ErrNeedsIdentity,
		core.ErrNeedsPassword,
		core.ErrCVWrongPassword, core.ErrCVNotVault, core.ErrCVLocked, core.ErrCVChanged,
		core.ErrCVExists, core.ErrCVNotFound, core.ErrCVWeak, core.ErrCVNotEmpty,
		core.ErrHiddenTooBig, core.ErrSamePasswords, core.ErrDeniableStream,
		core.ErrArchiveSwapped, core.ErrKeyringFull, core.ErrKeyringClosed,
		core.ErrPasswordLong, core.ErrWeakKDF,
		core.ErrLFNotLocked, core.ErrLFExists, core.ErrLFNoSpace, core.ErrLFBusy,
		core.ErrSendCorrupt, core.ErrSendTooBig, core.ErrSendBadLink, core.ErrSendGone,
		core.ErrSendNotReady,
		core.ErrEntryTooBig, core.ErrDuplicateEntry,
		core.ErrPwnedHTTPS,
		core.ErrRecoveryFormat, core.ErrRecoveryWrong, core.ErrRecoveryNoSlot,
		core.ErrRecoveryCorrupt, core.ErrRecoveryNoBind,
		core.ErrRecycleInfo, core.ErrRecycleTooBig, core.ErrRestoreOtherDrive,
		core.ErrWeakSessionPassword, core.ErrNewFileChanged,
		core.ErrMsgOpen, core.ErrMsgCorrupt, core.ErrMsgVersion, core.ErrMsgWeakKDF,
		core.ErrMsgBadLink, core.ErrMsgTooLong, core.ErrMsgTooBig, core.ErrMsgTextBig,
		core.ErrMsgWeakPass,
		core.ErrNoIdentity, core.ErrNotForYou, core.ErrBadContact, core.ErrTooManyRecp,
		core.ErrKEMUnsigned, core.ErrBadSignature,
		core.ErrNotVerified, core.ErrEnvelopeNotPQ,
		core.ErrStaleUpdate, core.ErrBadUpdate, core.ErrUpdateRollback,
		core.ErrWipeVerify, core.ErrCertInvalid,
	}
}

// TestCoreSentinelsTranslated: errText turns every sentinel core exports into the UI
// language, including the ones whose text is formatted at init.
func TestCoreSentinelsTranslated(t *testing.T) {
	old := curLang()
	defer setLang(old)
	for _, l := range shippedLangs {
		setLang(l)
		for _, err := range coreSentinels() {
			if got := errText(err); got == err.Error() || hasGreekRunes(got) {
				t.Errorf("%s: sentinel not translated: %q", langMetas[l].Tag, short(err.Error()))
			}
		}
	}
	// and a wrapped sentinel keeps its tail, which core composed already translated
	setLang(langEN)
	if got := errText(core.ErrCancelled); got != "Cancelled" {
		t.Errorf("errText(ErrCancelled) = %q", got)
	}
}

// TestCoreTranslatorInstalled: the catalogue really reaches core, so the text core
// composes itself (not only its sentinels) comes back in the UI language.
func TestCoreTranslatorInstalled(t *testing.T) {
	old := curLang()
	defer setLang(old)

	setLang(langEL) // the source language: byte for byte what core said before i18n
	for _, c := range []struct{ got, want string }{
		{core.DriveName(core.BackupDrive{Root: `E:\`}), "Δίσκος E:"},
		{core.ScanAgeGR(0), "ο τελευταίος έλεγχος έγινε σήμερα"},
		{core.ScanAgeGR(1), "ο τελευταίος έλεγχος έγινε χθες"},
		{core.ScanAgeGR(12), "ο τελευταίος έλεγχος έγινε πριν 12 ημέρες"},
		{core.WipeGutmann35.Name(), "35 περάσματα · Gutmann"},
		{core.CertTargetName(core.CertDisk), "Σβήσιμο ολόκληρου δίσκου"},
	} {
		if c.got != c.want {
			t.Errorf("Greek must be unchanged: got %q, want %q", c.got, c.want)
		}
	}

	setLang(langEN)
	for _, c := range []struct{ got, want string }{
		{core.DriveName(core.BackupDrive{Root: `E:\`}), "Drive E:"},
		{core.ScanAgeGR(12), "the last check was made 12 days ago"},
		{core.WipeGutmann35.Name(), "35 passes · Gutmann"},
		{core.CertTargetName(core.CertDisk), "Wiping a whole disk"},
	} {
		if c.got != c.want {
			t.Errorf("core text not translated: got %q, want %q", c.got, c.want)
		}
	}
}

// TestCoreChecksPlural: core's counts go through Tn, so «1 αρχεία» cannot come back.
func TestCoreChecksPlural(t *testing.T) {
	old := curLang()
	defer setLang(old)
	in := core.DocInputs{Now: time.Now(), Scanned: true, SessionUnlocked: 1, OfficeLeftovers: -1}
	in.Counts.Locked[core.DocPDF], in.Counts.Unlocked[core.DocPDF][core.PlaceDesktop] = 2, 1

	for _, c := range []struct {
		l    lang
		want []string
	}{
		{langEL, []string{"1 ξεκλείδωτο", "1 αρχείο ξεκλείδωτο από τη συνεδρία"}},
		{langEN, []string{"1 unlocked", "1 file unlocked by the session"}},
	} {
		setLang(c.l)
		var subs []string
		for _, ch := range core.DocChecks(in) {
			subs = append(subs, ch.Sub)
		}
		joined := strings.Join(subs, " | ")
		for _, w := range c.want {
			if !strings.Contains(joined, w) {
				t.Errorf("%s: DocChecks subs %q do not hold %q", langMetas[c.l].Tag, joined, w)
			}
		}
	}
}
