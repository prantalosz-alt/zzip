package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"unicode"
)

// i18nDone lists the files that have been converted to T/Tf/Tn. The guards below are
// enforced only on these, so the conversion can land one file at a time without the
// build or the tests going red for the files that are still plain Greek. Adding a file
// here is the last line of its conversion commit.
// Each conversion adds its own i18n_done_<n>_test.go with an init() that appends to
// this list, so parallel conversions never edit the same line.
var i18nDone = []string{
	"about_windows.go",
}

// shippedLangs are the languages that must be complete for the files in i18nDone.
// Greek is the source, so it is complete by construction. Add langES … langPT here
// when their catalogues land; until then they fall back to Greek and this test says
// nothing about them.
var shippedLangs = []lang{langEN}

func hasGreekRunes(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Greek, r) {
			return true
		}
	}
	return false
}

// greekKeysOf parses one file and returns every Greek string it hands to T, Tf or Tn,
// plus every Greek string literal it still holds that is NOT such an argument.
func greekKeysOf(t *testing.T, path string) (keys, stray []string) {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, nil, parser.ParseComments)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	// package-level Greek string consts, so T(securityText) resolves to its text
	consts := map[string]string{}
	ast.Inspect(f, func(n ast.Node) bool {
		vs, ok := n.(*ast.ValueSpec)
		if !ok {
			return true
		}
		for i, nm := range vs.Names {
			if i < len(vs.Values) {
				if b, ok := vs.Values[i].(*ast.BasicLit); ok && b.Kind == token.STRING {
					if v, e := strconv.Unquote(b.Value); e == nil && hasGreekRunes(v) {
						consts[nm.Name] = v
					}
				}
			}
		}
		return true
	})

	wrapped := map[token.Pos]bool{} // literals that are a T/Tf/Tn key
	add := func(e ast.Expr) {
		switch x := e.(type) {
		case *ast.BasicLit:
			if x.Kind == token.STRING {
				if v, err := strconv.Unquote(x.Value); err == nil && hasGreekRunes(v) {
					keys = append(keys, v)
				}
				wrapped[x.Pos()] = true
			}
		case *ast.Ident:
			if v, ok := consts[x.Name]; ok {
				keys = append(keys, v)
			}
		}
	}
	ast.Inspect(f, func(n ast.Node) bool {
		c, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		id, ok := c.Fun.(*ast.Ident)
		if !ok || len(c.Args) == 0 {
			return true
		}
		switch id.Name {
		case "T", "Tf":
			add(c.Args[0])
		case "Tn":
			if len(c.Args) >= 3 {
				add(c.Args[1])
				add(c.Args[2])
			}
		}
		return true
	})
	ast.Inspect(f, func(n ast.Node) bool {
		b, ok := n.(*ast.BasicLit)
		if !ok || b.Kind != token.STRING || wrapped[b.Pos()] {
			return true
		}
		v, err := strconv.Unquote(b.Value)
		if err != nil || !hasGreekRunes(v) {
			return true
		}
		// a const whose own text is a key (it is translated where T(ident) is called)
		for _, cv := range consts {
			if cv == v {
				return true
			}
		}
		stray = append(stray, fset.Position(b.Pos()).String()+" "+strconv.Quote(v))
		return true
	})
	return keys, stray
}

// TestI18nNoStrayGreek: a converted file hands every Greek string it has to T, Tf or
// Tn. This is what stops a later edit from reintroducing an untranslatable label.
func TestI18nNoStrayGreek(t *testing.T) {
	for _, f := range i18nDone {
		if _, err := os.Stat(f); err != nil {
			t.Fatalf("i18nDone names %s, which is not there", f)
		}
		_, stray := greekKeysOf(t, f)
		for _, s := range stray {
			t.Errorf("%s: Greek literal outside T/Tf/Tn: %s", f, s)
		}
	}
}

// TestCatalogueCovers: every key a converted file uses resolves in every shipped
// language, and the resolved text has no Greek left in it. A missing translation is a
// test failure here, never a crash and never a blank label at run time.
func TestCatalogueCovers(t *testing.T) {
	keys := map[string]string{} // key -> file
	for _, f := range i18nDone {
		ks, _ := greekKeysOf(t, f)
		for _, k := range ks {
			keys[k] = f
		}
	}
	if len(keys) == 0 {
		t.Fatal("no keys found: the scan is broken, not the catalogue")
	}
	sorted := make([]string, 0, len(keys))
	for k := range keys {
		sorted = append(sorted, k)
	}
	sort.Strings(sorted)

	old := curLang()
	defer setLang(old)
	for _, l := range shippedLangs {
		setLang(l)
		missing := 0
		for _, k := range sorted {
			got := T(k)
			if got == k {
				t.Errorf("%s: %s has no %s translation for %q", keys[k], langMetas[l].Tag, langMetas[l].Tag, short(k))
				missing++
				continue
			}
			if hasGreekRunes(got) {
				t.Errorf("%s: %s translation of %q still has Greek: %q", keys[k], langMetas[l].Tag, short(k), short(got))
			}
		}
		if missing == 0 {
			t.Logf("%s: %d/%d keys translated", langMetas[l].Tag, len(sorted), len(sorted))
		}
	}
	// and Greek resolves to itself, for every key, in every build
	setLang(langEL)
	for _, k := range sorted {
		if T(k) != k {
			t.Errorf("Greek must be the identity: %q became %q", short(k), short(T(k)))
		}
	}
}

var verbRe = regexp.MustCompile(`%(\[\d+\])?[-+# 0-9.*]*[vTtbcdoqxXUeEfFgGsp%]`)

// verbs of a format string, with explicit argument indexes resolved, so a translation
// that reorders with %[2]s still compares equal to the Greek.
func verbsOf(s string) []string {
	var out []string
	n := 0
	for _, m := range verbRe.FindAllString(s, -1) {
		if strings.HasSuffix(m, "%%") {
			continue
		}
		verb := m[len(m)-1:]
		idx := n
		if i := strings.Index(m, "["); i >= 0 {
			j := strings.Index(m, "]")
			if v, err := strconv.Atoi(m[i+1 : j]); err == nil {
				idx = v - 1
			}
		}
		for len(out) <= idx {
			out = append(out, "")
		}
		out[idx] = verb
		n = idx + 1
	}
	return out
}

// TestFormatVerbsMatch: a translation takes the same arguments, of the same kinds, as
// the Greek. Without this, a %d turned into a %s by a translator is a Sprintf that
// prints %!d(string=…) on a user's screen and nothing fails in CI.
func TestFormatVerbsMatch(t *testing.T) {
	for l, m := range catalogue {
		for k, v := range m {
			want, got := verbsOf(k), verbsOf(v)
			if len(want) != len(got) {
				t.Errorf("%s: %q takes %v, translation takes %v", langMetas[l].Tag, short(k), want, got)
				continue
			}
			for i := range want {
				if want[i] != got[i] {
					t.Errorf("%s: %q arg %d is %%%s, translation has %%%s", langMetas[l].Tag, short(k), i+1, want[i], got[i])
				}
			}
		}
	}
}

// TestTnPlural: the «1 αρχεία» bug class cannot come back through Tn.
func TestTnPlural(t *testing.T) {
	register(langEN, map[string]string{"%d αρχείο": "%d file", "%d αρχεία": "%d files"})
	old := curLang()
	defer setLang(old)
	for _, c := range []struct {
		l    lang
		n    int
		want string
	}{
		{langEL, 1, "1 αρχείο"}, {langEL, 0, "0 αρχεία"}, {langEL, 3, "3 αρχεία"},
		{langEN, 1, "1 file"}, {langEN, 0, "0 files"}, {langEN, 3, "3 files"},
	} {
		setLang(c.l)
		if got := Tn(c.n, "%d αρχείο", "%d αρχεία"); got != c.want {
			t.Errorf("%s Tn(%d) = %q, want %q", langMetas[c.l].Tag, c.n, got, c.want)
		}
	}
	// fr/pt: 0 is singular
	setLang(langFR)
	if !pluralIsOne(langFR, 0) || pluralIsOne(langDE, 0) {
		t.Error("CLDR one rule: fr treats 0 as singular, de does not")
	}
}

// TestLangByTag: what the Windows UI language resolves to.
func TestLangByTag(t *testing.T) {
	for tag, want := range map[string]lang{
		"el": langEL, "el-GR": langEL, "en": langEN, "en_US": langEN,
		"de-AT": langDE, "pt-BR": langPT, "fr-CA": langFR,
	} {
		if got, ok := langByTag(tag); !ok || got != want {
			t.Errorf("langByTag(%q) = %v, %v; want %v", tag, got, ok, want)
		}
	}
	if _, ok := langByTag("ja"); ok {
		t.Error("langByTag must not claim a language Zzip does not ship")
	}
}

// TestErrTextTranslatesCoreErrors: core speaks Greek across the package boundary;
// errText is the one place that turns it into the UI language, including a wrap.
func TestErrTextTranslatesCoreErrors(t *testing.T) {
	const el = "Το μήνυμα χρησιμοποιεί παραμέτρους κλειδώματος εκτός ορίων· δεν ανοίγει"
	register(langEN, map[string]string{el: "The message uses locking parameters outside the allowed range, so it cannot be opened"})
	old := curLang()
	defer setLang(old)

	setLang(langEN)
	if got := errText(errStub(el)); hasGreekRunes(got) {
		t.Errorf("sentinel not translated: %q", got)
	}
	if got := errText(errStub(el + " (κωδικός 3)")); !strings.HasPrefix(got, "The message uses") {
		t.Errorf("wrapped sentinel: prefix not translated: %q", got)
	}
	if got := errText(errStub("κάτι εντελώς άγνωστο")); got != "κάτι εντελώς άγνωστο" {
		t.Errorf("unknown error must fall through to Greek, got %q", got)
	}
	setLang(langEL)
	if got := errText(errStub(el)); got != el {
		t.Errorf("Greek must be the identity, got %q", got)
	}
	if errText(nil) != "" {
		t.Error("errText(nil) must be empty")
	}
}

type errStub string

func (e errStub) Error() string { return string(e) }

func short(s string) string {
	if len(s) > 60 {
		return s[:57] + "…"
	}
	return s
}

// TestInitLang: the default is the Windows UI language, an explicit setting wins, and
// an unknown or unshipped tag falls back rather than failing.
func TestInitLang(t *testing.T) {
	for _, c := range []struct {
		stored string
		want   lang
	}{
		{"el", langEL}, {"en", langEN}, {"de-AT", langDE}, {"pt-BR", langPT},
		{"", langEN},   // no setting: osLang() — langEN off Windows
		{"ja", langEN}, // a language Zzip does not ship
		{"nonsense", langEN},
	} {
		if got := initLang(c.stored); got != c.want {
			t.Errorf("initLang(%q) = %s, want %s", c.stored, langMetas[got].Tag, langMetas[c.want].Tag)
		}
	}
}

// catalogueFiles lists the English shards; catalogueEntries reads one shard's literal
// key/value pairs out of its source, so the test sees each shard before they are merged.
func catalogueFiles(t *testing.T) []string {
	t.Helper()
	fs, err := filepath.Glob("i18n_en*.go")
	if err != nil || len(fs) == 0 {
		t.Fatalf("no catalogue shards: %v", err)
	}
	sort.Strings(fs)
	return fs
}

var catEntryRe = regexp.MustCompile(`(?m)^\s*(` + "`" + `[^` + "`" + `]*` + "`" + `|"(?:[^"\\]|\\.)*"):\s*(` + "`" + `[^` + "`" + `]*` + "`" + `|"(?:[^"\\]|\\.)*"),`)

func catalogueEntries(t *testing.T, file string) map[string]string {
	t.Helper()
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, m := range catEntryRe.FindAllStringSubmatch(string(b), -1) {
		k, kerr := unquoteAny(m[1])
		v, verr := unquoteAny(m[2])
		if kerr == nil && verr == nil {
			out[k] = v
		}
	}
	return out
}

func unquoteAny(s string) (string, error) {
	if strings.HasPrefix(s, "`") {
		return strings.Trim(s, "`"), nil
	}
	return strconv.Unquote(s)
}

// TestCatalogueNoConflict: the shards are merged by init order, so the same key with
// two different translations would resolve by file name, not by intent. One wording
// per key, decided once, in one shard.
func TestCatalogueNoConflict(t *testing.T) {
	for _, l := range shippedLangs {
		seen := map[string]string{}
		for _, f := range catalogueFiles(t) {
			for k, v := range catalogueEntries(t, f) {
				if old, ok := seen[k]; ok && old != v {
					t.Errorf("%v: %q has two translations: %q and %q (keep one)", l, k, old, v)
				}
				seen[k] = v
			}
		}
	}
}
