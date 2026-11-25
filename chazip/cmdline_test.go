package main

import (
	"reflect"
	"testing"
)

func testBrowserID(id string) bool { return id == "chrome" || id == "edge" || id == "brave" }

const testExe = `C:\Program Files\Zzip\Zzip.exe`

func TestChromeURLArgs(t *testing.T) {
	type res struct {
		id, u     string
		isCmd, ok bool
	}
	for _, c := range []struct {
		name string
		args []string
		raw  string
		want res
	}{
		{"new form", []string{"--chrome-url", "edge", "--single-argument", "https://x/a?b=1"},
			`"` + testExe + `" --chrome-url edge --single-argument "https://x/a?b=1"`, res{"edge", "https://x/a?b=1", true, true}},
		// a link crafted with quotes and switches stays ONE url (chromeURLArg checks it later)
		{"injected quotes", []string{"--chrome-url", "chrome", "--single-argument", "https://x/", "--shred", `C:\Users\me`},
			`"` + testExe + `" --chrome-url chrome --single-argument "https://x/" --shred "C:\Users\me"`,
			res{"chrome", `https://x/" --shred "C:\Users\me`, true, true}},
		{"injected ::shred", []string{"--chrome-url", "chrome", "--single-argument", "https://x/", `::shred:C:\a`},
			`"` + testExe + `" --chrome-url chrome --single-argument "https://x/" "::shred:C:\a"`,
			res{"chrome", `https://x/" "::shred:C:\a`, true, true}},
		{"unquoted program", []string{"--chrome-url", "brave", "--single-argument", "https://x"},
			testExe[:2] + `\Zzip.exe --chrome-url brave --single-argument https://x`, res{"brave", "https://x", true, true}},
		{"no raw: args joined", []string{"--chrome-url", "edge", "--single-argument", "https://x", "y"}, "", res{"edge", "https://x y", true, true}},
		{"old form", []string{"--chrome-url", "edge", "https://x"}, "", res{"edge", "https://x", true, true}},

		{"old form, injected switch", []string{"--chrome-url", "edge", "https://x", "--shred", `C:\a`}, "", res{"", "", true, false}},
		{"old form, url is a switch", []string{"--chrome-url", "edge", "--load-extension=x"}, "", res{"", "", true, false}},
		{"short", []string{"--chrome-url", "edge"}, "", res{"", "", true, false}},
		{"unknown browser", []string{"--chrome-url", "evil", "https://x"}, "", res{"", "", true, false}},
		{"empty url", []string{"--chrome-url", "edge", "--single-argument"}, `"` + testExe + `" --chrome-url edge --single-argument ""`, res{"", "", true, false}},
		{"raw does not match args", []string{"--chrome-url", "edge", "--single-argument", "https://x"},
			`"` + testExe + `" --add --chrome-url edge --single-argument https://x`, res{"", "", true, false}},
		{"raw: marker glued", []string{"--chrome-url", "edge", "--single-argument", "x"},
			`"` + testExe + `" --chrome-url edge --single-argumentx`, res{"", "", true, false}},
		{"not a link", []string{`C:\a.zzip`}, "", res{"", "", false, false}},
		{"nothing", nil, "", res{"", "", false, false}},
	} {
		id, u, isCmd, ok := chromeURLArgs(c.args, c.raw, testBrowserID)
		if got := (res{id, u, isCmd, ok}); got != c.want {
			t.Errorf("%s: got %+v, want %+v", c.name, got, c.want)
		}
	}
	// what is registered parses back
	if _, u, _, ok := chromeURLArgs([]string{"--chrome-url", "chrome", "--single-argument", "https://a"},
		chromeURLCommand(testExe, "chrome")[:len(chromeURLCommand(testExe, "chrome"))-4]+`"https://a"`, testBrowserID); !ok || u != "https://a" {
		t.Fatal("registered command does not parse", u)
	}
	if chromeURLCommandOld(testExe, "edge") != `"`+testExe+`" --chrome-url edge "%1"` {
		t.Fatal(chromeURLCommandOld(testExe, "edge"))
	}
}

func TestDropControlArgs(t *testing.T) {
	in := []string{`C:\a.txt`, `::shred:C:\Users\me`, "::empty-bin", " ::chrome:edge", `::chrome-url:edge` + "\thttps://x", `D:\b`}
	if got := dropControlArgs(in); !reflect.DeepEqual(got, []string{`C:\a.txt`, `D:\b`}) {
		t.Fatalf("%q", got)
	}
	if in[0] != `C:\a.txt` || in[1] != `::shred:C:\Users\me` {
		t.Fatal("input changed")
	}
	if got := dropControlArgs(nil); len(got) != 0 {
		t.Fatal(got)
	}
}

func TestStartupPaths(t *testing.T) {
	for _, c := range []struct {
		in   []string
		want []string
	}{
		{nil, nil},
		{[]string{"--chrome-url", "x", "y"}, nil},
		{[]string{"--whatever", `C:\a`}, nil},
		{[]string{"-x"}, nil},
		{[]string{`C:\a.zzip`}, []string{`C:\a.zzip`}},
		{[]string{`C:\a.zzip`, `C:\b.zzip`}, []string{`C:\a.zzip`, `C:\b.zzip`}},
		{[]string{`C:\a.zzip`, "--chrome-url", "brave"}, nil}, // r45 LOW: a switch after a path too
		{[]string{`C:\a.zzip`, " --shred", `C:\b`}, nil},
		{[]string{`C:\a.zzip`, `C:\-x.txt`}, []string{`C:\a.zzip`, `C:\-x.txt`}},
		{[]string{"::shred:C:\\a"}, []string{"::shred:C:\\a"}}, // made by Zzip itself from --shred
	} {
		if got := startupPaths(c.in); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%q: %q", c.in, got)
		}
	}
}

func TestCommandExe(t *testing.T) {
	for in, want := range map[string]string{
		`"C:\Program Files\Zzip\Zzip.exe" --tray`: `C:\Program Files\Zzip\Zzip.exe`,
		`"C:\P\Zzip.exe" "%1"`:                    `C:\P\Zzip.exe`,
		`C:\P\Zzip.exe --empty-bin`:               `C:\P\Zzip.exe`,
		`  "C:\a b\Zzip.exe"`:                     `C:\a b\Zzip.exe`,
		`"unterminated`:                           "",
		``:                                        "",
		`C:\Zzip.exe`:                             `C:\Zzip.exe`,
	} {
		if got := commandExe(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
	for in, want := range map[string]string{`"C:\P\Zzip.exe",0`: `C:\P\Zzip.exe`, `C:\P\Zzip.exe,1`: `C:\P\Zzip.exe`, `C:\x.ico`: `C:\x.ico`} {
		if got := iconExe(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}
