package main

import (
	"regexp"
	"strings"
	"testing"
)

// A Windows crash report as the Go runtime writes it (GOTRACEBACK=crash style frames, a
// multi-line error value with a file name, an access violation with the registers).
const crashSample = "panic: open C:\\Users\\Μαρία\\Έγγραφα\\μυστικό.pdf: Access is denied.\r\n" +
	"\tsecond line: ΑΦΜ 123456789 [recovered]\r\n" +
	"\tpanic: runtime error: invalid memory address or nil pointer dereference\r\n" +
	"[signal 0xc0000005 code=0x0 addr=0x0 pc=0x7ff6a1b2c3d4]\r\n" +
	"\r\n" +
	"goroutine 1 gp=0xc000002380 m=0 mp=0x1410bd5a0 [running]:\r\n" +
	"panic({0x140f2a1e0?, 0x141098b30?})\r\n" +
	"\truntime/panic.go:878 +0x159 fp=0xc0000a7e78 sp=0xc0000a7dd0 pc=0x14004a999\r\n" +
	"main.(*app).openFile(0xc000180000, {0xc0001ae000, 0x2f})\r\n" +
	"\tC:/Users/builder/src/chazip/openfile_windows.go:212 +0x7a\r\n" +
	"main.main()\r\n" +
	"\tchazip/main_windows.go:301 +0x1d\r\n" +
	"created by main.(*app).startAutofill in goroutine 1\r\n" +
	"\t/home/dev/chazip/autofill_windows.go:155 +0x66\r\n" +
	"rax     0x0\r\n" +
	"rbx     0xc000180000\r\n" +
	"rcx     0x2f\r\n" +
	"rdi     0x4d617269612e706466\r\n" +
	"rsi     0x0\r\n" +
	"rbp     0xc0000a7f10\r\n" +
	"rsp     0xc0000a7e80\r\n" +
	"r8      0x0\r\n" +
	"r15     0x7\r\n" +
	"rip     0x7ff6a1b2c3d4\r\n" +
	"rflags  0x10246\r\n" +
	"cs      0x33\r\n" +
	"fs      0x53\r\n" +
	"gs      0x2b\r\n" +
	"fatal error: unexpected signal during runtime execution\r\n"

func TestSanitizeCrashReport(t *testing.T) {
	out := string(sanitizeCrashReport([]byte(crashSample)))
	for _, bad := range []string{"Μαρία", "μυστικό", "Access is denied", "ΑΦΜ", "123456789", "second line",
		"nil pointer dereference", "rax", "rbx", "rdi", "rip ", "rflags", "cs  ", "fs  ", "gs  ", "0x4d617269612e706466",
		"builder", "/home/dev", "C:/Users"} {
		if strings.Contains(out, bad) {
			t.Errorf("sanitised report still holds %q:\n%s", bad, out)
		}
	}
	for _, keep := range []string{crashSanitized, "panic [recovered]", "\tpanic: runtime error\n",
		"[signal 0xc0000005 code=0x0 addr=0x0 pc=0x7ff6a1b2c3d4]", "goroutine 1 gp=0xc000002380 m=0 mp=0x1410bd5a0 [running]:",
		"main.(*app).openFile(…)", "\topenfile_windows.go:212 +0x7a\n",
		"\tchazip/main_windows.go:301 +0x1d\n", "\truntime/panic.go:878 +0x159 fp=0xc0000a7e78 sp=0xc0000a7dd0 pc=0x14004a999\n",
		"created by main.(*app).startAutofill in goroutine 1", "\tautofill_windows.go:155 +0x66\n",
		"fatal error: unexpected signal during runtime execution"} {
		if !strings.Contains(out, keep) {
			t.Errorf("sanitised report lost %q:\n%s", keep, out)
		}
	}
	if !strings.HasPrefix(out, crashSanitized+"\n") {
		t.Fatalf("no marker:\n%s", out)
	}
	// once is enough: a second pass changes nothing
	if again := string(sanitizeCrashReport([]byte(out))); again != out {
		t.Fatalf("second pass changed it:\n%s\n---\n%s", out, again)
	}
}

func TestCrashPanicLine(t *testing.T) {
	for in, want := range map[string]string{
		"runtime error: index out of range [5] with length 3":  "panic: runtime error",
		"runtime error: slice bounds out of range [recovered]": "panic: runtime error [recovered]",
		"(main.T) 0x48ca28":                                       "panic: (main.T)",
		"(*chazip/core.PwVault) 0xc000123456":                     "panic: (*chazip/core.PwVault)",
		`main.myStr("C:/secret")`:                                 "panic: (main.myStr)",
		"main.code(42)":                                           "panic: (main.code)",
		"first secret [recovered, repanicked]":                    "panic [recovered, repanicked]",
		"open C:\\x.pdf: denied":                                  "panic",
		"(maria) wrote to C:\\x":                                  "panic", // not the runtime's "(T) 0x…"
		"(1/3) failed 0x10":                                       "panic",
		"maria.papadopoulou(at)example.com":                       "panic",
		"interface conversion: interface {} is string, not int":   "panic",
		"assignment to entry in nil map":                          "panic",
		"":                                                        "panic",
		"runtime error":                                           "panic: runtime error",
		"runtimeerror: C:\\Users\\Μαρία":                          "panic",
		"(main.T) 0x48ca28 and more text":                         "panic",
		"(main.T)":                                                "panic",
		"some text\twith a tab":                                   "panic",
		"main.T{a:1}":                                             "panic",
		"errors.errorString{s:\"x\"}":                             "panic",
		"(func()) 0x1234":                                         "panic",
		"([]string) 0xc0000a0000":                                 "panic: ([]string)",
		"(map[string]int) 0xc0000a0000":                           "panic: (map[string]int)",
		"*main.T is nil":                                          "panic",
		"(*main.T) 0xc0000a0000 [recovered]":                      "panic: (*main.T) [recovered]",
		"main.myStr(\"x\") [recovered]":                           "panic: (main.myStr) [recovered]",
		"runtime error: invalid memory address or nil pointer...": "panic: runtime error",
	} {
		if got := crashPanicLine(in); got != want {
			t.Errorf("crashPanicLine(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSanitizeCrashReportBig(t *testing.T) {
	big := "panic: secret\n\ngoroutine 1 [running]:\n" + strings.Repeat("main.f()\n\tchazip/x.go:1 +0x1\n", maxCrashReport/20)
	out := sanitizeCrashReport([]byte(big))
	if len(out) > maxCrashReport+200 || !strings.HasSuffix(string(out), "…\n") || strings.Contains(string(out), "secret") {
		t.Fatalf("big report: %d bytes", len(out))
	}
}

// The re-review's repro (r45, M1): an empty line inside the panic value ended the value
// early and the lines after it (a file name) stayed in the report.
func TestSanitizeCrashBlankLineInValue(t *testing.T) {
	for name, in := range map[string]string{
		// as the reviewer wrote it (an empty line and a line at column 0 inside the value)
		"repro": "panic: Το αρχείο δεν άνοιξε\n\nC:\\Users\\maria\\Desktop\\diagnosis-hiv.pdf: access denied [recovered]\n\tpanic: re\n\ngoroutine 1 [running]:\nmain.main()\n\tC:/Users/dev/chazip/main.go:12 +0x1d\nrax    0x0\nrip    0x7ff\n",
		// as the runtime prints the same value (every further line starts with a tab)
		"runtime": crashReportOf("Το αρχείο δεν άνοιξε\n\nC:\\Users\\maria\\Desktop\\diagnosis-hiv.pdf: access denied", " [recovered]") +
			"\tpanic: re\n\ngoroutine 1 [running]:\nmain.main()\n\tC:/Users/dev/chazip/main.go:12 +0x1d\n",
		"crlf": "panic: a\r\n\t\r\n\tC:\\Users\\maria\\diagnosis-hiv.pdf\r\n\r\ngoroutine 1 [running]:\r\nmain.main()\r\n",
	} {
		out := string(sanitizeCrashReport([]byte(in)))
		for _, bad := range []string{"maria", "diagnosis", "access denied", "Το αρχείο", "rax", "rip", "/Users/dev"} {
			if strings.Contains(out, bad) {
				t.Errorf("%s: still holds %q:\n%s", name, bad, out)
			}
		}
		for _, keep := range []string{"\ngoroutine 1 [running]:\nmain.main()\n", "\n\ngoroutine 1"} {
			if !strings.Contains(out, keep) {
				t.Errorf("%s: lost %q:\n%s", name, keep, out)
			}
		}
	}
	// the reviewer's second repro: a fatal error with registers
	in := "fatal error: unexpected signal\n[signal 0xc0000005 code=0x0 addr=0x0 pc=0x0]\n\ngoroutine 1 gp=0x1 m=0 mp=0x2 [running]:\nmain.f(0x6d61726961, 0x40)\n\tC:/x/main.go:5 +0x1\nr8      0x6d61726961\nr15     0xc000\n"
	out := string(sanitizeCrashReport([]byte(in)))
	if strings.Contains(out, "r8 ") || strings.Contains(out, "r15") || strings.Contains(out, "C:/x") || !strings.Contains(out, "\tmain.go:5 +0x1") {
		t.Errorf("fatal error report:\n%s", out)
	}
}

// crashReportOf is how the runtime prints "panic: v" (printpanics: every newline of the
// value is followed by a tab), with its suffix.
func crashReportOf(v, suffix string) string {
	return "panic: " + strings.ReplaceAll(v, "\n", "\n\t") + suffix + "\n"
}

// crashKeptPanic: what may stay of a panic line.
var crashKeptPanic = regexp.MustCompile(`^\t*panic(: (runtime error|\([^)\n]*\)))?( \[recovered(, repanicked)?\])*$`)

// FuzzSanitizeCrashValue: whatever the panic value, no line of it survives; what stays is
// a panic line of the allowed shape and, unchanged, the rest of the report.
func FuzzSanitizeCrashValue(f *testing.F) {
	for _, s := range []string{"boom", "a\n\nC:\\Users\\maria\\x.pdf", "a\n\tb", "x\ngoroutine 2 [running]:", "x\n[signal 1]",
		"x\nfatal error: y", "\n", "", "runtime error: index out of range", "(main.T) 0xc000", "main.S(\"secret\nmore\")",
		"x\r\n\r\ny", "panic: inner\n\tpanic: deeper", "x [recovered]\ny"} {
		f.Add(s, false)
		f.Add(s, true)
	}
	tail := "[signal 0xc0000005 code=0x0 addr=0x0 pc=0x0]\n\ngoroutine 1 [running]:\nmain.main()\n\tC:/Users/dev/main.go:12 +0x1d\n"
	want := "[signal 0xc0000005 code=0x0 addr=0x0 pc=0x0]\n\ngoroutine 1 [running]:\nmain.main()\n\tmain.go:12 +0x1d\n"
	f.Fuzz(func(t *testing.T, v string, recovered bool) {
		suffix := ""
		if recovered {
			suffix = " [recovered]"
		}
		out := string(sanitizeCrashReport([]byte(crashReportOf(v, suffix) + tail)))
		head, ok := strings.CutPrefix(out, crashSanitized+"\n")
		if !ok {
			t.Fatalf("no marker:\n%s", out)
		}
		rest, ok := strings.CutSuffix(head, want)
		if !ok {
			t.Fatalf("the rest of the report changed or a value line survived:\n%s", out)
		}
		for _, l := range strings.Split(strings.TrimSuffix(rest, "\n"), "\n") {
			if !crashKeptPanic.MatchString(l) {
				t.Fatalf("a line of the panic value survived: %q\n%s", l, out)
			}
		}
	})
}

func TestSanitizeCrashDropsArgs(t *testing.T) {
	in := "goroutine 1 [running]:\nmain.f(0x6d61726961, {0x40, 0x2}, ...)\n\tmain.go:5 +0x1\ncreated by main.g in goroutine 1\n"
	out := string(sanitizeCrashReport([]byte(in)))
	if strings.Contains(out, "6d61726961") || !strings.Contains(out, "main.f(…)") || !strings.Contains(out, "created by main.g in goroutine 1") {
		t.Fatalf("got:\n%s", out)
	}
}
