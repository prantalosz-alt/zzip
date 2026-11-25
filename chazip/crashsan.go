package main

// The crash report (crashlog_windows.go) is the Go runtime's own text. Before the user
// is told about it (and may send it to support), sanitizeCrashReport keeps the point in
// the code that broke and drops what may hold the user's data.

import (
	"regexp"
	"strings"
)

// maxCrashReport: a report larger than this is cut (a crash prints every goroutine).
const maxCrashReport = 4 << 20

// crashSanitized is the first line of a sanitised report (the runtime's own report
// starts with "panic: " or "fatal error: ", never with this).
const crashSanitized = "[Zzip: το κείμενο του σφάλματος και οι καταχωρητές αφαιρέθηκαν]"

var (
	// a register of the dump the runtime prints after a fault: "rax    0x0", "rip …"
	crashRegLine = regexp.MustCompile(`^[a-z][a-z0-9]{1,6}\s+0x[0-9a-fA-F]+$`)
	// "(main.T) 0xc000…": the type of a value that is not an error, a Stringer or basic
	crashTypeVal = regexp.MustCompile(`^\(([*\[\]A-Za-z_][A-Za-z0-9_./*\[\]]{0,199})\) 0x[0-9a-f]+$`)
	// main.myString("…"): a value of a named basic type
	crashNamedVal = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*(?:/[A-Za-z0-9_.-]+)*\.[A-Za-z_][A-Za-z0-9_]*)\((?:"|-?[0-9]|true\)|false\)|\+|\()`)
	// a source line of a frame: "\tC:/Users/x/go/src/chazip/main.go:12 +0x1d"
	// (GOTRACEBACK=crash adds " fp=0x… sp=0x… pc=0x…")
	// a frame's call line: "main.(*app).f(0x6d61726961, {0xc0001, 0x5}, ...)". The raw
	// argument words can spell user data (a short string in a register), so they go.
	crashCallArgs = regexp.MustCompile(`^(\S.*)\(([0-9a-fx{}, .?]+)\)$`)
	crashFileLine = regexp.MustCompile(`^(\t+)(.*[/\\])?([^/\\\s]+\.(?:go|s):\d+(?: (?:\+|fp=|sp=|pc=)0x[0-9a-f]+)*)$`)
)

// sanitizeCrashReport keeps the shape of a Go crash report and the code locations:
//   - "panic: <value>" keeps only the kind of value: "runtime error", the value's type
//     when the runtime printed it, or nothing ("panic"); the value's own text (an error
//     message, which may name files or hold typed text) and its further lines are dropped;
//   - the CPU registers (rax … r15, rip, rflags, cs, fs, gs) are dropped;
//   - the absolute folders of a source file are dropped (a build without -trimpath has
//     the builder's folders there), its module path, name and line stay.
//
// Everything else (goroutine headers, function names, "[signal …]", "fatal error: …",
// which are fixed texts of the runtime) stays. The result starts with crashSanitized;
// a report that already does is returned as it is.
func sanitizeCrashReport(b []byte) []byte {
	if strings.HasPrefix(string(b), crashSanitized) {
		return b
	}
	cut := false
	if len(b) > maxCrashReport {
		b, cut = b[:maxCrashReport], true
	}
	lines := strings.Split(string(b), "\n")
	out := make([]string, 0, len(lines)+1)
	out = append(out, crashSanitized)
	inValue := false // inside the further lines of a panic value
	blank := false   // an empty line inside a panic value, kept only if the value ends there
	for _, raw := range lines {
		l := strings.TrimRight(raw, "\r")
		t := strings.TrimLeft(l, "\t")
		indent := l[:len(l)-len(t)]
		if v, ok := strings.CutPrefix(t, "panic: "); ok {
			if blank {
				out = append(out, "")
			}
			out = append(out, indent+crashPanicLine(v))
			inValue, blank = true, false
			continue
		}
		if inValue {
			switch {
			case l == "": // the value may end here: only a runtime line after it says so
				blank = true
				continue
			case crashStructural(l):
				if blank {
					out = append(out, "")
				}
				inValue, blank = false, false
			default: // a further line of the value: dropped, but not its mark
				blank = false
				for _, suf := range []string{" [recovered, repanicked]", " [recovered]"} {
					if last := len(out) - 1; strings.HasSuffix(t, suf) && !strings.HasSuffix(out[last], suf) {
						out[last] += suf
						break
					}
				}
				continue
			}
		}
		if crashRegLine.MatchString(t) {
			continue
		}
		if m := crashCallArgs.FindStringSubmatch(l); m != nil {
			l = m[1] + "(…)"
		}
		if m := crashFileLine.FindStringSubmatch(l); m != nil && crashAbsDir(m[2]) {
			l = m[1] + m[3]
		}
		out = append(out, l)
	}
	if blank {
		out = append(out, "")
	}
	s := strings.Join(out, "\n")
	if cut {
		s += "\n…\n"
	}
	return []byte(s)
}

// crashAbsDir: a folder of the computer that built Zzip ("C:/Users/…", "/home/…"), not
// a module path ("chazip/", "runtime/") as -trimpath writes.
func crashAbsDir(d string) bool {
	return strings.HasPrefix(d, "/") || strings.HasPrefix(d, `\`) ||
		len(d) >= 3 && d[1] == ':' && (d[2] == '/' || d[2] == '\\')
}

// crashStructural: a line the runtime prints after a panic value, so the value's own
// lines have ended. The runtime starts every further line of a value with a tab (even an
// empty one), so only a line at column 0 counts: "goroutine ", "[signal ",
// "fatal error:", "runtime stack:" (an empty line counts only when one of these follows).
func crashStructural(l string) bool {
	for _, m := range []string{"goroutine ", "[signal ", "fatal error:", "runtime stack:"} {
		if strings.HasPrefix(l, m) {
			return true
		}
	}
	return false
}

// crashPanicLine is "panic: <kind>[ [recovered]]" for the value text v, or "panic".
func crashPanicLine(v string) string {
	suffix := ""
	for _, s := range []string{" [recovered, repanicked]", " [recovered]"} {
		if strings.HasSuffix(v, s) {
			v, suffix = strings.TrimSuffix(v, s), s
			break
		}
	}
	kind := ""
	switch {
	case v == "runtime error" || strings.HasPrefix(v, "runtime error: "):
		kind = "runtime error"
	case crashTypeVal.MatchString(v):
		kind = "(" + crashTypeVal.FindStringSubmatch(v)[1] + ")"
	case crashNamedVal.MatchString(v):
		kind = "(" + crashNamedVal.FindStringSubmatch(v)[1] + ")"
	}
	if kind == "" {
		return "panic" + suffix
	}
	return "panic: " + kind + suffix
}
