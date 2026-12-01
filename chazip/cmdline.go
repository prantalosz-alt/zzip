package main

import "strings"

// What may come from the command line. Anyone can start Zzip.exe with any arguments
// (a link handed over by Windows, a web page through the http/https handler, another
// program), so:
//   - the inbox messages ("::shred:…", "::empty-bin", "::chrome:…", "::chrome-url:…")
//     are never taken from it: a second Zzip writes them into the inbox itself, from
//     the switches it understood (dropControlArgs);
//   - a switch Zzip did not understand is never read as a file to open (startupPaths);
//   - a link from the http/https handler is one URL, never more switches or paths
//     (chromeURLArgs).

// controlPrefix starts every inbox message.
const controlPrefix = "::"

// dropControlArgs removes every argument that looks like an inbox message.
func dropControlArgs(args []string) []string {
	out := args[:0:0]
	for _, a := range args {
		// a line break inside ONE argument would become a line of its own in the inbox
		// (sendToRunning joins with "\n", readInbox splits on it): no path has one
		if strings.ContainsAny(a, "\r\n\x00") {
			continue
		}
		if !strings.HasPrefix(strings.TrimSpace(a), controlPrefix) {
			out = append(out, a)
		}
	}
	return out
}

// startupPaths: what the first Zzip hands to handlePaths once every switch it knows has
// been taken out: nothing at all when a switch is left over, first ("-x", "--x") or
// anywhere after it ("--x": a switch is never read as a path, nor is its value).
func startupPaths(args []string) []string {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return nil
	}
	for _, a := range args {
		if strings.HasPrefix(strings.TrimSpace(a), "--") {
			return nil
		}
	}
	return args
}

// singleArgument is Chromium's marker: everything after it is one argument.
const singleArgument = "--single-argument"

// chromeURLCommand is the command the http/https handler registers for browser id:
// Windows puts the link where %1 is, after --single-argument.
func chromeURLCommand(exe, id string) string {
	return `"` + exe + `" --chrome-url ` + id + ` ` + singleArgument + ` "%1"`
}

// chromeURLCommandOld is the command earlier versions registered (re-registered at
// start, see chromeURLHandlerUpgrade).
func chromeURLCommandOld(exe, id string) string {
	return `"` + exe + `" --chrome-url ` + id + ` "%1"`
}

// chromeURLArgs reads a link handed over by Windows. args is os.Args[1:], raw the whole
// command line as Windows gave it (GetCommandLine; "" to use args alone).
//
//	--chrome-url <id> --single-argument <url>   the url is the rest of the raw command
//	                                            line, taken as one, quotes and all
//	--chrome-url <id> <url>                     earlier registration: exactly three
//	                                            arguments, the url no switch
//
// isCmd: args[0] is --chrome-url. Anything else then is refused (ok false) and must
// not be acted on in any other way.
func chromeURLArgs(args []string, raw string, validID func(string) bool) (id, u string, isCmd, ok bool) {
	if len(args) == 0 || args[0] != "--chrome-url" {
		return "", "", false, false
	}
	if len(args) < 3 || validID == nil || !validID(args[1]) {
		return "", "", true, false
	}
	id = args[1]
	switch {
	case args[2] == singleArgument:
		if raw == "" {
			u = strings.Join(args[3:], " ")
		} else if u, ok = afterSingleArgument(raw, id); !ok {
			return "", "", true, false
		}
		u = strings.TrimSpace(u)
		if len(u) >= 2 && u[0] == '"' && u[len(u)-1] == '"' {
			u = u[1 : len(u)-1]
		}
	case len(args) == 3 && !strings.HasPrefix(args[2], "-"):
		u = args[2]
	default:
		return "", "", true, false
	}
	if strings.TrimSpace(u) == "" {
		return "", "", true, false
	}
	return id, u, true, true
}

// afterSingleArgument: the raw command line must be exactly the program, then
// "--chrome-url <id> --single-argument"; the rest is returned whole.
func afterSingleArgument(raw, id string) (string, bool) {
	s := strings.TrimLeft(raw, " \t")
	if strings.HasPrefix(s, `"`) { // the program name: quoted, or up to the first blank
		i := strings.IndexByte(s[1:], '"')
		if i < 0 {
			return "", false
		}
		s = s[i+2:]
	} else {
		i := strings.IndexAny(s, " \t")
		if i < 0 {
			return "", false
		}
		s = s[i:]
	}
	s = strings.TrimLeft(s, " \t")
	want := "--chrome-url " + id + " " + singleArgument
	if !strings.HasPrefix(s, want) {
		return "", false
	}
	s = s[len(want):]
	if s != "" && s[0] != ' ' && s[0] != '\t' {
		return "", false
	}
	return strings.TrimLeft(s, " \t"), true
}

// commandExe is the program a registered command line starts: the quoted first part
// ("C:\…\Zzip.exe" --tray), or up to the first blank; "" if there is none.
func commandExe(cmd string) string {
	s := strings.TrimLeft(cmd, " \t")
	if strings.HasPrefix(s, `"`) {
		if i := strings.IndexByte(s[1:], '"'); i > 0 {
			return s[1 : i+1]
		}
		return ""
	}
	if i := strings.IndexAny(s, " \t"); i >= 0 {
		return s[:i]
	}
	return s
}

// iconExe is the file of a registered icon ("C:\…\Zzip.exe",0 or C:\…\Zzip.exe,0).
func iconExe(icon string) string {
	s := strings.TrimSpace(icon)
	if i := strings.LastIndexByte(s, ','); i > 0 {
		s = s[:i]
	}
	return strings.Trim(s, `"`)
}
