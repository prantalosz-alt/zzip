package main

// The re-lock rule for files opened from an archive, kept apart from the Windows code
// so it can be tested. watchSessions runs it every 2 seconds per open file.

const (
	watchEvery       = 2  // seconds between checks
	closedChecks     = 2  // a sign was seen and is gone: re-lock after ~4 s
	silentChecks     = 30 // nothing ever showed it was open: re-lock after ~1 minute
	launcherGraceSec = 4  // a program that quits this soon only handed the file over
)

// sessionSigns is what one check found.
type sessionSigns struct {
	inUse     bool // a program holds the file (Word, Excel, Acrobat)
	titled    bool // a window shows the file's name in its title
	procAlive bool // the program Windows started for it still runs…
	procWin   bool // …and has a visible window
	ageSec    float64
}

// sessionState is what is remembered between checks.
type sessionState struct {
	sawUse, sawTitle, sawProc bool
	freeChecks                int
}

// step updates the state with one check and says whether to lock the file back now.
// The started program counts only while it shows a window and only if no window ever
// showed the file's name: browsers and PDF readers stay running after the file is
// closed, so for them the title is the sign that matters.
func (st *sessionState) step(s sessionSigns) (relock bool) {
	open := false
	if s.inUse {
		open, st.sawUse = true, true
	}
	if s.titled {
		open, st.sawTitle = true, true
	}
	if s.procAlive && s.procWin && !st.sawTitle && s.ageSec > launcherGraceSec {
		open, st.sawProc = true, true
	}
	if open {
		st.freeChecks = 0
		return false
	}
	st.freeChecks++
	if st.sawUse || st.sawTitle || st.sawProc {
		return st.freeChecks >= closedChecks
	}
	return st.freeChecks >= silentChecks // the 1-minute safety net
}
