package main

// What the restyled pages show, as data (pure Go: the previews and the layout tests
// use the same lists as the Windows pages).

// The text of this file's data (wipeActions, pageNames, pageSubs) is held in consts,
// not in the composite literals themselves: the lists are built before the language is
// decided (initLang runs in main), so the Greek text stays the catalogue KEY here and
// the page that draws it translates it with T at draw time — as i18n_fit_test.go does
// with T(pageNames[i]).
const (
	wipeFilesT = "Σβήσε αρχεία…"
	wipeFilesS = "Αρχεία ή φάκελοι, γραμμένα από πάνω."
	wipeFreeT  = "Καθαρισμός ελεύθερου χώρου…"
	wipeFreeS  = "Ό,τι έσβησες παλιά με το Delete."
	wipeTraceT = "Καθαρισμός ιχνών των Windows…"
	wipeTraceS = "Πρόσφατα, μικρογραφίες, προσωρινά."
	wipeLeftT  = "Υπολείμματα κλειδωμένων αρχείων…"
	wipeLeftS  = "Ξεκλείδωτα αντίγραφα που έμειναν."
	wipeDiskT  = "Σβήσιμο ολόκληρου δίσκου…"
	wipeDiskS  = "Δίσκος ή στικάκι. Δεν αναιρείται."
	wipeDeepT  = "Βαθύς καθαρισμός…"
	wipeDeepS  = "Εκδόσεις, σημεία επαναφοράς, cloud."
	wipeSchedT = "Προγραμματισμένος καθαρισμός…"
	wipeSchedS = "Ίχνη και ελεύθερος χώρος, μόνα τους."
	wipeCertT  = "Πιστοποιητικό τελευταίας διαγραφής…"
	wipeCertS  = "Τι σβήστηκε, πότε και πώς (PDF)."
	wipeBinT   = "Κάδος (ασφαλής)…"
	wipeBinS   = "Ο Κάδος, με οριστική διαγραφή."
	wipeBkT    = "Αντίγραφα ασφαλείας…"
	wipeBkS    = "Κρυπτογραφημένα, σε εξωτερικό δίσκο."

	// the pills of the cards above
	ctaChoose = "Επιλογή"
	ctaClean  = "Καθαρισμός"
	ctaCheck  = "Έλεγχος"
	ctaWipe   = "Σβήσιμο"
	ctaOpen   = "Άνοιγμα"
	ctaSetUp  = "Ρύθμιση"
	ctaView   = "Προβολή"
)

// wipeActions: the cards of «Οριστική διαγραφή» (icon, tone, title, line, pill).
var wipeActions = []struct {
	icon       int
	tone       uiTone
	title, sub string
	cta        string
}{
	{iconTrash, toneGrey, wipeFilesT, wipeFilesS, ctaChoose},
	{iconDrive, toneGrey, wipeFreeT, wipeFreeS, ctaClean},
	{iconSpark, toneGrey, wipeTraceT, wipeTraceS, ctaClean},
	{iconFolder, toneGrey, wipeLeftT, wipeLeftS, ctaCheck},
	{iconDrive, toneDanger, wipeDiskT, wipeDiskS, ctaWipe},
	{iconRefresh, toneGrey, wipeDeepT, wipeDeepS, ctaOpen},
	{iconClock, toneGrey, wipeSchedT, wipeSchedS, ctaSetUp},
	{iconDoc, toneGrey, wipeCertT, wipeCertS, ctaView},
	{iconTrash, toneGrey, wipeBinT, wipeBinS, ctaOpen},
	{iconBackup, toneGrey, wipeBkT, wipeBkS, ctaOpen},
}

// chromeHero: what the status hero says for the browser's state.
func chromeHero(name string, found bool, st vaultState, running bool) heroSpec {
	h := heroSpec{Label: Tf("Browser · %s", name)}
	switch {
	case !found:
		h.Icon, h.Tone, h.Chip = iconGlobe, toneDanger, T("Δεν βρέθηκε")
		h.Title = Tf("Δεν βρέθηκε το %s", name)
		h.Text = Tf("Εγκατέστησε το %s από την επίσημη σελίδα του (το Zzip το βρίσκει μόνο στη θέση που το βάζει ο κατασκευαστής).", name)
	case st == vaultNotSetup:
		h.Icon, h.Tone, h.Chip = iconLock, toneGrey, T("Ανενεργό")
		h.Title = T("Δεν έχει ενεργοποιηθεί")
		h.Text = Tf("Δημιουργεί ένα ξεχωριστό προφίλ %s. Οι κωδικοί, το ιστορικό, τα cookies και οι σελιδοδείκτες του μένουν κρυπτογραφημένα στον δίσκο. Ανοίγουν μόνο με τον κωδικό σου και ξανακλειδώνουν μόνα τους όταν κλείσεις το %s.", name, name)
	case running:
		h.Icon, h.Tone, h.Chip = iconUnlock, toneWarn, T("Ανοιχτό")
		h.Title = Tf("Το %s είναι ανοιχτό", name)
		h.Text = T("Κλείσε όλα τα παράθυρά του και θα κλειδώσει αυτόματα. Μην κλείσεις το Zzip μέχρι τότε· θα μείνει στην περιοχή ειδοποιήσεων.")
	case st == vaultOpen:
		h.Icon, h.Tone, h.Chip = iconAlert, toneWarn, T("Ξεκλείδωτο")
		h.Title = Tf("Ξεκλείδωτο προφίλ %s", name)
		h.Text = T("Έμεινε ξεκλείδωτο (π.χ. μετά από διακοπή ρεύματος). Γράψε τον κωδικό για να κλειδώσει αμέσως.")
	default:
		h.Icon, h.Tone, h.Chip = iconLock, toneOK, T("Κλειδωμένο")
		h.Title = Tf("Το %s είναι κλειδωμένο", name)
		h.Text = T("Γράψε τον κωδικό για να το ανοίξεις. Μόλις το κλείσεις, κλειδώνει ξανά μόνο του.")
	}
	return h
}

// sessionHero: the head of «Συνεδρία εργασίας».
func sessionHero(active bool, head, text string) heroSpec {
	h := heroSpec{Icon: iconLock, Tone: toneGrey, Label: T("Συνεδρία εργασίας"), Chip: T("Ανενεργή"), Title: head, Text: text}
	if active {
		h.Icon, h.Tone, h.Chip = iconUnlock, toneOK, T("Ενεργή")
	}
	return h
}

// ---- the header row's layout mode ----

// hdrFitBand is the dead band (device pixels) around the width the pills need.
// Inside it the header keeps the layout it already has, so a width that wobbles by a
// pixel — or a relayout that the mode change itself causes — cannot flip the header
// between one row and two for ever (the constant flicker of 2.6.1).
const hdrFitBand = 16

// headerMode decides how the header row lays its pills out, from the row's width:
// mode 1 puts them next to the title, mode 2 under it. need is the width at which
// they stop fitting beside the title and actsW the pills' own width (0: no pills, so
// always one row). prev is the mode in force now, or 0 when there is none yet; with a
// prev the answer only changes once the width is clear of the dead band.
func headerMode(width, need, actsW, prev int) int {
	if actsW <= 0 {
		return 1
	}
	switch prev {
	case 1:
		if width < need-hdrFitBand {
			return 2
		}
		return 1
	case 2:
		if width > need+hdrFitBand {
			return 1
		}
		return 2
	}
	if width < need {
		return 2
	}
	return 1
}

// The pages: their names (sidebar, header) and the header's context line. Both lists
// hold catalogue keys (see the note at the top of this file): every reader translates
// with T(pageNames[i]) / T(pageSubs[i]).
const (
	pgLock     = "Κλείδωμα"
	pgUnlock   = "Ξεκλείδωμα"
	pgText     = "Κείμενο / email"
	pgWipe     = "Έλεγχος && διαγραφή" // «&&»: walk reads a single & as the accelerator
	pgShare    = "Κοινή χρήση"
	pgAbout    = "Σχετικά"
	pgPw       = "Κωδικοί"
	pgCloud    = "Φάκελος cloud"
	pgMyFiles  = "Τα αρχεία μου"
	pgOverview = "Επισκόπηση"

	pgLockSub     = "Κλείδωσε αρχεία και φακέλους με κωδικό."
	pgUnlockSub   = "Άνοιξε ένα .zzip, δες τι έχει ή επεξεργάσου ένα αρχείο του."
	pgTextSub     = "Κλείδωσε ένα μήνυμα για μια επαφή ή με κωδικό, για να το στείλεις με email."
	pgWipeSub     = "Βρες ακρυπτογράφητα έγγραφα· σβήσε οριστικά αρχεία, ίχνη, ελεύθερο χώρο ή στικάκι."
	pgShareSub    = "Μοιράσου αρχεία με έως 5 άτομα, όπως στο Signal: χωρίς κοινό κωδικό."
	pgBrowsersSub = "Chrome, Edge, Brave: κωδικοί, ιστορικό και cookies κρυπτογραφημένα· κλειδώνουν όταν κλείνεις."
	pgAboutSub    = "Έκδοση, άδεια χρήσης και πώς σε προστατεύει το Zzip."
	pgPwSub       = "Όλοι οι κωδικοί σου, κρυπτογραφημένοι, με γεννήτρια και κωδικούς 2FA."
	pgCloudSub    = "Κρυπτογραφημένος φάκελος στο OneDrive, Google Drive ή Dropbox: το cloud βλέπει μόνο κρυπτογραφημένα."
	pgMyFilesSub  = "Όλα τα .zzip του υπολογιστή σου· διπλό κλικ για να τα ανοίξεις (με τη συνεδρία, χωρίς κωδικό)."
)

var pageNames = []string{pgLock, pgUnlock, pgText, pgWipe, pgShare, "Browsers", pgAbout, pgPw, pgCloud, pgMyFiles, lfPageName, pgOverview, rbPageName, bkPageName}

var pageSubs = []string{
	pgLockSub,
	pgUnlockSub,
	pgTextSub,
	pgWipeSub,
	pgShareSub,
	pgBrowsersSub,
	pgAboutSub,
	pgPwSub,
	pgCloudSub,
	pgMyFilesSub,
	lfPageSub,
	"", // «Επισκόπηση» draws its own header
	rbPageSub,
	bkPageSub,
}

const lfPageName = "Κλειδωμένοι φάκελοι"
const lfPageSub = "Φωτογραφίες, Λήψεις και όποιον φάκελο θέλεις: κλειδώνουν με τη συνεδρία, ανοίγουν μόνο εδώ."
const rbPageName = "Κάδος (ασφαλής)"
const rbPageSub = "Ο Κάδος ανακύκλωσής σου χωρίς την Εξερεύνηση: προεπισκόπηση μόνο στη μνήμη, επαναφορά, οριστικό άδειασμα."
