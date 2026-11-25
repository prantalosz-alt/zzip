package main

// What the restyled pages show, as data (pure Go: the previews and the layout tests
// use the same lists as the Windows pages).

// wipeActions: the cards of «Οριστική διαγραφή» (icon, tone, title, line, pill).
var wipeActions = []struct {
	icon       int
	tone       uiTone
	title, sub string
	cta        string
}{
	{iconTrash, toneGrey, "Σβήσε αρχεία…", "Αρχεία ή φάκελοι, γραμμένα από πάνω.", "Επιλογή"},
	{iconDrive, toneGrey, "Καθαρισμός ελεύθερου χώρου…", "Ό,τι έσβησες παλιά με το Delete.", "Καθαρισμός"},
	{iconSpark, toneGrey, "Καθαρισμός ιχνών των Windows…", "Πρόσφατα, μικρογραφίες, προσωρινά.", "Καθαρισμός"},
	{iconFolder, toneGrey, "Υπολείμματα κλειδωμένων αρχείων…", "Ξεκλείδωτα αντίγραφα που έμειναν.", "Έλεγχος"},
	{iconDrive, toneDanger, "Σβήσιμο ολόκληρου δίσκου…", "Δίσκος ή στικάκι. Δεν αναιρείται.", "Σβήσιμο"},
	{iconRefresh, toneGrey, "Βαθύς καθαρισμός…", "Εκδόσεις, σημεία επαναφοράς, cloud.", "Άνοιγμα"},
	{iconClock, toneGrey, "Προγραμματισμένος καθαρισμός…", "Ίχνη και ελεύθερος χώρος, μόνα τους.", "Ρύθμιση"},
	{iconDoc, toneGrey, "Πιστοποιητικό τελευταίας διαγραφής…", "Τι σβήστηκε, πότε και πώς (PDF).", "Προβολή"},
	{iconTrash, toneGrey, "Κάδος (ασφαλής)…", "Ο Κάδος, με οριστική διαγραφή.", "Άνοιγμα"},
	{iconBackup, toneGrey, "Αντίγραφα ασφαλείας…", "Κρυπτογραφημένα, σε εξωτερικό δίσκο.", "Άνοιγμα"},
}

// chromeHero: what the status hero says for the browser's state.
func chromeHero(name string, found bool, st vaultState, running bool) heroSpec {
	h := heroSpec{Label: "Browser · " + name}
	switch {
	case !found:
		h.Icon, h.Tone, h.Chip = iconGlobe, toneDanger, "Δεν βρέθηκε"
		h.Title = "Δεν βρέθηκε το " + name
		h.Text = "Εγκατέστησε το " + name + " από την επίσημη σελίδα του (το Zzip το βρίσκει μόνο στη θέση που το βάζει ο κατασκευαστής)."
	case st == vaultNotSetup:
		h.Icon, h.Tone, h.Chip = iconLock, toneGrey, "Ανενεργό"
		h.Title = "Δεν έχει ενεργοποιηθεί"
		h.Text = "Δημιουργεί ένα ξεχωριστό προφίλ " + name + ". Οι κωδικοί, το ιστορικό, τα cookies και οι σελιδοδείκτες του μένουν κρυπτογραφημένα στον δίσκο. Ανοίγουν μόνο με τον κωδικό σου και ξανακλειδώνουν μόνα τους όταν κλείσεις το " + name + "."
	case running:
		h.Icon, h.Tone, h.Chip = iconUnlock, toneWarn, "Ανοιχτό"
		h.Title = "Το " + name + " είναι ανοιχτό"
		h.Text = "Κλείσε όλα τα παράθυρά του και θα κλειδώσει αυτόματα. Μην κλείσεις το Zzip μέχρι τότε· θα μείνει στην περιοχή ειδοποιήσεων."
	case st == vaultOpen:
		h.Icon, h.Tone, h.Chip = iconAlert, toneWarn, "Ξεκλείδωτο"
		h.Title = "Ξεκλείδωτο προφίλ " + name
		h.Text = "Έμεινε ξεκλείδωτο (π.χ. μετά από διακοπή ρεύματος). Γράψε τον κωδικό για να κλειδώσει αμέσως."
	default:
		h.Icon, h.Tone, h.Chip = iconLock, toneOK, "Κλειδωμένο"
		h.Title = "Το " + name + " είναι κλειδωμένο"
		h.Text = "Γράψε τον κωδικό για να το ανοίξεις. Μόλις το κλείσεις, κλειδώνει ξανά μόνο του."
	}
	return h
}

// sessionHero: the head of «Συνεδρία εργασίας».
func sessionHero(active bool, head, text string) heroSpec {
	h := heroSpec{Icon: iconLock, Tone: toneGrey, Label: "Συνεδρία εργασίας", Chip: "Ανενεργή", Title: head, Text: text}
	if active {
		h.Icon, h.Tone, h.Chip = iconUnlock, toneOK, "Ενεργή"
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

// The pages: their names (sidebar, header) and the header's context line.
var pageNames = []string{"Κλείδωμα", "Ξεκλείδωμα", "Κείμενο / email", "Έλεγχος && διαγραφή", "Κοινή χρήση", "Browsers", "Σχετικά", "Κωδικοί", "Φάκελος cloud", "Τα αρχεία μου", lfPageName, "Επισκόπηση", rbPageName, bkPageName}

var pageSubs = []string{
	"Κλείδωσε αρχεία και φακέλους με κωδικό.",
	"Άνοιξε ένα .zzip, δες τι έχει ή επεξεργάσου ένα αρχείο του.",
	"Κλείδωσε ένα μήνυμα για μια επαφή ή με κωδικό, για να το στείλεις με email.",
	"Βρες ακρυπτογράφητα έγγραφα· σβήσε οριστικά αρχεία, ίχνη, ελεύθερο χώρο ή στικάκι.",
	"Μοιράσου αρχεία με έως 5 άτομα, όπως στο Signal: χωρίς κοινό κωδικό.",
	"Chrome, Edge, Brave: κωδικοί, ιστορικό και cookies κρυπτογραφημένα· κλειδώνουν όταν κλείνεις.",
	"Έκδοση, άδεια χρήσης και πώς σε προστατεύει το Zzip.",
	"Όλοι οι κωδικοί σου, κρυπτογραφημένοι, με γεννήτρια και κωδικούς 2FA.",
	"Κρυπτογραφημένος φάκελος στο OneDrive, Google Drive ή Dropbox: το cloud βλέπει μόνο κρυπτογραφημένα.",
	"Όλα τα .zzip του υπολογιστή σου· διπλό κλικ για να τα ανοίξεις (με τη συνεδρία, χωρίς κωδικό).",
	lfPageSub,
	"", // «Επισκόπηση» draws its own header
	rbPageSub,
	bkPageSub,
}

const lfPageName = "Κλειδωμένοι φάκελοι"
const lfPageSub = "Φωτογραφίες, Λήψεις και όποιον φάκελο θέλεις: κλειδώνουν με τη συνεδρία, ανοίγουν μόνο εδώ."
const rbPageName = "Κάδος (ασφαλής)"
const rbPageSub = "Ο Κάδος ανακύκλωσής σου χωρίς την Εξερεύνηση: προεπισκόπηση μόνο στη μνήμη, επαναφορά, οριστικό άδειασμα."
