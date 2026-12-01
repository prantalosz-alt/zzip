package core

// PrivacyItem is one line of PrivacyReport.
type PrivacyItem struct {
	Title  string // what was checked
	State  string // what was found
	Advice string // what to do about it ("" = nothing)
	Risk   bool   // it keeps copies or weakens deletion
}

// PrivacyInfo is what PrivacyReport found for one volume.
type PrivacyInfo struct {
	Volume string
	Items  []PrivacyItem
}

// privacyFacts: -1 unknown, 0 no, 1 yes.
type privacyFacts struct {
	fs                                                   string
	ssd, trim, bitlocker, restore, hiber, clearPF, index int
	oneDrive                                             int
}

func unknownFacts() privacyFacts {
	return privacyFacts{ssd: -1, trim: -1, bitlocker: -1, restore: -1, hiber: -1, clearPF: -1, index: -1, oneDrive: -1}
}

// PrivacyReport checks, without administrator rights, what on this volume can keep
// copies of deleted data or weaken deletion (file system, SSD and TRIM, BitLocker,
// restore points, hibernation, page file, search index, OneDrive backup), each with a
// recommended action. vol is a drive ("C:" or "C:\").
func PrivacyReport(vol string) PrivacyInfo { return buildPrivacy(vol, privacyFactsOf(vol)) }

func buildPrivacy(vol string, f privacyFacts) PrivacyInfo {
	in := PrivacyInfo{Volume: vol}
	// Every title, state and advice below is a catalogue key: add translates them, so
	// a composed one (the SSD case) is already translated and passes through unchanged.
	add := func(title, state, advice string, risk bool) {
		in.Items = append(in.Items, PrivacyItem{msg(title), msg(state), msg(advice), risk})
	}
	switch f.fs {
	case "":
		add("Σύστημα αρχείων", "άγνωστο", "", false)
	case "NTFS":
		add("Σύστημα αρχείων", "NTFS", "Το NTFS κρατά ονόματα και μικρά αρχεία στο MFT και πρόσφατες αλλαγές στα ημερολόγιά του ($LogFile, $UsnJrnl). Ο βαθύς καθαρισμός τα καλύπτει.", false)
	case "FAT32", "FAT", "exFAT", "vfat", "msdos":
		add("Σύστημα αρχείων", f.fs, "Στο FAT/exFAT τα ονόματα των σβησμένων αρχείων μένουν στους φακέλους μέχρι να γραφτούν άλλα. Το Zzip τα αντικαθιστά σε κάθε διαγραφή, και ο «Καθαρισμός ελεύθερου χώρου» καλύπτει τα περιεχόμενα.", false)
	default:
		add("Σύστημα αρχείων", f.fs, "", false)
	}
	switch f.ssd {
	case 1:
		state, advice := "SSD", msg("Σε SSD η αντικατάσταση δεν φτάνει με βεβαιότητα σε όλα τα κελιά (εφεδρικός χώρος, κατανομή φθοράς). Η πραγματική προστασία είναι η κρυπτογράφηση του δίσκου (BitLocker) και, για ολόκληρο δίσκο, το Secure Erase του κατασκευαστή.")
		switch f.trim {
		case 1:
			state = msgf("%s, TRIM ενεργό", state)
			advice += msg(" Μετά από διαγραφές τρέξε «Βελτιστοποίηση μονάδων δίσκου» (retrim) ή τον βαθύ καθαρισμό.")
		case 0:
			state = msgf("%s, TRIM ανενεργό", state)
			advice += msg(" Το TRIM είναι κλειστό: τα σβησμένα μπλοκ μένουν στον δίσκο. Ενεργοποίησέ το (fsutil behavior set DisableDeleteNotify 0).")
		}
		add("Τύπος δίσκου", state, advice, true)
	case 0:
		add("Τύπος δίσκου", "μηχανικός (HDD)", "", false)
	default:
		add("Τύπος δίσκου", "άγνωστος", "", false)
	}
	switch f.bitlocker {
	case 1:
		add("Κρυπτογράφηση δίσκου (BitLocker)", "ενεργή", "", false)
	case 0:
		add("Κρυπτογράφηση δίσκου (BitLocker)", "ανενεργή", "Χωρίς κρυπτογράφηση, ό,τι μένει στον δίσκο (εφεδρικός χώρος SSD, παλιά αντίγραφα) διαβάζεται από όποιον πάρει τον δίσκο. Ενεργοποίησέ την από τις Ρυθμίσεις → Απόρρητο και ασφάλεια → Κρυπτογράφηση συσκευής.", true)
	default:
		add("Κρυπτογράφηση δίσκου (BitLocker)", "δεν ελέγχεται χωρίς δικαιώματα διαχειριστή", "Έλεγξέ την στις Ρυθμίσεις → Απόρρητο και ασφάλεια → Κρυπτογράφηση συσκευής. Με κρυπτογραφημένο δίσκο, ό,τι μένει δεν διαβάζεται χωρίς το κλειδί.", false)
	}
	switch f.restore {
	case 1:
		add("Σημεία επαναφοράς", "ενεργά", "Τα σημεία επαναφοράς (σκιώδη αντίγραφα) κρατούν παλιές εκδόσεις αρχείων, και των σβησμένων. Ο βαθύς καθαρισμός (ως διαχειριστής) μπορεί να τα σβήσει.", true)
	case 0:
		add("Σημεία επαναφοράς", "ανενεργά", "", false)
	default:
		add("Σημεία επαναφοράς", "άγνωστο", "", false)
	}
	switch f.hiber {
	case 1:
		add("Αδρανοποίηση", "ενεργή (hiberfil.sys)", "Το hiberfil.sys κρατά αντίγραφο της μνήμης, άρα και ανοιχτών εγγράφων και κωδικών. Απενεργοποίησέ τη από τον βαθύ καθαρισμό (powercfg /h off).", true)
	case 0:
		add("Αδρανοποίηση", "ανενεργή", "", false)
	}
	switch f.clearPF {
	case 1:
		add("Αρχείο σελιδοποίησης", "σβήνεται σε κάθε τερματισμό", "", false)
	case 0:
		add("Αρχείο σελιδοποίησης", "δεν σβήνεται στον τερματισμό", "Το pagefile.sys μπορεί να κρατά κομμάτια από ό,τι άνοιξες. Ενεργοποίησε το σβήσιμό του από τον βαθύ καθαρισμό.", true)
	}
	switch f.index {
	case 1:
		add("Ευρετήριο αναζήτησης", "τα Έγγραφα ευρετηριάζονται", "Η αναζήτηση των Windows κρατά λέξεις από το περιεχόμενο των αρχείων στη βάση της. Εξαίρεσε από το ευρετήριο τους φακέλους με ευαίσθητα αρχεία (Ρυθμίσεις → Αναζήτηση στα Windows).", true)
	case 0:
		add("Ευρετήριο αναζήτησης", "τα Έγγραφα δεν ευρετηριάζονται", "", false)
	}
	switch f.oneDrive {
	case 1:
		add("Αντίγραφα στο OneDrive", "τα Έγγραφα συγχρονίζονται", "Ό,τι αποθηκεύεται εκεί ανεβαίνει στο cloud, με ιστορικό εκδόσεων και κάδο ανακύκλωσης στο web: σβήσ' τα και από εκεί.", true)
	case 0:
		add("Αντίγραφα στο OneDrive", "τα Έγγραφα δεν συγχρονίζονται", "", false)
	}
	return in
}
