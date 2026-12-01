// Code-shaped data: the English catalogue for «Παγίδες» (honey.go, honeyui_windows.go;
// see i18n_en.go for the conventions). Παγίδα = decoy.
package main

func init() {
	register(langEN, map[string]string{
		// ---- honey.go ----
		"άλλαξε περιεχόμενο":             "had its content changed",
		"μετονομάστηκε":                  "was renamed",
		"διαγράφηκε ή μετακινήθηκε":      "was deleted or moved",
		"αντικαταστάθηκε με άλλο αρχείο": "was replaced by another file",
		"δεν άλλαξε":                     "is unchanged",
		"Κωδικοί τράπεζας.xlsx":          "Bank passwords.xlsx",
		"Διαβατήριο σκαναρισμένο.pdf":    "Passport scan.pdf",
		"Κωδικοί πρόσβασης.docx":         "Passwords.docx",
		"Αντίγραφο ταυτότητας.pdf":       "ID card copy.pdf",
		"Στοιχεία καρτών.xlsx":           "Card details.xlsx",
		"Εκκαθαριστικό μισθοδοσίας.pdf":  "Payslip.pdf",
		"Φορολογική δήλωση.pdf":          "Tax return.pdf",
		"Κλειδιά πορτοφολιού crypto.txt": "Crypto wallet keys.txt",
		"Ο φάκελος δεν υπάρχει.":         "The folder does not exist.",
		"Ο φάκελος είναι σύνδεσμος (symlink/junction) ή περνά από σύνδεσμο: παγίδες εκεί δεν μπαίνουν.": "The folder is a link (symlink/junction) or goes through one: no decoys are placed there.",
		"Φάκελος του συστήματος ή των προγραμμάτων: εκεί το Zzip δεν γράφει.":                           "A system or program folder: Zzip does not write there.",
		"Ολόκληρος δίσκος δεν γίνεται. Διάλεξε έναν φάκελο.":                                            "A whole drive cannot be used. Choose a folder.",
		"Όλα τα ονόματα παγίδων υπάρχουν ήδη σε αυτόν τον φάκελο.":                                      "Every decoy name already exists in this folder.",

		// ---- honeyui_windows.go ----
		"Παγίδα «%s» %s, στον φάκελο %s. Κάποιο πρόγραμμα ή άτομο πειράζει τα αρχεία σου (π.χ. ransomware).": "Decoy «%s» %s, in the folder %s. Some program or person is tampering with your files (for example ransomware).",
		"Και %d ακόμη παγίδα.":              "And %d more decoy.",
		"Και %d ακόμη παγίδες.":             "And %d more decoys.",
		"%d παγίδα σε φύλαξη.":              "%d decoy on watch.",
		"%d παγίδες σε φύλαξη.":             "%d decoys on watch.",
		"Τελευταίο συμβάν: %s":              "Last event: %s",
		"Έως %d φάκελοι.":                   "Up to %d folders.",
		"Σε ποιον φάκελο να μπουν παγίδες;": "Which folder should get decoys?",
		"Αυτά δεν σβήστηκαν, γιατί δεν είναι πια ίδια με ό,τι έγραψε το Zzip (μπορεί να είναι πλέον αρχείο κάποιου άλλου). Έλεγξέ τα και σβήσ' τα εσύ:": "These were not deleted, because they are no longer what Zzip wrote (they may now be someone else's file). Check them and delete them yourself:",
		"Παγίδες": "Decoys",
		"Σε κάθε φάκελο που διαλέγεις (έως %d) το Zzip βάζει %d ψεύτικα αρχεία με ελκυστικά ονόματα, π.χ. «Κωδικοί τράπεζας.xlsx». Περιέχουν τυχαία bytes: τίποτα χρήσιμο, κανένα πρόγραμμα, καμία μακροεντολή.":                                                                                                                               "In every folder you choose (up to %d) Zzip places %d fake files with tempting names, for example «Bank passwords.xlsx». They hold random bytes: nothing useful, no program, no macro.",
		"Όσο τρέχει το Zzip, αν μια παγίδα αλλάξει, μετονομαστεί, διαγραφεί ή αντικατασταθεί, σε ειδοποιεί αμέσως: συνήθως σημαίνει ransomware ή κάποιον που ψάχνει στα αρχεία σου.":                                                                                                                                                           "While Zzip runs, if a decoy is changed, renamed, deleted or replaced, it alerts you at once: this usually means ransomware or someone going through your files.",
		"Τι ΔΕΝ πιάνει: το απλό άνοιγμα ή διάβασμα μιας παγίδας. Τα Windows δεν το καταγράφουν αξιόπιστα, γι' αυτό το Zzip δεν το υπόσχεται. Πιάνει μόνο αλλαγή, μετονομασία, διαγραφή ή αντικατάσταση, και μόνο όσο τρέχει. Μην πειράζεις εσύ τις παγίδες· σε φακέλους που συγχρονίζονται (OneDrive, Dropbox) ανεβαίνουν κι αυτές στο cloud.": "What it does NOT catch: simply opening or reading a decoy. Windows does not record that reliably, so Zzip does not promise it. It catches only a change, rename, deletion or replacement, and only while it runs. Do not touch the decoys yourself; in folders that sync (OneDrive, Dropbox) they are uploaded to the cloud too.",
		"Προσθήκη φακέλου…":         "Add Folder…",
		"Αφαίρεση φακέλου":          "Remove folder",
		"Αφαίρεση όλων των παγίδων": "Remove all decoys",
		"Σε συμβάν, και Πανικός: κλείνουν και κλειδώνουν όλα τα ανοιχτά αρχεία": "On an event, Panic too: every open file closes and locks",
		"Κλείσιμο": "Close",
		"Παγίδες…": "Decoys…",
	})
}
