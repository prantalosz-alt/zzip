// Code-shaped data: the English catalogue, keyed by the Greek source text.
//
// One entry per distinct Greek string that a converted file passes to T, Tf or Tn.
// Add entries as files are converted; TestCatalogueCovers fails for any key a
// converted file uses that is missing here, and TestFormatVerbsMatch fails for any
// translation whose %verbs do not match the Greek.
//
// Conventions for the whole catalogue:
//   - keep the Greek key byte-for-byte, including the trailing «…», «·» and «&&»
//     (walk reads a single & as the accelerator prefix, so a literal & is doubled);
//   - keep every verb and its order, or reorder with explicit indexes (%[2]s);
//   - British spelling, sentence case for sentences, Title Case for buttons and
//     page names, no trailing full stop on buttons;
//   - a key that is still untranslated is simply absent: the UI shows Greek.
package main

func init() {
	register(langEN, map[string]string{
		// ---- about_windows.go ----
		"Δημιουργός: %s":                             "Author: %s",
		"Αγορά Zzip Pro · %s":                        "Buy Zzip Pro · %s",
		"Εισαγωγή κλειδιού άδειας…":                  "Enter licence key…",
		"Έλεγχος για ενημέρωση":                      "Check for updates",
		"Ασφάλεια":                                   "Security",
		"© 2026 %s. Όλα τα δικαιώματα διατηρούνται.": "© 2026 %s. All rights reserved.",
		"Δωρεάν έκδοση %s · για πάντα, χωρίς λήξη και χωρίς πληρωμή": "Free edition %s · forever, no expiry and no payment",
		"%s\n\nΑγορά Zzip Pro (%s) τώρα;": "%s\n\nBuy Zzip Pro (%s) now?",
		"Κλειδί άδειας Zzip Pro":          "Zzip Pro licence key",
		"Επικόλλησε το κλειδί που ήρθε με email μετά την πληρωμή (ZZIP-LIC-1…):": "Paste the key that arrived by email after your payment (ZZIP-LIC-1…):",
		"Ενεργοποίηση": "Activate",

		// the long «Ασφάλεια» panel of the About page, one key, newlines kept
		"Κρυπτογράφηση\n" +
			"• XChaCha20-Poly1305 με κλειδί 256 bit: κάθε κομμάτι του αρχείου (1 MiB) κρυπτογραφείται και ελέγχεται για γνησιότητα· οποιαδήποτε αλλοίωση, αποκοπή ή αναδιάταξη εντοπίζεται.\n" +
			"• Argon2id (1 GB μνήμης, 4 περάσματα) για το κλειδί από τον κωδικό: κάθε δοκιμή κοστίζει δευτερόλεπτα, ώστε η μαντεψιά κωδικών να είναι πρακτικά αδύνατη.\n" +
			"• Κοινή χρήση με X25519 και αριθμούς ασφαλείας τύπου Signal: κάθε παραλήπτης ανοίγει με τη δική του ταυτότητα, χωρίς κοινό κωδικό.\n" +
			"\n" +
			"Σχεδιασμός\n" +
			"• Μηδενική γνώση: ο κωδικός και τα κλειδιά δεν φεύγουν ποτέ από τον υπολογιστή σας. Δεν υπάρχει «πίσω πόρτα» ούτε επαναφορά κωδικού από εμάς.\n" +
			"• Αυτόματες ενημερώσεις: το Zzip μόνο κατεβάζει τη νέα έκδοση, δεν στέλνει τίποτα. Εγκαθιστά μόνο ό,τι έχει την ψηφιακή υπογραφή (Ed25519) του δημιουργού, ποτέ παλιότερη έκδοση. Απενεργοποιούνται στις Ρυθμίσεις.\n" +
			"• Τα ονόματα των αρχείων κρυπτογραφούνται μαζί με το περιεχόμενο.\n" +
			"• Προστασία από κακόβουλα αρχεία (βόμβες αποσυμπίεσης, μη ασφαλή ονόματα, υπερβολικές απαιτήσεις μνήμης) και ατομικές εγγραφές: μια αποτυχία δεν καταστρέφει ποτέ το προηγούμενο αρχείο.\n" +
			"• Έλεγχοι ασφαλείας πριν από κάθε έκδοση: αναθεώρηση κώδικα, δοκιμές επιθέσεων και ανεξάρτητη επαλήθευση της κρυπτογράφησης με τη βιβλιοθήκη libsodium.\n" +
			"\n" +
			"Κουμπί πανικού\n" +
			"• Ctrl + Alt + Z από οποιοδήποτε πρόγραμμα: κλείνει ό,τι έχει ανοιχτό αρχείο του Zzip (Word, Excel, PDF, κλειδωμένο Chrome), τα ξανακλειδώνει, σβήνει τα προσωρινά αντίγραφα, ξεχνά τους κωδικούς, καθαρίζει το πρόχειρο και κλειδώνει τα Windows. Μη αποθηκευμένες αλλαγές στα ανοιχτά προγράμματα χάνονται.\n" +
			"\n" +
			"Όρια που πρέπει να γνωρίζετε\n" +
			"• Αν χαθεί ο κωδικός ή η ταυτότητα χωρίς αντίγραφο, τα δεδομένα δεν ανακτώνται.\n" +
			"• Κανένα λογισμικό δεν προστατεύει από ιό ή keylogger στον ίδιο υπολογιστή. Συνιστάται κρυπτογράφηση δίσκου (BitLocker).": "Encryption\n" +
			"• XChaCha20-Poly1305 with a 256-bit key: every chunk of the file (1 MiB) is encrypted and authenticated, so any tampering, truncation or reordering is detected.\n" +
			"• Argon2id (1 GB of memory, 4 passes) to derive the key from your password: each attempt costs seconds, which makes guessing passwords impractical.\n" +
			"• Sharing with X25519 and Signal-style safety numbers: each recipient opens the file with their own identity, with no shared password.\n" +
			"\n" +
			"Design\n" +
			"• Zero knowledge: your password and your keys never leave your computer. There is no back door and no password reset by us.\n" +
			"• Automatic updates: Zzip only downloads the new version, it never uploads anything. It installs only what carries the author's digital signature (Ed25519), and never an older version. You can turn this off in Settings.\n" +
			"• File names are encrypted along with the contents.\n" +
			"• Protection against malicious archives (decompression bombs, unsafe names, excessive memory demands) and atomic writes: a failure never destroys the previous file.\n" +
			"• Security review before every release: code review, attack testing and independent verification of the encryption against the libsodium library.\n" +
			"\n" +
			"Panic button\n" +
			"• Ctrl + Alt + Z from any program: closes everything that has a Zzip file open (Word, Excel, PDF, locked Chrome), locks them again, deletes the temporary copies, forgets the passwords, clears the clipboard and locks Windows. Unsaved changes in the open programs are lost.\n" +
			"\n" +
			"Limits you should know about\n" +
			"• If the password or the identity is lost with no backup, the data cannot be recovered.\n" +
			"• No software protects you from a virus or a keylogger on the same computer. Full-disk encryption (BitLocker) is recommended.",
	})
}
