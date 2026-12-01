// Code-shaped data: the English catalogue for «Ξεκλείδωμα με Windows Hello»
// (hello.go, hello_windows.go, the Settings option and the session button).
package main

func init() {
	register(langEN, map[string]string{
		"Ξεκλείδωμα συνεδρίας με Windows Hello (PIN ή δαχτυλικό)": "Unlock the session with Windows Hello (PIN or fingerprint)",
		helloNote:         "Only on this computer and this account. The session passwords are sealed with a key inside the security chip (TPM) and open only with your PIN or fingerprint; Windows blocks repeated wrong PINs. Your files stay encrypted with your password, which always works. To turn this on, start a session first.",
		"🔑 Windows Hello": "🔑 Windows Hello",
		"Windows Hello…":  "Windows Hello…",
		"Ενεργοποίηση Windows Hello…": "Turning on Windows Hello…",
		"Το Windows Hello είναι έτοιμο: την επόμενη φορά ξεκίνα τη συνεδρία με PIN ή δαχτυλικό.":        "Windows Hello is ready: next time, start the session with your PIN or fingerprint.",
		"Ξεκίνα πρώτα μια συνεδρία με τον κωδικό σου· μετά ενεργοποίησε το Windows Hello.":              "Start a session with your password first, then turn on Windows Hello.",
		"🔓 Συνεδρία ενεργή με Windows Hello (%s).":                                                      "🔓 Session active with Windows Hello (%s).",
		"Windows Hello: δεν ενημερώθηκε: %s":                                                            "Windows Hello: not updated: %s",
		"Zzip: ενεργοποίηση ξεκλειδώματος με Windows Hello":                                             "Zzip: turn on unlocking with Windows Hello",
		"Zzip: ξεκλείδωμα της συνεδρίας":                                                                "Zzip: unlock the session",
		"τα στοιχεία του Windows Hello είναι κατεστραμμένα· απενεργοποίησέ το και ενεργοποίησέ το ξανά": "the Windows Hello data is damaged; turn it off and on again",
		"Το Windows Hello δεν είναι διαθέσιμο σε αυτόν τον υπολογιστή ή δεν έχει ρυθμιστεί (Ρυθμίσεις των Windows → Λογαριασμοί → Επιλογές σύνδεσης)": "Windows Hello is not available on this computer or is not set up (Windows Settings → Accounts → Sign-in options)",
		"Το Windows Hello ακυρώθηκε": "Windows Hello was cancelled",
		"Το κλειδί του Windows Hello δεν υπάρχει πια (π.χ. άλλαξε το PIN ή ο υπολογιστής). Γράψε τον κωδικό σου· μετά ενεργοποίησε ξανά το Windows Hello στις Ρυθμίσεις.": "The Windows Hello key no longer exists (for example the PIN or the computer changed). Type your password, then turn Windows Hello on again in Settings.",
	})
}
