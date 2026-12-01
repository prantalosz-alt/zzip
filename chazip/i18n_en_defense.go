// Code-shaped data: the English catalogue for the defence files (defense*.go) and the
// owner check added to aclwarn_windows.go (see i18n_en.go for the conventions).
package main

func init() {
	register(langEN, map[string]string{
		// ---- defense.go ----
		"Από το προηγούμενο ξεκλείδωμα έγινε %d λάθος προσπάθεια κωδικού, στις %s.":             "Since the previous unlock there was %d wrong password attempt, at %s.",
		"Από το προηγούμενο ξεκλείδωμα έγιναν %d λάθος προσπάθειες κωδικού, τελευταία στις %s.": "Since the previous unlock there were %d wrong password attempts, the last at %s.",

		// ---- aclwarn_windows.go (owner check) ----
		"Προσοχή: ο φάκελος του Zzip (ή το ίδιο το Zzip.exe) ανήκει σε άλλον λογαριασμό αυτού του υπολογιστή:\n%s\nΙδιοκτήτης: %s\n\n" +
			"Ο ιδιοκτήτης μπορεί οποιαδήποτε στιγμή να αλλάξει τα δικαιώματα και να αντικαταστήσει το Zzip.exe με δικό του πρόγραμμα, που θα έτρεχε στο επόμενο άνοιγμα με τα κλειδιά και τους κωδικούς σου. Συμβαίνει όταν η εγκατάσταση έγινε σε φάκελο που υπήρχε ήδη.\n\n" +
			"Απεγκατάστησε το Zzip και εγκατάστησέ το ξανά με το πρόγραμμα εγκατάστασης στον προτεινόμενο φάκελο. Το μήνυμα δεν θα ξαναφανεί για αυτόν τον φάκελο.": "Warning: Zzip's folder (or Zzip.exe itself) belongs to another account on this computer:\n%s\nOwner: %s\n\n" +
			"The owner can change the permissions at any time and replace Zzip.exe with a program of their own, which would run the next time you open Zzip, with your keys and passwords. This happens when Zzip was installed into a folder that already existed.\n\n" +
			"Uninstall Zzip and install it again with the installer, in the suggested folder. This message will not appear again for this folder.",
	})
}
