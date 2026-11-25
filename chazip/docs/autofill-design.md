# Zzip 1.4.0: αυτόματη συμπλήρωση κωδικών σε Chrome / Edge / Brave

Σχέδιο του Αρχιτέκτονα. Όλοι οι ρόλοι δουλεύουν πάνω σε αυτό.

## Στόχος
Ο χρήστης βρίσκεται σε σελίδα σύνδεσης. Πατάει το εικονίδιο του Zzip στον browser (ή Ctrl+Shift+L) και βλέπει τους λογαριασμούς που ταιριάζουν στο site. Διαλέγει έναν και συμπληρώνονται όνομα χρήστη και κωδικός. Ο κύριος κωδικός ΔΕΝ γράφεται ποτέ στον browser: η θυρίδα ξεκλειδώνεται μόνο μέσα στο Zzip.

## Κομμάτια
```
[επέκταση MV3] --native messaging (stdio)--> [Zzip.exe σε ρόλο host] --named pipe--> [Zzip που τρέχει (GUI) με ξεκλείδωτη θυρίδα]
```
1. **Επέκταση** (`extension/`): MV3, χωρίς build. Δικαιώματα: `nativeMessaging`, `activeTab`, `scripting`. ΚΑΝΕΝΑ host permission ή content script που τρέχει μόνο του.
   - Σταθερό ID `heeohnemmnpemfpkhfnielnppiimhmgd`, από το πεδίο `"key"` στο manifest (τιμή στο `extension/KEY.txt`).
2. **Native host**: το ίδιο `Zzip.exe`. Ο Chrome το καλεί με πρώτο όρισμα `chrome-extension://<id>/` (στα Windows ίσως ακολουθεί και `--parent-window=N`). Ο έλεγχος γίνεται στην αρχή της `main()`, πριν το single-instance και πριν οτιδήποτε GUI. Δεν ανοίγει παράθυρο.
3. **Pipe server**: τρέχει στο GUI Zzip όσο η ρύθμιση `Autofill` είναι ενεργή.

## Πρωτόκολλο

### Πλαισίωση (framing)
- **Native messaging:** 4 byte μήκος (little-endian) και JSON σε UTF-8. Μέγιστο: 64 KiB εισερχόμενο, 256 KiB εξερχόμενο.
- **Pipe:** ίδια πλαισίωση (4 byte LE και JSON), για να μοιράζονται κώδικα.

### Αιτήματα (επέκταση → host → GUI)
| Αίτημα | Απάντηση |
|---|---|
| `{"op":"status"}` | `{"ok":true,"running":bool,"unlocked":bool,"version":"1.4.0"}`. Αν το GUI δεν τρέχει, ο host απαντά ο ίδιος `running:false`. |
| `{"op":"list","url":"<URL της καρτέλας>"}` | `{"ok":true,"items":[{"id","title","user","match":"exact"\|"domain"}]}`. ΧΩΡΙΣ κωδικούς. Το πολύ 50 στοιχεία. |
| `{"op":"get","id":"…","url":"<URL της καρτέλας>"}` | `{"ok":true,"user","password","totp":"123456"\|""}`. Επιστρέφει μόνο αν το ταίριασμα URL ισχύει ακόμα για αυτό το id. Αλλιώς `{"ok":false,"error":"nomatch"}`. |
| `{"op":"show"}` | Το GUI έρχεται μπροστά στη σελίδα «Κωδικοί» για ξεκλείδωμα. Απάντηση `{"ok":true}`. |

**Έγκριση (3.x, έλεγχος ασφαλείας M1):** το `"key"` της επέκτασης είναι δημόσιο, άρα αντίγραφό της (ή πειραγμένο sw.js) μιλά στον host ως «η επέκταση». Γι' αυτό το πρώτο `get` μιας καταχώρισης σε κάθε host ρωτά στο παράθυρο του Zzip «Να συμπληρωθεί ο κωδικός «…» στο <host>;» (Πάντα σε αυτό το site / Μόνο τώρα / Όχι, προεπιλογή «Όχι», 60″ χωρίς απάντηση = «Όχι» → `denied`). Το «Πάντα» μένει μέσα στην κρυπτογραφημένη θυρίδα (`PwEntry.FillOK`: καταχώριση + ακριβής host). Το `list` δίνει μόνο id και τίτλο (το όνομα χρήστη μόνο για εγκεκριμένες σε αυτόν τον host). Οι νέες καταχωρίσεις έχουν `exactHost`: δεν συμπληρώνονται σε υποτομείς.

Κωδικοί σφάλματος:
- `locked`: η θυρίδα είναι κλειδωμένη.
- `notrunning`: το Zzip δεν τρέχει.
- `disabled`: η ρύθμιση είναι κλειστή.
- `nomatch`: δεν ταιριάζει.
- `denied`: ο χρήστης απάντησε «Όχι» στο Zzip (ή δεν απάντησε).
- `bad`: κακό αίτημα.
- `busy`
- `version`

### Κανόνας ταιριάσματος (core, ελέγχεται με tests)
- **Σελίδα:** το URL πρέπει να είναι `https:`. Το `http:` επιτρέπεται μόνο για localhost/127.0.0.1. Οτιδήποτε άλλο (`file:`, `chrome:`, `data:` κ.λπ.) δίνει κενή λίστα.
- **Καταχώριση:** το URL της περνά από `SafeURL`. Οι καταχωρίσεις χωρίς URL δεν ταιριάζουν ποτέ.
- **Σχήμα και θύρα (2.4):** συγκρίνονται πάντα σχήμα, host ΚΑΙ θύρα (προεπιλογές 443/80). Η μόνη εξαίρεση: εγγραφή `http://` χωρίς θύρα ταιριάζει με τη σελίδα `https://` του ίδιου host στη θύρα 443 (αναβάθμιση). Το localhost και οι IP δεν ταιριάζουν ποτέ σε άλλη θύρα (κάθε θύρα μπορεί να είναι άλλο πρόγραμμα).
- **`exact`:** ίδιο hostname, χωρίς διάκριση πεζών/κεφαλαίων, αγνοώντας την τελεία στο τέλος και το `www.` στην αρχή. Το `www.` αφαιρείται μόνο αν αυτό που μένει είναι ακόμα ιστότοπος (eTLD+1 ή υποτομέας του): το `www.co.uk` δεν γίνεται `co.uk`, το `www.github.io` δεν γίνεται `github.io`.
- **`domain`:** ίδιο eTLD+1 με `golang.org/x/net/publicsuffix.EffectiveTLDPlusOne`, μόνο για ICANN suffixes. Αν το eTLD+1 δεν βρεθεί, δεν ταιριάζει. Για IP διευθύνσεις μόνο ακριβές ταίριασμα.
- Αν η καταχώριση είναι `https` και η σελίδα όχι, δεν ταιριάζει.
- **Ταξινόμηση:** πρώτα τα `exact`, μετά κατά τίτλο.
- Hostnames σε punycode ή Unicode: κανονικοποίηση με `idna.Lookup.ToASCII`. Σε σφάλμα, δεν ταιριάζει.

## Ασφάλεια
1. **Όνομα pipe:** `\\.\pipe\zzip-autofill-<SID χρήστη>`. Τα δικαιώματα (DACL) επιτρέπουν πρόσβαση μόνο στον χρήστη, όχι στο Everyone. Το πρώτο instance δημιουργείται με `FILE_FLAG_FIRST_PIPE_INSTANCE`, ώστε αν το όνομα το έχει ήδη άλλος να αποτύχει και να μη συνεχίσουμε. Μέγιστα 4 instances και `PIPE_REJECT_REMOTE_CLIENTS`.
2. **Το GUI ελέγχει τον client:** `GetNamedPipeClientProcessId`, μετά `QueryFullProcessImageNameW`. Η διαδρομή του client πρέπει να είναι ίδια με το δικό μας `os.Executable()` (με `EvalSymlinks` και σύγκριση χωρίς πεζά/κεφαλαία). Αλλιώς η σύνδεση κλείνει.
3. **Ο host ελέγχει τον server:** `GetNamedPipeServerProcessId`, και ίδιος έλεγχος διαδρομής.
4. **Ο host ελέγχει την προέλευση:** το `os.Args[1]` πρέπει να είναι ΑΚΡΙΒΩΣ `chrome-extension://<id>/` για ένα από τα `allowedExtensionIDs`. Η λίστα είναι μία μεταβλητή σε Go, ώστε να μπει αργότερα και το ID του Web Store. Τα manifest του host γράφουν τα ίδια IDs στο `allowed_origins`.
5. **Επιπλέον όρια:**
   - Το `get` απαντά μόνο όταν η θυρίδα είναι ξεκλείδωτη, η ρύθμιση `Autofill` είναι ανοιχτή και το ταίριασμα ξαναελέγχεται εκείνη τη στιγμή.
   - Το πολύ 10 `get` το λεπτό.
   - Σε κάθε `get` το Zzip δείχνει διακριτική ειδοποίηση στο tray: «Συμπληρώθηκε κωδικός για <host>».
   - Το κλείδωμα (Πανικός, οθόνη, αδράνεια) κλείνει αμέσως τις ενεργές συνδέσεις, όπως και το `lockGen++`.
6. **Επέκταση:**
   - Συμπληρώνει ΜΟΝΟ μετά από κλικ του χρήστη (popup ή συντόμευση). Ποτέ μόνη της κατά τη φόρτωση της σελίδας.
   - Μόνο στο top frame (`allFrames:false`). Το `url` που στέλνει είναι το `tab.url` από το `chrome.tabs`, όχι αυτό που λέει η σελίδα.
   - Πριν γράψει, το script ελέγχει ότι `location.origin` = origin του tab.url. Αν όχι, δεν γράφει τίποτα.
   - Γράφει σε ορατά πεδία `input[type=password]` και στο πεδίο χρήστη αμέσως πριν. Πυροδοτεί `input` και `change`.
   - Ο κωδικός δεν μένει σε `storage` ή σε logs. Οι μεταβλητές μηδενίζονται μετά τη χρήση.
   - Αυστηρό CSP στο popup: χωρίς inline scripts.
7. **Ρύθμιση `Autofill`:** κλειστή εξ ορισμού. Όταν ανοίγει, γράφονται τα manifest του host και τα κλειδιά στο μητρώο. Όταν κλείνει, σβήνονται.

## Καταχώριση του native host (μόνο HKCU, χωρίς δικαιώματα διαχειριστή)
- **JSON:** `%LOCALAPPDATA%\Zzip\native\com.zzip.autofill.json` με `{name:"com.zzip.autofill", description, path:<πλήρης διαδρομή Zzip.exe>, type:"stdio", allowed_origins:[...]}`.
- **Μητρώο:** η default τιμή, με τη διαδρομή του JSON, μπαίνει σε:
  - `HKCU\Software\Google\Chrome\NativeMessagingHosts\com.zzip.autofill` (το χρησιμοποιεί και ο Brave)
  - `HKCU\Software\Microsoft\Edge\NativeMessagingHosts\com.zzip.autofill`
  - `HKCU\Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\com.zzip.autofill`
- Το Zzip ξαναγράφει την καταχώριση σε κάθε εκκίνηση αν η ρύθμιση είναι ανοιχτή, για να καλύπτει αλλαγή φακέλου ή αναβάθμιση. Το uninstall τα σβήνει.

## Ποιος γράφει τι (χωρίς επικαλύψεις)
**Ρόλος 2 (πυρήνας):**
- `core/autofill.go` και `core/autofill_test.go`: ταίριασμα, τύποι πρωτοκόλλου, framing (`ReadMsg`/`WriteMsg`), `Lookup(v *PwVault, pageURL string) []AutofillItem`.
- `autofill_windows.go`: pipe server, native host mode, έλεγχοι client/server, καταχώριση/αφαίρεση, rate limit.
- `autofill_other.go`: stubs.
- Ελάχιστα hooks στο `main_windows.go`:
  - στην αρχή της `main()`: `if isNativeHostCall() { runNativeHost(); return }`
  - μετά το setup: `a.startAutofill()`
  - στο `pwLock` και `panicLock`: `a.autofillDropConns()`
- **Δημόσιο API για το UI:** `func autofillEnabled() bool`, `func (a *app) setAutofill(on bool) error`, `const extensionID`.

**Ρόλος 3 (διεπαφή):**
- `extension/`: manifest.json, sw.js, popup.html, popup.js, popup.css, fill.js, icons/16, 32, 48, 128.png, KEY.txt.
- Στο `pwui_windows.go`: τμήμα «Συμπλήρωση στον browser», με checkbox που καλεί `setAutofill`, κατάσταση, και κουμπί «Οδηγίες επέκτασης…» που ανοίγει τον φάκελο `extension` και δείχνει τα βήματα.

**Ρόλος 6 (release):**
- `installer/zzip.nsi`: αντιγράφει το `extension\` στο `$INSTDIR\extension`. Το uninstall σβήνει τα 3 κλειδιά μητρώου και τον φάκελο `%LOCALAPPDATA%\Zzip\native`.
- `tools/packext/`: φτιάχνει το `Zzip-Extension-<ver>.zip` για Web Store, χωρίς το `key`.
- Έκδοση 1.4.0.

**Ρόλος 7 (κείμενα):** `ΔΙΑΒΑΣΕ_ΜΕ.txt` (νέα ενότητα), `ΑΛΛΑΓΕΣ.txt` (1.4.0), `extension/ΟΔΗΓΙΕΣ.txt`.

## Εκτός (για αργότερα)
- Αποθήκευση νέων κωδικών από τον browser.
- Συμπλήρωση σε iframes.
- Firefox.
- Κινητό.

## Αλλαγές μετά τον έλεγχο (ρόλοι 4 και 5)
- Το ταίριασμα `domain` ισχύει πλέον μόνο για υποτομέα του αποθηκευμένου host. Δύο αδελφικοί υποτομείς (π.χ. δύο πελάτες στο zendesk.com) δεν ταιριάζουν ποτέ.
- (2.4) Ο υποτομέας μετριέται από τον host **όπως γράφτηκε**: εγγραφή `www.bank.gr` δεν ταιριάζει με το `x.bank.gr` (μόνο με `bank.gr`, `www.bank.gr` και ό,τι είναι κάτω από το `www.bank.gr`).
- Το GUI εξυπηρετεί τον host μόνο αν:
  - ο host είναι το ίδιο αρχείο Zzip.exe (ελέγχεται με volume + file ID, όχι με το κείμενο της διαδρομής),
  - τρέχει με τον ίδιο χρήστη, και
  - τον ξεκίνησε γνήσιος, υπογεγραμμένος Chrome, Edge ή Brave (απευθείας ή μέσω cmd.exe).
- Στο όνομα του pipe μπαίνει ένα τυχαίο κομμάτι, αποθηκευμένο στο HKCU. Ο host ελέγχει ότι ο server τρέχει με τον ίδιο χρήστη.
- Τα όρια ρυθμού:
  - `list`: 60 ανά λεπτό.
  - `get`: 10 ανά λεπτό, μετράνε μόνο οι κωδικοί που όντως δόθηκαν. Όταν ξεπεραστεί, απαντά με το σφάλμα `rate`.
- Τα `status`, `list` και `get` δεν περιμένουν το νήμα του παραθύρου. Η θυρίδα για τον browser κρατιέται σε atomic pointer, που καθαρίζει πρώτο στο κλείδωμα. Έτσι ένα ανοιχτό μήνυμα στο Zzip δεν μπλοκάρει τον browser.
- Το `fill.js` αγνοεί πεδία που ο χρήστης δεν βλέπει: γονέας με opacity 0, κρυμμένο overflow, clip-path, πεδίο εκτός σελίδας ή καλυμμένο από άλλο στοιχείο (hit-test).
- Το σφάλμα `version` αφαιρέθηκε.
