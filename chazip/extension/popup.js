// Zzip: popup. Never sees a password: sw.js asks the host and fills the page.
// Only textContent / createElement here, never innerHTML.
"use strict";

const main = document.getElementById("main");
const hostLbl = document.getElementById("host");
let ctx = null; // {tabId, origin, host}
let items = [];
let sel = 0;
let busy = false;
let pollTimer = null;
let pollCount = 0;

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}

function clear() {
  while (main.firstChild) main.removeChild(main.firstChild);
}

function send(msg) {
  return new Promise((resolve) => {
    try {
      chrome.runtime.sendMessage(msg, (r) => {
        if (chrome.runtime.lastError || !r) resolve({ ok: false, error: "hostfail", state: "hostfail" });
        else resolve(r);
      });
    } catch (e) {
      resolve({ ok: false, error: "hostfail", state: "hostfail" });
    }
  });
}

function message(icon, title, text, warn) {
  clear();
  const box = el("div", "msg");
  box.appendChild(el("div", warn ? "icon warn" : "icon", icon));
  box.appendChild(el("h2", null, title));
  if (text) box.appendChild(el("p", null, text));
  main.appendChild(box);
  return box;
}

function button(text, cls, onClick) {
  const b = el("button", cls || "btn", text);
  b.type = "button";
  b.addEventListener("click", onClick);
  return b;
}

function stopPoll() {
  if (pollTimer) clearTimeout(pollTimer);
  pollTimer = null;
}

// while the popup shows «locked» / «not running», look again every 2 s (at most 2 minutes)
function poll() {
  stopPoll();
  if (pollCount++ >= 60) return;
  pollTimer = setTimeout(async () => {
    const r = await send({ type: "init" });
    if (r.state === "locked" || r.state === "notrunning") {
      if (r.state !== (ctx && ctx.state)) render(r);
      else poll();
    } else {
      render(r);
    }
  }, 2000);
}

function showLocked() {
  const box = message("Z", "Η θυρίδα είναι κλειδωμένη", "Ξεκλείδωσέ τη στο Zzip. Αν αυτό το παράθυρο κλείσει, πάτα ξανά το εικονίδιο (ή Ctrl+Shift+L).");
  const b = button("Ξεκλείδωμα στο Zzip", "btn", async () => {
    b.disabled = true;
    await send({ type: "show" });
    b.disabled = false;
  });
  box.appendChild(b);
  b.focus();
  poll();
}

function avatarLetter(it) {
  const s = (it.title || it.user || "?").trim();
  return (Array.from(s)[0] || "?").toUpperCase();
}

function showList() {
  clear();
  const ul = el("ul", "list");
  ul.setAttribute("role", "listbox");
  ul.setAttribute("aria-label", "Λογαριασμοί για αυτή τη σελίδα");
  items.forEach((it, i) => {
    const li = el("li", "item");
    li.setAttribute("role", "option");
    li.tabIndex = -1;
    li.dataset.i = String(i);
    li.appendChild(el("div", "avatar", avatarLetter(it)));
    const t = el("div", "texts");
    t.appendChild(el("div", "title", it.title || "(χωρίς τίτλο)"));
    // the user name comes only for an account already approved on this site in Zzip
    if (it.user) t.appendChild(el("div", "user", it.user));
    li.appendChild(t);
    const badge = el("span", it.match === "exact" ? "badge" : "badge domain", it.match === "exact" ? "ίδιο site" : "υποτομέας");
    badge.title = it.match === "exact"
      ? "Η διεύθυνση της καταχώρισης είναι ακριβώς αυτή η σελίδα."
      : "Η καταχώριση είναι για άλλη σελίδα του ίδιου domain. Βεβαιώσου ότι είναι ο σωστός λογαριασμός.";
    li.appendChild(badge);
    li.addEventListener("click", () => doFill(i));
    li.addEventListener("mousemove", () => select(i, false));
    ul.appendChild(li);
  });
  main.appendChild(ul);
  main.appendChild(el("p", "hint", "↑ ↓ για επιλογή, Enter για συμπλήρωση."));
  select(0, true);
}

function select(i, focus) {
  const lis = main.querySelectorAll(".item");
  if (!lis.length) return;
  sel = Math.max(0, Math.min(lis.length - 1, i));
  lis.forEach((li, k) => {
    li.classList.toggle("sel", k === sel);
    li.setAttribute("aria-selected", k === sel ? "true" : "false");
  });
  if (focus) {
    lis[sel].focus();
    lis[sel].scrollIntoView({ block: "nearest" });
  }
}

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") {
    window.close();
    return;
  }
  if (!ctx || ctx.state !== "list" || busy) return;
  if (e.key === "ArrowDown") {
    select(sel + 1, true);
    e.preventDefault();
  } else if (e.key === "ArrowUp") {
    select(sel - 1, true);
    e.preventDefault();
  } else if (e.key === "Enter") {
    doFill(sel);
    e.preventDefault();
  }
});

const errText = {
  locked: "Η θυρίδα κλείδωσε. Ξεκλείδωσέ την στο Zzip και ξαναδοκίμασε.",
  nomatch: "Η καταχώριση δεν ταιριάζει πια με αυτή τη σελίδα.",
  changed: "Η καρτέλα άλλαξε σελίδα. Άνοιξε ξανά το Zzip.",
  busy: "Το Zzip είναι απασχολημένο. Δοκίμασε ξανά σε λίγο.",
  rate: "Πολλές συμπληρώσεις σε λίγο χρόνο. Περίμενε ένα λεπτό.",
  notrunning: "Το Zzip δεν τρέχει.",
  disabled: "Η συμπλήρωση είναι κλειστή στο Zzip.",
  nohost: "Δεν βρέθηκε το Zzip.",
  denied: "Δεν εγκρίθηκε στο Zzip. Δεν συμπληρώθηκε τίποτα.",
};
const fillText = {
  origin: "Η σελίδα άλλαξε διεύθυνση. Δεν συμπληρώθηκε τίποτα.",
  nofields: "Δεν βρέθηκε ορατό πεδίο κωδικού σε αυτή τη σελίδα.",
  inject: "Ο browser δεν επιτρέπει συμπλήρωση σε αυτή τη σελίδα.",
  error: "Η συμπλήρωση απέτυχε.",
};

async function doFill(i) {
  if (busy || !ctx || !items[i]) return;
  busy = true;
  const id = items[i].id;
  // the first fill of an account on a site waits for «Να συμπληρωθεί…;» in Zzip
  const wait = setTimeout(() => {
    message("Z", "Επιβεβαίωσε στο Zzip", "Το Zzip ρωτά στο παράθυρό του αν θα συμπληρωθεί αυτός ο λογαριασμός εδώ.");
  }, 700);
  const r = await send({ type: "fill", id, tabId: ctx.tabId, origin: ctx.origin });
  clearTimeout(wait);
  items = [];
  if (!r.ok) {
    busy = false;
    if (r.error === "locked") {
      ctx.state = "locked";
      showLocked();
      return;
    }
    message("!", "Δεν έγινε συμπλήρωση", errText[r.error] || "Δεν ήταν δυνατή η επικοινωνία με το Zzip.", true);
    return;
  }
  if (!r.filled) {
    busy = false;
    message("!", "Δεν έγινε συμπλήρωση", fillText[r.reason] || fillText.error, true);
    return;
  }
  if (r.totp) {
    let code = r.totp;
    const box = message("Z", "Συμπληρώθηκε", "Ο λογαριασμός ζητά και κωδικό 2FA:");
    box.appendChild(el("div", "code", code.replace(/^(\d{3})(\d+)$/, "$1 $2")));
    const b = button("Αντιγραφή κωδικού 2FA", "btn", async () => {
      let copied = false;
      try {
        await navigator.clipboard.writeText(code);
        copied = true;
      } catch (e) {
        /* ignore */
      }
      if (!copied) {
        code = "";
        window.close();
        return;
      }
      b.disabled = true;
      b.textContent = "Αντιγράφηκε · το πρόχειρο καθαρίζει σε 30″";
      clearCodeLater(code);
      code = "";
    });
    box.appendChild(b);
    box.appendChild(button("Κλείσιμο", "btn secondary wide", () => {
      code = "";
      window.close();
    }));
    b.focus();
    return;
  }
  window.close();
}

// clearCodeLater empties the clipboard after 30 s if it still holds the 2FA code, then
// closes the popup. Only while the popup is open (Chrome closes it when it loses focus):
// an extension can reach the clipboard later only with the "offscreen" permission,
// which Zzip does not ask for. If the clipboard cannot be read (no permission, not
// focused), it is left alone: it may hold something the user copied since.
const CLIP_MS = 30000;
function clearCodeLater(code) {
  setTimeout(async () => {
    try {
      if ((await navigator.clipboard.readText()) === code) await navigator.clipboard.writeText("");
    } catch (e) {
      /* not readable: leave it */
    }
    code = "";
    window.close();
  }, CLIP_MS);
}

function render(r) {
  stopPoll();
  ctx = r;
  items = Array.isArray(r.items) ? r.items : [];
  hostLbl.textContent = r.host || "";
  switch (r.state) {
    case "list":
      showList();
      break;
    case "empty":
      message("Z", "Κανένας λογαριασμός για αυτή τη σελίδα",
        "Στο Zzip δεν υπάρχει καταχώριση με διεύθυνση " + (r.host || "αυτής της σελίδας") +
        ". Πρόσθεσέ τη στο Zzip → Κωδικοί, στο πεδίο «Διεύθυνση».");
      break;
    case "locked":
      showLocked();
      break;
    case "notrunning":
      {
        const box = message("Z", "Το Zzip δεν τρέχει", "Άνοιξε το Zzip και ξεκλείδωσε τους κωδικούς σου. Μετά πάτα ξανά το εικονίδιο (ή Ctrl+Shift+L).");
        const b = button("Άνοιγμα του Zzip", "btn", async () => {
          b.disabled = true;
          await send({ type: "show" });
          b.disabled = false;
        });
        box.appendChild(b);
        b.focus();
        poll();
      }
      break;
    case "nohost":
      message("!", "Δεν βρέθηκε το Zzip",
        "Άνοιξε το Zzip → Κωδικοί και τσέκαρε «Ενεργή συμπλήρωση σε Chrome, Edge και Brave».", true);
      break;
    case "insecure":
      message("!", "Μη ασφαλής σελίδα",
        "Η σελίδα δεν χρησιμοποιεί https. Το Zzip δεν συμπληρώνει κωδικούς σε σελίδες χωρίς κρυπτογράφηση, γιατί θα μπορούσαν να διαβαστούν στη διαδρομή.", true);
      break;
    case "nopage":
      message("Z", "Δεν υπάρχει σελίδα σύνδεσης εδώ",
        "Το Zzip συμπληρώνει μόνο σε σελίδες https. Άνοιξε τη σελίδα σύνδεσης ενός site και πάτα ξανά το εικονίδιο (ή Ctrl+Shift+L).");
      break;
    default:
      message("!", "Δεν ήταν δυνατή η επικοινωνία με το Zzip",
        "Κλείσε και άνοιξε ξανά το Zzip και δοκίμασε πάλι.", true);
  }
}

send({ type: "init" }).then(render);

// ---- «Κουμπί στο Gmail/Outlook» (experimental, off by default) ----
// Switching it on asks for the three mail origins (optional permissions) and registers
// compose.js; switching it off unregisters it and gives the permissions back.
const MAIL = ["https://mail.google.com/*", "https://outlook.live.com/*", "https://outlook.office.com/*"];
const COMPOSE_ID = "zzip-compose";
const mailBox = document.getElementById("mailbtn");

async function composeRegistered() {
  try {
    const l = await chrome.scripting.getRegisteredContentScripts({ ids: [COMPOSE_ID] });
    return l.length > 0 && (await chrome.permissions.contains({ origins: MAIL }));
  } catch (e) {
    return false;
  }
}

if (mailBox) {
  composeRegistered().then((on) => { mailBox.checked = on; });
  mailBox.addEventListener("change", async () => {
    try {
      if (mailBox.checked) {
        if (!(await chrome.permissions.request({ origins: MAIL }))) { mailBox.checked = false; return; }
        const l = await chrome.scripting.getRegisteredContentScripts({ ids: [COMPOSE_ID] });
        if (!l.length) {
          await chrome.scripting.registerContentScripts([{ id: COMPOSE_ID, matches: MAIL, js: ["compose.js"], runAt: "document_idle", allFrames: false, persistAcrossSessions: true }]);
        }
      } else {
        await chrome.scripting.unregisterContentScripts({ ids: [COMPOSE_ID] }).catch(() => {});
        await chrome.permissions.remove({ origins: MAIL });
      }
    } catch (e) {
      mailBox.checked = await composeRegistered();
    }
  });
}
