// Zzip: fills the login form of the current page.
// Injected by sw.js with chrome.scripting.executeScript({func: zzipFill, ...}),
// only after a click of the user, only in the top frame.
// The function must stay self-contained: Chrome serializes it on its own.
"use strict";

function zzipFill(expectedOrigin, user, password) {
  try {
    if (typeof expectedOrigin !== "string" || location.origin !== expectedOrigin) {
      return { filled: false, reason: "origin" };
    }
    if (typeof user !== "string") user = "";
    if (typeof password !== "string") password = "";

    const usable = (el) => {
      if (!el || el.disabled || el.readOnly) return false;
      if ((el.type || "").toLowerCase() === "hidden") return false;
      if (el.getClientRects().length === 0) return false;
      const r = el.getBoundingClientRect();
      if (r.width < 2 || r.height < 2) return false;
      const cs = getComputedStyle(el);
      if (cs.visibility === "hidden" || cs.display === "none" || Number(cs.opacity) === 0) return false;
      // invisible through a parent (opacity 0, hidden overflow, clip-path) or moved
      // off the page: honeypot fields that would harvest the password
      if (typeof el.checkVisibility === "function" &&
          !el.checkVisibility({ opacityProperty: true, visibilityProperty: true, contentVisibilityAuto: true })) return false;
      for (let p = el.parentElement; p; p = p.parentElement) {
        if (Number(getComputedStyle(p).opacity) < 0.1) return false;
      }
      const sx = window.scrollX, sy = window.scrollY;
      if (r.right + sx <= 0 || r.bottom + sy <= 0) return false;
      if (r.left + sx >= document.documentElement.scrollWidth || r.top + sy >= document.documentElement.scrollHeight) return false;
      // something the user can see must be there: hit-test a few points of the field
      if (r.bottom <= 0 || r.top >= innerHeight || r.right <= 0 || r.left >= innerWidth) {
        el.scrollIntoView({ block: "center", inline: "nearest" });
      }
      const q = el.getBoundingClientRect();
      const y = q.top + q.height / 2;
      for (const x of [q.left + q.width / 2, q.left + 4, q.right - 4]) {
        const hit = document.elementFromPoint(x, y);
        if (hit && (hit === el || el.contains(hit) || (hit.shadowRoot && hit.shadowRoot.contains(el)))) return true;
      }
      return false;
    };
    const textLike = (el) => {
      const t = (el.getAttribute("type") || "text").toLowerCase();
      return t === "text" || t === "email" || t === "tel";
    };
    const setValue = (el, v) => {
      const desc = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value");
      el.focus();
      desc.set.call(el, v);
      el.dispatchEvent(new Event("input", { bubbles: true }));
      el.dispatchEvent(new Event("change", { bubbles: true }));
    };

    const pws = Array.from(document.querySelectorAll("input[type=password]")).filter(usable);
    let pw = pws.find((el) => (el.getAttribute("autocomplete") || "").toLowerCase().includes("current-password")) || pws[0] || null;

    // the username field: autocomplete=username in the same form, otherwise the
    // nearest visible text/email/tel input before the password field
    const scope = (pw && pw.form) || document;
    const inputs = Array.from(scope.querySelectorAll("input")).filter((el) => textLike(el) && usable(el));
    let userEl = inputs.find((el) => (el.getAttribute("autocomplete") || "").toLowerCase().split(/\s+/).includes("username")) || null;
    if (!userEl && pw) {
      for (const el of inputs) {
        if (el.compareDocumentPosition(pw) & Node.DOCUMENT_POSITION_FOLLOWING) userEl = el; // el is before pw
      }
    }
    if (!userEl && !pw) {
      // first step of a two-step login (only the e-mail is asked)
      userEl = inputs.find((el) => (el.getAttribute("type") || "").toLowerCase() === "email") || null;
    }

    if (!pw && (!userEl || user === "")) return { filled: false, reason: "nofields" };
    if (userEl && user !== "") setValue(userEl, user);
    if (pw) {
      setValue(pw, password);
      pw.focus();
    }
    password = "";
    user = "";
    return { filled: true, reason: pw ? "ok" : "useronly" };
  } catch (e) {
    password = "";
    user = "";
    return { filled: false, reason: "error" };
  }
}
