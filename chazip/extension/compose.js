// Zzip: the «🔒 Zzip» button in Gmail and Outlook on the web (experimental, off by
// default; see docs/securemsg-design.md). Registered by popup.js only after the user
// switches it on and grants the three mail origins. It sends the draft's text to Zzip
// (through sw.js and the native host) and nothing anywhere else; Zzip shows its
// «Ασφαλές μήνυμα» window prefilled, and the locked text + link it returns replaces
// the draft after a confirmation. No HTML from outside is inserted: the link is built
// with DOM APIs. If the compose toolbar or body is not found, no button appears.
"use strict";

(() => {
  if (window.top !== window || window.__zzipCompose) return;
  window.__zzipCompose = true;
  const MARK = "data-zzip-compose";
  const PAGE = "https://prantalosz-alt.github.io/zzip-send/m/#";
  const SEND = [
    'button[data-testid="ComposeSendButton"]', // Outlook
    'div[role="button"].T-I.aoO', // Gmail
    '[role="button"][data-tooltip^="Send"]', '[role="button"][data-tooltip^="Αποστολή"]',
    'button[aria-label="Send"]', 'button[aria-label="Αποστολή"]', 'button[title^="Send"]', 'button[title^="Αποστολή"]',
  ].join(",");
  const BODY = 'div[contenteditable="true"][role="textbox"]';

  const ask = (msg) => new Promise((res) => {
    try {
      chrome.runtime.sendMessage(msg, (r) => res(chrome.runtime.lastError || !r ? { ok: false } : r));
    } catch (_) { res({ ok: false }); }
  });
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

  // composeBodyFor: the one compose body that belongs to this send button (the nearest
  // ancestor, at most 14 levels up, holding exactly one body).
  function composeBodyFor(send) {
    let n = send.parentElement;
    for (let i = 0; n && i < 14; i++, n = n.parentElement) {
      const bodies = n.querySelectorAll(BODY);
      if (bodies.length === 1) return { box: n, body: bodies[0] };
      if (bodies.length > 1) return null;
    }
    return null;
  }

  function scan() {
    for (const send of document.querySelectorAll(SEND)) {
      if (send.getAttribute(MARK) || !send.parentElement) continue;
      const c = composeBodyFor(send);
      if (!c) continue;
      send.setAttribute(MARK, "1");
      const b = document.createElement("button");
      b.type = "button";
      b.textContent = "🔒 Zzip";
      b.title = "Κλείδωσε αυτό το email με το Zzip (Ασφαλές μήνυμα)";
      b.setAttribute("aria-label", "Κλείδωμα του email με το Zzip");
      b.setAttribute(MARK, "button");
      Object.assign(b.style, { marginLeft: "8px", padding: "0 12px", height: "36px", minHeight: "36px", border: "1px solid #c4c7c5", borderRadius: "18px",
        background: "#fff", color: "#1f1f1f", font: "500 14px system-ui, sans-serif", cursor: "pointer", verticalAlign: "middle" });
      b.addEventListener("click", (e) => {
        e.preventDefault(); e.stopPropagation();
        if (!e.isTrusted) return; // only a real click: the page's own scripts cannot press it
        run(b, c.body);
      });
      send.insertAdjacentElement("afterend", b);
    }
  }

  async function run(btn, body) {
    if (btn.disabled) return;
    btn.disabled = true;
    const label = btn.textContent;
    try {
      btn.textContent = "🔒 Zzip…";
      const r = await ask({ type: "compose", text: (body.innerText || "").replace(/ /g, " ") });
      if (!r.ok || typeof r.ticket !== "string") {
        alert(r.error === "notrunning" ? "Το Zzip δεν τρέχει. Άνοιξέ το και ξαναπάτα." :
          r.error === "disabled" ? "Στο Zzip άναψε «Κουμπί στο Gmail/Outlook» (Ασφαλές μήνυμα → Ρυθμίσεις) και τη συμπλήρωση κωδικών." :
            "Δεν έγινε σύνδεση με το Zzip.");
        return;
      }
      btn.textContent = "🔒 Συνέχισε στο Zzip…";
      for (let i = 0; i < 400; i++) { // ~10 minutes
        await sleep(1500);
        const s = await ask({ type: "composeResult", ticket: r.ticket });
        if (!s.ok || s.state === "cancel" || s.state === "gone") return;
        if (s.state !== "done") continue;
        const text = typeof s.text === "string" ? s.text : "";
        const link = typeof s.link === "string" && s.link.startsWith(PAGE) && /^[\x21-\x7e]+$/.test(s.link) ? s.link : "";
        if (!text) return;
        if (!confirm("Να αντικατασταθεί το κείμενο του email με το κλειδωμένο μήνυμα του Zzip;")) return;
        replace(body, text, link);
        return;
      }
    } finally {
      btn.textContent = label;
      btn.disabled = false;
    }
  }

  // replace puts text (with link as a real <a>) in place of the draft, through the
  // editor (insertHTML keeps its undo and its model), else directly.
  function replace(body, text, link) {
    const frag = document.createElement("div");
    for (const line of text.split(/\r?\n/)) {
      const div = document.createElement("div");
      const i = link ? line.indexOf(link) : -1;
      if (i >= 0) {
        div.append(line.slice(0, i));
        const a = document.createElement("a");
        a.href = link;
        a.textContent = link;
        div.append(a, line.slice(i + link.length));
      } else if (line) div.textContent = line;
      else div.append(document.createElement("br"));
      frag.append(div);
    }
    body.focus();
    const sel = getSelection();
    const range = document.createRange();
    range.selectNodeContents(body);
    sel.removeAllRanges();
    sel.addRange(range);
    let done = false;
    try { done = document.execCommand("insertHTML", false, frag.innerHTML); } catch (_) {}
    if (!done || !body.textContent.includes(text.split(/\r?\n/)[0])) {
      body.replaceChildren(...frag.childNodes);
      body.dispatchEvent(new InputEvent("input", { bubbles: true }));
    }
  }

  ask({ type: "composeEnabled" }).then((r) => {
    if (!r.ok || !r.compose) return; // switched off in Zzip, or Zzip not running: no button
    scan();
    let t = 0;
    new MutationObserver(() => { clearTimeout(t); t = setTimeout(scan, 400); }).observe(document.body, { childList: true, subtree: true });
  });
})();
