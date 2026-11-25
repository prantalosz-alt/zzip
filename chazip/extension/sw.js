// Zzip: service worker. The only part that talks to the native host.
// It answers only to our own popup and takes the page URL from chrome.tabs,
// never from a page or from the message.
"use strict";

importScripts("fill.js");

const HOST = "com.zzip.autofill";

// http is allowed only for the local machine, as in the core matcher.
function pageAllowed(u) {
  if (u.protocol === "https:") return true;
  if (u.protocol === "http:") {
    const h = u.hostname;
    return h === "localhost" || h === "127.0.0.1";
  }
  return false;
}

async function activeTab() {
  const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
  const tab = tabs && tabs[0];
  if (!tab || typeof tab.id !== "number" || !tab.url) return null;
  let u;
  try {
    u = new URL(tab.url);
  } catch (e) {
    return null;
  }
  return { id: tab.id, url: tab.url, u };
}

// One native message per request. Errors become {ok:false,error:...}.
async function host(msg) {
  try {
    const r = await chrome.runtime.sendNativeMessage(HOST, msg);
    if (!r || typeof r !== "object") return { ok: false, error: "bad" };
    return r;
  } catch (e) {
    const m = String((e && e.message) || e || "");
    if (/not found|forbidden/i.test(m)) return { ok: false, error: "nohost" };
    return { ok: false, error: "hostfail" };
  }
}

function str(v, max) {
  return typeof v === "string" ? v.slice(0, max) : "";
}

async function init() {
  const tab = await activeTab();
  if (!tab) return { state: "nopage" };
  const base = { tabId: tab.id, origin: tab.u.origin, host: tab.u.hostname };
  if (!pageAllowed(tab.u)) {
    return Object.assign(base, { state: tab.u.protocol === "http:" ? "insecure" : "nopage" });
  }
  const st = await host({ op: "status" });
  if (!st.ok) return Object.assign(base, { state: st.error === "disabled" ? "nohost" : st.error || "hostfail" });
  if (!st.running) return Object.assign(base, { state: "notrunning" });
  if (!st.unlocked) return Object.assign(base, { state: "locked" });
  const ls = await host({ op: "list", url: tab.url });
  if (!ls.ok) return Object.assign(base, { state: ls.error === "disabled" ? "nohost" : ls.error || "hostfail" });
  const items = (Array.isArray(ls.items) ? ls.items : []).slice(0, 50).map((it) => ({
    id: str(it && it.id, 200),
    title: str(it && it.title, 300),
    user: str(it && it.user, 300),
    match: it && it.match === "exact" ? "exact" : "domain",
  })).filter((it) => it.id !== "");
  return Object.assign(base, { state: items.length ? "list" : "empty", items });
}

async function fill(msg) {
  const id = str(msg.id, 200);
  if (!id) return { ok: false, error: "bad" };
  const tab = await activeTab();
  // the tab must still be the one the popup was opened on, on the same site
  if (!tab || tab.id !== msg.tabId || tab.u.origin !== msg.origin || !pageAllowed(tab.u)) {
    return { ok: false, error: "changed" };
  }
  let r = await host({ op: "get", id, url: tab.url });
  if (!r.ok) return { ok: false, error: r.error || "hostfail" };
  let user = str(r.user, 1000);
  let password = str(r.password, 10000);
  const totp = /^[0-9]{6,10}$/.test(r.totp || "") ? r.totp : "";
  r = null;
  let res;
  try {
    const out = await chrome.scripting.executeScript({
      target: { tabId: tab.id, allFrames: false },
      func: zzipFill,
      args: [tab.u.origin, user, password],
    });
    res = (out && out[0] && out[0].result) || { filled: false, reason: "error" };
  } catch (e) {
    res = { filled: false, reason: "inject" };
  } finally {
    user = "";
    password = "";
  }
  return { ok: true, filled: !!res.filled, reason: String(res.reason || ""), totp: res.filled ? totp : "" };
}

function fromOurPopup(sender) {
  return sender && sender.id === chrome.runtime.id && !sender.tab &&
    typeof sender.url === "string" && sender.url.startsWith(chrome.runtime.getURL("popup.html"));
}

// ---- the experimental «🔒 Zzip» button in Gmail / Outlook (compose.js) ----
const MAIL_ORIGINS = ["https://mail.google.com", "https://outlook.live.com", "https://outlook.office.com"];

// fromMailTab: our own content script, top frame of a tab on one of the mail sites
// (Chrome sets sender.tab and sender.url; a page cannot forge them).
function fromMailTab(sender) {
  if (!sender || sender.id !== chrome.runtime.id || !sender.tab || typeof sender.tab.id !== "number" || sender.frameId !== 0) return false;
  try {
    const u = new URL(sender.url || "");
    return MAIL_ORIGINS.includes(u.origin) && new URL(sender.tab.url || "").origin === u.origin;
  } catch (e) {
    return false;
  }
}

// cutUTF8 keeps at most max bytes of UTF-8 (the host refuses more).
function cutUTF8(s, max) {
  s = typeof s === "string" ? s : "";
  const enc = new TextEncoder();
  if (enc.encode(s).length <= max) return s;
  let lo = 0, hi = s.length;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (enc.encode(s.slice(0, mid)).length <= max) lo = mid; else hi = mid - 1;
  }
  return s.slice(0, lo);
}

async function mail(msg, sender) {
  switch (msg.type) {
    case "composeEnabled": {
      const st = await host({ op: "status" });
      return { ok: true, compose: !!(st.ok && st.running && st.compose) };
    }
    case "compose": {
      const r = await host({ op: "compose", url: sender.url, text: cutUTF8(msg.text, 48000) });
      return r.ok ? { ok: true, ticket: str(r.ticket, 64) } : { ok: false, error: r.error || "hostfail" };
    }
    case "composeResult": {
      if (!/^[A-Za-z0-9_-]{22}$/.test(msg.ticket || "")) return { ok: false };
      const r = await host({ op: "composeResult", ticket: msg.ticket });
      if (!r.ok) return { ok: false, error: r.error || "hostfail" };
      return { ok: true, state: str(r.state, 16), text: str(r.text, 200000), link: str(r.link, 10000) };
    }
  }
  return { ok: false };
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!msg || typeof msg !== "object") return false;
  if (!fromOurPopup(sender)) {
    if (!fromMailTab(sender)) return false;
    mail(msg, sender).then(sendResponse, () => sendResponse({ ok: false }));
    return true;
  }
  let p;
  switch (msg.type) {
    case "init":
      p = init();
      break;
    case "fill":
      p = fill(msg);
      break;
    case "show":
      p = host({ op: "show" });
      break;
    default:
      return false;
  }
  p.then(sendResponse, () => sendResponse({ ok: false, error: "hostfail", state: "hostfail" }));
  return true; // async answer
});
