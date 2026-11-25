// Playwright fixture test of extension/popup.js (run by TestPopupFixtures):
//   node popup.spec.js <extension folder>   (ZZIP_PLAYWRIGHT = playwright package)
// The popup is served as https://zzip.test/ with a stubbed chrome.runtime (sw.js +
// Zzip). Checks: the 2FA code copied to the clipboard is cleared after 30 s only if the
// clipboard still holds it, a denied read changes nothing, a list item without a user
// name shows no user line, and «denied» from Zzip gets its own message.
"use strict";
const fs = require("fs");
const path = require("path");
const { chromium } = require(process.env.ZZIP_PLAYWRIGHT || "playwright");
const dir = process.argv[2];
const ORIGIN = "https://zzip.test";
const fail = (m) => { throw new Error(m); };

function stub(fillReply) {
  return `window.__closed = false; window.close = () => { window.__closed = true; };
  window.chrome = { runtime: { lastError: null, sendMessage(msg, cb) {
    let r = { ok: false };
    if (msg.type === "init") r = { state: "list", tabId: 1, origin: "https://bank.gr", host: "bank.gr",
      items: [{ id: "a1", title: "Τράπεζα", user: "", match: "exact" }] };
    if (msg.type === "fill") r = ${JSON.stringify(fillReply)};
    setTimeout(() => cb(r), 5);
  } }, permissions: { contains: async () => false }, scripting: { getRegisteredContentScripts: async () => [] } };`;
}

async function open(browser, fillReply, perms) {
  const ctx = await browser.newContext();
  await ctx.grantPermissions(perms, { origin: ORIGIN });
  await ctx.route(ORIGIN + "/**", (route) => {
    const name = new URL(route.request().url()).pathname.slice(1) || "popup.html";
    const types = { html: "text/html", js: "text/javascript", css: "text/css", png: "image/png" };
    const f = path.join(dir, name);
    if (!fs.existsSync(f)) return route.fulfill({ status: 404, body: "" });
    route.fulfill({ status: 200, contentType: types[name.split(".").pop()] + "; charset=utf-8", body: fs.readFileSync(f) });
  });
  const p = await ctx.newPage();
  const errors = [];
  p.on("pageerror", (e) => errors.push(e.message));
  await p.clock.install();
  await p.addInitScript(stub(fillReply));
  await p.goto(ORIGIN + "/popup.html");
  await p.bringToFront();
  await p.waitForSelector(".item");
  return { ctx, p, errors };
}

async function copyCode(p) {
  await p.click(".item");
  await p.waitForSelector("text=Αντιγραφή κωδικού 2FA");
  await p.click("text=Αντιγραφή κωδικού 2FA");
  await p.waitForSelector("text=το πρόχειρο καθαρίζει σε 30″");
}

(async () => {
  const browser = await chromium.launch();
  const filled = { ok: true, filled: true, reason: "", totp: "123456" };
  try {
    // 1. the clipboard still holds the code after 30 s: emptied, popup closed
    {
      const { ctx, p, errors } = await open(browser, filled, ["clipboard-read", "clipboard-write"]);
      if ((await p.locator(".item .user").count()) !== 0) fail("a user line for an item without a user name");
      await copyCode(p);
      if ((await p.evaluate(() => navigator.clipboard.readText())) !== "123456") fail("code not copied");
      await p.clock.runFor(29000);
      if ((await p.evaluate(() => navigator.clipboard.readText())) !== "123456") fail("cleared before 30 s");
      await p.clock.runFor(1500);
      await p.waitForFunction(() => window.__closed === true);
      if ((await p.evaluate(() => navigator.clipboard.readText())) !== "") fail("code still in the clipboard after 30 s");
      if (errors.length) fail("page errors: " + errors.join("; "));
      await ctx.close();
    }
    // 2. something else was copied meanwhile: left alone
    {
      const { ctx, p } = await open(browser, filled, ["clipboard-read", "clipboard-write"]);
      await copyCode(p);
      await p.evaluate(() => navigator.clipboard.writeText("άλλο κείμενο"));
      await p.clock.runFor(31000);
      await p.waitForFunction(() => window.__closed === true);
      if ((await p.evaluate(() => navigator.clipboard.readText())) !== "άλλο κείμενο") fail("cleared someone else's clipboard");
      await ctx.close();
    }
    // 3. the clipboard cannot be read: no error, nothing cleared, the popup closes
    {
      const { ctx, p, errors } = await open(browser, filled, ["clipboard-write"]);
      await p.evaluate(() => {
        navigator.clipboard.readText = () => Promise.reject(new DOMException("denied", "NotAllowedError"));
      });
      await copyCode(p);
      await p.clock.runFor(31000);
      await p.waitForFunction(() => window.__closed === true);
      if (errors.length) fail("page errors with a denied read: " + errors.join("; "));
      await ctx.close();
    }
    // 4. «Όχι» in Zzip
    {
      const { ctx, p } = await open(browser, { ok: false, error: "denied" }, []);
      await p.click(".item");
      await p.waitForSelector("text=Δεν εγκρίθηκε στο Zzip");
      await ctx.close();
    }
  } finally {
    await browser.close();
  }
  console.log("popup fixtures ok");
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
