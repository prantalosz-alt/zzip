// Playwright fixture test of extension/compose.js (run by TestComposeButtonFixtures):
//   node compose.spec.js <path of extension/compose.js>   (ZZIP_PLAYWRIGHT = playwright package)
// Gmail-like and Outlook-like compose DOMs (not the live sites): the button appears next
// to Send, sends only the draft's text, waits for Zzip's answer, asks before replacing,
// and builds the link with DOM APIs. Pages without a recognisable compose get no button.
"use strict";
const fs = require("fs");
const { chromium } = require(process.env.ZZIP_PLAYWRIGHT || "playwright");
const script = fs.readFileSync(process.argv[2], "utf8");
const LINK = "https://prantalosz-alt.github.io/zzip-send/m/#m1.WlpNU0cBAQEAAgAAAwEAAA";
const fail = (m) => { throw new Error(m); };

const gmail = `<div role="dialog"><div class="AD"><table><tr class="btC"><td class="dC"><div role="button" class="T-I J-J5-Ji aoO" data-tooltip="Αποστολή (Ctrl-Enter)">Αποστολή</div></td><td>…</td></tr></table>
<div contenteditable="true" role="textbox" aria-label="Σώμα μηνύματος"><div>Γεια σου,</div><div>ο IBAN μου είναι GR16…</div></div></div></div>`;
const outlook = `<div id="compose"><div><button data-testid="ComposeSendButton" aria-label="Send">Send</button></div>
<div><div contenteditable="true" role="textbox" aria-label="Message body">Secret draft &lt;b&gt;</div></div></div>`;
const twoBodies = `<div><button aria-label="Send">Send</button><div contenteditable="true" role="textbox"></div><div contenteditable="true" role="textbox"></div></div>`;
const none = `<div><button>Send</button><div contenteditable="true">x</div></div>`;

// stub: what sw.js + Zzip answer. answers: the result Zzip gives (text, link).
function stub(answer, enabled) {
  return `window.__sent = []; window.chrome = { runtime: { lastError: null, sendMessage(msg, cb) {
    window.__sent.push(JSON.parse(JSON.stringify(msg)));
    let r = { ok: false };
    if (msg.type === "composeEnabled") r = { ok: true, compose: ${enabled} };
    if (msg.type === "compose") r = { ok: true, ticket: "AbCdEfGhIjKlMnOpQrStUv" };
    if (msg.type === "composeResult") r = (window.__polls = (window.__polls || 0) + 1) < 2 ? { ok: true, state: "pending" } : Object.assign({ ok: true, state: "done" }, ${JSON.stringify(answer)});
    setTimeout(() => cb(r), 5);
  } } };`;
}

async function page(browser, html, answer, enabled, dialog) {
  const p = await browser.newPage();
  const errors = [];
  p.on("pageerror", (e) => errors.push(e.message));
  p.on("dialog", (d) => (dialog === "accept" ? d.accept() : d.dismiss()));
  await p.setContent("<!DOCTYPE html><html><body>" + html + "</body></html>");
  await p.evaluate(stub(answer, enabled));
  await p.addScriptTag({ content: script });
  await p.waitForTimeout(150);
  p.errors = errors;
  return p;
}

(async () => {
  const browser = await chromium.launch();
  const good = { text: "🔒 Σου έστειλα κλειδωμένο μήνυμα με το Zzip. Άνοιξέ το εδώ:\r\n" + LINK + "\r\n(θα χρειαστείς τον κωδικό)\r\n", link: LINK };
  try {
    for (const [name, html] of [["gmail", gmail], ["outlook", outlook]]) {
      const p = await page(browser, html, good, true, "accept");
      const b = await p.$('button[data-zzip-compose="button"]');
      if (!b) fail(name + ": no button");
      const next = await p.evaluate(() => document.querySelector('button[data-zzip-compose="button"]').previousElementSibling.textContent);
      if (!/Send|Αποστολή/.test(next)) fail(name + ": button not next to Send");
      await b.click();
      await p.waitForFunction(() => !!document.querySelector('[role="textbox"] a'), null, { timeout: 8000 });
      const res = await p.evaluate(() => {
        const box = document.querySelector('[role="textbox"]');
        const a = box.querySelector("a");
        return { href: a.getAttribute("href"), text: box.innerText, sent: window.__sent };
      });
      if (res.href !== LINK || !res.text.includes("Σου έστειλα κλειδωμένο μήνυμα") || res.text.includes("IBAN") || res.text.includes("Secret draft")) fail(name + ": replaced wrongly " + JSON.stringify(res));
      const comp = res.sent.find((m) => m.type === "compose");
      const want = name === "gmail" ? "Γεια σου,\nο IBAN μου είναι GR16…" : "Secret draft <b>";
      if (!comp || comp.text !== want || Object.keys(comp).sort().join() !== "text,type") fail(name + ": sent " + JSON.stringify(comp));
      if (p.errors.length) fail(name + ": " + p.errors.join(";"));
      await p.screenshot({ path: "/tmp/msg-compose-" + name + ".png" });
      await p.close();
    }
    // the page's own script cannot press the button (untrusted click): nothing sent
    let p = await page(browser, gmail, good, true, "accept");
    await p.evaluate(() => { const b = document.querySelector('button[data-zzip-compose="button"]'); b.click(); b.dispatchEvent(new MouseEvent("click", { bubbles: true })); });
    await p.waitForTimeout(1500);
    if ((await p.evaluate(() => window.__sent)).some((m) => m.type === "compose")) fail("untrusted click reached Zzip");
    await p.close();
    // declined: the draft stays
    p = await page(browser, outlook, good, true, "dismiss");
    await p.click('button[data-zzip-compose="button"]');
    await p.waitForTimeout(3500);
    if (!(await p.evaluate(() => document.querySelector('[role="textbox"]').innerText)).includes("Secret draft")) fail("declined but replaced");
    await p.close();
    // a link that is not ours never becomes an <a>
    p = await page(browser, outlook, { text: "κείμενο javascript:alert(1)", link: "javascript:alert(1)" }, true, "accept");
    await p.click('button[data-zzip-compose="button"]');
    await p.waitForFunction(() => document.querySelector('[role="textbox"]').innerText.includes("κείμενο"), null, { timeout: 8000 });
    if (await p.$('[role="textbox"] a')) fail("foreign link inserted as <a>");
    await p.close();
    // no button: switched off in Zzip, two bodies, no recognisable send button
    for (const [name, html, en] of [["off", gmail, false], ["two bodies", twoBodies, true], ["no send", none, true]]) {
      p = await page(browser, html, good, en, "accept");
      if (await p.$('button[data-zzip-compose="button"]')) fail(name + ": button shown");
      await p.close();
    }
    // a compose that appears later (Gmail opens it on demand) gets the button
    p = await page(browser, "<div id=root></div>", good, true, "accept");
    await p.evaluate((h) => { document.getElementById("root").innerHTML = h; }, gmail);
    await p.waitForSelector('button[data-zzip-compose="button"]', { timeout: 3000 });
    await p.close();
    console.log("OK");
  } finally {
    await browser.close();
  }
})().catch((e) => { console.error(e && e.stack || e); process.exit(1); });
