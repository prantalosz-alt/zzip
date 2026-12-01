// Playwright test of web/msg/index.html (run by core.TestMsgPagePlaywright, which
// makes the messages with Go and checks the reply in Go):
//   node page.spec.js spec.json      (ZZIP_PLAYWRIGHT = path of the playwright package)
// The page is served from 127.0.0.1; the zzip-send server is mocked with page.route.
// Screenshots: /tmp/msg-page-*.png (phone viewport, 390×844 @2x; also 320 px and dark).
"use strict";
const fs = require("fs"), http = require("http"), crypto = require("crypto");
const { chromium } = require(process.env.ZZIP_PLAYWRIGHT || "playwright");

const spec = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
const html = fs.readFileSync(spec.page);
const SUPA = "https://jvdjxywtpztyvzovbssj.supabase.co";
const shot = (p, name, full) => p.screenshot({ path: "/tmp/msg-page-" + name + ".png", fullPage: !!full });
const fail = (m) => { throw new Error(m); };

function serve() {
  return new Promise((res) => {
    const s = http.createServer((q, r) => {
      if (q.url.split("?")[0] !== "/zzip-send/m/") { r.writeHead(404); r.end(); return; }
      r.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      r.end(html);
    });
    s.listen(0, "127.0.0.1", () => res(s));
  });
}

async function newPage(browser, opts, base) {
  const ctx = await browser.newContext(Object.assign({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 2, isMobile: true, hasTouch: true, locale: "el-GR", acceptDownloads: true }, opts));
  const p = await ctx.newPage();
  const problems = [], requests = [];
  p.on("pageerror", (e) => problems.push("pageerror: " + e.message));
  p.on("console", (m) => { if (/Content Security Policy|Refused to/i.test(m.text())) problems.push("csp: " + m.text()); });
  p.on("request", (r) => requests.push(r.url()));
  p.problems = problems;
  p.requests = requests;
  p.base = base;
  return p;
}

const waitMsg = (p, cls) => p.waitForFunction((c) => document.getElementById("msg").className === c, cls, { timeout: 30000 });
const visible = (p, id) => p.waitForSelector("#" + id + ":not(.hide)", { state: "visible", timeout: 30000 });
const text = (p, id) => p.$eval("#" + id, (e) => e.textContent);

async function unlock(p, pw, expect) {
  await p.fill("#pw", pw);
  await p.click("#go");
  await waitMsg(p, expect);
}

(async () => {
  const srv = await serve();
  const base = "http://127.0.0.1:" + srv.address().port + "/zzip-send/m/";
  const browser = await chromium.launch();
  const log = [];
  try {
    // ---- inline: Go's message, wrong password, then the right one typed «like a phone»
    let p = await newPage(browser, {}, base);
    await p.goto(base + spec.frag);
    await visible(p, "unlock");
    if ((await p.evaluate(() => location.hash)) !== "") fail("the fragment was not cleared");
    if ((await p.evaluate(() => history.length)) !== 1 && (await p.evaluate(() => location.href)).includes("#")) fail("fragment in history");
    await visible(p, "noexp");
    if (!(await text(p, "noexp")).includes("δεν λήγει")) fail("inline: no «does not expire» notice");
    await shot(p, "locked");
    await unlock(p, "wrong words here and there", "bad");
    if (!(await text(p, "msg")).includes("Λάθος κωδικός")) fail("wrong password not reported");
    await shot(p, "wrong");
    if ((await text(p, "msg")).includes("ελληνικό πληκτρολόγιο")) fail("Greek hint on a Latin password");
    await unlock(p, "ωρονγ ςορδσ ηερε", "bad"); // Greek keyboard, and not a 6-word phrase: not mapped
    if (!(await text(p, "msg")).includes("Μήπως γράφεις με ελληνικό πληκτρολόγιο; Ο κωδικός είναι με λατινικά.")) fail("no Greek keyboard hint");
    await shot(p, "wrong-greek");
    const typed = spec.pw.split("-").map((w, i) => i === 0 ? w[0].toUpperCase() + w.slice(1) : w).join(" ") + " ";
    const t0 = Date.now();
    await unlock(p, typed, "ok");
    log.push("inline unlock (Argon2 128 MiB + AES-GCM, desktop): " + (Date.now() - t0) + " ms");
    await visible(p, "view");
    if ((await text(p, "subject")) !== "Συμβόλαιο Ιανουαρίου") fail("subject");
    if (!(await text(p, "expnote")).includes("όποιος έχει το link και τη φράση")) fail("inline view: no expiry notice");
    if (!(await text(p, "body")).includes("Ο λογαριασμός είναι στο όνομά μου.")) fail("body");
    if ((await p.$eval("#pw", (e) => e.value)) !== "") fail("password left in the field");
    await shot(p, "open", true);
    // reply
    await p.fill("#rtext", "Ευχαριστώ! Τα πήρα.\nΘα σε πάρω τηλέφωνο αύριο.");
    await p.click("#rgo");
    await visible(p, "rout");
    const reply = await p.$eval("#rlink", (e) => e.value);
    if (!reply.includes(base + "#m1.")) fail("reply link: " + reply.slice(0, 80));
    fs.writeFileSync(spec.out + "/reply.txt", reply);
    await p.click("#rcopy").catch(() => {});
    await shot(p, "reply", true);
    const foreign = p.requests.filter((u) => !u.startsWith(base));
    if (foreign.length) fail("inline mode made requests: " + foreign.join(", "));
    // the reply link opens in the page too, as a reply
    const p2 = await newPage(browser, {}, base);
    await p2.goto(reply.slice(reply.indexOf(base), reply.indexOf(" ", reply.indexOf(base))));
    await visible(p2, "unlock");
    if ((await text(p2, "title")) !== "Σου απάντησαν κλειδωμένα") fail("reply title");
    await unlock(p2, spec.pw, "ok");
    if (!(await text(p2, "subject")).startsWith("Re: ")) fail("reply subject");
    await p2.close();
    // close wipes
    await p.click("#close");
    if ((await text(p, "body")) !== "" || !(await p.$eval("#view", (e) => e.classList.contains("hide")))) fail("close did not wipe");
    if (p.problems.length) fail(p.problems.join("\n"));
    await p.context().close();

    // ---- server mode, one read, attachments; the server is mocked
    p = await newPage(browser, {}, base);
    const blob = fs.readFileSync(spec.serverBlob);
    let downloads = 0, posts = 0;
    const cors = { "access-control-allow-origin": "*", "access-control-allow-headers": "apikey, content-type", "access-control-allow-methods": "GET, POST, OPTIONS" };
    await p.route(SUPA + "/**", async (route) => {
      const r = route.request(), u = new URL(r.url());
      if (r.method() === "OPTIONS") return route.fulfill({ status: 204, headers: cors });
      const id = r.method() === "POST" ? (JSON.parse(r.postData() || "{}").id || "") : u.searchParams.get("id");
      if (r.method() === "POST") posts++;
      if (u.pathname === "/functions/v1/zzip-send/meta") {
        if (r.method() === "POST") return route.fulfill({ status: 405, headers: cors }); // an old server: the page falls back to GET
        if (id !== spec.serverID || r.headers()["apikey"] === undefined) return route.fulfill({ status: 400, headers: cors });
        return route.fulfill({ status: 200, headers: cors, contentType: "application/json", body: JSON.stringify({ size: blob.length, expiresAt: new Date(Date.now() + 86400e3).toISOString(), remaining: 1 - downloads, ready: true }) });
      }
      if (u.pathname === "/functions/v1/zzip-send/download") {
        if (downloads >= 1) return route.fulfill({ status: 404, headers: cors, body: "{}" });
        downloads++;
        return route.fulfill({ status: 200, headers: cors, contentType: "application/json", body: JSON.stringify({ url: SUPA + "/storage/v1/object/sign/zzip-send/" + spec.serverID + "?token=t", size: blob.length, remaining: 0 }) });
      }
      if (u.pathname === "/storage/v1/object/sign/zzip-send/" + spec.serverID) return route.fulfill({ status: 200, headers: cors, body: blob });
      return route.fulfill({ status: 404, headers: cors });
    });
    await p.goto(base + "#s1." + spec.serverID);
    await visible(p, "unlock");
    await visible(p, "oneread");
    if (!(await p.$eval("#noexp", (e) => e.classList.contains("hide")))) fail("server message shown as never expiring");
    await shot(p, "server");
    // the last read asks first: «Όχι ακόμα» downloads nothing, «Ναι» downloads once
    await p.fill("#pw", "not the password at all");
    await p.click("#go");
    await visible(p, "confirm");
    if (!(await text(p, "confirm")).includes("Ανοίγει μόνο μία φορά. Έχεις τη φράση;")) fail("confirm text");
    await shot(p, "confirm");
    await p.click("#cno");
    if (downloads !== 0) fail("downloaded before the confirmation");
    await p.click("#go");
    await visible(p, "confirm");
    await p.click("#cyes");
    await waitMsg(p, "bad");
    if (downloads !== 1) fail("downloads after a wrong password: " + downloads);
    if (!(await text(p, "msg")).includes("κρατιέται σε αυτή τη σελίδα")) fail("wrong password: no «kept in the page» note");
    await unlock(p, spec.pw, "ok");
    if (downloads !== 1) fail("the retry downloaded again");
    if (posts < 2) fail("meta/download did not use POST {id}");
    if (!(await text(p, "expnote")).startsWith("Λήγει: ")) fail("server view: no expiry time: " + (await text(p, "expnote")));
    const items = await p.$$eval("#att li", (l) => l.map((x) => x.textContent));
    if (items.length !== 3 || !items[2].includes("εκτελέσιμο")) fail("attachments: " + JSON.stringify(items));
    const [dl] = await Promise.all([p.waitForEvent("download"), p.click("#att li:first-child button")]);
    if (dl.suggestedFilename() !== spec.attName) fail("download name " + dl.suggestedFilename());
    const data = fs.readFileSync(await dl.path());
    if (crypto.createHash("sha256").update(data).digest("hex") !== spec.attSha) fail("attachment bytes differ");
    await shot(p, "attachments", true);
    if (p.problems.length) fail(p.problems.join("\n"));
    await p.context().close();

    // ---- tampered and oversized links
    p = await newPage(browser, {}, base);
    const i = spec.frag.length - 40;
    const bad = spec.frag.slice(0, i) + (spec.frag[i] === "A" ? "B" : "A") + spec.frag.slice(i + 1);
    await p.goto(base + bad);
    await visible(p, "unlock");
    await unlock(p, spec.pw, "bad");
    await shot(p, "tampered");
    await p.goto("about:blank");
    await p.goto(base + "#m1." + "A".repeat(9000));
    await waitMsg(p, "bad");
    if (!(await text(p, "msg")).includes("πολύ μεγάλο")) fail("oversized: " + (await text(p, "msg")));
    if (!(await p.$eval("#unlock", (e) => e.classList.contains("hide")))) fail("oversized link offered a password field");
    await shot(p, "oversized");
    await p.goto("about:blank");
    await p.goto(base + spec.frag.slice(0, 200));
    await waitMsg(p, "bad");
    await shot(p, "cut");
    if (p.problems.length) fail(p.problems.join("\n"));
    await p.context().close();

    // ---- framed (clickjacking): nothing but a link to open the page in its own tab
    p = await newPage(browser, {}, base);
    await p.setContent("<iframe src='" + base + spec.frag + "'></iframe>");
    const fr = (await (await p.waitForSelector("iframe")).contentFrame()) || fail("no frame");
    await fr.waitForSelector(".framed a", { timeout: 30000 });
    if (await fr.$("main")) fail("framed: the content is still there");
    if ((await fr.$eval(".framed a", (a) => a.target)) !== "_blank") fail("framed: link target");
    await p.context().close();

    // ---- narrow phone and dark mode
    for (const [name, opts] of [["320", { viewport: { width: 320, height: 640 } }], ["dark", { colorScheme: "dark" }]]) {
      p = await newPage(browser, opts, base);
      await p.goto(base + spec.frag);
      await visible(p, "unlock");
      await unlock(p, spec.pw, "ok");
      const overflow = await p.evaluate(() => document.documentElement.scrollWidth > innerWidth);
      if (overflow) fail(name + ": horizontal scroll");
      await shot(p, name, true);
      await p.context().close();
    }
    console.log(log.join("\n") + "\nOK");
  } finally {
    await browser.close();
    srv.close();
  }
})().catch((e) => { console.error(e && e.stack || e); process.exit(1); });
