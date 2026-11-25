// Argon2id timing table for docs/securemsg-design.md (headless Chromium, hash-wasm):
//   ZZIP_PLAYWRIGHT=<playwright package> node bench.js ../vendor/hash-wasm-4.13.0-argon2.umd.min.js
const { chromium } = require(process.env.ZZIP_PLAYWRIGHT || "playwright");
const fs = require("fs");
(async () => {
  const lib = fs.readFileSync(process.argv[2], "utf8");
  const b = await chromium.launch();
  const p = await b.newPage();
  await p.setContent("<html><body></body></html>");
  await p.addScriptTag({ content: lib });
  const res = await p.evaluate(async () => {
    const out = [];
    const salt = new Uint8Array(16);
    for (const m of [65536, 131072, 262144]) for (const t of [2, 3]) {
      const runs = [];
      for (let i = 0; i < 3; i++) {
        const t0 = performance.now();
        await hashwasm.argon2id({ password: "correct-horse-battery-staple-xx-yy", salt, parallelism: 1, iterations: t, memorySize: m, hashLength: 32, outputType: "binary" });
        runs.push(performance.now() - t0);
      }
      runs.sort((a, b) => a - b);
      out.push({ mMiB: m / 1024, t, ms: runs.map((x) => Math.round(x)) });
    }
    return out;
  });
  console.log(JSON.stringify(res, null, 1));
  console.log(await p.evaluate(() => navigator.hardwareConcurrency), await b.version());
  await b.close();
})();
