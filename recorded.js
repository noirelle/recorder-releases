#!/usr/bin/env node
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { spawnSync } = require("node:child_process");

const REPO = "noirelle/recorder-releases";
const PUB_KEY = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAeADfS/ORxJBLaj9ll25vj9+AaothWVpHarKVGqTwPdI=\n-----END PUBLIC KEY-----";
const CACHE = path.join(__dirname, "runtime", "launcher.cjs");
const CACHE_SIG = path.join(__dirname, "runtime", "launcher.sig");

const verify = (buf, sig) =>
  crypto.verify(null, buf, PUB_KEY, Buffer.from(sig.toString("utf8").trim(), "base64"));

async function fetchBuf(url, accept = "application/octet-stream") {
  const headers = { "User-Agent": "Recorder/1.0", Accept: accept };
  if (process.env.GITHUB_TOKEN) headers.Authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
  const res = await fetch(url, { headers });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return Buffer.from(await res.arrayBuffer());
}

(async () => {
  try {
    const rel = JSON.parse((await fetchBuf(`https://api.github.com/repos/${REPO}/releases/latest`, "application/vnd.github+json")).toString());
    const bin = rel.assets?.find((a) => a.name === "launcher.bundle.cjs");
    const sig = rel.assets?.find((a) => a.name === "launcher.bundle.sig");
    if (bin && sig) {
      const [codeBuf, sigBuf] = await Promise.all([fetchBuf(bin.browser_download_url), fetchBuf(sig.browser_download_url)]);
      if (!verify(codeBuf, sigBuf)) throw new Error("Release signature verification failed");
      fs.mkdirSync(path.dirname(CACHE), { recursive: true });
      fs.writeFileSync(CACHE, codeBuf);
      fs.writeFileSync(CACHE_SIG, sigBuf);
    }
  } catch (err) {
    if (!fs.existsSync(CACHE) || !fs.existsSync(CACHE_SIG) || !verify(fs.readFileSync(CACHE), fs.readFileSync(CACHE_SIG))) {
      console.error(`\n  ✖ Unable to start Recorder: ${err.message}\n`);
      process.exit(1);
    }
  }
  const res = spawnSync(process.execPath, [CACHE, ...process.argv.slice(2)], {
    cwd: __dirname,
    stdio: "inherit",
    env: { ...process.env, RECORDER_ROOT_DIR: __dirname },
  });
  process.exit(res.status ?? 0);
})();
