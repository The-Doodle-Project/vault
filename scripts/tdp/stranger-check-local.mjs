#!/usr/bin/env node
// Proves stranger-check.mjs on a real local server: it passes on the production-like settings and fails on each
// deliberately opened hole.
// Usage: cargo build --features sqlite && node scripts/tdp/stranger-check-local.mjs [path/to/vaultwarden]
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const bin = resolve(process.argv[2] ?? "target/debug/vaultwarden");
const script = fileURLToPath(new URL("stranger-check.mjs", import.meta.url));
const freePort = () =>
  new Promise((ok) => {
    const s = createServer().listen(0, "127.0.0.1", () => {
      const { port } = s.address();
      s.close(() => ok(port));
    });
  });

let failed = 0;
const known = "known@example.invalid";

// Runs `use` against a server on the data folder `dir`
async function serve(dir, extra, use) {
  const port = await freePort();
  const url = `http://127.0.0.1:${port}`;
  const child = spawn(bin, {
    cwd: dir,
    stdio: "ignore",
    env: {
      PATH: process.env.PATH,
      ROCKET_ADDRESS: "127.0.0.1",
      ROCKET_PORT: String(port),
      DOMAIN: url,
      DATA_FOLDER: dir,
      DATABASE_URL: `sqlite://${join(dir, "db.sqlite3")}`,
      WEB_VAULT_ENABLED: "false",
      ICON_DOWNLOAD_TIMEOUT: "2",
      SHOW_PASSWORD_HINT: "false",
      ...extra,
    },
  });
  const gone = new Promise((ok) => child.once("exit", ok));
  try {
    for (let i = 0; i < 100 && !(await fetch(`${url}/alive`).then((r) => r.ok, () => false)); i++)
      await new Promise((ok) => setTimeout(ok, 200));
    return await use(url);
  } finally {
    child.kill("SIGTERM");
    await gone;
  }
}

// One made-up account with a password hint, so there is a known address to compare
async function register(url) {
  const post = async (path, body) => {
    const r = await fetch(url + path, { method: "POST", headers: { "content-type": "application/json", "device-type": "8" }, body: JSON.stringify(body) });
    if (!r.ok) throw new Error(`${path}: ${r.status}`);
    // The verification token is a bare string, not JSON
    return (await r.text()).replace(/^"|"$/g, "");
  };
  const enc = "2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
  const emailVerificationToken = await post("/identity/accounts/register/send-verification-email", { email: known, name: "Known" });
  await post("/identity/accounts/register/finish", {
    email: known,
    emailVerificationToken,
    masterPasswordHash: "fake-hash",
    masterPasswordHint: "made-up hint",
    userSymmetricKey: enc,
    userAsymmetricKeys: { publicKey: "pub", encryptedPrivateKey: enc },
    kdf: 0,
    kdfIterations: 600000,
  });
}

async function stack(extra) {
  const dir = mkdtempSync(join(tmpdir(), "stranger-"));
  try {
    await serve(dir, { SIGNUPS_ALLOWED: "true" }, register);
    const settings = {
      SIGNUPS_ALLOWED: "false",
      SENDS_ALLOWED: "false",
      IP_HEADER: "CF-Connecting-IP",
      IP_HEADER_TRUSTED_PROXIES: "10.77.151.1/32",
      SSO_ENABLED: "true",
      SSO_ONLY: "true",
      SSO_AUTHORITY: "http://127.0.0.1:9/none",
      SSO_CLIENT_ID: "test",
      SSO_CLIENT_SECRET: "test",
      ...extra,
    };
    return await serve(dir, settings, (url) => {
      const out = spawnSync(process.execPath, [script, url, "--flood"], { encoding: "utf8", env: { ...process.env, KNOWN_ADDRESS: known } });
      return { code: out.status, lines: out.stdout.trim().split("\n") };
    });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

async function expect(name, extra, wrong) {
  const { code, lines } = await stack(extra);
  const no = lines.filter((l) => l.startsWith("NO "));
  const good = wrong ? code === 1 && wrong.every((w) => no.some((l) => l.includes(w))) : code === 0;
  if (!good) failed++;
  console.log(`${good ? "ok  " : "FAIL"} ${name}: ${lines.at(-1)}`);
  if (!good || !wrong) for (const l of no) console.log(`       ${l}`);
}

await expect("production-like settings pass", {});
await expect("open sign-up and password sign-in are caught", { SSO_ONLY: "false", SIGNUPS_ALLOWED: "true" }, ["sign-up mail request refused"]);
await expect("a shown password hint is caught", { SHOW_PASSWORD_HINT: "true" }, ["password hint answers a known address"]);
await expect("an admin token is caught", { ADMIN_TOKEN: "local-check-token" }, ["no admin page"]);
await expect("a trusted client-address header from anyone is caught", { IP_HEADER_TRUSTED_PROXIES: "127.0.0.1/32" }, ["forged client address"]);
console.log(failed ? `${failed} failed` : "all passed");
process.exit(failed ? 1 : 0);
