#!/usr/bin/env node
// Checks on a real server that SSO_ONLY refuses password, passkey and personal API key sign-in, renewing a password session
// and registering with a password (docs/tdp/adr/0003-sso-only.md), and that an invited address can only be claimed through
// the sign-on provider with a verified address. The provider is a small stand-in inside this script.
// Starts the given binary twice on a throwaway SQLite folder: SSO_ONLY off (every door must open), then on.
// Usage: cargo build --features sqlite && node scripts/tdp/sso-only-check.mjs <path/to/vaultwarden>
// The keys it registers are fake: the server stores them but never uses them.
import { spawn } from "node:child_process";
import { createHash, generateKeyPairSync, randomUUID, sign } from "node:crypto";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer as createHttpServer } from "node:http";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const bin = resolve(process.argv[2] ?? "target/debug/vaultwarden");
const dir = mkdtempSync(join(tmpdir(), "sso-only-"));
const email = "sso-only@test.invalid";
const hash = "fake-hash";
const enc = "2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
const port = await new Promise((ok) => {
  const s = createServer().listen(0, "127.0.0.1", () => {
    const { port } = s.address();
    s.close(() => ok(port));
  });
});
const url = `http://localhost:${port}`;
let failed = 0;
let child;
let provider;
let log = "";
// The server's output can reach us just after its answer
async function logged(text) {
  for (let i = 0; i < 20 && !log.includes(text); i++) await new Promise((r) => setTimeout(r, 50));
  return log.includes(text);
}

const check = (name, good, detail) => {
  if (!good) failed++;
  console.log(`${good ? "ok  " : "FAIL"} ${name}${detail ? `: ${detail}` : ""}`);
};

async function start(ssoOnly, extra = {}) {
  child = spawn(bin, {
    cwd: dir,
    stdio: ["ignore", "pipe", "inherit"],
    env: {
      PATH: process.env.PATH,
      // set by scripts/tdp/quality/coverage.sh
      ...(process.env.LLVM_PROFILE_FILE && { LLVM_PROFILE_FILE: process.env.LLVM_PROFILE_FILE }),
      ROCKET_ADDRESS: "127.0.0.1",
      ROCKET_PORT: String(port),
      DOMAIN: url,
      DATA_FOLDER: dir,
      DATABASE_URL: `sqlite://${join(dir, "db.sqlite3")}`,
      WEB_VAULT_ENABLED: "false",
      LOGIN_RATELIMIT_MAX_BURST: "100",
      SSO_ENABLED: "true",
      SSO_ONLY: String(ssoOnly),
      SSO_AUTHORITY: "http://127.0.0.1:9/none",
      SSO_CLIENT_ID: "test",
      SSO_CLIENT_SECRET: "test",
      ...extra,
    },
  });
  log = "";
  child.stdout.on("data", (d) => (log = (log + d).slice(-20000)));
  for (let i = 0; i < 100; i++) {
    if (child.exitCode !== null) throw new Error(`server exited with ${child.exitCode}`);
    if (await fetch(`${url}/alive`).then((r) => r.ok, () => false)) return;
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error("server did not start");
}

const stop = () =>
  new Promise((ok) => {
    if (!child || child.exitCode !== null) return ok();
    child.once("exit", ok);
    child.kill("SIGTERM");
  });

async function call(path, body, bearer) {
  const form = body instanceof URLSearchParams;
  const res = await fetch(url + path, {
    method: body ? "POST" : "GET",
    headers: {
      accept: "application/json",
      "device-type": "8",
      "bitwarden-client-version": "2026.11.0",
      ...(body && !form ? { "content-type": "application/json" } : {}),
      ...(bearer ? { authorization: `Bearer ${bearer}` } : {}),
    },
    body: form ? body : body && JSON.stringify(body),
  });
  const text = await res.text();
  let json;
  try {
    json = JSON.parse(text);
  } catch {
    json = undefined;
  }
  return { status: res.status, text, json };
}

async function adminSession(token) {
  const login = await fetch(`${url}/admin`, { method: "POST", body: new URLSearchParams({ token }), redirect: "manual" });
  const cookie = (login.headers.get("set-cookie") ?? "").split(";")[0];
  return (path, body) =>
    fetch(`${url}/admin${path}`, { method: "POST", headers: { cookie, "content-type": "application/json" }, body: JSON.stringify(body) });
}

const device = { device_identifier: randomUUID(), device_name: "check", device_type: "8" };
const token = (fields) => call("/identity/connect/token", new URLSearchParams(fields));
const password = () =>
  token({ grant_type: "password", username: email, password: hash, scope: "api offline_access", client_id: "cli", ...device });
const passkey = () => token({ grant_type: "webauthn", token: "x", device_response: "{}", scope: "api offline_access", client_id: "web", ...device });
const refresh = (refresh_token) => token({ grant_type: "refresh_token", refresh_token, client_id: "cli" });
const apiKey = (id, client_secret, scope = "api") =>
  token({ grant_type: "client_credentials", client_id: `user.${id}`, client_secret, scope, ...device });
const orgKey = (id, client_secret) =>
  token({ grant_type: "client_credentials", client_id: `organization.${id}`, client_secret, scope: "api.organization" });
async function register(email) {
  const emailVerificationToken = must(
    await call("/identity/accounts/register/send-verification-email", { email, name: "Test" }),
    "verification token",
  );
  return call("/identity/accounts/register/finish", {
    email,
    emailVerificationToken,
    masterPasswordHash: hash,
    masterPasswordHint: null,
    userSymmetricKey: enc,
    userAsymmetricKeys: { publicKey: "pub", encryptedPrivateKey: enc },
    kdf: 0,
    kdfIterations: 600000,
  });
}
// A stand-in sign-on provider: it says about each sign-in what the test tells it to.
async function standInProvider() {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const jwk = { ...publicKey.export({ format: "jwk" }), kid: "stand-in", alg: "RS256", use: "sig" };
  const b64 = (v) => Buffer.from(JSON.stringify(v)).toString("base64url");
  const jwt = (claims) => {
    const data = `${b64({ alg: "RS256", kid: jwk.kid, typ: "JWT" })}.${b64(claims)}`;
    return `${data}.${sign("RSA-SHA256", Buffer.from(data), privateKey).toString("base64url")}`;
  };
  const codes = new Map();
  const sessions = new Map();
  let issuer;
  const server = createHttpServer((req, res) => {
    let body = "";
    req.on("data", (d) => (body += d));
    req.on("end", () => {
      const path = new URL(req.url, issuer).pathname;
      const send = (status, value) => res.writeHead(status, { "content-type": "application/json" }).end(JSON.stringify(value));
      if (path === "/.well-known/openid-configuration") {
        return send(200, {
          issuer,
          authorization_endpoint: `${issuer}/authorize`,
          token_endpoint: `${issuer}/token`,
          userinfo_endpoint: `${issuer}/userinfo`,
          jwks_uri: `${issuer}/jwks`,
          response_types_supported: ["code"],
          subject_types_supported: ["public"],
          id_token_signing_alg_values_supported: ["RS256"],
        });
      }
      if (path === "/jwks") return send(200, { keys: [jwk] });
      if (path === "/token") {
        const session = codes.get(new URLSearchParams(body).get("code"));
        if (!session) return send(400, { error: "invalid_grant" });
        const now = Math.floor(Date.now() / 1000);
        const access = jwt({ iss: issuer, sub: session.who.sub, exp: now + 300, nbf: now });
        sessions.set(access, session.who);
        return send(200, {
          access_token: access,
          token_type: "Bearer",
          expires_in: 300,
          refresh_token: randomUUID(),
          id_token: jwt({ iss: issuer, aud: "test", iat: now, exp: now + 300, nonce: session.nonce, ...session.who }),
        });
      }
      const who = sessions.get((req.headers.authorization ?? "").replace(/^Bearer /, ""));
      return path === "/userinfo" && who ? send(200, who) : send(404, {});
    });
  });
  await new Promise((ok) => server.listen(0, "127.0.0.1", ok));
  issuer = `http://127.0.0.1:${server.address().port}`;

  // Walks the same three steps the web vault does, for the identity `who`.
  async function signIn(who) {
    const verifier = randomUUID() + randomUUID();
    const redirect = `${url}/sso-connector.html`;
    const query = new URLSearchParams({
      client_id: "web",
      redirect_uri: redirect,
      response_type: "code",
      state: randomUUID(),
      code_challenge: createHash("sha256").update(verifier).digest("base64url"),
      code_challenge_method: "S256",
    });
    const start = await fetch(`${url}/identity/connect/authorize?${query}`, { redirect: "manual" });
    const to = start.headers.get("location");
    if (!to) throw new Error(`authorize: ${start.status} ${(await start.text()).slice(0, 300)}`);
    const sent = new URL(to).searchParams;
    const code = randomUUID();
    codes.set(code, { who, nonce: sent.get("nonce") });
    const cookie = (start.headers.get("set-cookie") ?? "").split(";")[0];
    const back = new URLSearchParams({ code, state: sent.get("state") });
    await fetch(`${url}/identity/connect/oidc-signin?${back}`, { redirect: "manual", headers: { cookie } });
    return token({ grant_type: "authorization_code", code, code_verifier: verifier, redirect_uri: redirect, client_id: "web", scope: "api offline_access", ...device });
  }

  return { issuer, signIn, close: () => server.close() };
}

const turnedAway = (r, why) => r.status === 400 && r.text.includes(why) && !r.json?.access_token;
const opened = (r) => r.status === 200 && !!r.json?.access_token;
const refused = (r) => r.status === 400 && r.text.includes("SSO sign-in is required") && !r.json?.access_token;
const must = (r, what) => {
  if (r.status !== 200) throw new Error(`${what}: ${r.status} ${r.text.slice(0, 300)}`);
  return r.json;
};

try {
  await start(false);
  must(await register(email), "register");
  const clientSetting = async () => (await call("/api/config")).json?.settings?.tdpSsoOnly;
  check("clients are told SSO_ONLY is off", (await clientSetting()) === false);
  const session = must(await password(), "password sign-in");
  const { id } = must(await call("/api/accounts/profile", undefined, session.access_token), "profile");
  const key = must(await call("/api/accounts/api-key", { masterPasswordHash: hash }, session.access_token), "API key").apiKey;
  const org = must(
    await call(
      "/api/organizations",
      { name: "Org", billingEmail: email, collectionName: enc, key: enc, keys: { publicKey: "pub", encryptedPrivateKey: enc }, planType: 0 },
      session.access_token,
    ),
    "organization",
  );
  // The new owner membership is only in a session made after it
  const owner = must(await password(), "password sign-in").access_token;
  const keyOfOrg = must(await call(`/api/organizations/${org.id}/api-key`, { masterPasswordHash: hash }, owner), "organization key").apiKey;

  console.log("SSO_ONLY=false: every door opens, so the refusals below mean something");
  const before = await password();
  check("password", opened(before));
  check("renewing a password session", opened(await refresh(before.json?.refresh_token)));
  check("personal API key", opened(await apiKey(id, key)));
  check("organization API key", opened(await orgKey(org.id, keyOfOrg)));
  await stop();

  await start(true);
  console.log("SSO_ONLY=true");
  check("clients are told SSO_ONLY is on", (await clientSetting()) === true);
  const show = (r) => `${r.status} ${r.json?.access_token ? "GOT A TOKEN" : (r.json?.message ?? r.json?.error ?? "")}`;
  for (const [name, r] of [
    ["password refused", await password()],
    ["passkey refused", await passkey()],
    ["personal API key refused", await apiKey(id, key)],
    ["personal API key with another scope refused", await apiKey(id, key, "api offline_access")],
  ])
    check(name, refused(r), show(r));
  const renewed = await refresh(before.json?.refresh_token);
  check("renewing a password session refused", renewed.status === 400 && renewed.json?.error === "invalid_grant" && (await logged("SSO is now required")), show(renewed));
  check("organization API key still works", opened(await orgKey(org.id, keyOfOrg)));
  const old = await call("/api/accounts/profile", undefined, before.json?.access_token);
  check("known limit: a token issued before the switch works until it ends", old.status === 200, String(old.status));
  await stop();

  console.log("SSO_AUTH_ONLY_NOT_SESSION=true: sessions would renew without the provider");
  const both = { SSO_AUTH_ONLY_NOT_SESSION: "true", ADMIN_TOKEN: "check-admin-token" };
  const reason = "`SSO_AUTH_ONLY_NOT_SESSION` must be false";
  await start(false, both);
  check("server starts with it while SSO_ONLY is off", true);
  await stop();
  const started = await start(true, both).then(() => true, () => false);
  check("server refuses to start with both on", !started && (await logged(reason)));
  await stop();

  // A saved admin config that turns it off lets the server start; deleting or changing that config must not turn it on
  const saved = join(dir, "config.json");
  writeFileSync(saved, JSON.stringify({ sso_auth_only_not_session: false }));
  await start(true, both);
  let admin = await adminSession(both.ADMIN_TOKEN);
  const same = await admin("/config", { sso_auth_only_not_session: false });
  check("admin page can save safe settings", same.status === 200, String(same.status));
  const save = await admin("/config", { sso_auth_only_not_session: true });
  check("admin page refuses to save both on", save.status === 400 && (await save.text()).includes(reason), String(save.status));
  const del = await admin("/config/delete", {});
  check("admin page refuses to delete the settings that keep it off", del.status === 400 && existsSync(saved), String(del.status));
  await stop();

  await start(true, { ADMIN_TOKEN: both.ADMIN_TOKEN });
  admin = await adminSession(both.ADMIN_TOKEN);
  const gone = await admin("/config/delete", {});
  check("admin page can delete saved settings when that is safe", gone.status === 200 && !existsSync(saved), String(gone.status));
  check("password still refused after that", refused(await password()));

  console.log("Someone invited, with sign-up closed: a password would keep them out of the provider's sign-in for good");
  await stop();
  const invited = "invited@test.invalid";
  const closed = { ADMIN_TOKEN: both.ADMIN_TOKEN, SIGNUPS_ALLOWED: "false" };
  await start(true, closed);
  admin = await adminSession(both.ADMIN_TOKEN);
  const invite = await admin("/invite", { email: invited });
  check("admin can invite", invite.status === 200, String(invite.status));
  const closedDoor = await register(invited);
  check("registering with a password refused", refused(closedDoor), show(closedDoor));
  await stop();
  await start(false, closed);
  const openDoor = await register(invited);
  check("the invitation was not used up: it still works with SSO_ONLY off", openDoor.status === 200, show(openDoor));

  console.log("A member moving to an address nobody has yet, which a later invitation would then find taken");
  const move = async (newEmail) => {
    const session = must(
      await token({ grant_type: "password", username: invited, password: hash, scope: "api offline_access", client_id: "cli", ...device }),
      "member sign-in",
    ).access_token;
    const asked = await call("/api/accounts/email-token", { newEmail, masterPasswordHash: hash }, session);
    if (asked.status !== 200) return asked;
    return call("/api/accounts/email", { newEmail, masterPasswordHash: hash, newMasterPasswordHash: hash, key: enc, token: "0" }, session);
  };
  await stop();
  await start(false, { ...closed, EMAIL_CHANGE_ALLOWED: "false" });
  const held = await move("later@test.invalid");
  check("with EMAIL_CHANGE_ALLOWED=false a member cannot move to another address", held.status === 400 && held.text.includes("Email change is not allowed"), show(held));
  await stop();
  await start(false, closed);
  const moved = await move("later@test.invalid");
  check("known limit: by default a member can move to an unused address without any mail check", moved.status === 200, show(moved));

  console.log("An invitation claimed through the sign-on provider, set up as production is");
  await stop();
  provider = await standInProvider();
  const production = {
    ...closed,
    SSO_AUTHORITY: provider.issuer,
    SSO_SIGNUPS_ALLOWED: "false",
    SSO_SIGNUPS_MATCH_EMAIL: "false",
  };
  const guest = "guest@test.invalid";
  await start(true, production);
  admin = await adminSession(both.ADMIN_TOKEN);
  check("admin can invite", (await admin("/invite", { email: guest })).status === 200);
  const unverified = await provider.signIn({ sub: "stranger-1", email: guest, email_verified: false });
  check("unverified address refused", turnedAway(unverified, "not verified"), show(unverified));
  const unknown = await provider.signIn({ sub: "stranger-2", email: guest });
  check("address with unknown verification refused", turnedAway(unknown, "verification status"), show(unknown));
  const other = await provider.signIn({ sub: "stranger-3", email: "someone-else@test.invalid", email_verified: true });
  check("an address that was not invited refused", turnedAway(other, "invitation"), show(other));
  const theirs = await provider.signIn({ sub: "owner", email: guest, email_verified: true });
  check("the invited, verified address gets in", opened(theirs), show(theirs));
  const second = await provider.signIn({ sub: "stranger-4", email: guest, email_verified: true });
  check("a second identity cannot take the account over before it has a master password", turnedAway(second, "Existing SSO user with same email"), show(second));

  console.log("Taking an invitation back before it was used");
  const second_org = must(
    await call(
      "/api/organizations",
      { name: "Org 2", billingEmail: email, collectionName: enc, key: enc, keys: { publicKey: "pub", encryptedPrivateKey: enc }, planType: 0 },
      owner,
    ),
    "second organization",
  );
  const invite2 = async (orgId, address) =>
    must(await call(`/api/organizations/${orgId}/users/invite`, { emails: [address], type: 2, collections: [], groups: [], permissions: {} }, owner), "invitation");
  const remove = async (orgId, address) => {
    const members = must(await call(`/api/organizations/${orgId}/users`, undefined, owner), "members").data;
    const member = members.find((m) => m.email === address);
    const gone = await fetch(`${url}/api/organizations/${orgId}/users/${member.id}`, { method: "DELETE", headers: { authorization: `Bearer ${owner}` } });
    if (gone.status !== 200) throw new Error(`remove: ${gone.status}`);
  };

  await invite2(org.id, "removed@test.invalid");
  await remove(org.id, "removed@test.invalid");
  const removed = await provider.signIn({ sub: "removed", email: "removed@test.invalid", email_verified: true });
  check("a removed invitation does not let the person in", turnedAway(removed, "invitation"), show(removed));

  await invite2(org.id, "kept@test.invalid");
  const kept = await provider.signIn({ sub: "kept", email: "kept@test.invalid", email_verified: true });
  check("someone still invited gets in", opened(kept), show(kept));

  await invite2(org.id, "two@test.invalid");
  await invite2(second_org.id, "two@test.invalid");
  await remove(org.id, "two@test.invalid");
  const two = await provider.signIn({ sub: "two", email: "two@test.invalid", email_verified: true });
  check("removed by one organization, still invited by another: gets in", opened(two), show(two));
} catch (e) {
  failed++;
  console.log(`FAIL ${e.message}\n${log.slice(-1500)}`);
} finally {
  provider?.close();
  await stop();
  rmSync(dir, { recursive: true, force: true });
}
console.log(failed ? `${failed} failed` : "all passed");
process.exit(failed ? 1 : 0);
