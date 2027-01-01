#!/usr/bin/env node
// What someone with no account gets from a running server (TDP-1760). Prints yes/no and counts only, never an address,
// a body or a token. Signs nobody in and creates nothing. Exit 1 if any answer is wrong.
//   node scripts/tdp/stranger-check.mjs <https://address> [--flood]
// KNOWN_ADDRESS=<an existing account> also checks that no answer tells it apart from an unknown one.
// --flood also proves the sign-in limit; it blocks this address from signing in for some minutes.
// Set as SSO_ONLY with sign-up closed and no mail, as production is. Run at most once a minute: a 429 counts as a failure.
// Not covered here (needs accounts at the sign-on provider): uninvited and removed-invitation sign-on, see
// sso-only-check.mjs.
import { randomUUID } from "node:crypto";
import http from "node:http";
import https from "node:https";

const base = new URL(process.argv[2] ?? "");
const flood = process.argv.includes("--flood");
let passed = 0;
let failed = 0;
const check = (name, good) => {
  good ? passed++ : failed++;
  console.log(`${good ? "yes" : "NO "} ${name}`);
};

// node:http, not fetch: fetch would tidy up the path spellings this script is about
function ask(path, { method, body, form, headers = {} } = {}) {
  const data = form ? new URLSearchParams(form).toString() : body && JSON.stringify(body);
  const lib = base.protocol === "https:" ? https : http;
  return new Promise((ok, no) => {
    const req = lib.request(
      {
        hostname: base.hostname,
        port: base.port || undefined,
        path,
        method: method ?? (data ? "POST" : "GET"),
        headers: {
          "device-type": "8",
          "bitwarden-client-version": "2026.11.0",
          ...(data && { "content-type": form ? "application/x-www-form-urlencoded" : "application/json" }),
          ...(data && { "content-length": Buffer.byteLength(data) }),
          ...headers,
        },
        timeout: 20000,
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          const bytes = Buffer.concat(chunks);
          let json;
          try {
            json = JSON.parse(bytes);
          } catch {
            json = undefined;
          }
          ok({ status: res.statusCode, text: bytes.toString(), bytes, json });
        });
      },
    );
    req.on("timeout", () => req.destroy(new Error("timeout")));
    req.on("error", no);
    req.end(data);
  });
}

const refused = (r) => [400, 401, 403, 404, 422].includes(r.status) && !r.json?.access_token;
const nobody = () => `stranger-${randomUUID()}@example.invalid`;
const device = { device_identifier: randomUUID(), device_name: "check", device_type: "8" };
const token = (fields, headers) => ask("/identity/connect/token", { form: fields, headers });
const password = (headers) =>
  token({ grant_type: "password", username: nobody(), password: "x", scope: "api offline_access", client_id: "cli", ...device }, headers);
// The limited door with SSO_ONLY: a password is refused before it is ever counted
const signOn = (headers) =>
  token({ grant_type: "authorization_code", code: "x", code_verifier: "x", redirect_uri: "x", client_id: "web", scope: "api offline_access", ...device }, headers);
const id = randomUUID();

async function hub(path) {
  const url = new URL(path, base);
  url.protocol = base.protocol === "https:" ? "wss:" : "ws:";
  return new Promise((ok) => {
    let messages = 0;
    let opened = false;
    const socket = new WebSocket(url);
    socket.onopen = () => (opened = true);
    socket.onmessage = () => messages++;
    // No close() here: closing a socket that just failed calls this handler again, without end
    socket.onerror = () => ok({ opened, messages });
    setTimeout(() => {
      if (opened) socket.close();
      ok({ opened, messages });
    }, 2000);
  });
}

async function run() {
  const alive = await ask("/alive");
  const config = await ask("/api/config");
  // Without this, a gate or a wrong address would turn every refusal below into a false pass
  check("the server itself answers (/alive and /api/config are 200)", alive.status === 200 && config.status === 200 && !!config.json?.version);
  if (failed) return;
  check("/api/config names no secret, token or password", !/"[^"]*(secret|token|password)[^"]*"\s*:/i.test(config.text));
  check("/alive is only a time", /^"\d{4}-\d\d-\d\dT[\d:.]+Z"$/.test(alive.text));

  const mail = nobody();
  check("sign-up mail request refused", refused(await ask("/identity/accounts/register/send-verification-email", { body: { email: mail, name: "x" } })));
  const register = await ask("/identity/accounts/register/finish", {
    body: { email: mail, masterPasswordHash: "x", userSymmetricKey: "x", userAsymmetricKeys: { publicKey: "x", encryptedPrivateKey: "x" }, kdf: 0, kdfIterations: 600000 },
  });
  check("registering refused", refused(register));
  check("password sign-in refused", refused(await password()));
  check("API key sign-in refused", refused(await token({ grant_type: "client_credentials", client_id: `user.${id}`, client_secret: "x", scope: "api", ...device })));
  check("passkey sign-in refused", refused(await token({ grant_type: "webauthn", token: "x", device_response: "{}", scope: "api offline_access", client_id: "web", ...device })));
  check("made-up sign-on code refused", refused(await signOn()));
  check("made-up refresh token refused", refused(await token({ grant_type: "refresh_token", refresh_token: "x", client_id: "web" })));
  check("password hint refused", refused(await ask("/api/accounts/password-hint", { body: { email: nobody() } })));

  const addresses = [nobody(), nobody(), ...(process.env.KNOWN_ADDRESS ? [process.env.KNOWN_ADDRESS] : [])];
  const shapes = [];
  for (const email of addresses) {
    const r = await ask("/identity/accounts/prelogin", { body: { email } });
    shapes.push(r.status === 200 ? Object.keys(r.json).sort().join() : `status ${r.status}`);
  }
  check(`prelogin answers alike for ${addresses.length} addresses (known one included: ${process.env.KNOWN_ADDRESS ? "yes" : "no"})`, new Set(shapes).size === 1 && !shapes[0].startsWith("status"));

  const askDevice = (email) =>
    ask("/api/auth-requests", { body: { accessCode: "x", deviceIdentifier: randomUUID(), email, publicKey: "x", type: 0 } });
  check("log in with device refused", refused(await askDevice(nobody())));
  if (process.env.KNOWN_ADDRESS) {
    const hint = (email) => ask("/api/accounts/password-hint", { body: { email } });
    for (const [name, send] of [["log in with device", askDevice], ["password hint", hint]]) {
      const [unknown, known] = [await send(nobody()), await send(process.env.KNOWN_ADDRESS)];
      const said = (r) => `${r.status} ${r.json?.message}`;
      check(`${name} answers a known address like an unknown one`, refused(known) && said(known) === said(unknown));
    }
  }
  check("reading a made-up device request refused", refused(await ask(`/api/auth-requests/${id}/response?code=x`)));
  check("sending a second-step mail refused", refused(await ask("/api/two-factor/send-email-login", { body: { email: nobody(), masterPasswordHash: "x", deviceIdentifier: id } })));
  const anonymous = await hub(`/notifications/anonymous-hub?Token=${id}`);
  check("anonymous notifications hub sends nothing", anonymous.messages === 0);
  check("notifications hub refuses a made-up token", !(await hub("/notifications/hub?access_token=x")).opened);

  for (const [name, path] of [
    ["sync", "/api/sync"],
    ["profile", "/api/accounts/profile"],
    ["emergency access", "/api/emergency-access/trusted"],
    ["organisation", `/api/organizations/${id}`],
    ["attachment without its link token", `/attachments/${id}/${id}`],
    ["attachment with a made-up token", `/attachments/${id}/${id}?token=x`],
    ["Send file with a made-up token", `/api/sends/${id}/${id}?t=x`],
  ])
    check(`${name} refused`, refused(await ask(path)));
  check("Send without a token refused", refused(await ask("/api/sends/access", { body: {} })));
  check("made-up Send refused", refused(await token({ grant_type: "send_access", client_id: "send", send_id: "x", scope: "api.send.access" })));
  check("events without sign-in refused", refused(await ask("/events/collect", { body: [] })));

  const icon = (host) => ask(`/icons/${host}/icon.png`);
  const none = await icon("nothing.invalid");
  for (const host of ["127.0.0.1", "10.0.0.1", "169.254.169.254"]) {
    const got = await icon(host);
    check(`no icon fetched from a private address (${host})`, got.status === none.status && got.bytes.equals(none.bytes));
  }

  const spellings = ["/admin", "/admin/", "/Admin", "/%61dmin", "//admin", "/./admin", "/x/../admin", "/admin%2F", "/%2Fadmin", "/admin;x", "/admin/users", "/admin/users/overview", "/admin/diagnostics/config"];
  let shown = 0;
  for (const path of spellings) {
    const r = await ask(path);
    // A login form, or any admin answer with data. The "panel is disabled" notice is neither.
    if (r.status === 200 && (/name="token"/.test(r.text) || r.json !== undefined)) shown++;
    const tried = await ask(path, { form: { token: "x" } });
    if (/name="token"|Invalid admin token/i.test(tried.text)) shown++;
  }
  check(`no admin page or admin sign-in under ${spellings.length} spellings (found: ${shown})`, shown === 0);

  if (flood) {
    let tries = 0;
    let limited = false;
    while (!limited && tries < 40) {
      tries++;
      limited = (await signOn()).status === 429;
    }
    check(`sign-in limit reached (after ${tries} more tries)`, limited);
    const forged = { "cf-connecting-ip": "203.0.113.7", "x-real-ip": "203.0.113.8", "x-forwarded-for": "203.0.113.9" };
    check("a forged client address does not get past the limit", (await signOn(forged)).status === 429);
  }
}

await run().catch((e) => check(`the run finished (${e.code ?? e.message})`, false));
console.log(`${passed} yes, ${failed} no`);
process.exit(failed ? 1 : 0);
