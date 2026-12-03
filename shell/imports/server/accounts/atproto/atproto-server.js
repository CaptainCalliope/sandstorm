import { Meteor } from "meteor/meteor";
import { Accounts } from "meteor/accounts-base";
import { check } from "meteor/check";
import { WebApp } from "meteor/webapp";
import { randomBytes, timingSafeEqual } from "node:crypto";
import { NodeOAuthClient } from "@atproto/oauth-client-node";
import { globalDb } from "/imports/db-deprecated";
import { ssrfSafeLookup, withSsrfSafeFetch } from "/imports/server/networking";
import { AtprotoLoginAttempts } from "./attempts.mjs";

const attempts = new AtprotoLoginAttempts({ random: () => randomBytes(32).toString("base64url") });
const metadataPath = "/atproto-client-metadata.json";
const callbackPath = "/atproto-oauth-callback";
const bindPath = "/atproto-bind-browser";
const origin = new URL(Meteor.absoluteUrl()).origin;
const metadata = {
  client_id: origin + metadataPath,
  client_name: "Sandstorm (experimental)",
  client_uri: origin + "/",
  redirect_uris: [origin + callbackPath],
  application_type: "web",
  grant_types: ["authorization_code", "refresh_token"],
  response_types: ["code"],
  token_endpoint_auth_method: "none",
  dpop_bound_access_tokens: true,
  scope: "atproto",
};

function enabled() {
  return origin.startsWith("https://") && !Meteor.settings.replicaNumber &&
      !!Accounts.loginServices.atproto?.isEnabled();
}

function requireEnabled() {
  if (!enabled()) throw new Meteor.Error(403, "Experimental ATProto login is disabled.");
}

function owner(method) {
  // A reconnect deliberately requires starting a new authorization attempt.
  if (!method.connection) throw new Meteor.Error(403, "Browser connection required.");
  return JSON.stringify([method.connection.id, method.userId || null]);
}

function store() {
  const values = new Map();
  return {
    async set(key, value) { values.set(key, value); },
    async get(key) { return values.get(key); },
    async del(key) { values.delete(key); },
    clear() { values.clear(); },
  };
}

// Preserve the original URL for TLS/DPoP, pin the checked DNS result through Sandstorm's
// existing dispatcher, and never follow an implicit redirect with token/assertion material.
export async function atprotoSafeFetch(input, init) {
  const request = new Request(input, init);
  const url = new URL(request.url);
  if (url.protocol !== "https:" || url.username || url.password) {
    throw new Error("ATProto requires HTTPS endpoints");
  }
  const body = request.body ? await request.arrayBuffer() : undefined;
  if (body && body.byteLength > 256 * 1024) throw new Error("ATProto request too large");
  return withSsrfSafeFetch(globalDb, url.href, {
    method: request.method, headers: request.headers, body,
    signal: request.signal, redirect: "manual", timeoutMs: 15000, allowProxy: false,
  }, async (response) => {
    const redirect = [301, 302, 303, 307, 308].includes(response.status);
    if (redirect && (request.redirect !== "manual" ||
        !["GET", "HEAD"].includes(request.method) || request.headers.has("authorization") ||
        request.headers.has("dpop") || request.headers.has("cookie"))) {
      throw new Error("ATProto redirect rejected");
    }
    const reader = response.body?.getReader();
    const chunks = [];
    let size = 0;
    if (reader) {
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          size += value.byteLength;
          if (size > 256 * 1024) throw new Error("ATProto response too large");
          chunks.push(value);
        }
      } finally {
        await reader.cancel().catch(() => {});
        reader.releaseLock();
      }
    }
    const headers = new Headers(response.headers);
    headers.delete("content-encoding");
    headers.delete("content-length");
    const result = new Response(reader ? Buffer.concat(chunks) : null, {
      status: response.status, statusText: response.statusText, headers,
    });
    Object.defineProperty(result, "url", { value: url.href });
    return result;
  });
}

function createClient(entry) {
  const stateStore = store();
  const sessionStore = store();
  entry.clear = () => { stateStore.clear(); sessionStore.clear(); };
  // An independent SDK instance per login avoids DID-keyed session collisions and
  // eliminates the need to persist or share login-only PDS tokens.
  entry.client = new NodeOAuthClient({
    clientMetadata: metadata,
    fetch: atprotoSafeFetch,
    stateStore: {
      async set(key, value) {
        attempts.bindState(entry, key);
        await stateStore.set(key, value);
      },
      get: stateStore.get,
      del: stateStore.del,
    },
    sessionStore,
    requestLock: async (_key, fn) => fn(), // per-attempt client, no session refresh sharing
  });
  return entry.client;
}

Meteor.methods({
  async startAtprotoLogin(identifier) {
    requireEnabled();
    check(identifier, String);
    if (identifier.length > 512 ||
        !/^(?:did:(?:plc|web):[A-Za-z0-9._:%-]+|[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)$/.test(identifier)) {
      throw new Meteor.Error(400, "Enter an ATProto handle or DID.");
    }
    const entry = attempts.begin(owner(this));
    try {
      const client = createClient(entry);
      const identity = await client.oauthResolver.resolveIdentity(identifier);
      entry.expectedDid = identity.did;
      const url = await client.authorize(identity.did, { scope: "atproto" });
      if (url.protocol !== "https:") throw new Error("Invalid authorization endpoint");
      // Check the browser destination as well as server fetches. This does not
      // guarantee the browser uses the same DNS answer; review before production.
      await ssrfSafeLookup(globalDb, url.href);
      if (!attempts.find(entry.id, entry.secret, entry.owner)) throw new Error("Expired login");
      return { id: entry.id, secret: entry.secret, url: url.href };
    } catch {
      entry.clear?.();
      attempts.fail(entry);
      throw new Meteor.Error(403, "Could not initiate ATProto authentication.");
    }
  },

  atprotoLoginStatus(id, secret) {
    requireEnabled();
    check(id, String);
    check(secret, String);
    const entry = attempts.find(id, secret, owner(this));
    return entry?.phase || "failed";
  },

  cancelAtprotoLogin(id, secret) {
    check(id, String);
    check(secret, String);
    const entry = attempts.find(id, secret, owner(this));
    if (entry) {
      entry.clear?.();
      attempts.fail(entry);
    }
  },
});

Accounts.registerLoginHandler("atproto", async function (request) {
  if (!request.atproto) return undefined;
  requireEnabled();
  check(request, { atproto: true, id: String, secret: String });
  const did = attempts.consume(request.id, request.secret, owner(this));
  if (!did) throw new Meteor.Error(403, "Invalid or expired ATProto login.");
  return Accounts.updateOrCreateUserFromExternalService("atproto", { id: did }, {});
});

function cookieName(id) {
  return "__Host-sandstorm-atproto-" + id;
}

function hasBrowserProof(req, entry) {
  const prefix = cookieName(entry.id) + "=";
  const cookies = (req.headers.cookie || "").split(";").map(part => part.trim())
      .filter(part => part.startsWith(prefix));
  if (cookies.length !== 1) return false;
  const actual = Buffer.from(cookies[0].slice(prefix.length));
  const expected = Buffer.from(entry.browserSecret);
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

function send(res, status, type, body) {
  res.writeHead(status, {
    "Content-Type": type,
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
  });
  res.end(body);
}

WebApp.connectHandlers.use(async (req, res, next) => {
  const url = new URL(req.url, origin);
  if (![metadataPath, callbackPath, bindPath].includes(url.pathname)) return next();
  if (!enabled()) return send(res, 404, "text/plain", "Not available.");
  if (url.pathname === bindPath) {
    // Only the originating shell may bind a browser. No cross-origin form
    // submissions, query-string secrets, or JavaScript-readable cookie.
    if (req.method !== "POST" || req.headers.origin !== origin ||
        req.headers["content-type"] !== "application/json") {
      return send(res, 403, "text/plain", "Invalid browser binding.");
    }
    try {
      const chunks = [];
      let size = 0;
      for await (const chunk of req) {
        size += chunk.length;
        if (size > 2048) throw new Error("Oversized browser binding");
        chunks.push(chunk);
      }
      const { id, secret } = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      if (typeof id !== "string" || typeof secret !== "string") throw new Error("Invalid proof");
      const entry = attempts.bindBrowser(id, secret);
      if (!entry) throw new Error("Invalid or expired proof");
      res.setHeader("Set-Cookie", cookieName(entry.id) + "=" + entry.browserSecret +
          "; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=600");
      return send(res, 200, "text/plain", "Browser bound.");
    } catch {
      return send(res, 403, "text/plain", "Invalid browser binding.");
    }
  }
  if (req.method !== "GET") return send(res, 404, "text/plain", "Not available.");
  if (url.pathname === metadataPath) {
    return send(res, 200, "application/json", JSON.stringify(metadata));
  }
  for (const field of ["state", "code", "iss", "error"]) {
    if (url.searchParams.getAll(field).length > 1) {
      return send(res, 400, "text/plain", "Invalid sign-in response.");
    }
  }
  const state = url.searchParams.get("state");
  const entry = state && attempts.claim(state, candidate => hasBrowserProof(req, candidate));
  if (!entry) return send(res, 400, "text/plain", "Invalid or expired sign-in.");
  res.setHeader("Set-Cookie", cookieName(entry.id) +
      "=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0");
  try {
    const { session } = await entry.client.callback(url.searchParams);
    const did = session.did;
    // Revoke even if the selected identity is not the requested identity.
    // Login is not a grant of durable PDS access.
    await session.signOut().catch(() => {});
    if (typeof did !== "string" || did !== entry.expectedDid ||
        !/^did:(?:plc|web):[A-Za-z0-9._:%-]+$/.test(did)) {
      throw new Error("Invalid authenticated subject");
    }
    entry.clear();
    if (!enabled() || !attempts.complete(entry, did)) throw new Error("Expired login");
    return send(res, 200, "text/plain", "Authentication complete. Return to Sandstorm.");
  } catch {
    entry.clear?.();
    attempts.fail(entry);
    return send(res, 403, "text/plain", "ATProto authentication failed. Return to Sandstorm.");
  }
});

Meteor.setInterval(() => attempts.sweep(), 60000);
