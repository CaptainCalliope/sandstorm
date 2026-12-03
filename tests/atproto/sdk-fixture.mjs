// Tests installed SDKs against the same deterministic OAuth protocol fixture.
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";
import { resolve } from "node:path";
import { createHash } from "node:crypto";

const require = createRequire(resolve(process.env.SDK_DIR, "package.json"));
const load = async name => import(pathToFileURL(require.resolve(name)).href);
const did = "did:plc:abcdefghijklmnopqrstuvwx";
const handle = "fixture.example";
const pds = "https://pds.fixture.example";
const issuer = "https://auth.fixture.example";
const base = "https://sandstorm.fixture.example";
const metadata = {
  client_id: base + "/atproto-client-metadata.json",
  client_name: "Sandstorm fixture", client_uri: base + "/",
  redirect_uris: [base + "/callback"], application_type: "web",
  grant_types: ["authorization_code", "refresh_token"], response_types: ["code"],
  token_endpoint_auth_method: "none", dpop_bound_access_tokens: true, scope: "atproto",
};
const as = {
  issuer, authorization_endpoint: issuer + "/authorize",
  token_endpoint: issuer + "/token", revocation_endpoint: issuer + "/revoke",
  pushed_authorization_request_endpoint: issuer + "/par",
  scopes_supported: ["atproto"], response_types_supported: ["code"],
  response_modes_supported: ["query"], grant_types_supported: ["authorization_code", "refresh_token"],
  token_endpoint_auth_methods_supported: ["none"], code_challenge_methods_supported: ["S256"],
  dpop_signing_alg_values_supported: ["ES256"], require_pushed_authorization_requests: true,
  authorization_response_iss_parameter_supported: true, client_id_metadata_document_supported: true,
  protected_resources: [pds],
};
function makeStore() {
  const entries = new Map();
  return {
    async get(k) { return entries.get(k); },
    async set(k, v) { entries.set(k, v); },
    async del(k) { entries.delete(k); },
    async delete(k) { entries.delete(k); },
    async clear() { entries.clear(); },
  };
}

function fixture() {
  const calls = [];
  let par;
  function reply(url, value, status = 200) {
    const result = new Response(value === null ? null : JSON.stringify(value), {
      status, headers: { "Content-Type": "application/json", "DPoP-Nonce": "fixture-nonce" },
    });
    Object.defineProperty(result, "url", { value: url });
    return result;
  }
  const fetch = async (input, init) => {
    const req = new Request(input, init);
    const { url } = req;
    calls.push({ url, method: req.method });
    if (url === pds + "/.well-known/oauth-protected-resource") {
      return reply(url, { resource: pds, authorization_servers: [issuer], scopes_supported: ["atproto"], bearer_methods_supported: ["header"] });
    }
    if (url === issuer + "/.well-known/oauth-authorization-server") return reply(url, as);
    if (url === issuer + "/par") {
      assert.equal(req.method, "POST");
      assert.ok(req.headers.get("dpop"), "PAR requires DPoP");
      par = new URLSearchParams(await req.text());
      assert.equal(par.get("scope"), "atproto");
      assert.equal(par.get("code_challenge_method"), "S256");
      assert.equal(par.get("client_id"), metadata.client_id);
      assert.ok(par.get("state"));
      return reply(url, { request_uri: "urn:ietf:params:oauth:request_uri:fixture", expires_in: 90 }, 201);
    }
    if (url === issuer + "/token") {
      const body = new URLSearchParams(await req.text());
      assert.equal(body.get("grant_type"), "authorization_code");
      assert.equal(body.get("code"), "fixture-code");
      assert.equal(createHash("sha256").update(body.get("code_verifier")).digest("base64url"), par.get("code_challenge"));
      assert.ok(req.headers.get("dpop"), "token exchange requires DPoP");
      return reply(url, { access_token: "fixture-access-token", refresh_token: "fixture-refresh-token", token_type: "DPoP", expires_in: 3600, scope: "atproto", sub: did });
    }
    if (url === issuer + "/revoke") return reply(url, null);
    throw new Error("Unexpected fixture fetch: " + url);
  };
  return { fetch, calls, get state() { return par?.get("state"); } };
}
const implementations = {
  official: async fx => {
    const { NodeOAuthClient } = await load("@atproto/oauth-client-node");
    const didDoc = { id: did, alsoKnownAs: ["at://" + handle], service: [{ id: did + "#atproto_pds", type: "AtprotoPersonalDataServer", serviceEndpoint: pds }] };
    const client = new NodeOAuthClient({
      clientMetadata: metadata, fetch: fx.fetch,
      identityResolver: { async resolve(input) {
        assert.ok([did, handle].includes(input));
        return { did, handle, didDoc };
      }},
      stateStore: makeStore(), sessionStore: makeStore(),
      requestLock: async (_key, fn) => fn(),
    });
    return { authorize: async () => {
      const identity = await client.oauthResolver.resolveIdentity(handle);
      assert.equal(identity.did, did);
      return client.authorize(identity.did, { scope: "atproto" });
    }, callback: params => client.callback(params) };
  },
  atcute: async fx => {
    const { OAuthClient } = await load("@atcute/oauth-node-client");
    const client = new OAuthClient({
      metadata: { client_id: metadata.client_id, redirect_uris: metadata.redirect_uris, scope: "atproto" },
      fetch: fx.fetch,
      actorResolver: { async resolve(input) {
        assert.ok([did, handle].includes(input));
        return { did, handle, pds };
      }},
      stores: { states: makeStore(), sessions: makeStore() },
    });
    return { authorize: async () => (await client.authorize({ target: { type: "account", identifier: did } })).url, callback: params => client.callback(params) };
  },
};
const name = process.argv[2];
assert.ok(implementations[name], "Choose official or atcute");
const fx = fixture();
const client = await implementations[name](fx);
const url = new URL(await client.authorize());
assert.equal(url.origin, issuer);
assert.ok(url.searchParams.get("request_uri"));
const params = new URLSearchParams({ state: fx.state, iss: issuer, code: "fixture-code" });
const { session } = await client.callback(params);
assert.equal(session.did, did);
await assert.rejects(() => client.callback(params));
await session.signOut();
assert.ok(fx.calls.some(call => call.url === issuer + "/revoke"));
const invalid = fixture();
const other = await implementations[name](invalid);
await other.authorize();
await assert.rejects(() => other.callback(new URLSearchParams({ state: invalid.state, iss: "https://wrong.fixture.example", code: "fixture-code" })));
assert.ok(!invalid.calls.some(call => call.url === issuer + "/token"));
console.log(JSON.stringify({ implementation: name, passed: ["PAR", "PKCE", "DPoP header", "DID callback", "replay rejection", "issuer mismatch rejection", "revocation"], requests: fx.calls.length }));
