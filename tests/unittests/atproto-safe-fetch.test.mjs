import assert from "node:assert/strict";
import test from "node:test";
import { makeAtprotoSafeFetch } from "../../shell/imports/server/accounts/atproto/safe-fetch.mjs";

const endpoint = "https://pds.fixture.example/token";
function fixture(response) {
  const db = {};
  const calls = [];
  const fetch = makeAtprotoSafeFetch(db, async (actualDb, url, init, consume) => {
    assert.equal(actualDb, db);
    calls.push({ url, init });
    return consume(response());
  });
  return { fetch, calls };
}

test("preserves the HTTPS origin and DPoP header and requires pinned direct transport", async () => {
  const { fetch, calls } = fixture(() => new Response('{"ok":true}', {
    headers: { "content-type": "application/json", "content-encoding": "gzip", "content-length": "23" },
  }));
  const result = await fetch(endpoint, {
    method: "POST", headers: { DPoP: "fixture", "content-type": "application/x-www-form-urlencoded" },
    body: "code=fixture", redirect: "error",
  });
  assert.equal(calls.length, 1);
  const { url, init } = calls[0];
  assert.equal(url, endpoint);
  assert.equal(init.allowProxy, false);
  assert.equal(init.redirect, "manual");
  assert.equal(init.headers.get("dpop"), "fixture");
  assert.equal(Buffer.from(init.body).toString(), "code=fixture");
  assert.equal(result.url, endpoint);
  assert.equal(result.headers.has("content-encoding"), false);
  assert.equal(result.headers.has("content-length"), false);
  assert.deepEqual(await result.json(), { ok: true });
});

test("rejects non-HTTPS and embedded credentials before the network boundary", async () => {
  const { fetch, calls } = fixture(() => new Response(null));
  for (const target of ["http://pds.fixture.example/token", "https://a:b@pds.fixture.example/token"]) {
    await assert.rejects(() => fetch(target));
  }
  assert.equal(calls.length, 0);
});

test("never permits credentialed or non-GET redirects", async () => {
  const { fetch } = fixture(() => new Response(null, {
    status: 307, headers: { location: "https://other.fixture.example/" },
  }));
  for (const init of [
    { method: "POST", body: "code=fixture", redirect: "manual" },
    { headers: { DPoP: "fixture" }, redirect: "manual" },
    { headers: { Authorization: "Bearer fixture" }, redirect: "manual" },
    { headers: { Cookie: "secret=fixture" }, redirect: "manual" },
    { redirect: "follow" }, { redirect: "error" },
  ]) {
    await assert.rejects(() => fetch(endpoint, init), /redirect rejected/);
  }
  const redirect = await fetch(endpoint, { redirect: "manual" });
  assert.equal(redirect.status, 307);
  assert.equal(redirect.headers.get("location"), "https://other.fixture.example/");
});

test("bounds request and response size and propagates the existing network policy", async () => {
  const { fetch, calls } = fixture(() => new Response(new Uint8Array(256 * 1024 + 1)));
  await assert.rejects(() => fetch(endpoint, { method: "POST", body: new Uint8Array(256 * 1024 + 1) }), /request too large/);
  assert.equal(calls.length, 0);
  await assert.rejects(() => fetch(endpoint), /response too large/);
  const rejected = makeAtprotoSafeFetch({}, async () => { throw new Error("private address blocked"); });
  await assert.rejects(() => rejected("https://private.fixture.example/"), /private address blocked/);
});
