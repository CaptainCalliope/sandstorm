import assert from "node:assert/strict";
import test from "node:test";
import { AtprotoLoginAttempts } from "../../shell/imports/server/accounts/atproto/attempts.mjs";

function fixture() {
  let time = 0;
  let seq = 0;
  const attempts = new AtprotoLoginAttempts({
    random: () => String(++seq), now: () => time, ttl: 10, limit: 3, perOwner: 1,
  });
  return { attempts, advance: () => { time += 11; } };
}

test("callback and login proof are separate and single-use", () => {
  const { attempts } = fixture();
  const entry = attempts.begin("browser");
  attempts.bindState(entry, "state");
  assert.equal(attempts.bindBrowser(entry.id, "incorrect"), undefined);
  assert.equal(attempts.claim("state", () => true), undefined);
  assert.equal(attempts.bindBrowser(entry.id, entry.secret), entry);
  assert.equal(attempts.bindBrowser(entry.id, entry.secret), undefined);
  assert.equal(attempts.consume(entry.id, entry.secret, "browser"), undefined);
  assert.equal(attempts.claim("state", () => false), undefined);
  assert.equal(attempts.claim("state", candidate => candidate.browserSecret === entry.browserSecret), entry);
  assert.equal(attempts.claim("state", candidate => candidate.browserSecret === entry.browserSecret), undefined);
  assert.equal(attempts.complete(entry, "did:plc:test"), true);
  assert.equal(attempts.consume(entry.id, "wrong", "browser"), undefined);
  assert.equal(attempts.consume(entry.id, entry.secret, "another"), undefined);
  assert.equal(attempts.consume(entry.id, entry.secret, "browser"), "did:plc:test");
  assert.equal(attempts.consume(entry.id, entry.secret, "browser"), undefined);
});

test("expiry rejects a late callback result and releases capacity", () => {
  const { attempts, advance } = fixture();
  const entry = attempts.begin("browser");
  attempts.bindState(entry, "state");
  assert.equal(attempts.bindBrowser(entry.id, "incorrect"), undefined);
  assert.equal(attempts.claim("state", () => true), undefined);
  assert.equal(attempts.bindBrowser(entry.id, entry.secret), entry);
  assert.equal(attempts.bindBrowser(entry.id, entry.secret), undefined);
  attempts.claim("state", candidate => candidate.browserSecret === entry.browserSecret);
  assert.throws(() => attempts.begin("browser"));
  advance();
  assert.equal(attempts.complete(entry, "did:plc:test"), false);
  assert.equal(attempts.consume(entry.id, entry.secret, "browser"), undefined);
  assert.ok(attempts.begin("browser"));
});

test("callback state cannot be rebound and canceled attempts cannot complete", () => {
  const { attempts } = fixture();
  const entry = attempts.begin("browser");
  attempts.bindState(entry, "state");
  assert.equal(attempts.bindBrowser(entry.id, "incorrect"), undefined);
  assert.equal(attempts.claim("state", () => true), undefined);
  assert.equal(attempts.bindBrowser(entry.id, entry.secret), entry);
  assert.equal(attempts.bindBrowser(entry.id, entry.secret), undefined);
  assert.throws(() => attempts.bindState(entry, "other"));
  assert.equal(attempts.claim("state", candidate => candidate.browserSecret === entry.browserSecret), entry);
  attempts.fail(entry);
  assert.equal(attempts.complete(entry, "did:plc:test"), false);
});

test("global pending flow limit applies across browser connections", () => {
  const { attempts } = fixture();
  attempts.begin("a"); attempts.begin("b"); attempts.begin("c");
  assert.throws(() => attempts.begin("d"));
});
