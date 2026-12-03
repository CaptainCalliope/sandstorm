import { Meteor } from "meteor/meteor";
import { Accounts } from "meteor/accounts-base";
import { Random } from "meteor/random";
import { createHash } from "node:crypto";
import chai from "chai";
import { SandstormDb } from "/imports/sandstorm-db/db";
import "/imports/server/accounts/accounts-server";

const { assert } = chai;

describe("ATProto credential integration", function () {
  it("creates and reuses a stable DID credential without email or token claims", async function () {
    const did = "did:web:fixture-" + Random.id().toLowerCase() + ".example";
    const expected = createHash("sha256").update("atproto:" + did).digest("hex");
    try {
      const first = await Accounts.updateOrCreateUserFromExternalService("atproto", { id: did }, {});
      assert.strictEqual(first.userId, expected);
      const second = await Accounts.updateOrCreateUserFromExternalService("atproto", { id: did }, {});
      assert.strictEqual(second.userId, expected);
      const credential = await Meteor.users.findOneAsync(expected);
      assert.strictEqual(credential.type, "credential");
      assert.deepEqual(credential.services.atproto, { id: did });
      assert.strictEqual(SandstormDb.getServiceName(credential), "atproto");
      assert.strictEqual(SandstormDb.getIntrinsicName(credential), did);
      assert.deepEqual(SandstormDb.getVerifiedEmailsForCredential(credential), []);
      const profile = {};
      await SandstormDb.fillInProfileDefaultsAsync(credential, profile);
      assert.strictEqual(profile.name, did);
      assert.match(profile.handle, /^[a-z_][a-z0-9_]*$/);
      assert.strictEqual(profile.identicon, expected);
    } finally {
      await Meteor.users.removeAsync({ _id: expected });
    }
  });
});
