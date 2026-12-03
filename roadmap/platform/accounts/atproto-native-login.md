# Native ATProto login experiment

Baseline: upstream dev f6e2303 (Meteor 3.4.1 / Node 22). Native credential type; no OIDC bridge or sidecar. This branch is a disabled-by-default, **unvalidated** implementation, not a deployment candidate.

## SDK decision

Use the published @atproto/oauth-client-node 0.5.19 provisionally: Node 22 support, default identity resolution, pluggable state/session stores and injected fetch. Current upstream source inspected at 0.5.23; verify the pinned published API, lockfile and transitive dependencies before testing. Atcute 2.1.0 is the alternate: resolver composition, independent session IDs, scope helpers, 0BSD. Test both before final selection. Go Indigo and Rust Jacquard are excellent standalone service candidates but require an extra runtime for the Meteor shell; generic openid-client requires implementing ATProto-specific discovery and DPoP/PAR behavior. No OIDC work in this branch.

## Implementation boundaries

- Stable DID credential, hashed by existing Accounts.onCreateUser. No changes to account IDs, grain ownership, organization membership, incognito, or Cap'n Proto.
- OAuth uses the authentication-only atproto scope. Per-flow SDK instances, no durable PDS session and no tokens in credential documents. Browser has separate DDP and host-only Secure SameSite=Lax cookie proofs. The callback must return to the originating browser and the final login must come from the original DDP connection and account. Callback state and login proof are separately consumed; reconnect fails closed. The browser proof is now server-set HttpOnly through a same-origin JSON POST with a one-use binding; callback completion is rejected unless the browser was bound. The cookie expires automatically after ten minutes on cancellation.
- Existing network address checks and DNS pinning used via a bounded response adapter. Reject implicit redirects, credentialed redirects and non-GET/HEAD redirects; only noncredentialed manual redirects are returned to the SDK. Bypass configured outbound proxies for this experimental provider so DNS pinning is always performed locally. Verify every SDK fetch/resolver path honors this adapter and DNS, proxy, redirect and DPoP semantics. No profile or avatar fetching.
- No replication support yet. In-process attempt limits are not a complete rate limiter. Require deployment-wide rate limits, safe state/session store, distributed locking and expiry/cancellation cleanup before production.
- Public client avoids persistent signing keys for initial login-only experiment. Confirm public web client acceptance across PDSes. Consider confidential clients only after real interoperability evidence.
- Provider is disabled unless Meteor.settings.public.experimentalAtprotoLogin and the admin ATProto setting are both true. Do not enable on a production host. A single shell process is required; this is an operational constraint, not a reliable cluster detection mechanism.
- SDK dependency was added to shell/package.json. The lockfile is deliberately not fabricated: run `cd shell && meteor npm install --package-lock-only --ignore-scripts`, review the diff and commit the lockfile, then install normally in a network-enabled build environment. This is a merge blocker.

## Verification

1. Run `node --test tests/unittests/atproto-login.test.mjs` from repo root.
2. Compare SDKs on exact published versions in Node 22 / Meteor with fixture servers (Vivarium or reference test PDS), state store adapter, injected fetch and test metadata. Record package sizes/transitive dependencies, import/bundler behavior, rejection of invalid issuer/state and private targets, login-only scopes, successful DID verification and grant cleanup. Do not claim SDK parity without real tests.
3. Build and run upstream dev CI, plus typecheck/lint. Test provider enable/disable, new visitor login, repeat login, linking to existing account (including grain ownership), unlinking, shared credential restriction, suspension, organization policy, incognito, handle change and PDS migration. Test at least two independently operated authorization servers.
4. Adversarial browser and protocol tests: login CSRF, callback code/state replay, cross-connection and cross-account proof, popup cancellation, concurrent logins, malformed/duplicate query params, DNS rebinding, redirect credential leakage, IPv4/IPv6/private hosts, oversized/slow responses, untrusted proxies and callback expiry. Ensure tokens never reach DDP, logs, or published credential docs. Confirm disabling during a flow prevents login.
5. Review rate limits, SDK response validation, transport adapter, verified subject binding (including requested account vs returned DID), provider registration order, credential publication, and current Meteor security patch before deployment.

Remaining scope: correct lockfile, actual SDK comparison and build, tests beyond the flow registry, localized UI/badge treatment and operational hardening. OIDC, PDS data capabilities, and Fieldwork are follow-on projects.

## Validation tranche 2

The original prototype's upstream build_and_test run 47207977847 passed build, typecheck, lint and existing tests. That is not a live ATProto authentication test. This tranche adds HttpOnly browser binding, requested-DID equality, direct DNS-pinned outbound requests, and targeted Actions jobs. SDK tests use synthetic identities and a deterministic simulated authorization server; they exercise installed SDKs but cannot establish live PDS interoperability. The lockfile job generates an artifact and a reviewable structured delta without granting the workflow write access. No automatically generated lockfile is accepted without review.
