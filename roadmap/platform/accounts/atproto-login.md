# AT Protocol login compatibility experiment

Status: untested integration candidate. This is not a native AT Protocol provider and is not ready for production.

## Why use the existing OIDC seam first?

Sandstorm separates credential documents from account documents. The existing OIDC provider derives a credential identifier from its service name and service user ID; a trusted bridge that returns an authenticated AT Protocol DID as the OIDC subject can therefore preserve identity across handle changes. Existing credential linking and grain ownership need no replacement.

The shell at this revision uses Meteor 2.3.5 and openid-client 4.9.1 (semver range). Avoid introducing a modern OAuth SDK directly into this runtime until compatibility is demonstrated.

Candidate: https://tangled.org/kira.ws/atlogin (reviewed documentation at 74ea6387). This bridge documents DID subjects, exact redirect allowlists, optional downstream S256 PKCE support, and identity-only OIDC scopes. Its upstream AT Protocol tokens are discarded after login. Review its source and security properties before trusting it. Alternatives include https://tangled.org/quilling.dev/ratlogin and https://tangled.org/tynanpurdy.com/atauth.

## Disposable development setup

1. Build this branch using the normal Sandstorm developer environment. Retain a separate working admin login.
2. Deploy the bridge at a stable HTTPS origin you control, following its upstream installation instructions. Persist and protect signing keys and configuration. Register a confidential client with a strong random secret and exactly the Sandstorm callback URL: `https://YOUR-SANDSTORM-HOST/_oauth/oidc`.
3. In Sandstorm Admin > Identity providers > OpenID Connect, configure the bridge's issuer, client ID, client secret, and the supported client authentication method. Set scopes to `openid profile` (no email claim). Check discovery supports response type `code`, token and userinfo endpoints, and a supported client authentication method.
4. Enable the provider, keep organization membership via OIDC disabled, and test in a separate browser profile. Do not replace an existing OIDC issuer: the current Sandstorm credential ID is not issuer-namespaced.
5. Confirm the bridge supplies DID-valued `sub` consistently in the signed ID token and UserInfo, and does not return a conflicting `id`. Do not equate a handle or an email with a DID.

## Acceptance checks (not yet executed)

- Authenticate with two distinct DIDs, including a non-Bluesky PDS; confirm distinct credential/account IDs.
- Repeat login and change a test handle; the same account and grains remain available.
- Link a DID credential to an existing account, sign out, sign in via OIDC, and check the same grains.
- Confirm missing email does not create a bogus verified address and that existing email/OIDC logins still work.
- Reject mismatched or replayed callback state, authorization code, token signature/issuer/audience, and UserInfo subject; assess browser-session binding and PKCE on the downstream OIDC leg. The current shell does not implement downstream PKCE; do not disable PKCE requirements simply to make a provider work.
- Check cancel, expired flows, revoked/deactivated account, suspended Sandstorm account, organization restrictions, visitor defaults, and provider disablement.
- Check credential publication does not expose tokens, and verify normal login/linking behavior across browser tabs.

## Native next step

Use a separate `atproto` credential type keyed by the verified DID (not an issuer-specific OIDC subject). Reuse atcute's server OAuth client (https://tangled.org/mary.my.id/atcute/tree/trunk/packages/oauth/node-client) or @atproto/oauth-client-node in a supported runtime. Reuse existing Meteor account creation and linking, provider registry, profile helpers and policy checks. Establish a browser-bound, one-use handoff if the OAuth client runs in a sidecar; never accept an unauthenticated DID from the browser. Publish client metadata, use login-only `atproto` scope, and keep PDS tokens separate from Sandstorm login credentials. PDS data access is a later explicit capability grant, not a consequence of signing in.

A bridge login does not make a DID available automatically to grains and does not grant PDS access. Preserve incognito semantics and Sandstorm's existing account/grain identifiers.
