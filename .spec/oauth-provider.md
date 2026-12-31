# OAuth 2.0 provider (planned for 1.2.0)

Status: design agreed 2026-12-31 between the factiii-auth session and the
GreaseMoto cards session, on Jon's request. Built 2026-12-31 on
`terminal/first-look`; see "As built" at the end for where the code differs.

## Goal

An app built on `@factiii/auth` can act as an OAuth 2.0 provider, so its users
can let a third-party client act on their account. First case: Factiii's
Settings → Connected apps gets a "GreaseMoto" card, and a GreaseMoto customer
authorizes Factiii to publish blog posts on their GreaseMoto account.

Opt-in, so it ships as a minor version. No behaviour changes for apps that do
not turn it on.

## Shape

- Switched on like passkeys: `features.oauthProvider: true` plus an
  `oauthProvider` adapter and config on `AuthConfig`.
- New export `@factiii/auth/oauth-provider`, server-only:
  - `createOAuthProvider(config)` returns the handlers, `verifyAccessToken`,
    `requireOAuth`, `oauthProcedure`, `createClient` and `revokeAllForUser`.
  - Handlers are plain Node: `(req: IncomingMessage, res: ServerResponse) => Promise<void>`
    for `authorize`, `token`, `revoke`, `userinfo`. No Express dependency. They
    read their own bodies (`token` and `revoke` are
    `application/x-www-form-urlencoded`), so `app.post('/oauth/token', p.token)`
    works in Express 5 with no body parser.
- tRPC procedures on `authProcedure` (the consent page is the app's own
  signed-in page):
  - `oauth.pendingRequest({ requestId })` →
    `{ client: { id, name }, scopes: [{ name, description }], redirectHost }`
  - `oauth.decide({ requestId, approve })` → the URL to redirect to
  - `oauth.myGrants()` → `[{ clientId, clientName, scopes, createdAt, lastUsedAt }]`
  - `oauth.revokeGrant({ clientId })`

## Config

```ts
oauthProvider: {
  consentUrl: (requestId) => `/oauth/consent?request=${requestId}`,
  scopes: {
    'posts:write': 'Post to the blog as you',
    'profile:read': 'See your username',
  },
}
```

The library fixes no scope names; the app declares them with the description
shown on the consent page.

## Storage

Follows the passkey adapter pattern: an `OAuthProviderAdapter` interface that
only stores and looks things up, with
`createDrizzleOAuthProviderAdapter(db, { oauthClients, oauthRequests, oauthCodes, oauthTokens })`
and `createPrismaOAuthProviderAdapter(prisma)`.

Four tables:

| Table | Holds |
|---|---|
| `oauthClients` | id, hashed secret, name, redirect URIs, allowed scopes |
| `oauthRequests` | pending consent requests: client, redirect URI, scopes, PKCE challenge, state, bound user, expiresAt |
| `oauthCodes` | hashed code, client, user, scopes, PKCE challenge, redirect URI, expiresAt, usedAt |
| `oauthTokens` | hashed access and refresh tokens, family id, scopes, expiries, lastUsedAt, revokedAt |

- The library ships no Drizzle table definitions (same as today). The reference
  shapes are added to `prisma/schema.*.prisma`; the README gets a Drizzle
  example for all four tables. Each app runs its own migration.
- Redirect URIs and scopes are stored as space-separated text, not Postgres
  arrays, so non-pg dialects work.
- No `firstParty` flag: nothing uses it yet.

## Tokens

- Opaque random tokens, stored only as SHA-256 hashes (high entropy, so no
  bcrypt). Client secrets the same way, compared in constant time. Not JWTs, so
  a revoke takes effect at once.
- Access token: 1 hour. Refresh token: 60 days, rotated on every use.
- A reused refresh token revokes the whole family. No grace window. A client
  must therefore send its refreshes one at a time per connection (Factiii has
  been told).
- Authorization codes: single-use, 60 seconds. A replayed code revokes what it
  issued (RFC 6749 §4.1.2).
- `lastUsedAt` is on the token family, written at most once a minute, when an
  access token is verified or a refresh token is used.

## Protocol rules

- PKCE S256 required for every client; `plain` is rejected.
- `state` is passed through untouched.
- Grants: `authorization_code` and `refresh_token`. Revoke is RFC 7009.
- Errors are RFC 6749 JSON.
- `GET /oauth/authorize` checks the client, `redirect_uri` and scopes before
  anything else. An unknown client or a bad `redirect_uri` gets an error page,
  never a redirect. It then stores a pending request and sends the browser to
  `consentUrl(requestId)` with the request id only, so the consent page cannot
  be fed tampered parameters.
- Scopes: an unknown scope, a scope the client is not allowed, or an empty
  scope gets `invalid_scope`. No default scope.
- Consent is all-or-nothing, so the token response always includes `scope`,
  equal to the scopes requested. Token response:
  `access_token`, `expires_in`, `refresh_token`, `scope`.
- `userinfo` needs `profile:read` and returns `{ sub, name }`; `sub` is the user
  id as a string.
- Bearer tokens never mint sessions or count as cookie auth, and the reverse.

## Consent requests

- The browser may reach `/oauth/authorize` before sign-in, so a request is not
  tied to a user when created. It is bound to the first signed-in user who calls
  `oauth.pendingRequest`. Any other user, and an expired request, get the same
  `NOT_FOUND`. `oauth.decide` works only for the bound user.
- Pending requests last 10 minutes.
- A signed-out user is sent through sign-in and back to the same `consentUrl`.

## Redirect URIs

- Exact match by default.
- A client can opt in to a single-label wildcard:
  `https://web-*.factiii.org/api/greasemoto/callback`, where `*` matches only
  `[a-z0-9-]+` and never crosses a dot.
- GreaseMoto: the wildcard goes on the dev/staging client only. The prod client
  gets exactly `https://factiii.com/api/greasemoto/callback`.

## Protecting the app's own routes

- `verifyAccessToken(token)` → `{ userId, clientId, scopes }`. It also runs the
  library's existing account-status check, so tokens stop working at once for a
  banned or deleted user, before any revoke.
- `requireOAuth(scope)` is a `(req, res, next)` wrapper that sets `req.oauth`.
  Bad token: 401 with `WWW-Authenticate: Bearer error="invalid_token"`. Missing
  scope: 403 `error="insufficient_scope"`.
- `oauthProcedure(scope)` is the same for tRPC routes.

## Revoking

- `oauth.revokeGrant({ clientId })` revokes every token for that user and
  client, and any codes not yet exchanged.
- `revokeAllForUser(userId)` is a plain function returned by
  `createOAuthProvider`, for the app's account-deletion and admin-ban code.
- Deleting an account revokes all of its grants.

## Clients

`createClient({ name, redirectUris, scopes })` returns the id and the secret
once. The app calls it from its own admin procedure or a script. No CLI (the
library's bin has no database connection) and no dynamic registration for now.

## Who builds what

- factiii/auth: everything above, unit tests, and e2e tests for code + PKCE,
  refresh rotation and reuse, and revoke.
- GreaseMoto: consent page, Connected apps settings, `POST /v1/posts`
  (`posts:write`), client creation. It is building against these names now.
- Factiii: its own client side (Settings → Connected apps, callback, serialized
  refreshes).

## As built (2026-12-31)

Where the code differs from the text above, the code is right:

- `oauthProcedure(scope)` was not built. The library does not own the app's
  tRPC builder, so `provider.authenticate(ctx.headers, scope)` is used inside
  the app's own middleware instead. It throws `UNAUTHORIZED` / `FORBIDDEN`.
- `oauthTokens` is one row per access + refresh pair, not per family. A refresh
  adds a row with the same `familyId` and stamps `replacedAt` on the old one;
  that is how a reused refresh token is recognised. The access token of a
  replaced pair stops working. `grantedAt` is copied forward and is what
  `myGrants` reports as `createdAt`.
- `oauthCodes` has a `familyId`, so a replayed code can revoke what it issued.
- The adapter does three writes conditionally in one statement
  (`bindRequestUser`, `markCodeUsed`, `markTokenReplaced`), so two requests at
  once cannot both win. Two refreshes at once leave the grant revoked.
- The userinfo scope is `oauthProvider.userinfoScope` (default `profile:read`).
  `name` is the username, else `user-<id>`; `oauthProvider.userinfoName`
  overrides it. It never returns an email by default.
- Token lifetimes are config (`accessTokenTtlSec`, `refreshTokenTtlSec`) with
  the defaults above.
- Access tokens are refused for `DEACTIVATED`, `BANNED` and `DELETED` accounts
  and for a missing user. `hooks.beforeSessionMint` is not called: it is a
  sign-in hook and runs once per session, not once per API call.
- "Deleting an account revokes its grants": the reference Prisma models and the
  README's Drizzle tables cascade on user delete. An app that soft-deletes
  calls `revokeAllForUser`.
- Extra: `createMemoryOAuthProviderAdapter()` for tests, and
  `provider.deleteExpired()` for housekeeping.
- Not done: Playwright e2e. `e2e/docker-compose.yml` is not in this repository,
  so `pnpm e2e` cannot start its database. The flows are covered by
  `tests/oauthProvider.test.ts` (in-memory), and both shipped adapters were run
  through the same flow against a real Postgres by hand.

## Added 2026-12-31, on Jon's request

Jon: "make the opt in lee way so devs can choose and apply proper error
boundary so users know if their connection broke and devs can address the ux
for them properly".

- **Refresh leeway, opt-in.** `oauthProvider.refreshLeewaySec`, default 0 (the
  rule above: reuse revokes). When set, a refresh token replaced less than that
  long ago is honoured again and gets a fresh pair; nothing is revoked. Two
  refreshes at once then both succeed. After the window, reuse revokes the
  family as before. The cost, stated in the README: a stolen refresh token
  replayed inside the window is not noticed.
- **Error reasons.** Every error body from the token endpoint, userinfo and
  `requireOAuth` is `{ error, error_description, error_reason?, reconnect }`.
  `error` stays the RFC code. `error_reason` is one of: `code_invalid`,
  `code_expired`, `code_reused`, `redirect_uri_mismatch`, `pkce_failed`,
  `refresh_token_invalid`, `refresh_token_expired`, `refresh_token_reused`,
  `token_invalid`, `token_expired`, `token_superseded`, `insufficient_scope`,
  `grant_revoked`, `account_unavailable`. `reconnect` is true when the user
  must connect again (the refresh reasons, `token_invalid`, `grant_revoked`,
  `account_unavailable`) and false when the client recovers by itself.
  `oauthReasonNeedsReconnect(reason)` and `provider.checkAccessToken(token)`
  give the same in code; `provider.authenticate` throws `UNAUTHORIZED` with the
  reason as its message.
- **`oauthProvider.onGrantRevoked({ userId, clientId, reason })`** runs when a
  connection ends: `refresh_token_reused`, `code_replayed`,
  `account_unavailable`, `client_revoked`, `user_revoked`, `app_revoked`. It is
  not called when there was nothing live to revoke, and what it throws is
  ignored.

## Added 2026-12-31, from the security audit of the new code

- **Client management.** `provider.listClients()` (no secrets),
  `updateClient(id, { name, redirectUris, scopes })`, `rotateClientSecret(id)`
  and `deleteClient(id)`. Without these a leaked client secret could only be
  fixed by hand in the database. The adapter gained `listClients`,
  `updateClient` and `deleteClient`. Deleting a client revokes its tokens and
  unexchanged codes first; `onGrantRevoked` is not called for it (the package
  has no list of a client's users).
- **`oauthProvider.onGrantIssued({ userId, clientId, scopes })`**: called once
  when a code is exchanged, not on refresh.
- **`oauthProvider.rateLimit`**: when given, `GET /oauth/authorize` allows 30
  calls a minute per IP, then answers 429. Client secrets are 256 random bits,
  so the token endpoint has no guessing cap.
- **`state`** longer than 2048 characters is refused with an error page.

Known limits, deliberately left for later: no public clients, no discovery
document (RFC 8414), no `iss` in the authorization response (RFC 9207), no
remembered consent (the user approves on every connect), and no ceiling on how
long a grant can be kept alive by refreshing.
