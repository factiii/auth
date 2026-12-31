# @factiii/auth

[![npm version](https://img.shields.io/npm/v/@factiii/auth)](https://www.npmjs.com/package/@factiii/auth)
[![npm downloads](https://img.shields.io/npm/dm/@factiii/auth)](https://www.npmjs.com/package/@factiii/auth)
[![release](https://github.com/factiii/auth/actions/workflows/release.yml/badge.svg)](https://github.com/factiii/auth/actions/workflows/release.yml)
[![types](https://img.shields.io/npm/types/@factiii/auth)](https://www.npmjs.com/package/@factiii/auth)
[![license](https://img.shields.io/npm/l/@factiii/auth)](LICENSE)

Drop-in authentication for [tRPC](https://trpc.io). One router gives you sign-up, sign-in, sessions, OAuth, passkeys and 2FA, typed from the database to the client.

- **Sessions:** rolling-window JWT in an `HttpOnly` cookie, with a signed client cookie the browser can read as a "signed in?" hint
- **Passwords:** bcrypt, reset links that are single-use and revoke every session, email verification
- **OAuth:** Google and Apple sign-in, with linking and unlinking on one account
- **Passkeys:** WebAuthn registration and sign-in through `@simplewebauthn/server`
- **2FA:** TOTP for authenticator apps, with an emailed recovery code
- **Email sign-in:** one email with a link and a 6-digit code, rate-limited, with the same answer for every address
- **Your database:** Prisma and Drizzle adapters, and reference Prisma schemas in the package
- **Hardened by default:** HS256 pinned on verify, constant-time comparisons, capped code attempts, and no answer that says whether an account exists. The audit notes are in [`.specs/audit.md`](.specs/audit.md)

It runs in production at [factiii.com](https://factiii.com).

## Install

```bash
npm install @factiii/auth @prisma/client
```

## Setup

**1. Add Prisma models:**

```bash
npx @factiii/auth init
npx prisma generate && npx prisma db push
npx @factiii/auth doctor  # Verify setup
```

**2. Create auth router:**

```typescript
import { createAuthRouter } from '@factiii/auth';
import { prisma } from './prisma';

export const { router, authProcedure, createContext } = createAuthRouter({
  prisma,
  secrets: { jwt: process.env.JWT_SECRET! },
});
```

**3. Use protected routes:**

```typescript
const protectedRouter = router({
  getProfile: authProcedure.query(({ ctx }) => {
    return { userId: ctx.userId };
  }),
});
```

## Config

```typescript
createAuthRouter({
  prisma,
  secrets: { jwt: 'your-secret' },

  // Optional
  features: {
    emailVerification: true,
    twoFa: true,
    oauth: { google: true, apple: true },
    biometric: false,
  },
  oauthKeys: {
    google: { clientId: '...' },
    apple: { clientId: '...' },
  },
  emailService: {
    sendVerificationEmail: async (email, code) => {},
    sendPasswordResetEmail: async (email, token) => {},
    sendOTPEmail: async (email, otp) => {},
  },
  hooks: {
    onUserCreated: async (userId) => {},
    onUserLogin: async (userId, sessionId) => {},
    // ... 15+ lifecycle hooks
  },
  tokenSettings: {
    jwtExpiry: 2592000,                  // JWT expiry in seconds (default: 30 days)
    passwordResetExpiryMs: 3600000,    // Reset token expiry (default: 1 hour)
    otpValidityMs: 900000,             // OTP validity window (default: 15 minutes)
  },
});
```

## Upgrading to v0.6.0

v0.6.0 includes security hardening. See the breaking changes below and how to migrate.

### Breaking Changes

**1. Auth cookie is now `httpOnly` by default**

The auth token cookie is no longer readable by client-side JavaScript. The token is sent automatically by the browser on every request — no client-side access needed.

Sessions are automatically slid forward: the authGuard re-issues a fresh token whenever the current one is older than 24 hours, so active users stay logged in indefinitely.

**Migration — if your client reads `document.cookie` to get the auth token:**

Remove any client-side code that reads or parses the auth token from `document.cookie`. The browser handles sending it automatically. If you were reading the token for refresh timing, you no longer need to — the server handles it.

If you need the old behavior, explicitly opt out:

```typescript
createAuthRouter({
  cookieSettings: { httpOnly: false },
  // ...
});
```

**2. Minimum password length increased from 6 to 8 characters**

Affects `signupSchema`, `resetPasswordSchema`, and `changePasswordSchema`. Existing users with 6-7 character passwords can still log in but cannot set new passwords shorter than 8 characters.

**3. JWT algorithm explicitly pinned to HS256**

`jwt.sign()` and `jwt.verify()` now specify `algorithm: 'HS256'` / `algorithms: ['HS256']`. This is what jsonwebtoken defaults to, so no action needed unless you were using a different algorithm.

**4. TOTP secrets use `crypto.randomBytes()` instead of `Math.random()`**

No migration needed. New secrets are cryptographically secure. Existing secrets remain valid.

**5. Email verification uses timing-safe comparison**

No migration needed. Drop-in security improvement.

## Auth Approach

Rolling-window JWT. A single token is stored in an HTTP cookie. Calling `refresh` re-issues it with a fresh expiry (default: 30 days), sliding the session forward for active users.

## Browser Session Detection

`@factiii/auth/browser` is a Node-free entry point for client bundles. It answers "does this browser hold a session?" from the client-readable `auth-client` cookie, so the app can decide whether to run its `users.me` probe — no separate `localStorage` marker with a different lifetime than the cookie.

```typescript
import { hasClientSession, readClientSession } from '@factiii/auth/browser';

if (hasClientSession()) {
  await trpc.users.me.query();
}

const session = readClientSession(); // { userId, updatedAt, ...custom } | null
```

Both take optional `{ clientToken, cookie }` — `clientToken` for a custom `storageKeys.clientToken`, `cookie` to pass a cookie string during SSR instead of reading `document.cookie` (no `document` means `false`/`null`).

The signature is **not** verified — that would need the JWT secret, which must never reach the browser. Treat the result as a presence hint, not proof of identity: a forged cookie buys one `users.me` probe that 401s.

### Split-host deployments

`cookieSettings.domain` is unset by default, making both cookies host-only — so an app on `example.com` cannot see a cookie set by `api.example.com`, and local dev hides it because both sit on `localhost` (cookies ignore port). Set `clientDomain` to scope the client cookie to the parent domain and leave `domain` unset so the session JWT stays host-only on the API:

```typescript
cookieSettings: {
  clientDomain: '.example.com', // presence hint: readable on example.com
  // domain: unset            → httpOnly session JWT stays on api.example.com
}
```

Do **not** reach for `domain` to solve this — it applies to both cookies and would broadcast the httpOnly session JWT to every subdomain.

`clientDomain` widens who can read the client cookie's payload (`userId`, `updatedAt`, plus anything you add in `getClientCookiePayload`) to every subdomain of the value you set, so keep that payload non-sensitive. The httpOnly token is unaffected.

## Procedures

Auth procedures: `register`, `login`, `logout`, `refresh`, `changePassword`, `setPassword`, `setUsername`, `resetPassword`, `oAuthLogin`, `oAuthLink`, `oAuthUnlink`, `enableTwofa`, `disableTwofa`, `sendVerificationEmail`, `verifyEmail`, `passkey.*`, and more. See [Multi-method accounts](#multi-method-accounts-passkeys--linked-providers).

### Username: required or optional

`features.usernameMode` decides whether signup collects a username. It defaults
to `'optional'`.

```typescript
createAuth({
  // ...
  features: { usernameMode: 'required' },  // default: 'optional'
});
```

| Mode | `register` | Use it when |
|---|---|---|
| `'optional'` *(default)* | accepts email + password alone, stores `null` | email-first products, where inventing a unique handle before signup is a tax |
| `'required'` | rejects a missing username | the username IS the identity — profile URLs, mentions, ownership checks |

> ⚠️ **The default changed in 0.20.0.** Every earlier release required a
> username unconditionally. If you are username-first, set
> `usernameMode: 'required'` when you upgrade — otherwise signup quietly stops
> asking for one, and because `User.username` is usually `NOT NULL` the first
> such signup fails at the database rather than at validation.

The mode drives the signup schema, so a missing username fails validation and
the client sees a normal field error rather than something thrown deep in
`register`. Both bases are exported if you need them directly: `signupSchema`
(required) and `signupSchemaOptionalUsername`.

Login is unaffected either way — it has always accepted an email **or** a
username as the identifier.

`auth.setUsername` (authed) sets or changes the signed-in account's username
with the same validation and uniqueness check, in both modes. Use it for a
"pick a username" step in settings.

**If you choose `'optional'`**, make your `User.username` column nullable.
`AuthUser` / `CreateUserData` type it `string | null` so the mode is
representable; on the default you never observe a null, but a strict `string`
read may need widening.

## Lifecycle Hooks

```typescript
interface AuthHooks {
  // Registration & Login
  beforeRegister?: (input) => Promise<void>;
  beforeLogin?: (input) => Promise<void>;
  onUserCreated?: (userId, input) => Promise<void>;
  onUserLogin?: (userId, sessionId) => Promise<void>;

  // Sessions
  onSessionCreated?: (sessionId) => Promise<void>;
  onSessionRevoked?: (sessionId, socketId, reason) => Promise<void>;
  afterLogout?: (userId, sessionId, socketId) => Promise<void>;
  onRefresh?: (userId) => Promise<void>;

  // Security
  onPasswordChanged?: (userId) => Promise<void>;
  onEmailVerified?: (userId) => Promise<void>;
  onTwoFaStatusChanged?: (userId, enabled) => Promise<void>;
  onOAuthLinked?: (userId, provider) => Promise<void>;
  onBiometricVerified?: (userId) => Promise<void>;
  getBiometricTimeout?: () => Promise<number | null>;
}
```

## Multi-method accounts (passkeys + linked providers)

One account can hold a password, several passkeys, and both Google and Apple. All additive and opt-in — implement the storage hooks and the matching procedures light up; omit them and behavior is unchanged (single provider, single scalar).

**Passkeys** (`features.passkey`): `auth.passkey.registerOptions` / `registerVerify` create a new account; `auth.passkey.addOptions` / `addVerify` / `list` / `remove` manage a signed-in account's credentials. The package runs the WebAuthn ceremony; you own storage via the **`passkey` adapter** (`config.passkey`, like `deviceAuth`):

```typescript
// PasskeyAdapter
storeChallenge, consumeChallenge, createUser, resolveCredential,
onAuthenticated, has, list, add, remove
```

**Linked OAuth providers** — the **`oauthAccounts` adapter** (`config.oauthAccounts`) lets `auth.oAuthLink` / `auth.oAuthUnlink` attach/detach providers, and `oAuthLogin` resolve any linked provider:

```typescript
// OAuthAccountAdapter
resolve, link, unlink, list
```

When `oauthAccounts` is provided, `resolve` is the source of truth for OAuth sign-in, so `oAuthLogin` no longer rejects a token whose provider differs from the legacy `User.oauthProvider` scalar. Keep the scalar as the primary/creation provider (mirror it into the link table) for backwards compatibility.

**Add a password** to a passwordless (passkey/OAuth) account: `auth.setPassword` — no adapter, it uses the User adapter.

**Prisma? Skip the boilerplate.** Like `createPrismaDeviceAdapter`, the package ships prebuilt Prisma adapters — the credential/link CRUD is generic, so you only wire the app-specific bits:

```ts
import {
  createPrismaOAuthAccountAdapter,
  createPrismaPasskeyAdapter,
} from '@factiii/auth';

createAuthRouter({
  // ...
  oauthAccounts: createPrismaOAuthAccountAdapter(prisma), // fully generic
  passkey: createPrismaPasskeyAdapter(prisma, {
    createUser: async (input) => { /* your user creation + provisioning */ },
    challenge: { storeChallenge, consumeChallenge }, // e.g. Redis with a TTL
  }),
});
```

The `Passkey` and `OAuthAccount` Prisma models ship in the reference schemas (`prisma/schema.*.prisma`). Every unlink/remove is guarded so an account never loses its last sign-in method; `countLoginMethods`, `assertKeepsLoginMethod` and `resolveLoginMethods` are exported (the last drives a username-first login screen).

## OAuth 2.0 provider (let other apps connect to your users)

Off by default. With `features.oauthProvider`, your app becomes an OAuth 2.0 provider: another app (a *client*) sends a user to you, the user approves on your consent page, and the client gets tokens to call your API as that user. This is separate from signing in *with* Google or Apple (`oAuthLogin`).

What it does: authorization code flow with PKCE (S256 required), opaque tokens stored only as SHA-256 hashes, 1-hour access tokens, 60-day refresh tokens that rotate on every use, and RFC 7009 revoke.

```ts
import { createAuthRouter, createPrismaOAuthProviderAdapter } from '@factiii/auth';
import { createOAuthProvider } from '@factiii/auth/oauth-provider';

const authConfig = {
  // ...your existing config
  features: { oauthProvider: true },
  oauthProvider: {
    adapter: createPrismaOAuthProviderAdapter(prisma),
    consentUrl: (requestId) => `/oauth/consent?request=${requestId}`,
    scopes: {
      'posts:write': 'Post to the blog as you',
      'profile:read': 'See your username',
    },
  },
};

export const { router } = createAuthRouter(authConfig); // adds auth.oauth.*
const provider = createOAuthProvider(authConfig);

// Plain Node handlers: Express, http.createServer, anything. No body parser needed.
app.get('/oauth/authorize', provider.authorize);
app.post('/oauth/token', provider.token);
app.post('/oauth/revoke', provider.revoke);
app.get('/oauth/userinfo', provider.userinfo); // needs profile:read → { sub, name }

// Your own API, guarded by a scope. The route reads req.oauth = { userId, clientId, scopes }.
app.post('/v1/posts', provider.requireOAuth('posts:write'), createPost);
```

**Scopes** are yours to name; the description is what your consent page shows. A scope that is not listed, or that the client was not given, is refused with `invalid_scope`.

**Clients.** Register one from your own admin procedure or a script. The secret is returned once and only its hash is kept:

```ts
const { clientId, clientSecret } = await provider.createClient({
  name: 'Factiii',
  redirectUris: ['https://factiii.com/api/greasemoto/callback'],
  scopes: ['posts:write', 'profile:read'],
});
```

Later, `provider.listClients()` (no secrets), `provider.updateClient(id, { name, redirectUris, scopes })`, `provider.rotateClientSecret(id)` (the old secret stops at once, connections carry on with the new one) and `provider.deleteClient(id)` (revokes every connection to it) cover an admin screen. Changing a client's scopes does not change tokens already issued.

Redirect URIs match exactly. For preview deployments an entry may hold one `*` standing for a single host label, e.g. `https://web-*.factiii.org/api/greasemoto/callback`. It never crosses a dot. Put it on a dev client only.

**Consent page.** `/oauth/authorize` checks the request and redirects to `consentUrl(requestId)`. Return an absolute URL (`https://app.example.com/oauth/consent?request=…`) when your API and your web app are on different hosts; a path is enough when they share one. Your page (signed in; if not, sign in and come back to the same URL) calls:

| Procedure | What it does |
|---|---|
| `auth.oauth.pendingRequest({ requestId })` | `{ client: { id, name }, scopes: [{ name, description }], redirectHost }` to show. The request belongs to the first signed-in user who opens it and lasts 10 minutes. |
| `auth.oauth.decide({ requestId, approve })` | `{ redirectUrl }`: send the browser there, approved or not. |
| `auth.oauth.myGrants()` | The user's connected apps: `[{ clientId, clientName, scopes, createdAt, lastUsedAt }]`. |
| `auth.oauth.revokeGrant({ clientId })` | Disconnect one app. |

**Also on `provider`:**

- `verifyAccessToken(token)` returns `{ userId, clientId, scopes }` or `null`. A token stops working as soon as its account is deactivated, banned or deleted. `checkAccessToken(token)` is the same check with the reason for a refusal.
- `authenticate(ctx.headers, scope)` is the same check for a tRPC middleware; it throws `UNAUTHORIZED` (the message is the reason) or `FORBIDDEN`.
- `revokeAllForUser(userId)`: call it when you delete or ban an account.
- `deleteExpired()`: housekeeping, call it from a daily job.

**Things a client must know.** A refresh token works once. Using an old one revokes the whole connection, so a client must send its refreshes one at a time. An authorization code lasts 60 seconds and works once.

**Refresh leeway (optional).** By default there is no grace window: if a client's refresh answer is lost on the way, or it sends two refreshes at once, the connection is revoked and the user has to connect again. `oauthProvider.refreshLeewaySec` (say `30`) honours a refresh token again for that long after it was replaced, with a fresh pair each time. The trade: a stolen refresh token replayed inside the window is not noticed. Leave it at 0 unless your clients hit this.

**Errors a client can act on.** Every error from the token endpoint, userinfo and `requireOAuth` is JSON with the same fields:

```json
{ "error": "invalid_grant", "error_description": "This connection was revoked. The user must connect again.", "error_reason": "grant_revoked", "reconnect": true }
```

`error` is the standard OAuth code. `reconnect` is the one to branch on: `true` means nothing the client holds will work again, so show the user "Reconnect"; `false` means the client can recover by itself. `error_reason` says exactly what happened:

| `error_reason` | Where | What the client does |
|---|---|---|
| `token_expired` | API call, 401 | Refresh, then retry. |
| `token_superseded` | API call, 401 | A refresh already replaced this token: use the newest pair. |
| `insufficient_scope` | API call, 403 | Ask the user for the missing scope. |
| `token_invalid`, `grant_revoked`, `account_unavailable` | API call, 401 | Reconnect. |
| `refresh_token_invalid`, `refresh_token_expired`, `refresh_token_reused`, `grant_revoked`, `account_unavailable` | Refresh | Reconnect. |
| `code_invalid`, `code_expired`, `code_reused`, `redirect_uri_mismatch`, `pkce_failed` | Code exchange | Start the connect flow again. |

`oauthReasonNeedsReconnect(reason)` (from `@factiii/auth/oauth-provider`) is the same rule as `reconnect`, and `provider.checkAccessToken(token)` returns `{ ok: false, reason }` when you answer the client yourself. In tRPC, `provider.authenticate` throws `UNAUTHORIZED` with the reason as its message.

**Telling your own user.** `oauthProvider.onGrantIssued({ userId, clientId, scopes })` runs when a user has connected an app: the moment for a "Factiii was connected to your account" email. `oauthProvider.onGrantRevoked({ userId, clientId, reason })` runs whenever a connection ends: `refresh_token_reused` and `code_replayed` (possible theft, worth an email), `account_unavailable`, `client_revoked`, `user_revoked`, `app_revoked`. Errors it throws are ignored.

**Hardening that is yours to do.**

- Give `oauthProvider.rateLimit` your shared limiter (the same shape as `emailLogin.rateLimit`). It caps `GET /oauth/authorize` at 30 a minute per IP: that is the one endpoint anyone can call without a secret, and each valid call stores a row. Without it, cap the route at your proxy.
- Serve the consent page with `Content-Security-Policy: frame-ancestors 'none'`, so it cannot be framed and clicked through.
- Serve every OAuth endpoint over HTTPS only, and do not add CORS headers to `/oauth/token` or `/oauth/revoke`: they are for a client's server, not a browser.
- Run `provider.deleteExpired()` from a daily job, or expired requests, codes and tokens stay in the tables.
- Clients are confidential (they hold a secret). There is no support for public clients, such as a mobile app or a single-page app calling the token endpoint itself.

**Storage.** With Prisma, add the `OAuthClient`, `OAuthRequest`, `OAuthCode` and `OAuthToken` models from `prisma/schema.*.prisma` (and the two relation fields on `User`) and migrate. With Drizzle, define these four tables in your schema, migrate, and pass them to the adapter:

```ts
import { integer, pgTable, text, timestamp } from 'drizzle-orm/pg-core';
import { createDrizzleOAuthProviderAdapter } from '@factiii/auth/drizzle';

export const oauthClients = pgTable('oauth_clients', {
  id: text('id').primaryKey(),
  secretHash: text('secret_hash').notNull(),
  name: text('name').notNull(),
  redirectUris: text('redirect_uris').notNull(), // space-separated
  scopes: text('scopes').notNull(), // space-separated
  createdAt: timestamp('created_at').notNull(),
});

export const oauthRequests = pgTable('oauth_requests', {
  id: text('id').primaryKey(),
  clientId: text('client_id').notNull(),
  redirectUri: text('redirect_uri').notNull(),
  scopes: text('scopes').notNull(),
  codeChallenge: text('code_challenge').notNull(),
  state: text('state'),
  userId: integer('user_id'),
  expiresAt: timestamp('expires_at').notNull(),
});

export const oauthCodes = pgTable('oauth_codes', {
  codeHash: text('code_hash').primaryKey(),
  familyId: text('family_id').notNull(),
  clientId: text('client_id').notNull(),
  userId: integer('user_id').notNull().references(() => users.id, { onDelete: 'cascade' }),
  scopes: text('scopes').notNull(),
  codeChallenge: text('code_challenge').notNull(),
  redirectUri: text('redirect_uri').notNull(),
  expiresAt: timestamp('expires_at').notNull(),
  usedAt: timestamp('used_at'),
});

export const oauthTokens = pgTable('oauth_tokens', {
  id: text('id').primaryKey(),
  familyId: text('family_id').notNull(),
  clientId: text('client_id').notNull(),
  userId: integer('user_id').notNull().references(() => users.id, { onDelete: 'cascade' }),
  scopes: text('scopes').notNull(),
  accessTokenHash: text('access_token_hash').notNull().unique(),
  refreshTokenHash: text('refresh_token_hash').notNull().unique(),
  accessExpiresAt: timestamp('access_expires_at').notNull(),
  refreshExpiresAt: timestamp('refresh_expires_at').notNull(),
  grantedAt: timestamp('granted_at').notNull(),
  createdAt: timestamp('created_at').notNull(),
  lastUsedAt: timestamp('last_used_at'),
  replacedAt: timestamp('replaced_at'),
  revokedAt: timestamp('revoked_at'),
});
// Worth indexing: oauthTokens (familyId) and (userId, clientId).

const adapter = createDrizzleOAuthProviderAdapter(db, {
  oauthClients, oauthRequests, oauthCodes, oauthTokens,
});
```

The property names (`secretHash`, `familyId`, …) must be exactly these; the table and column names in the database are yours.

`createAuthRouter` and `createOAuthProvider` take the same config object and keep no state of their own (everything is in the adapter), so build each once at startup. For tests and local runs there is `createMemoryOAuthProviderAdapter()` from `@factiii/auth/oauth-provider`.

## CLI

```bash
npx @factiii/auth init     # Copy Prisma schema to your project
npx @factiii/auth schema   # Print schema path for manual copying
npx @factiii/auth doctor   # Check setup for common issues
npx @factiii/auth help     # Show help
```

## License

MIT
