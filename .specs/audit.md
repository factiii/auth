# Security audit

Every `pnpm` override in this repo, every version that must not drop back, and **why**, so the reasons survive PR review. It also lists what to check by hand in an audit, beyond `pnpm audit`. Covers the published package `@factiii/auth`. Overrides live in `package.json` → `pnpm.overrides`.

This file describes the current state only: delete a row when its override goes. Git and the audit commit's message hold past passes and the counts.

**An override is the last resort.** Bump the parent first. Most findings are a direct dependency that is behind, and raising it retires the override.

Last pass: **2026-12-31**, with the OAuth provider (1.2.0) on the branch. With every override removed and each range updated: 2 findings, both high and both dev-only (`effect`, `mysql2`, through the Prisma CLI). Prisma 7 is still at 7.10.1 and fixes neither, so both overrides stay: 2 → **0**. `pnpm audit --prod`: clean. The OAuth provider adds no dependency. By hand, in the new code: two refreshes sent at once could leave one new token pair alive after the grant was revoked (fixed, with a test); a client secret could not be rotated or a client removed (added); `GET /oauth/authorize` had no cap (optional `oauthProvider.rateLimit` added). CI fails on any finding, and Dependabot opens weekly update PRs.

## Process

**Always worth running**, even when `pnpm-lock.yaml` is unchanged. New advisories get published against versions already in the lockfile.

Fast path: `pnpm audit` and `pnpm audit --prod`. If neither shows anything beyond the Parked list below, the pass is done.

Full pass:
1. Remove ALL overrides from the root `package.json`.
2. `pnpm install --no-frozen-lockfile`, then `pnpm update -r` (latest within each declared range).
3. **Revert any range `pnpm update -r` raised in a published package's `dependencies` or `peerDependencies`** unless the raise is the security fix. Those ranges are what consumers install; don't change them for nothing. Raised `devDependencies` floors can stay.
4. `pnpm audit` — note what is still vulnerable. For each finding: `pnpm why <pkg>`, or read the paths in `pnpm audit --json`.
5. Fix in this order: bump the direct dependency (a raised range, recorded under *Direct dependency floors*); else a **scoped** override (`"parent>pkg"`) for a same-major bump; else park it.
6. `pnpm install && pnpm audit && pnpm audit --prod`.
7. `pnpm build && pnpm test && pnpm typecheck && pnpm lint`.
8. Update this file: rows, pass date and counts.

**Don't override** when: a major version jump is needed, the package is dev-only with no exposure, or it is a direct dependency (upgrade it instead). Exceptions need a row below saying why the major is safe.

### Exposure: the line that matters

`pnpm audit --prod` is what consumers inherit. Only `dependencies` ship (`files`: `bin`, `dist`, `prisma`). devDependencies (eslint, jest, vitest, vite, tsup, prisma CLI, changesets) run only here and in CI. Treat any `--prod` finding as release-blocking. Treat a dev-only finding by what it runs on: CI and dev machines read only our own code.

## Current overrides

| Package | Floor | Source chain | Why it can't float | Exposure | Remove when |
|---|---|---|---|---|---|
| `@prisma/config>effect` | `^3.22.4` | auth (dev) → `prisma` → `@prisma/config` → effect | `@prisma/config@7.10.1` pins `effect` **exactly** at `3.20.0`. `<=3.22.0` has a ReDoS in `Schema.TemplateLiteral` (GHSA-7589-6fvf-x4pw, high). Same major. The factiii app carries the same override. | Dev: the Prisma CLI reads only our schema files | A Prisma release pins `effect >=3.22.1` |
| `prisma>mysql2` | `^3.25.0` | auth (dev) → `prisma` → mysql2 | `prisma@7.10.1` pins `mysql2` **exactly** at `3.24.4`. `<=3.24.6` allows SQL injection when the server runs in `NO_BACKSLASH_ESCAPES` mode (GHSA-f763-mv98-7rv9, high). Same major. The runner carries the same override. | Dev: the Prisma CLI; auth's tests and e2e use Postgres and never open a MySQL connection | A Prisma 7 release pins `mysql2 >=3.25.0`, or auth moves to Prisma 8 (`8.0.1` pins `3.26.1`; a major, and it still pins `effect 3.20.0`) |

## Direct dependency floors

Ranges raised instead of overriding. A downgrade below the floor reopens the advisory. "Retires" names an override the bump made unnecessary.

| Package | Floor | Where | Why | Retires |
|---|---|---|---|---|
| `prisma`, `@prisma/client`, `@prisma/adapter-pg` | `7.10.1` | auth (dev) | Older releases pin vulnerable `deepmerge-ts` and `mysql2` exactly. | `deepmerge-ts`, `mysql2` overrides |
| `tsup` | `^9.0.0` | auth (dev) | tsup 8 declared `esbuild ^0.27`, whose `>=0.27.3 <0.28.1` lets the dev server read arbitrary files on Windows (GHSA-g7r4-m6w7-qqqr). tsup 9 declares `^0.28.2`. Its output is the same as 8's (same exports in every entry, `index.mjs` byte for byte). It needs Node `^22.18` to build, which CI and release have; consumers' `engines` are unaffected. | `esbuild` override |
| `eslint` | `^10.17.0` | auth (dev) | eslint 8 is end-of-life and pulled `glob` 7 through `file-entry-cache` → `flat-cache` → `rimraf`. auth's `eslint.config.js` was already a flat config, so 10 needed no config change; a rule violation still fails lint. | parked `glob` 7 |
| `zod` | `^4.6.7` | auth (dev) | Memory exhaustion validating oversized constrained input (`<4.6.6`, high). The **peer** range stays `>=4.3.6 <5`, because consumers bring their own zod (see *Consumer notes*). | |
| `vite` | `^7.3.8` | auth (dev, e2e) | Dev-server file-access advisories (`<=7.3.6`). | |
| `vitest` | `^4.1.12` | auth (dev) | `@vitest/mocker` code injection through unauthenticated manual-mock registration, and a Windows path traversal. | |
| `react-router-dom` | `^7.18.7` | auth (dev, e2e client) | DoS, prototype pollution and XSS (`<7.18.5`). | |
| `@typescript-eslint/*` | `^8.75.0` | auth (dev) | Moves `minimatch` and `brace-expansion` off the ReDoS versions. | |
| `@changesets/cli` | `^3.2.0` | root (dev) | Older releases carry `launch-editor` (command injection) and `shell-quote` `<1.11.0` (critical, `quote()` injection). | |

## Floated via lockfile refresh

Fixes that landed within a range, with **no override behind them**. An unfrozen install or a regenerated lockfile can pin them old again, so re-run `pnpm audit` after either.

`fast-uri` (prisma → ajv), `source-map-js` (tsup → postcss), `cross-spawn` (eslint), `brace-expansion` (eslint, typescript-eslint), all **dev**.

## Parked

None. Park a finding here only when no fix exists without a breaking change, with its path and why it can wait.

## Consumer notes

What apps using these packages need to know. The factiii app is the main one.

- **zod is a peer.** `@factiii/auth`'s validators run on the app's zod copy. Apps should be on `>=4.6.6` (factiii: `4.6.7`). Don't raise the peer floor just to push this, because that breaks installs. Do raise it if a fix needs zod API changes.
- **SimpleWebAuthn major.** `@factiii/auth` declares `@simplewebauthn/server ^13.3.3`, and the factiii app overrides it to `^14.1.0` (`@factiii/auth>@simplewebauthn/server`) so there's one copy. Moving auth to `^14` retires that override, but v14 needs Node `>=22` and auth's `engines` says `>=18`. Decide both together.
- `@factiii/auth` is an **exact pin** in factiii's `apps/server/package.json`. Read the CHANGELOG before bumping.

## What to check beyond `pnpm audit`

The security properties of `@factiii/auth`. Changes to any of these need a review and a test. An audit checks each one still holds.

- **JWT**: `verify` pins `algorithms: ['HS256']` (`src/utilities/jwt.ts`), so no `none` and no algorithm confusion. The secret comes from config, never a default.
- **Secret comparisons** (OTPs, codes, signed cookies) use `crypto.timingSafeEqual`, never `===`. This includes TOTP codes (`verifyTotp` in `src/utilities/totp.ts`), which also checks every step without an early return. To check: `grep -rnE "(code|otp|secret|signature|hash)[A-Za-z]* *(===|!==)" src`.
- **Passwords**: bcryptjs, 10 rounds by default (`src/utilities/password.ts`). Don't lower it.
- **TOTP**: SHA1, 6 digits, 30 s, ±1 step. New secrets are 160 bits (32 Base32 characters). Older 80-bit (16-character) secrets must keep verifying, because users' authenticator apps hold them. The otpauth URL sets no `algorithm`/`digits`/`period`, so apps use those defaults. `tests/totpCompat.test.ts` (PR #50) holds this against an independent RFC 6238 implementation. Any change to `src/utilities/totp.ts` or to `totp-generator` must keep it passing.
- **2FA recovery**: the emailed 2FA reset stays (Jon's call: don't lock people out). `twoFaReset` needs the password and sends a 6-digit code to the account's email, valid for `tokenSettings.otpValidityMs` (15 min). Since 1.0.2, both steps refuse an account whose email isn't confirmed when `features.emailVerification` is on (a password reset confirms it). `twoFaResetVerify` allows 5 tries per username per 15 minutes (since 1.1.0). Don't add a path that skips the password or the email.
- **Password reset**: a used link confirms the email, because the link only goes to that inbox. Reset tokens are single-use and expire (`tokenSettings.passwordResetExpiryMs`), and every session is revoked on reset. An app that changes a user's email must call `passwordReset.deleteAllByUserId`, or an old link could confirm the new address.
- **Cookies**: the auth cookie is `HttpOnly` with explicit `SameSite`. The client cookie is not HttpOnly and holds no secret, only HMAC-signed metadata. Apps must set `cookieSettings.domain`.
- **Answers that leak accounts**: password reset and email sign-in give one answer for every address (PR #48). Since 1.1.0, `login` and `twoFaReset` check the password before anything else and answer `FORBIDDEN "Invalid credentials."` for a missing account, a wrong password and an account that signs in another way, with a bcrypt compare on every path (`comparePasswordOrDummy`) so the timing matches. "Banned" and "deactivated" come only after the right password. `twoFaResetVerify` answers an unknown username and a wrong code alike. `tests/loginEnumeration.test.ts` and `tests/twoFaReset.test.ts` hold this. Any new unauthenticated procedure must give one answer.
- **Code guessing**: every code an unauthenticated caller can try is capped. Email sign-in has its own limits; the login 2FA step allows 10 codes per account per 15 minutes on every path, password login included (`twoFa/deviceStep.ts`); the 2FA reset code allows 5. They count through `emailLogin.rateLimit` when the app gives one; otherwise in the server process (`utilities/memoryRateLimit.ts`), which caps each process separately. An app running several processes should pass its shared limiter. Any new code check needs a cap.
- **OAuth provider** (`src/oauthProvider/`, off unless `features.oauthProvider`; the design is `.spec/oauth-provider.md`). `tests/oauthProvider.test.ts` holds each of these:
  - **Nothing in the clear.** Client secrets, authorization codes, access and refresh tokens are 256 random bits, stored only as SHA-256 hex. Client secrets are compared with `crypto.timingSafeEqual`, and an unknown client is hashed and compared too.
  - **PKCE S256 is required** for every client; `plain` and a missing challenge are refused.
  - **Redirect URIs.** `/authorize` checks the client and the redirect URI before anything else and never redirects to an unregistered address. Matching is exact; the one wildcard stands for a single host label (`[a-z0-9-]+`) and needs two fixed labels after it. Registration refuses http (except localhost), fragments and credentials.
  - **Once-only writes are atomic.** Binding a consent request to a user, using a code and replacing a refresh token are each one conditional statement in the adapter (`bindRequestUser`, `markCodeUsed`, `markTokenReplaced`). A custom adapter that reads then writes reopens the races.
  - **Reuse revokes.** A replayed code revokes the tokens it issued. A reused refresh token revokes the whole family, except inside `refreshLeewaySec` when the app opted in (default 0). After a refresh the code looks at the old row again, so a refresh that lost the race cannot leave a live pair behind.
  - **Consent.** The consent URL carries only a request id. A request belongs to the first signed-in user who opens it; missing, expired and someone else's all answer NOT_FOUND. Only that user can decide, once.
  - **Tokens and accounts.** `checkAccessToken` reads the account on every call: `DEACTIVATED`, `BANNED`, `DELETED` and a missing user are refused, before any revoke. Bearer tokens never mint a session and the auth guard never reads `Authorization`.
  - **One answer across clients.** A code or token that is unknown and one that is another client's get the same answer. `error_reason` detail is only given to a client that authenticated, or to the holder of the token in question.
  - **App-side duties** (in the README): pass `oauthProvider.rateLimit` or cap `/oauth/authorize` at the proxy; `frame-ancestors 'none'` on the consent page; HTTPS; no CORS on `/oauth/token`; run `deleteExpired` daily.
- **Session ends on a security event.** A password change, a password reset and turning 2FA on (both modes; standard mode since 1.2.0) end every other session of the account. `e2e/tests/token-security.spec.ts` and `tests/twoFaEnable.test.ts` hold this.
- **Automatic watch.** CI runs `pnpm audit` on every PR, and any finding fails it. The `e2e` job runs the Playwright suite against Postgres on every PR. `.github/dependabot.yml` opens weekly PRs for npm and GitHub Actions. Dependabot alerts and security updates, secret scanning with push protection, and private vulnerability reporting are on (`gh api repos/factiii/auth` → `security_and_analysis`). `main` and release tags cannot be force-pushed or deleted (repository rulesets). `main` does not require a pull request, because the release workflow pushes the version commit itself and GitHub Actions cannot be given a ruleset bypass. A Dependabot PR to a dependency the packages ship needs a changeset before it releases anything.

## Open findings

Found in an audit and not fixed yet. Each needs a decision and its own PR. Delete the row when it's fixed.

| Found | Where | Finding | Suggested fix |
|---|---|---|---|
| 2026-12-31 | `e2e/` | The Playwright suite drives sign-up, login, sessions, 2FA and password flows in a real browser (CI job `e2e`), but has no test for the OAuth provider: the e2e server has no OAuth tables or consent page. The provider is covered by `tests/oauthProvider.test.ts` and by GreaseMoto's preview. | Add the four models, a consent page and a client to `e2e/`, then a spec for connect, refresh and revoke. |
| 2026-12-31 | `src/oauthProvider/` | Limits left out of 1.2.0: no public clients, no discovery document (RFC 8414), no `iss` in the authorization response (RFC 9207), no ceiling on how long a grant can be kept alive by refreshing. None is a hole with today's single confidential client per app pair. | Add when a second provider or a mobile client appears. |
| 2026-12-15 | `src/procedures/twoFa/deviceStep.ts`, `twoFa/shared.ts` | The in-process fallback limiter counts per process. factiii runs an API process with a standby, so without a shared limiter the effective cap is per process. factiii is covered wherever email sign-in is on (production sets `EMAIL_LOGIN_PEPPER`): it passes its Redis limiter as `emailLogin.rateLimit`. A factiii environment without the pepper falls back to the per-process count. | None needed for factiii. Other apps: configure `emailLogin.rateLimit`, or add a top-level `rateLimit` option if an app without email sign-in needs a shared one. |
