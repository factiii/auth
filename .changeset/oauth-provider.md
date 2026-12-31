---
'@factiii/auth': minor
---

New, off by default: an app can act as an OAuth 2.0 provider, so other apps can connect to its users' accounts.

- `features.oauthProvider` plus `oauthProvider: { adapter, consentUrl, scopes }` on the auth config. `createAuthConfig` refuses to start when the feature is on and a piece is missing.
- New export `@factiii/auth/oauth-provider`: `createOAuthProvider(config)` returns plain Node handlers (`authorize`, `token`, `revoke`, `userinfo`), `requireOAuth(scope)` for REST routes, `authenticate(headers, scope)` for tRPC, `verifyAccessToken`, `createClient`, `revokeAllForUser` and `deleteExpired`.
- New procedures `auth.oauth.pendingRequest`, `decide`, `myGrants` and `revokeGrant` for the consent page and a connected-apps list.
- Authorization code flow with PKCE (S256 required). Tokens, codes and client secrets are stored only as SHA-256 hashes. Access tokens last 1 hour; refresh tokens last 60 days and rotate on every use, and a reused one revokes the whole grant. Codes last 60 seconds and work once.
- Optional `oauthProvider.refreshLeewaySec` (default 0): a refresh token replaced less than that long ago is honoured again, so a lost refresh answer or two refreshes at once do not cost the user the connection.
- Every error body carries `error_reason` (for example `token_expired`, `grant_revoked`, `refresh_token_reused`) and `reconnect: true | false`, so a client can tell "refresh and retry" from "ask the user to connect again". `oauthReasonNeedsReconnect` and `provider.checkAccessToken` give the same answer in code.
- Optional `oauthProvider.onGrantRevoked({ userId, clientId, reason })`, called whenever a connection ends, so the app can tell its user.
- Client management: `provider.listClients`, `updateClient`, `rotateClientSecret` and `deleteClient` (which revokes every connection to the client).
- Optional `oauthProvider.onGrantIssued`, called when a user connects an app, and optional `oauthProvider.rateLimit`, which caps `GET /oauth/authorize` per IP.
- Redirect URIs match exactly; a client entry may hold one `*` for a single host label (preview deployments).
- Storage: `createPrismaOAuthProviderAdapter` with four new reference models (`OAuthClient`, `OAuthRequest`, `OAuthCode`, `OAuthToken`), `createDrizzleOAuthProviderAdapter` from `@factiii/auth/drizzle` (table definitions are in the README), and `createMemoryOAuthProviderAdapter` for tests.

Nothing changes for an app that does not turn the feature on, and no existing table changes. See "OAuth 2.0 provider" in the README.
