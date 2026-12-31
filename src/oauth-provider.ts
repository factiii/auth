/**
 * `@factiii/auth/oauth-provider` — the server-only half of the OAuth 2.0
 * provider: the HTTP endpoints a client calls, and the pieces that guard the
 * app's own API with the tokens it issued.
 *
 * ```ts
 * const provider = createOAuthProvider(authConfig); // the same config as createAuthRouter
 * app.get('/oauth/authorize', provider.authorize);
 * app.post('/oauth/token', provider.token);
 * app.post('/oauth/revoke', provider.revoke);
 * app.get('/oauth/userinfo', provider.userinfo);
 * app.post('/v1/posts', provider.requireOAuth('posts:write'), handler); // req.oauth
 * ```
 *
 * The consent page and the connected-apps list are tRPC procedures on the auth
 * router (`auth.oauth.*`), switched on by `features.oauthProvider`.
 */
import { TRPCError } from '@trpc/server';
import type { IncomingHttpHeaders } from 'http';

import { createPrismaAdapter } from './adapters/prismaAdapter';
import { bearerToken, createOAuthHandlers } from './oauthProvider/handlers';
import {
  OAuthProviderService,
  type OAuthAccess,
  type OAuthAccessCheck,
} from './oauthProvider/service';
import type { AuthConfig } from './types/config';

export type {
  OAuthClientChanges,
  OAuthClientRecord,
  OAuthCodeRecord,
  OAuthGrantFilter,
  OAuthProviderAdapter,
  OAuthRequestRecord,
  OAuthTokenRecord,
} from './adapters/oauthProvider';
export { createPrismaOAuthProviderAdapter } from './adapters/prismaOAuthProvider';
export type { OAuthHandler, OAuthMiddleware, OAuthRequest } from './oauthProvider/handlers';
export { createMemoryOAuthProviderAdapter } from './oauthProvider/memoryAdapter';
export type {
  OAuthAccess,
  OAuthAccessCheck,
  OAuthClientInfo,
  OAuthErrorReason,
  OAuthGrant,
  OAuthGrantRevokedEvent,
  OAuthRevokeReason,
  OAuthPendingRequest,
  OAuthTokenResponse,
} from './oauthProvider/service';
export {
  assertRegistrableRedirectUri,
  OAuthError,
  oauthReasonNeedsReconnect,
  redirectUriMatches,
} from './oauthProvider/service';
export type { OAuthProviderConfig } from './types/config';

/** The parts of AuthConfig the provider reads. Passing the whole config is fine. */
export type OAuthProviderInput = Pick<AuthConfig, 'database' | 'prisma' | 'oauthProvider'>;

export function createOAuthProvider(config: OAuthProviderInput) {
  if (!config.oauthProvider) {
    throw new Error('@factiii/auth: createOAuthProvider needs `oauthProvider` config.');
  }
  if (!config.database && !config.prisma) {
    throw new Error(
      '@factiii/auth: Provide either a `database` adapter or a `prisma` client in config.'
    );
  }
  const service = new OAuthProviderService({
    database: config.database ?? createPrismaAdapter(config.prisma),
    oauthProvider: config.oauthProvider,
  });
  const adapter = config.oauthProvider.adapter;

  return {
    ...createOAuthHandlers(service, { rateLimit: config.oauthProvider.rateLimit }),

    /**
     * `{ userId, clientId, scopes }` for a valid access token, else null. A
     * token stops working at once when its account is deactivated, banned or
     * deleted, before anything is revoked.
     */
    verifyAccessToken: (accessToken: string): Promise<OAuthAccess | null> =>
      service.verifyAccessToken(accessToken),

    /**
     * The same check, but a refusal says why: `{ ok: false, reason }`. Use it
     * when you answer the client yourself and want it to know whether to
     * refresh or to ask the user to connect again.
     */
    checkAccessToken: (accessToken: string): Promise<OAuthAccessCheck> =>
      service.checkAccessToken(accessToken),

    /**
     * The same check for a tRPC route, from the request headers. Throws
     * UNAUTHORIZED for a bad token and FORBIDDEN for a missing scope:
     *
     * ```ts
     * const postsProcedure = t.procedure.use(async ({ ctx, next }) =>
     *   next({ ctx: { ...ctx, oauth: await provider.authenticate(ctx.headers, 'posts:write') } })
     * );
     * ```
     */
    async authenticate(headers: IncomingHttpHeaders, scope: string): Promise<OAuthAccess> {
      const presented = bearerToken(headers.authorization);
      const check = await service.checkAccessToken(presented ?? '');
      // The message is the reason (`token_expired`, `grant_revoked`, …), so the
      // caller can tell "refresh" from "connect again".
      if (!check.ok) throw new TRPCError({ code: 'UNAUTHORIZED', message: check.reason });
      if (!check.access.scopes.includes(scope)) {
        throw new TRPCError({ code: 'FORBIDDEN', message: 'insufficient_scope' });
      }
      return check.access;
    },

    /**
     * Register a client. Returns the secret once; only its hash is stored. Call
     * it from your own admin procedure or a script.
     */
    createClient: (input: { name: string; redirectUris: string[]; scopes: string[] }) =>
      service.createClient(input),

    /** Every registered client, without secrets. For an admin screen. */
    listClients: () => service.listClients(),

    /** Change a client's name, redirect URIs or scopes. */
    updateClient: (
      clientId: string,
      changes: { name?: string; redirectUris?: string[]; scopes?: string[] }
    ) => service.updateClient(clientId, changes),

    /** Replace a client's secret (it leaked, or on a schedule). Returns the new one once. */
    rotateClientSecret: (clientId: string) => service.rotateClientSecret(clientId),

    /** Remove a client and revoke every connection to it. */
    deleteClient: (clientId: string) => service.deleteClient(clientId),

    /** Disconnect every app from a user. Call it when an account is deleted or banned. */
    revokeAllForUser: (userId: number): Promise<void> => service.revokeAllForUser(userId),

    /** Housekeeping: delete rows that expired before `before` (default: now). */
    async deleteExpired(before: Date = new Date()): Promise<void> {
      await adapter.deleteExpired?.(before);
    },
  };
}

export type OAuthProvider = ReturnType<typeof createOAuthProvider>;
