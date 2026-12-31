import { TRPCError } from '@trpc/server';
import { z } from 'zod';

import { OAuthProviderService, OAuthRequestNotFoundError } from '../oauthProvider/service';
import { type AuthProcedure } from '../types/trpc';
import type { ResolvedAuthConfig } from '../utilities/config';

const requestIdSchema = z.object({ requestId: z.string().min(1).max(200) });

/**
 * Factory for the signed-in half of the OAuth provider: the consent page
 * (`pendingRequest`, `decide`) and the connected-apps list (`myGrants`,
 * `revokeGrant`). Mounted as `auth.oauth.*`. The HTTP endpoints a client calls
 * (authorize, token, revoke, userinfo) are in `@factiii/auth/oauth-provider`.
 */
export class OAuthProviderProcedureFactory {
  private service: OAuthProviderService | undefined;

  constructor(
    private config: ResolvedAuthConfig,
    private authProcedure: AuthProcedure
  ) {}

  private getService(): OAuthProviderService {
    if (!this.config.features.oauthProvider || !this.config.oauthProvider) {
      throw new TRPCError({ code: 'NOT_FOUND' });
    }
    this.service ??= new OAuthProviderService({
      database: this.config.database,
      oauthProvider: this.config.oauthProvider,
    });
    return this.service;
  }

  /** One answer for a request that is missing, expired, or someone else's. */
  private async orNotFound<T>(work: () => Promise<T>): Promise<T> {
    try {
      return await work();
    } catch (error) {
      if (error instanceof OAuthRequestNotFoundError) {
        throw new TRPCError({ code: 'NOT_FOUND', message: error.message });
      }
      throw error;
    }
  }

  createOAuthProviderProcedures() {
    return {
      pendingRequest: this.pendingRequest(),
      decide: this.decide(),
      myGrants: this.myGrants(),
      revokeGrant: this.revokeGrant(),
    };
  }

  /** Who is asking and for what, so the consent page trusts nothing in its URL. */
  private pendingRequest() {
    return this.authProcedure.input(requestIdSchema).query(({ ctx, input }) => {
      const service = this.getService();
      return this.orNotFound(() => service.pendingRequest(input.requestId, ctx.userId));
    });
  }

  /** The user's answer. Returns the URL to send the browser to, either way. */
  private decide() {
    return this.authProcedure
      .input(requestIdSchema.extend({ approve: z.boolean() }))
      .mutation(({ ctx, input }) => {
        const service = this.getService();
        return this.orNotFound(() => service.decide(input.requestId, ctx.userId, input.approve));
      });
  }

  private myGrants() {
    return this.authProcedure.query(({ ctx }) => this.getService().myGrants(ctx.userId));
  }

  private revokeGrant() {
    return this.authProcedure
      .input(z.object({ clientId: z.string().min(1).max(200) }))
      .mutation(async ({ ctx, input }) => {
        await this.getService().revokeGrant(ctx.userId, input.clientId);
        return { success: true };
      });
  }
}
