import { TRPCError } from '@trpc/server';
import { z } from 'zod';

import { type ClientCookiePayload } from '../types';
import { type AuthProcedure, type BaseProcedure } from '../types/trpc';
import { assertCanMintSession } from '../utilities/accountStatus';
import { detectBrowser } from '../utilities/browser';
import { sameIdentifier } from '../utilities/emailMatch';
import { issueEmailLoginAttempt, logEmailSendFailure, padToResponseFloor } from './emailLogin';
import { runDeviceStep } from './twoFa/deviceStep';
import type { ResolvedAuthConfig } from '../utilities/config';
import { clearAuthCookies, setAuthCookies } from '../utilities/cookies';
import {
  carryDeviceTwoFaSecret,
  issueAuthCookies,
  revokeDeviceSessionsForUser,
} from '../utilities/issueCookies';
import { createAuthToken } from '../utilities/jwt';
import { comparePassword, hashPassword } from '../utilities/password';
import type { EmailLoginAppConfig, UsernameMode } from '../types/config';
import type { ExtendedSignupHookInput, SchemaExtensions } from '../types/hooks';
import {
  changePasswordSchema,
  checkPasswordResetSchema,
  endAllSessionsSchema,
  requestPasswordResetSchema,
  resetPasswordSchema,
  usernameSchema,
  type CreatedSchemas,
  type SignupSchemaInput,
  type LoginSchemaInput,
} from '../validators';

/**
 * The one answer a password reset request gets, whatever happened. A different
 * answer for "no account", "no password" or "no email" would tell anyone who asks
 * whether an address has an account.
 */
const RESET_REQUEST_ANSWER = 'If an account exists with that email, we sent a link.';

/**
 * Factory for core authentication procedures: register, login, logout,
 * token refresh, session management, and password reset flows.
 */
export class BaseProcedureFactory<
  TExtensions extends SchemaExtensions = {},
  TMode extends UsernameMode = 'optional',
> {
  constructor(
    private config: ResolvedAuthConfig,
    private procedure: BaseProcedure,
    private authProcedure: AuthProcedure
  ) {}

  /** Build a client cookie payload, merging app-provided extra fields if configured. */
  private async buildClientPayload(userId: number, updatedAt: Date): Promise<ClientCookiePayload> {
    const base: ClientCookiePayload = { userId, updatedAt: updatedAt.toISOString() };
    if (this.config.getClientCookiePayload) {
      const extra = await this.config.getClientCookiePayload(userId);
      return { ...base, ...extra };
    }
    return base;
  }

  /** Returns all base auth procedures to be merged into the router. */
  createBaseProcedures(schemas: CreatedSchemas<TExtensions, TMode>) {
    return {
      register: this.register(schemas.signup),
      login: this.login(schemas.login),
      logout: this.logout(),
      refresh: this.refresh(),
      endAllSessions: this.endAllSessions(),
      changePassword: this.changePassword(),
      setPassword: this.setPassword(),
      setUsername: this.setUsername(),
      sendPasswordResetEmail: this.sendPasswordResetEmail(),
      checkPasswordReset: this.checkPasswordReset(),
      resetPassword: this.resetPassword(),
    };
  }

  private register(schema: CreatedSchemas<TExtensions, TMode>['signup']) {
    return this.procedure.input(schema).mutation(async ({ ctx, input }) => {
      const typedInput = input as SignupSchemaInput<TExtensions, TMode>;
      const { username, email, password } = typedInput;
      const userAgent = ctx.headers['user-agent'];

      if (!userAgent) {
        throw new TRPCError({
          code: 'BAD_REQUEST',
          message: 'User agent not found',
        });
      }

      if (this.config.hooks?.beforeRegister) {
        // The hook's `username` is typed `string` for every mode, because
        // widening it would break the username-first consumers that read it.
        // Under `usernameMode: 'optional'` the field can genuinely be absent,
        // which is why AuthHooks.beforeRegister documents the caveat.
        await this.config.hooks.beforeRegister(typedInput as ExtendedSignupHookInput<TExtensions>);
      }

      // Guarded rather than unconditional because usernameMode decides whether
      // one is here at all. Under 'required' the signup schema has already
      // rejected a missing username, so this always runs; under 'optional' an
      // account can skip it and hold null, which no lookup should ever match.
      // See AuthFeatures.usernameMode.
      if (username) {
        const usernameCheck = await this.config.database.user.findByUsernameInsensitive(username);

        if (usernameCheck && sameIdentifier(usernameCheck.username, username)) {
          throw new TRPCError({
            code: 'CONFLICT',
            message: 'An account already exists with that username.',
          });
        }
      }

      const emailMatch = await this.config.database.user.findByEmailInsensitive(email);
      // Exact, so a look-alike address (`j_hn@…` for `john@…`) is not taken for this one.
      const emailCheck = emailMatch && sameIdentifier(emailMatch.email, email) ? emailMatch : null;

      if (emailCheck) {
        throw new TRPCError({
          code: 'CONFLICT',
          message: 'An account already exists with that email.',
        });
      }

      const hashedPassword = await hashPassword(password);

      const user = await this.config.database.user.create({
        username: username ?? null,
        email,
        password: hashedPassword,
        status: 'ACTIVE',
        tag: this.config.features.biometric ? 'BOT' : 'HUMAN',
        emailVerificationStatus: 'UNVERIFIED',
        verifiedHumanAt: null,
      });

      if (this.config.hooks?.onUserCreated) {
        await this.config.hooks.onUserCreated(user.id, typedInput);
      }

      const extraSessionData = this.config.hooks?.getSessionData
        ? await this.config.hooks.getSessionData(typedInput)
        : {};

      const session = await this.config.database.session.create({
        userId: user.id,
        browserName: detectBrowser(userAgent),
        socketId: null,
        ...extraSessionData,
      });

      if (this.config.hooks?.onSessionCreated) {
        await this.config.hooks.onSessionCreated(session.id, typedInput);
      }

      await issueAuthCookies(this.config, {
        ctx,
        session,
        updatedAt: new Date(),
        verifiedHumanAt: null,
      });

      return {
        success: true,
        user: { id: user.id, email: user.email, username: user.username },
      };
    });
  }

  private login(schema: CreatedSchemas<TExtensions, TMode>['login']) {
    return this.procedure.input(schema).mutation(async ({ ctx, input }) => {
      const typedInput = input as LoginSchemaInput<TExtensions>;
      const { username, password, code } = typedInput;
      const userAgent = ctx.headers['user-agent'];

      if (!userAgent) {
        throw new TRPCError({
          code: 'BAD_REQUEST',
          message: 'User agent not found',
        });
      }

      if (this.config.hooks?.beforeLogin) {
        await this.config.hooks.beforeLogin(typedInput);
      }

      const found = await this.config.database.user.findByEmailOrUsernameInsensitive(username);
      // Re-checked here as well as in the adapter: a row whose email and username
      // both differ from what was typed is not this account.
      const user =
        found && (sameIdentifier(found.email, username) || sameIdentifier(found.username, username))
          ? found
          : null;

      if (!user) {
        throw new TRPCError({
          code: 'FORBIDDEN',
          message: 'Invalid credentials.',
        });
      }

      if (user.status === 'DEACTIVATED') {
        throw new TRPCError({
          code: 'FORBIDDEN',
          message: 'Your account has been deactivated.',
        });
      }

      if (user.status === 'BANNED') {
        throw new TRPCError({
          code: 'FORBIDDEN',
          message: 'Your account has been banned.',
        });
      }

      if (!user.password) {
        // Passwordless account — tell the user exactly which method to use.
        const providers = this.config.oauthAccounts
          ? await this.config.oauthAccounts.list(user.id)
          : [];
        if (providers.length > 0) {
          const names = providers.map((p) => (p === 'GOOGLE' ? 'Google' : 'Apple')).join(' or ');
          throw new TRPCError({
            code: 'FORBIDDEN',
            message: `This account uses ${names} sign-in. Please continue with ${names}.`,
          });
        }
        const hasPasskey = this.config.passkey ? await this.config.passkey.has(user.id) : false;
        throw new TRPCError({
          code: 'FORBIDDEN',
          message: hasPasskey
            ? 'This account uses a passkey. Please sign in with your passkey.'
            : 'This account has no password. Please sign in with the method you used to sign up.',
        });
      }

      const isMatch = await comparePassword(password, user.password);
      if (!isMatch) {
        throw new TRPCError({
          code: 'FORBIDDEN',
          message: 'Invalid credentials.',
        });
      }

      // Status rules beyond the two above — e.g. a consumer's DELETED grace window —
      // after the password, so they tell nothing to someone without it.
      await assertCanMintSession(this.config, user, { firstFactor: 'PASSWORD', ip: ctx.ip });

      // A password is an INBOX factor (email can reset it), so an account with 2FA
      // on owes a DEVICE step. The same gate runs at every mint site
      // (twoFa/deviceStep.ts); `code` answers it, and a wrong one throws there.
      const step = await runDeviceStep(this.config, {
        user,
        firstFactor: 'PASSWORD',
        code,
        // Push another device to approve instead of asking for a code. Falls
        // back to the typed-code flow when the hook is absent.
        askApproval: async () =>
          this.config.hooks?.onLoginApprovalRequired
            ? this.config.hooks.onLoginApprovalRequired(user.id, {
                ip: ctx.ip,
                browserName: detectBrowser(userAgent),
                input: typedInput,
              })
            : null,
      });
      if (step?.kind === 'pending') {
        return {
          success: false,
          pendingLogin: true,
          pendingLoginId: step.pendingLoginId,
          // So a client holding this user's vault locally can answer the
          // challenge itself instead of waiting on another device.
          userId: user.id,
          requires2FA: true,
        };
      }
      if (step?.kind === 'code') {
        return {
          success: false,
          requires2FA: true,
          userId: user.id,
        };
      }

      // Credentials and 2FA have both passed by here, so a session this device
      // already holds for the same account is stale, not a reason to refuse.
      // Retire it and issue a fresh one.
      const replacedSessionIds = await revokeDeviceSessionsForUser(
        this.config,
        ctx.headers.cookie,
        user.id
      );

      const extraSessionData = this.config.hooks?.getSessionData
        ? await this.config.hooks.getSessionData(typedInput)
        : {};

      const session = await this.config.database.session.create({
        userId: user.id,
        browserName: detectBrowser(userAgent),
        socketId: null,
        ...extraSessionData,
      });

      // The device's second factor rides on the session, so it has to move to
      // the replacement or the sign-in quietly costs the user their 2FA.
      await carryDeviceTwoFaSecret(this.config, {
        userId: user.id,
        revokedSessionIds: replacedSessionIds,
        newSessionId: session.id,
      });

      if (this.config.hooks?.onUserLogin) {
        await this.config.hooks.onUserLogin(user.id, session.id);
      }

      if (this.config.hooks?.onSessionCreated) {
        await this.config.hooks.onSessionCreated(session.id, typedInput);
      }

      await issueAuthCookies(this.config, {
        ctx,
        session,
        updatedAt: user.updatedAt,
        verifiedHumanAt: user.verifiedHumanAt,
      });

      return {
        success: true,
        user: { id: user.id, email: user.email, username: user.username },
      };
    });
  }

  private logout() {
    return this.procedure.mutation(async ({ ctx }) => {
      const { sessionId, bundleSessionIds } = ctx;

      if (sessionId) {
        const idsToRevoke =
          bundleSessionIds && bundleSessionIds.length > 0 ? bundleSessionIds : [sessionId];
        const revoked: Array<{ id: number; userId: number; socketId: string | null }> = [];

        for (const id of idsToRevoke) {
          const session = await this.config.database.session.findById(id);
          if (!session || session.revokedAt) continue;

          await this.config.database.session.revoke(id);
          revoked.push({ id: session.id, userId: session.userId, socketId: session.socketId });

          if (this.config.hooks?.onSessionRevoked) {
            try {
              await this.config.hooks.onSessionRevoked(
                session.id,
                session.socketId,
                'User logged out'
              );
            } catch {
              // Don't let a flaky hook abort the rest of the logout.
            }
          }
        }

        for (const uid of new Set(revoked.map((s) => s.userId))) {
          await this.config.database.user.update(uid, { isActive: false });
        }

        const active = revoked.find((s) => s.id === sessionId);
        if (active && this.config.hooks?.afterLogout) {
          const others = revoked
            .filter((s) => s.id !== sessionId)
            .map((s) => ({ userId: s.userId, sessionId: s.id, socketId: s.socketId }));
          try {
            await this.config.hooks.afterLogout(active.userId, active.id, active.socketId, others);
          } catch {
            // Don't let a flaky hook abort the rest of the logout.
          }
        }
      }

      clearAuthCookies(ctx.res, this.config.cookieSettings, this.config.storageKeys);

      return { success: true };
    });
  }

  private refresh() {
    return this.authProcedure.query(async ({ ctx }) => {
      const session = await this.config.database.session.updateLastUsed(ctx.sessionId);

      if (this.config.hooks?.onRefresh) {
        this.config.hooks.onRefresh(session.userId).catch(() => {});
      }

      const clientPayload = await this.buildClientPayload(session.userId, session.user.updatedAt);
      const sessions = ctx.bundleSessionIds ?? [session.id];
      const authToken = createAuthToken(
        {
          id: session.id,
          userId: session.userId,
          verifiedHumanAt: session.user.verifiedHumanAt,
          sessions,
        },
        { secret: this.config.secrets.jwt, expiresIn: this.config.tokenSettings.jwtExpiry }
      );
      setAuthCookies(
        ctx.res,
        authToken,
        clientPayload,
        this.config.secrets.jwt,
        this.config.cookieSettings,
        this.config.storageKeys
      );

      return { success: true };
    });
  }

  private endAllSessions() {
    return this.authProcedure.input(endAllSessionsSchema).mutation(async ({ ctx, input }) => {
      const { skipCurrentSession } = input;
      const { userId, sessionId } = ctx;

      const sessionsToRevoke = await this.config.database.session.findActiveByUserId(
        userId,
        skipCurrentSession ? sessionId : undefined
      );

      await this.config.database.session.revokeAllByUserId(
        userId,
        skipCurrentSession ? sessionId : undefined
      );

      for (const session of sessionsToRevoke) {
        if (this.config.hooks?.onSessionRevoked) {
          await this.config.hooks.onSessionRevoked(
            session.id,
            session.socketId,
            'End all sessions'
          );
        }
      }

      if (!skipCurrentSession) {
        await this.config.database.user.update(userId, { isActive: false });
      }

      return { success: true, revokedCount: sessionsToRevoke.length };
    });
  }

  private changePassword() {
    return this.authProcedure.input(changePasswordSchema).mutation(async ({ ctx, input }) => {
      const { userId, sessionId } = ctx;
      const { currentPassword, newPassword } = input;

      if (currentPassword === newPassword) {
        throw new TRPCError({
          code: 'BAD_REQUEST',
          message: 'New password cannot be the same as current password',
        });
      }

      const user = await this.config.database.user.findById(userId);

      if (!user) {
        throw new TRPCError({ code: 'NOT_FOUND', message: 'User not found' });
      }

      if (!user.password) {
        throw new TRPCError({
          code: 'BAD_REQUEST',
          message: 'This account uses social login and cannot change password.',
        });
      }

      const isMatch = await comparePassword(currentPassword, user.password);
      if (!isMatch) {
        throw new TRPCError({
          code: 'FORBIDDEN',
          message: 'Current password is incorrect',
        });
      }

      const hashedPassword = await hashPassword(newPassword);

      await this.config.database.user.update(userId, { password: hashedPassword });

      await this.config.database.session.revokeAllByUserId(userId, sessionId);

      if (this.config.hooks?.onPasswordChanged) {
        await this.config.hooks.onPasswordChanged(userId);
      }

      return {
        success: true,
        message: 'Password changed. You will need to re-login on other devices.',
      };
    });
  }

  /** Add a password to a passwordless (passkey/OAuth) account. The session is
   * already the factor, so no current-password prompt; changePassword (which is
   * current-password gated) covers the case where one already exists. */
  private setPassword() {
    return (
      this.authProcedure
        // .max(72): bcrypt silently truncates past 72 bytes, matching the other
        // password schemas (signup/reset/change).
        .input(z.object({ password: z.string().min(8).max(72) }))
        .mutation(async ({ ctx, input }) => {
          const { userId } = ctx;
          const user = await this.config.database.user.findById(userId);
          if (!user) {
            throw new TRPCError({ code: 'NOT_FOUND', message: 'User not found' });
          }
          if (user.password) {
            throw new TRPCError({
              code: 'BAD_REQUEST',
              message: 'This account already has a password. Use change password instead.',
            });
          }

          await this.config.database.user.update(userId, {
            password: await hashPassword(input.password),
          });

          if (this.config.hooks?.onPasswordChanged) {
            await this.config.hooks.onPasswordChanged(userId);
          }

          return { success: true };
        })
    );
  }

  /**
   * Sets or changes the signed-in account's username. Signup no longer collects
   * one, so this is where an email-first account picks its name later.
   */
  private setUsername() {
    return this.authProcedure
      .input(z.object({ username: usernameSchema }))
      .mutation(async ({ ctx, input }) => {
        const { userId } = ctx;
        const user = await this.config.database.user.findById(userId);
        if (!user) {
          throw new TRPCError({ code: 'NOT_FOUND', message: 'User not found' });
        }

        // A no-op re-submit of the current name must not collide with itself.
        if (user.username?.toLowerCase() === input.username.toLowerCase()) {
          return { success: true, username: user.username };
        }

        const taken = await this.config.database.user.findByUsernameInsensitive(input.username);
        if (taken && sameIdentifier(taken.username, input.username)) {
          throw new TRPCError({
            code: 'CONFLICT',
            message: 'An account already exists with that username.',
          });
        }

        const updated = await this.config.database.user.update(userId, {
          username: input.username,
        });

        return { success: true, username: updated.username };
      });
  }

  private sendPasswordResetEmail() {
    return this.procedure.input(requestPasswordResetSchema).mutation(async ({ ctx, input }) => {
      const { email, app } = input;

      // Checked before the account lookup, so an unknown key answers the same
      // whether or not the address has an account.
      // Own keys only, so `constructor` or `__proto__` is not an app.
      const apps = this.config.emailLogin?.apps;
      const appSettings =
        app && apps && Object.prototype.hasOwnProperty.call(apps, app) ? apps[app] : undefined;
      if (app && !appSettings) {
        throw new TRPCError({ code: 'BAD_REQUEST', message: 'Unknown app.' });
      }

      // Every outcome — no account, an inactive one, one with no email, one with
      // no password, one with a password, a refused rate limit — gets the same
      // answer padded to the same floor as an email sign-in request.
      const startedAt = Date.now();
      try {
        await this.issueReset(email, app, appSettings, ctx.ip);
      } finally {
        await padToResponseFloor(startedAt, this.config.emailLogin?.responseFloorMs ?? 0);
      }

      return { message: RESET_REQUEST_ANSWER };
    });
  }

  /** Sends whatever a reset request should send, or nothing; never says which. */
  private async issueReset(
    email: string,
    app: string | undefined,
    appSettings: EmailLoginAppConfig | undefined,
    ip: string | undefined
  ): Promise<void> {
    const found = await this.config.database.user.findByEmailInsensitive(email);
    // A reset link for a look-alike address must never go to another account.
    const user = found && sameIdentifier(found.email, email) ? found : null;

    // Username-first consumers allow accounts with no email, which have no
    // way to receive the link.
    if (!user || user.status !== 'ACTIVE' || !user.email) return;

    if (!user.password) {
      // Nothing to reset. An app with email sign-in sends that instead, so the
      // person still gets in; without one there is nothing to send.
      const { emailLogin } = this.config;
      const attempts = this.config.database.emailLoginAttempt;
      if (this.config.features.emailLogin && emailLogin && attempts && app && appSettings) {
        await issueEmailLoginAttempt(this.config, emailLogin, attempts, {
          email: user.email,
          appKey: app,
          ip,
        });
      }
      return;
    }

    await this.config.database.passwordReset.deleteAllByUserId(user.id);

    const passwordReset = await this.config.database.passwordReset.create(user.id);

    if (this.config.emailService) {
      const token = String(passwordReset.id);
      const send =
        app && appSettings
          ? this.config.emailService.sendPasswordResetEmail(user.email, token, {
              app,
              resetUrl: `${appSettings.siteUrl}${appSettings.resetPath}/${encodeURIComponent(token)}`,
            })
          : this.config.emailService.sendPasswordResetEmail(user.email, token);
      // Not awaited, for the reason the sign-in email is not (emailLogin.ts): the
      // provider's latency and its per-address errors must not reach the answer.
      void send.catch((err: unknown) =>
        logEmailSendFailure(this.config, err, ip, 'passwordReset', 'the password reset email')
      );
    }
  }

  private checkPasswordReset() {
    return this.procedure.input(checkPasswordResetSchema).query(async ({ input }) => {
      const { token } = input;

      const passwordReset = await this.config.database.passwordReset.findById(token);

      if (!passwordReset) {
        throw new TRPCError({ code: 'NOT_FOUND', message: 'Invalid reset token.' });
      }

      if (
        passwordReset.createdAt.getTime() + this.config.tokenSettings.passwordResetExpiryMs <
        Date.now()
      ) {
        await this.config.database.passwordReset.delete(token);
        throw new TRPCError({ code: 'FORBIDDEN', message: 'Reset token expired.' });
      }

      return { valid: true };
    });
  }

  private resetPassword() {
    return this.procedure.input(resetPasswordSchema).mutation(async ({ input }) => {
      const { token, password } = input;

      const passwordReset = await this.config.database.passwordReset.findById(token);

      if (!passwordReset) {
        throw new TRPCError({ code: 'NOT_FOUND', message: 'Invalid reset token.' });
      }

      if (
        passwordReset.createdAt.getTime() + this.config.tokenSettings.passwordResetExpiryMs <
        Date.now()
      ) {
        await this.config.database.passwordReset.delete(token);
        throw new TRPCError({ code: 'FORBIDDEN', message: 'Reset token expired.' });
      }

      const hashedPassword = await hashPassword(password);

      // The link only ever goes to the account's email, so using it proves that
      // inbox: the address is confirmed from here on.
      const user = await this.config.database.user.findById(passwordReset.userId);
      const newlyVerified = Boolean(user?.email) && user?.emailVerificationStatus !== 'VERIFIED';

      await this.config.database.user.update(passwordReset.userId, {
        password: hashedPassword,
        ...(newlyVerified && { emailVerificationStatus: 'VERIFIED', otpForEmailVerification: null }),
      });

      if (newlyVerified && this.config.hooks?.onEmailVerified) {
        await this.config.hooks.onEmailVerified(passwordReset.userId);
      }

      await this.config.database.passwordReset.delete(token);

      const sessionsToRevoke = await this.config.database.session.findActiveByUserId(
        passwordReset.userId
      );

      await this.config.database.session.revokeAllByUserId(passwordReset.userId);

      for (const session of sessionsToRevoke) {
        if (this.config.hooks?.onSessionRevoked) {
          await this.config.hooks.onSessionRevoked(session.id, session.socketId, 'Password reset');
        }
      }

      return { message: 'Password updated. Please log in with your new password.' };
    });
  }
}
