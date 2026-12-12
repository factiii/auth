/**
 * Mode-agnostic 2FA procedures: email-based reset request and verification.
 *
 * Both `standard` and `device` modes expose these procedures unchanged.
 * They live here so neither mode-specific factory has to duplicate them.
 */
import { TRPCError } from '@trpc/server';

import { type BaseProcedure } from '../../types/trpc';
import type { ResolvedAuthConfig } from '../../utilities/config';
import { sameIdentifier } from '../../utilities/emailMatch';
import { comparePassword } from '../../utilities/password';
import { generateOtp } from '../../utilities/totp';
import { twoFaResetSchema, twoFaResetVerifySchema } from '../../validators/twoFa.shared';
import { isTwoFaEnabled } from './verifyChallenge';

/** The lookup result only when its email or username is the identifier typed. */
function matchesIdentifier<T extends { email?: string | null; username?: string | null }>(
  user: T | null,
  identifier: string
): T | null {
  return user &&
    (sameIdentifier(user.email, identifier) || sameIdentifier(user.username, identifier))
    ? user
    : null;
}

/**
 * The reset code goes to the account's email, so that address must be proven
 * to belong to the user: an unconfirmed address could be anyone's, and a code
 * sent there would let its owner turn 2FA off. Applies only when the app uses
 * email verification; without it no address is ever confirmed, and refusing
 * would lock every user out of this recovery path.
 *
 * The way out is a password reset: its link goes to the same address and
 * confirms it when used (`resetPassword`), after which this reset works.
 */
function assertEmailVerified(
  config: ResolvedAuthConfig,
  user: { emailVerificationStatus?: string | null }
) {
  if (config.features.emailVerification && user.emailVerificationStatus !== 'VERIFIED') {
    throw new TRPCError({
      code: 'FORBIDDEN',
      message:
        'Your email address is not confirmed. Reset your password from the link we email you, which confirms it, then reset 2FA.',
    });
  }
}

/**
 * Build the `twoFaReset` procedure: re-authenticates the user with
 * username + password, then emails them a 6-digit OTP they can use
 * to disable 2FA via `twoFaResetVerify`.
 *
 * The `clearOnVerify` callback owns ALL mode-specific teardown:
 *   Standard mode: clears `User.twoFaSecret` + backup codes.
 *   Device mode:   clears all `Session.twoFaSecret` rows AND flips
 *                  `User.twoFaEnabled` to false.
 *
 * Keeping every "is 2FA on?" / "turn 2FA off" decision out of this file
 * means shared.ts never has to know which mode it's running under.
 */
export function buildTwoFaResetProcedures(
  config: ResolvedAuthConfig,
  procedure: BaseProcedure,
  clearOnVerify: (userId: number) => Promise<void>
) {
  const checkConfig = () => {
    if (!config.features.twoFa) {
      throw new TRPCError({ code: 'NOT_FOUND' });
    }
  };

  const twoFaReset = procedure.input(twoFaResetSchema).mutation(async ({ input }) => {
    checkConfig();
    const { username, password } = input;

    const user = matchesIdentifier(
      await config.database.user.findByEmailOrUsernameInsensitive(username),
      username
    );

    if (!user || !isTwoFaEnabled(config, user)) {
      throw new TRPCError({ code: 'UNAUTHORIZED', message: 'Invalid credentials.' });
    }

    if (!user.password) {
      throw new TRPCError({
        code: 'BAD_REQUEST',
        message: 'Social login accounts cannot use 2FA reset.',
      });
    }

    const isMatch = await comparePassword(password, user.password);
    if (!isMatch) {
      throw new TRPCError({ code: 'FORBIDDEN', message: 'Invalid credentials.' });
    }

    // The reset OTP is delivered by email, so an account without one cannot use
    // this recovery path at all.
    if (!user.email) {
      throw new TRPCError({
        code: 'BAD_REQUEST',
        message: 'This account has no email address. Add one in settings to reset 2FA by email.',
      });
    }

    assertEmailVerified(config, user);

    const otp = generateOtp();
    const expiresAt = new Date(Date.now() + config.tokenSettings.otpValidityMs);

    await config.database.otp.create({ userId: user.id, code: otp, expiresAt });

    if (config.emailService) {
      await config.emailService.sendOTPEmail(user.email, otp);
    }

    return { success: true };
  });

  const twoFaResetVerify = procedure.input(twoFaResetVerifySchema).mutation(async ({ input }) => {
    checkConfig();
    const { code, username } = input;

    const user = matchesIdentifier(
      await config.database.user.findByEmailOrUsernameInsensitive(username),
      username
    );

    if (!user) {
      throw new TRPCError({ code: 'NOT_FOUND', message: 'User not found' });
    }

    const otp = await config.database.otp.findValidByUserAndCode(user.id, code);

    if (!otp) {
      throw new TRPCError({ code: 'FORBIDDEN', message: 'Invalid or expired OTP' });
    }

    // Checked after the code, so this answer needs the emailed code. A code
    // sent before the address became unconfirmed (an older release, or a
    // changed email) must not still work.
    assertEmailVerified(config, user);

    await config.database.otp.delete(otp.id);

    // Mode-specific teardown owns clearing material AND any enabled flag.
    await clearOnVerify(user.id);

    if (config.hooks?.onTwoFaStatusChanged) {
      await config.hooks.onTwoFaStatusChanged(user.id, false);
    }

    return { success: true, message: '2FA has been reset.' };
  });

  return { twoFaReset, twoFaResetVerify };
}
