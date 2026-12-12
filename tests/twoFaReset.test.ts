import { initTRPC } from '@trpc/server';
import { describe, expect, it, vi } from 'vitest';

import { buildTwoFaResetProcedures } from '../src/procedures/twoFa/shared';
import type { BaseProcedure, TrpcContext } from '../src/types/trpc';
import { createAuthConfig, type ResolvedAuthConfig } from '../src/utilities/config';
import { hashPassword } from '../src/utilities/password';

const PASSWORD = 'a-long-password-1';

// The 2FA reset procedures over a fake database holding one account with 2FA on.
async function setup(opts: { status: string; emailVerification?: boolean }) {
  const user = {
    id: 7,
    email: 'a@example.com',
    username: 'alice',
    password: await hashPassword(PASSWORD),
    twoFaSecret: 'JBSWY3DPEHPK3PXP',
    emailVerificationStatus: opts.status,
  };
  const otpRow = { id: 3, userId: 7, code: 123456 };
  const database = {
    user: { findByEmailOrUsernameInsensitive: vi.fn(async () => user) },
    otp: {
      create: vi.fn(async () => otpRow),
      findValidByUserAndCode: vi.fn(async () => otpRow),
      delete: vi.fn(async () => {}),
    },
  };
  const sendOTPEmail = vi.fn(async () => {});
  const config = createAuthConfig({
    database,
    secrets: { jwt: 'test-secret-key' },
    features: { twoFa: true, emailVerification: opts.emailVerification ?? true },
    emailService: { sendOTPEmail },
  } as unknown as Parameters<typeof createAuthConfig>[0]) as ResolvedAuthConfig;
  const clearOnVerify = vi.fn(async () => {});
  const t = initTRPC.context<TrpcContext>().create();
  const procs = buildTwoFaResetProcedures(
    config,
    t.procedure as unknown as BaseProcedure,
    clearOnVerify
  );
  const caller = t.createCallerFactory(t.router(procs))({} as TrpcContext);
  return { caller, database, sendOTPEmail, clearOnVerify };
}

const notConfirmed = /email address is not confirmed/;

describe('twoFaReset', () => {
  it('refuses an account whose email is not confirmed, and sends nothing', async () => {
    for (const status of ['UNVERIFIED', 'PENDING']) {
      const { caller, database, sendOTPEmail } = await setup({ status });
      await expect(caller.twoFaReset({ username: 'alice', password: PASSWORD })).rejects.toThrow(
        notConfirmed
      );
      expect(database.otp.create).not.toHaveBeenCalled();
      expect(sendOTPEmail).not.toHaveBeenCalled();
    }
  });

  it('answers a wrong password the same way whether or not the email is confirmed', async () => {
    const { caller } = await setup({ status: 'UNVERIFIED' });
    await expect(caller.twoFaReset({ username: 'alice', password: 'wrong-password-1' })).rejects.toThrow(
      'Invalid credentials.'
    );
  });

  it('emails a code to a confirmed address', async () => {
    const { caller, sendOTPEmail } = await setup({ status: 'VERIFIED' });
    await expect(caller.twoFaReset({ username: 'alice', password: PASSWORD })).resolves.toEqual({
      success: true,
    });
    expect(sendOTPEmail).toHaveBeenCalledWith('a@example.com', expect.any(Number));
  });

  it('still emails a code when the app does not use email verification', async () => {
    const { caller, sendOTPEmail } = await setup({ status: 'UNVERIFIED', emailVerification: false });
    await caller.twoFaReset({ username: 'alice', password: PASSWORD });
    expect(sendOTPEmail).toHaveBeenCalled();
  });
});

describe('twoFaResetVerify', () => {
  it('refuses a valid code when the email is not confirmed, and leaves 2FA on', async () => {
    const { caller, clearOnVerify, database } = await setup({ status: 'UNVERIFIED' });
    await expect(caller.twoFaResetVerify({ username: 'alice', code: 123456 })).rejects.toThrow(
      notConfirmed
    );
    expect(clearOnVerify).not.toHaveBeenCalled();
    expect(database.otp.delete).not.toHaveBeenCalled();
  });

  it('turns 2FA off with a valid code for a confirmed address', async () => {
    const { caller, clearOnVerify } = await setup({ status: 'VERIFIED' });
    await expect(caller.twoFaResetVerify({ username: 'alice', code: 123456 })).resolves.toMatchObject({
      success: true,
    });
    expect(clearOnVerify).toHaveBeenCalledWith(7);
  });
});
