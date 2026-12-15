import { initTRPC } from '@trpc/server';
import { describe, expect, it, vi } from 'vitest';

import { buildTwoFaResetProcedures } from '../src/procedures/twoFa/shared';
import type { BaseProcedure, TrpcContext } from '../src/types/trpc';
import { createAuthConfig, type ResolvedAuthConfig } from '../src/utilities/config';
import { hashPassword } from '../src/utilities/password';

const PASSWORD = 'a-long-password-1';

// The 2FA reset procedures over a fake database holding one account with 2FA on.
async function setup(opts: {
  status: string;
  emailVerification?: boolean;
  user?: Record<string, unknown> | null;
  validCode?: boolean;
}) {
  const base = {
    id: 7,
    email: 'a@example.com',
    username: 'alice',
    password: await hashPassword(PASSWORD),
    twoFaSecret: 'JBSWY3DPEHPK3PXP',
    emailVerificationStatus: opts.status,
  };
  const user = opts.user === null ? null : { ...base, ...opts.user };
  const otpRow = { id: 3, userId: 7, code: 123456 };
  const database = {
    user: { findByEmailOrUsernameInsensitive: vi.fn(async () => user) },
    otp: {
      create: vi.fn(async () => otpRow),
      findValidByUserAndCode: vi.fn(async () => (opts.validCode === false ? null : otpRow)),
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

async function refusal(promise: Promise<unknown>) {
  const err = (await promise.catch((e: unknown) => e)) as { code: string; message: string };
  return { code: err.code, message: err.message };
}

describe('twoFaReset answers alike before the password matches', () => {
  it('refuses a missing account, a wrong password, no password and 2FA off the same way', async () => {
    const expected = { code: 'FORBIDDEN', message: 'Invalid credentials.' };
    const cases = [
      { user: null, password: PASSWORD },
      { user: {}, password: 'wrong-password-1' },
      { user: { password: null }, password: PASSWORD },
      { user: { twoFaSecret: null }, password: PASSWORD },
    ];
    for (const { user, password } of cases) {
      const { caller, sendOTPEmail } = await setup({ status: 'VERIFIED', user });
      expect(await refusal(caller.twoFaReset({ username: 'alice', password }))).toEqual(expected);
      expect(sendOTPEmail).not.toHaveBeenCalled();
    }
  });
});

describe('twoFaResetVerify', () => {
  it('answers an unknown username and a wrong code the same way', async () => {
    const unknown = await setup({ status: 'VERIFIED', user: null });
    const wrong = await setup({ status: 'VERIFIED', validCode: false });
    const a = await refusal(unknown.caller.twoFaResetVerify({ username: 'nobody', code: 123456 }));
    const b = await refusal(wrong.caller.twoFaResetVerify({ username: 'alice', code: 654321 }));
    expect(a).toEqual({ code: 'FORBIDDEN', message: 'Invalid or expired code.' });
    expect(b).toEqual(a);
  });

  it('stops after 5 tries in the window, even for the right code', async () => {
    const { caller, database, clearOnVerify } = await setup({ status: 'VERIFIED', validCode: false });
    for (let i = 0; i < 5; i++) {
      await expect(caller.twoFaResetVerify({ username: 'alice', code: 100000 + i })).rejects.toThrow(
        'Invalid or expired code.'
      );
    }
    database.otp.findValidByUserAndCode.mockResolvedValue({ id: 3, userId: 7, code: 123456 });
    const err = await refusal(caller.twoFaResetVerify({ username: 'Alice ', code: 123456 }));
    expect(err.code).toBe('TOO_MANY_REQUESTS');
    expect(clearOnVerify).not.toHaveBeenCalled();
  });

  it("uses the app's own limiter when it has one", async () => {
    const rateLimit = vi.fn(async () => false);
    const clearOnVerify = vi.fn(async () => {});
    // emailLogin needs more config than this test cares about, so the limiter is
    // handed to the procedures directly.
    const config = createAuthConfig({
      database: { user: { findByEmailOrUsernameInsensitive: vi.fn() }, otp: {} },
      secrets: { jwt: 'test-secret-key' },
      features: { twoFa: true },
    } as unknown as Parameters<typeof createAuthConfig>[0]) as ResolvedAuthConfig;
    const t = initTRPC.context<TrpcContext>().create();
    const procs = buildTwoFaResetProcedures(
      { ...config, emailLogin: { rateLimit } } as unknown as ResolvedAuthConfig,
      t.procedure as unknown as BaseProcedure,
      clearOnVerify
    );
    const limited = t.createCallerFactory(t.router(procs))({} as TrpcContext);
    const err = await refusal(limited.twoFaResetVerify({ username: 'alice', code: 123456 }));
    expect(err.code).toBe('TOO_MANY_REQUESTS');
    expect(rateLimit).toHaveBeenCalledWith('twoFa:resetVerify:alice', 5, 900);
    expect(clearOnVerify).not.toHaveBeenCalled();
  });
});
