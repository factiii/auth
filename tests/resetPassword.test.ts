import { initTRPC } from '@trpc/server';
import { describe, expect, it, vi } from 'vitest';

import { BaseProcedureFactory } from '../src/procedures/base';
import type { AuthProcedure, BaseProcedure, TrpcContext } from '../src/types/trpc';
import { createAuthConfig } from '../src/utilities/config';

const ctx = {
  headers: { 'user-agent': 'Mozilla/5.0' },
  res: { setHeader: vi.fn() },
  ip: '127.0.0.1',
} as unknown as TrpcContext;

// Builds only the reset procedure, over a fake database holding one account.
function setup(user: { email: string | null; emailVerificationStatus: string }) {
  const update = vi.fn(async () => ({}));
  const onEmailVerified = vi.fn(async () => {});
  const database = {
    user: { findById: vi.fn(async () => ({ id: 7, ...user })), update },
    passwordReset: {
      findById: vi.fn(async () => ({ id: 'reset-1', userId: 7, createdAt: new Date() })),
      delete: vi.fn(async () => {}),
    },
    session: {
      findActiveByUserId: vi.fn(async () => []),
      revokeAllByUserId: vi.fn(async () => {}),
    },
  };
  const config = createAuthConfig({
    database,
    secrets: { jwt: 'test-secret-key' },
    features: { twoFa: false },
    hooks: { onEmailVerified },
  } as unknown as Parameters<typeof createAuthConfig>[0]);
  const t = initTRPC.context<TrpcContext>().create();
  const factory = new BaseProcedureFactory(
    config,
    t.procedure as unknown as BaseProcedure,
    t.procedure as unknown as AuthProcedure
  );
  const build = (
    factory as unknown as { resetPassword(): ReturnType<typeof t.procedure.mutation> }
  ).resetPassword.bind(factory);
  const caller = t.createCallerFactory(t.router({ resetPassword: build() }))(ctx);
  return { caller, update, onEmailVerified };
}

describe('resetPassword', () => {
  it('marks an unconfirmed email confirmed, since the link proved the inbox', async () => {
    const { caller, update, onEmailVerified } = setup({
      email: 'a@example.com',
      emailVerificationStatus: 'UNVERIFIED',
    });
    await caller.resetPassword({ token: 'reset-1', password: 'a-long-new-password-1' });
    expect(update).toHaveBeenCalledWith(
      7,
      expect.objectContaining({ emailVerificationStatus: 'VERIFIED', otpForEmailVerification: null })
    );
    expect(onEmailVerified).toHaveBeenCalledWith(7);
  });

  it('leaves an already confirmed email alone and does not fire the hook again', async () => {
    const { caller, update, onEmailVerified } = setup({
      email: 'a@example.com',
      emailVerificationStatus: 'VERIFIED',
    });
    await caller.resetPassword({ token: 'reset-1', password: 'a-long-new-password-1' });
    expect(update).toHaveBeenCalledWith(7, { password: expect.any(String) });
    expect(onEmailVerified).not.toHaveBeenCalled();
  });
});
