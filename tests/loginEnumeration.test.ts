import { initTRPC } from '@trpc/server';
import { describe, expect, it, vi } from 'vitest';

import { BaseProcedureFactory } from '../src/procedures/base';
import type { AuthProcedure, BaseProcedure, TrpcContext } from '../src/types/trpc';
import { createAuthConfig } from '../src/utilities/config';
import { hashPassword } from '../src/utilities/password';
import { createSchemas } from '../src/validators';

/**
 * Login used to answer before checking the password: "Your account has been
 * banned.", "This account uses Google sign-in." So anyone could type an address
 * and learn whether it had an account, how it signed in, or that it was banned.
 * These pin the order: the password first, and every failure before it alike.
 */

const PASSWORD = 'a-long-password-1';

async function setup(user: Record<string, unknown> | null, features: Record<string, unknown> = {}) {
  const database = {
    user: {
      findByEmailOrUsernameInsensitive: vi.fn(async () => user),
      consumeBackupCode: vi.fn(async () => false),
    },
  };
  const oauthAccounts = { list: vi.fn(async () => ['GOOGLE']) };
  const passkey = { has: vi.fn(async () => true) };
  const config = createAuthConfig({
    database,
    secrets: { jwt: 'test-secret-key' },
    oauthAccounts,
    passkey,
    features,
  } as unknown as Parameters<typeof createAuthConfig>[0]);
  const t = initTRPC.context<TrpcContext>().create();
  const procedure = t.procedure as unknown as BaseProcedure;
  const router = t.router(
    new BaseProcedureFactory(
      config,
      procedure,
      procedure as unknown as AuthProcedure
    ).createBaseProcedures(createSchemas())
  );
  const caller = t.createCallerFactory(router)({
    headers: { 'user-agent': 'Mozilla/5.0' },
  } as unknown as TrpcContext);
  return { caller, database, oauthAccounts, passkey };
}

const account = async (over: Record<string, unknown> = {}) => ({
  id: 7,
  email: 'a@example.com',
  username: 'alice',
  password: await hashPassword(PASSWORD),
  status: 'ACTIVE',
  ...over,
});

async function failure(user: Record<string, unknown> | null, password = 'wrong-password-1') {
  const { caller } = await setup(user);
  const err = await caller.login({ username: 'alice', password }).catch((e: unknown) => e);
  const { code, message } = err as { code: string; message: string };
  return { code, message };
}

describe('login says nothing about an account before the password matches', () => {
  it('answers a missing account, a wrong password, a banned, a deactivated and a passwordless account alike', async () => {
    const expected = { code: 'FORBIDDEN', message: 'Invalid credentials.' };
    expect(await failure(null)).toEqual(expected);
    expect(await failure(await account())).toEqual(expected);
    expect(await failure(await account({ status: 'BANNED' }))).toEqual(expected);
    expect(await failure(await account({ status: 'DEACTIVATED' }))).toEqual(expected);
    expect(await failure(await account({ password: null }), PASSWORD)).toEqual(expected);
  });

  it('does not look up how a passwordless account signs in', async () => {
    const { caller, oauthAccounts, passkey } = await setup(await account({ password: null }));
    await caller.login({ username: 'alice', password: PASSWORD }).catch(() => {});
    expect(oauthAccounts.list).not.toHaveBeenCalled();
    expect(passkey.has).not.toHaveBeenCalled();
  });

  it('still tells the owner, with the right password, that the account is banned or deactivated', async () => {
    expect((await failure(await account({ status: 'BANNED' }), PASSWORD)).message).toBe(
      'Your account has been banned.'
    );
    expect((await failure(await account({ status: 'DEACTIVATED' }), PASSWORD)).message).toBe(
      'Your account has been deactivated.'
    );
  });
});

describe('login 2FA codes are capped per account', () => {
  it('refuses the 11th code in the window with no limiter configured, before checking it', async () => {
    const { caller, database } = await setup(await account({ twoFaSecret: 'JBSWY3DPEHPK3PXP' }), {
      twoFa: true,
    });
    for (let i = 0; i < 10; i++) {
      await expect(
        caller.login({ username: 'alice', password: PASSWORD, code: 'abcdef' })
      ).rejects.toThrow('Invalid 2FA code.');
    }
    const err = (await caller
      .login({ username: 'alice', password: PASSWORD, code: 'abcdef' })
      .catch((e: unknown) => e)) as { code: string };
    expect(err.code).toBe('TOO_MANY_REQUESTS');
    // Refused before the code was tried: 10 backup-code checks, not 11.
    expect(database.user.consumeBackupCode).toHaveBeenCalledTimes(10);
  });
});
