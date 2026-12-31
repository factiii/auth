import { initTRPC } from '@trpc/server';
import { describe, expect, it, vi } from 'vitest';

import { StandardTwoFaProcedureFactory } from '../src/procedures/twoFa';
import type { AuthProcedure, BaseProcedure, TrpcContext } from '../src/types/trpc';
import { createAuthConfig, type ResolvedAuthConfig } from '../src/utilities/config';

// enableTwofa (standard mode) over a fake database with one password account.
function setup() {
  const database = {
    user: {
      findById: vi.fn(async () => ({
        id: 7,
        email: 'a@example.com',
        username: 'alice',
        password: 'hash',
        twoFaSecret: null,
      })),
      setTwoFaSecret: vi.fn(async () => {}),
    },
    session: { revokeAllByUserId: vi.fn(async () => {}) },
  };
  const config = createAuthConfig({
    database,
    secrets: { jwt: 'test-secret-key' },
    features: { twoFa: true },
  } as unknown as Parameters<typeof createAuthConfig>[0]) as ResolvedAuthConfig;
  const t = initTRPC.context<TrpcContext>().create();
  const procs = new StandardTwoFaProcedureFactory(
    config,
    t.procedure as unknown as BaseProcedure,
    t.procedure as unknown as AuthProcedure
  ).createTwoFaProcedures();
  const caller = t.createCallerFactory(t.router(procs))({
    userId: 7,
    sessionId: 42,
  } as unknown as TrpcContext);
  return { caller, database };
}

describe('enableTwofa (standard mode)', () => {
  it('ends every other session of the account and keeps the one that enabled it', async () => {
    const { caller, database } = setup();
    const result = await caller.enableTwofa();
    expect(result.secret).toBeTruthy();
    expect(database.user.setTwoFaSecret).toHaveBeenCalledTimes(1);
    expect(database.session.revokeAllByUserId).toHaveBeenCalledExactlyOnceWith(7, 42);
  });
});
