/**
 * Authenticator-app compatibility for TOTP secrets of both sizes.
 *
 * Google Authenticator, Authy and the rest compute plain RFC 6238 codes:
 * HMAC-SHA1, 6 digits, 30-second steps. These tests hold our codes to an
 * independent implementation of that algorithm (below, on node's crypto), so
 * a secret enrolled under the old 80-bit default and one under the new 160-bit
 * default both keep producing and accepting the codes those apps show.
 */
import crypto from 'crypto';

import { initTRPC } from '@trpc/server';
import { afterEach, describe, expect, it, vi } from 'vitest';

import type { AuthUser } from '../src/adapters/database';
import { StandardTwoFaProcedureFactory, verifyStandardTwoFa } from '../src/procedures/twoFa/standard';
import type { AuthProcedure, BaseProcedure, TrpcContext } from '../src/types/trpc';
import { createAuthConfig, type ResolvedAuthConfig } from '../src/utilities/config';
import { generateTotpCode, generateTotpSecret, verifyTotp } from '../src/utilities/totp';

const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function base32Decode(input: string): Buffer {
  let bits = '';
  for (const ch of input.toUpperCase().replace(/=+$/, '')) {
    bits += BASE32.indexOf(ch).toString(2).padStart(5, '0');
  }
  const bytes: number[] = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) bytes.push(parseInt(bits.slice(i, i + 8), 2));
  return Buffer.from(bytes);
}

/** RFC 6238 TOTP, as authenticator apps compute it: SHA1, 6 digits, 30 s. */
function referenceTotp(secret: string, timeMs: number): string {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(timeMs / 1000 / 30)));
  const hmac = crypto.createHmac('sha1', base32Decode(secret)).update(counter).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const value = hmac.readUInt32BE(offset) & 0x7fffffff;
  return String(value % 1_000_000).padStart(6, '0');
}

// A secret made under the old default: 16 Base32 characters, 80 bits.
const OLD_SECRET = 'JBSWY3DPEHPK3PXP';
// RFC 6238 Appendix B's SHA1 key ("12345678901234567890"): 32 characters, 160 bits.
const RFC_SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

afterEach(() => {
  vi.useRealTimers();
});

describe('TOTP codes match authenticator apps', () => {
  it('reproduces the RFC 6238 SHA1 test vectors (6-digit tail)', async () => {
    const vectors: Array<[number, string]> = [
      [59, '287082'],
      [1111111109, '081804'],
      [1234567890, '005924'],
      [2000000000, '279037'],
    ];
    for (const [seconds, expected] of vectors) {
      vi.useFakeTimers({ now: seconds * 1000 });
      expect(referenceTotp(RFC_SECRET, seconds * 1000)).toBe(expected);
      expect(await generateTotpCode(RFC_SECRET)).toBe(expected);
      expect(await verifyTotp(expected, RFC_SECRET)).toBe(true);
    }
  });

  it('accepts the code an app shows for an old 80-bit secret', async () => {
    const now = Date.now();
    vi.useFakeTimers({ now });
    const appCode = referenceTotp(OLD_SECRET, now);
    expect(appCode).toMatch(/^\d{6}$/);
    expect(await generateTotpCode(OLD_SECRET)).toBe(appCode);
    expect(await verifyTotp(appCode, OLD_SECRET)).toBe(true);
  });

  it('accepts the code an app shows for a new 160-bit secret', async () => {
    const secret = generateTotpSecret();
    expect(secret).toHaveLength(32);
    expect(base32Decode(secret)).toHaveLength(20);
    const now = Date.now();
    vi.useFakeTimers({ now });
    const appCode = referenceTotp(secret, now);
    expect(await generateTotpCode(secret)).toBe(appCode);
    expect(await verifyTotp(appCode, secret)).toBe(true);
  });

  it('accepts a code from one step either side, and nothing further', async () => {
    const now = Date.now();
    vi.useFakeTimers({ now });
    for (const secret of [OLD_SECRET, generateTotpSecret()]) {
      expect(await verifyTotp(referenceTotp(secret, now - 30_000), secret)).toBe(true);
      expect(await verifyTotp(referenceTotp(secret, now + 30_000), secret)).toBe(true);
      const stale = referenceTotp(secret, now - 120_000);
      const nearby = [-1, 0, 1].map((s) => referenceTotp(secret, now + s * 30_000));
      if (!nearby.includes(stale)) expect(await verifyTotp(stale, secret)).toBe(false);
    }
  });
});

describe('standard 2FA with secrets of both sizes', () => {
  function makeConfig(overrides: Record<string, unknown> = {}) {
    return createAuthConfig({
      database: {
        user: { consumeBackupCode: vi.fn(async () => false), ...overrides },
        // enableTwofa ends the account's other sessions.
        session: { revokeAllByUserId: vi.fn(async () => {}) },
      },
      secrets: { jwt: 'test-secret-key' },
      features: { twoFa: true },
    } as unknown as Parameters<typeof createAuthConfig>[0]) as ResolvedAuthConfig;
  }

  it('signs in with an app code for an existing 80-bit secret, and for a new 160-bit one', async () => {
    const config = makeConfig();
    for (const secret of [OLD_SECRET, generateTotpSecret()]) {
      const user = { id: 1, twoFaSecret: secret } as AuthUser;
      expect(await verifyStandardTwoFa(config, user, referenceTotp(secret, Date.now()))).toBe(true);
      expect(await verifyStandardTwoFa(config, user, 'not-a-code')).toBe(false);
    }
  });

  it('enrolls with an otpauth URL apps read as 6 digits, SHA1, 30 s', async () => {
    const user = { id: 1, email: 'a@example.com', password: 'hash', twoFaSecret: null };
    const setTwoFaSecret = vi.fn(async () => {});
    const config = makeConfig({ findById: vi.fn(async () => user), setTwoFaSecret });
    const t = initTRPC.context<TrpcContext & { userId: number }>().create();
    const factory = new StandardTwoFaProcedureFactory(
      config,
      t.procedure as unknown as BaseProcedure,
      t.procedure as unknown as AuthProcedure
    );
    const { enableTwofa } = factory.createTwoFaProcedures();
    const caller = t.createCallerFactory(t.router({ enableTwofa }))({
      userId: 1,
    } as unknown as TrpcContext & { userId: number });

    const { secret, otpauthUrl } = await caller.enableTwofa();
    const url = new URL(otpauthUrl);

    expect(url.protocol).toBe('otpauth:');
    expect(url.host).toBe('totp');
    expect(url.searchParams.get('secret')).toBe(secret);
    expect(secret).toMatch(/^[A-Z2-7]{32}$/);
    expect(setTwoFaSecret).toHaveBeenCalledWith(1, secret, expect.any(Array));
    // Key URI Format: when these are absent, apps use SHA1, 6 digits and 30 s.
    // If anyone sets them, they must still say exactly that.
    expect(url.searchParams.get('algorithm') ?? 'SHA1').toBe('SHA1');
    expect(url.searchParams.get('digits') ?? '6').toBe('6');
    expect(url.searchParams.get('period') ?? '30').toBe('30');
    expect(referenceTotp(secret, Date.now())).toMatch(/^\d{6}$/);
  });
});
