import crypto from 'crypto';
import { TOTP } from 'totp-generator';

/**
 * Base32 character set for TOTP secret generation
 */
const BASE32_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/**
 * Length of one TOTP time step in milliseconds (totp-generator's default period)
 */
const TOTP_PERIOD_MS = 30_000;

/**
 * Length of a new TOTP secret in Base32 characters. Each character carries 5
 * bits, so 32 characters is 160 bits, the key size RFC 4226 §4 recommends for
 * HMAC-SHA1. It was 16 (80 bits); secrets made then are still accepted, since
 * verification reads whatever length is stored.
 */
const TOTP_SECRET_LENGTH = 32;

/**
 * Generate a random TOTP secret
 * @param length - Length of the secret (default: 32, i.e. 160 bits)
 * @returns Base32 encoded secret
 */
export function generateTotpSecret(length = TOTP_SECRET_LENGTH): string {
  const randomBytes = crypto.randomBytes(length);
  let secret = '';
  for (let i = 0; i < length; i++) {
    secret += BASE32_CHARS[randomBytes[i] % BASE32_CHARS.length];
  }
  return secret;
}

/**
 * Clean a Base32 string by removing invalid characters
 * @param input - Input string to clean
 * @returns Cleaned Base32 string
 */
export function cleanBase32String(input: string): string {
  return input.replace(/[^A-Z2-7]/gi, '').toUpperCase();
}

/**
 * Generate a TOTP code from a secret
 * @param secret - Base32 encoded secret
 * @returns Current TOTP code
 */
export async function generateTotpCode(secret: string) {
  const cleanSecret = cleanBase32String(secret);
  const { otp } = await TOTP.generate(cleanSecret);
  return otp;
}

/**
 * Verify a TOTP code against a secret
 * @param code - TOTP code to verify
 * @param secret - Base32 encoded secret
 * @param window - Number of time steps to check before/after current (default: 1)
 * @returns True if code is valid
 */
export async function verifyTotp(code: string, secret: string, window = 1) {
  const cleanSecret = cleanBase32String(secret);
  const normalizedCode = code.replace(/\s/g, '');
  const steps = Math.max(0, Math.floor(window));

  // RFC 6238 §5.2: accept one step either side of now. Without it, a client
  // clock a few seconds off — or a user who types a code as it rolls over —
  // fails every attempt, which is indistinguishable from a wrong code. The
  // tradeoff is 2*window+1 codes valid at once, so callers must rate-limit
  // attempts (RFC 6238 §5.2 requires throttling).
  //
  // Every step is generated and compared in constant time, with no early
  // return: how long this takes must not say which step matched, or how
  // many leading digits of a wrong code were right.
  const candidate = Buffer.from(normalizedCode);
  let valid = false;
  for (let step = -steps; step <= steps; step++) {
    const { otp } = await TOTP.generate(cleanSecret, {
      timestamp: Date.now() + step * TOTP_PERIOD_MS,
    });
    const expected = Buffer.from(otp);
    if (candidate.length === expected.length && crypto.timingSafeEqual(candidate, expected))
      valid = true;
  }
  return valid;
}

/**
 * Generate a random OTP code (for email-based verification)
 * @param min - Minimum value (default: 100000)
 * @param max - Maximum value (default: 999999)
 * @returns Random 6-digit OTP
 */
export function generateOtp(min = 100000, max = 999999): number {
  return Math.floor(crypto.randomInt(min, max + 1));
}
