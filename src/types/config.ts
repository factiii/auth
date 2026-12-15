import { type EmailAdapter } from '../adapters';
import type { DatabaseAdapter } from '../adapters/database';
import type { DeviceAuthAdapter } from '../adapters/deviceAuth';
import type { OAuthAccountAdapter } from '../adapters/oauthAccount';
import type { PasskeyAdapter } from '../adapters/passkey';
import { type CookieSettings } from '../types';
import type { OAuthKeys } from '../utilities/oauth';
import type { RateLimit } from '../utilities/rateLimit';
import { type AuthHooks, type SchemaExtensions } from './hooks';
import type { WebAuthnConfig } from './passkey';

/**
 * Which 2FA flow this consumer uses.
 *
 * - `'standard'` (default): user-centric TOTP. Secret stored on `User.twoFaSecret`,
 *   recovery via per-user backup codes. Works with any TOTP authenticator app
 *   (Google Authenticator, 1Password, Authy, …). No `Device` table required.
 * - `'device'`: legacy factiii flow. Secrets stored per-session, enrollment
 *   requires a registered mobile device, push tokens are used as TOTP key
 *   material. Requires the consumer to also pass a `deviceAuth` adapter.
 */
export type TwoFaMode = 'standard' | 'device';

// Re-export SchemaExtensions for backwards compatibility
export type { SchemaExtensions } from './hooks';

/**
 * Token and OTP expiry settings
 */
export interface TokenSettings {
  /** JWT expiry in seconds (default: 30 days) */
  jwtExpiry: number;
  /** Password reset token expiry in ms (default: 1 hour) */
  passwordResetExpiryMs: number;
  /** OTP validity window in ms (default: 15 minutes) */
  otpValidityMs: number;
}

/**
 * Whether an account must have a username. See `AuthFeatures.usernameMode`.
 */
export type UsernameMode = 'required' | 'optional';

/**
 * Feature flags for optional auth features
 */
export interface AuthFeatures {
  /** Enable two-factor authentication */
  twoFa?: boolean;
  /**
   * Which 2FA flow to expose. Defaults to `'standard'` (user-centric TOTP).
   * Set to `'device'` for the legacy factiii mobile-bound flow — when set,
   * the consumer must also pass `deviceAuth` on `AuthConfig`.
   */
  twoFaMode?: TwoFaMode;
  /** OAuth providers configuration */
  oauth?: {
    google?: boolean;
    apple?: boolean;
  };
  /** Enable biometric verification */
  biometric?: boolean;
  /** Enable email verification */
  emailVerification?: boolean;
  /** Enable password reset via email */
  passwordReset?: boolean;
  /** Enable OTP-based login */
  otpLogin?: boolean;
  /** Enable magic link authentication */
  magicLink?: boolean;
  /**
   * Enable email sign-in: `auth.emailLogin.*`, one email with a link and a
   * 6-digit code. Requires `emailLogin` config, `emailService.sendLoginEmail`,
   * and the `EmailLoginAttempt` model; `createAuthConfig` refuses to start
   * without them.
   */
  emailLogin?: boolean;
  /** Enable WebAuthn passkey registration + authentication */
  passkey?: boolean;
  /**
   * Whether signup collects a username. Defaults to `'optional'`.
   *
   * `'optional'` (the default) — `register` accepts email + password alone and
   * stores a null username; the account picks one later through
   * `auth.setUsername`. Right for email-first products, where making someone
   * invent a unique handle before they can do anything is a tax on signup.
   *
   * `'required'` — an account cannot be created without one, and
   * `AuthUser.username` is never null in practice. Right for username-first
   * products, where the username IS the identity: profile URLs, mentions,
   * ownership checks.
   *
   * ⚠️ **This default CHANGED in 0.20.0.** Every release before it required a
   * username unconditionally. A username-first consumer upgrading must set
   * `usernameMode: 'required'` explicitly, or signup quietly stops asking for
   * one — and because the column is usually `NOT NULL`, the first such signup
   * fails at the database instead of at validation.
   *
   * The mode drives the signup schema, so a missing username is rejected by
   * validation rather than deep in `register`, and the client sees a normal
   * field error. Login is unaffected either way — it has always accepted an
   * email OR a username as the identifier.
   */
  usernameMode?: UsernameMode;
}

export interface AuthConfig<TExtensions extends SchemaExtensions = {}> {
  /**
   * Database adapter (use createPrismaAdapter or implement your own).
   * If omitted but `prisma` is provided, a PrismaAdapter is created automatically.
   */
  database?: DatabaseAdapter;

  /**
   * @deprecated Use `database` with createPrismaAdapter() instead.
   * Prisma client instance — kept for backwards compatibility.
   */
  prisma?: unknown;

  /**
   * Device-mode 2FA adapter.
   *
   * Required (and only used) when `features.twoFaMode === 'device'`.
   * Provides access to per-session twoFaSecret columns and the `Device` table.
   * Standard-mode consumers should leave this undefined.
   */
  deviceAuth?: DeviceAuthAdapter;

  /**
   * Passkey storage adapter. Required (and only used) when `features.passkey`
   * is enabled — the package runs the ceremony, this owns challenge + credential
   * storage and user creation.
   */
  passkey?: PasskeyAdapter<TExtensions>;

  /**
   * Linked-OAuth-provider storage adapter. Required when OAuth is enabled — it
   * is the source of truth for OAuth sign-in, and lets one account link several
   * providers (e.g. both Google and Apple).
   */
  oauthAccounts?: OAuthAccountAdapter;

  /**
   * Secret keys for JWT signing
   */
  secrets: {
    jwt: string;
  };

  /**
   * Email service adapter for sending verification/reset emails
   */
  emailService?: EmailAdapter;

  /**
   * Lifecycle hooks for business logic
   * Receives extended input types based on schemaExtensions
   */
  hooks?: AuthHooks<TExtensions>;

  /**
   * Feature flags
   */
  features?: AuthFeatures;

  /**
   * Token expiry settings
   */
  tokenSettings?: TokenSettings;

  /**
   * Cookie configuration
   */
  cookieSettings?: Partial<CookieSettings>;

  /**
   * OAuth keys for Google and Apple providers
   * Required if OAuth is enabled
   */
  oauthKeys?: OAuthKeys;

  /**
   * Username generator for OAuth signups
   * Defaults to a simple email-based generator
   */
  generateUsername?: () => string;

  /**
   * Cookie storage keys
   */
  storageKeys?: {
    authToken: string;
    /** Name for the optional non-httpOnly client cookie. Set to enable client cookie. */
    clientToken?: string;
  };

  /**
   * Optional callback to produce extra fields for the client cookie.
   * Called on login, register, refresh, and when authGuard detects stale updatedAt.
   * Return value is merged into the client cookie payload alongside { userId, updatedAt }.
   */
  getClientCookiePayload?: (
    userId: number
  ) => Record<string, unknown> | Promise<Record<string, unknown>>;

  /**
   * Schema extensions for adding custom fields to auth inputs
   * Extensions are merged with base schemas and validated automatically
   * Custom fields are then available in hooks with proper typing
   */
  schemaExtensions?: TExtensions;

  /**
   * Magic link configuration (required when features.magicLink is enabled)
   */
  magicLink?: {
    /** Base URL for magic link verification (e.g., "https://example.com") */
    siteUrl: string;
    /** Path for the verification page (default: "/magic-link") */
    verifyPath?: string;
    /** Default expiry in ms (default: 7 days) */
    defaultExpiryMs?: number;
  };

  /**
   * Email sign-in configuration (required when features.emailLogin is enabled).
   */
  emailLogin?: EmailLoginConfig;

  /** Max sessions per device. Default 1 (single-account). >1 enables multi-account. */
  maxAccounts?: number;

  /**
   * WebAuthn Relying Party configuration (required when features.passkey is enabled).
   */
  webauthn?: WebAuthnConfig;
}

/**
 * One product that may send email sign-in links, keyed in `emailLogin.apps`. The
 * client names the key; everything a URL is built from comes from here, never
 * from the request.
 */
export interface EmailLoginAppConfig {
  /** Origin the link and the reset page open on, e.g. "https://oakbox.me". No trailing slash. */
  siteUrl: string;
  /** Page that shows "Continue as …" and calls `emailLogin.verifyLink`, e.g. "/auth/email". */
  verifyPath: string;
  /** Password reset page; the token is appended as a path segment, e.g. "/reset-password". */
  resetPath: string;
  /** Handed to `emailService.sendLoginEmail` so it can pick the template. */
  brand: string;
}

export interface EmailLoginConfig {
  /** The allowlist. A request naming any other key is refused. */
  apps: Record<string, EmailLoginAppConfig>;
  /**
   * HMAC key for sign-in codes, at least 32 characters. Pass
   * `process.env.EMAIL_LOGIN_PEPPER`; startup fails when it is missing.
   */
  pepper: string | undefined;
  /**
   * Count one hit against `key`; resolve true while at most `max` hits fell in the
   * last `windowSec` seconds. The package calls it for requests per email, requests
   * per IP, and verifies per IP.
   */
  rateLimit: RateLimit;
  /** How long an attempt lives. Default 15 minutes. */
  ttlMs?: number;
  /**
   * Every `request` answer is padded to at least this long, so an address with an
   * account cannot be told from one without by timing. Default 400 ms.
   */
  responseFloorMs?: number;
}
