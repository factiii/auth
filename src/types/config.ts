import { type EmailAdapter } from '../adapters';
import type { DeviceAuthAdapter } from '../adapters/deviceAuth';
import type { AuthUser, DatabaseAdapter } from '../adapters/database';
import type { OAuthAccountAdapter } from '../adapters/oauthAccount';
import type { OAuthProviderAdapter } from '../adapters/oauthProvider';
import type { OAuthGrantRevokedEvent } from '../oauthProvider/service';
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
   * Let this app act as an OAuth 2.0 provider: `auth.oauth.*` for the consent
   * page and the connected-apps list, plus the HTTP endpoints from
   * `@factiii/auth/oauth-provider`. Requires `oauthProvider` config;
   * `createAuthConfig` refuses to start without it. Off by default.
   */
  oauthProvider?: boolean;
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
   * OAuth 2.0 provider settings (required when features.oauthProvider is
   * enabled). Not to be confused with `oauthKeys` / `oauthAccounts`, which are
   * for signing in *with* Google or Apple.
   */
  oauthProvider?: OAuthProviderConfig;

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

export interface OAuthProviderConfig {
  /** Storage for clients, consent requests, codes and tokens. */
  adapter: OAuthProviderAdapter;
  /**
   * Your consent page for a request, e.g.
   * ``(requestId) => `/oauth/consent?request=${requestId}` ``. The page calls
   * `auth.oauth.pendingRequest` to draw itself and `auth.oauth.decide` with the
   * answer. If the visitor is signed out, send them through sign-in and back to
   * this same URL.
   */
  consentUrl: (requestId: string) => string;
  /**
   * Every scope a client may be given, with the sentence the consent page
   * shows for it, e.g. `{ 'posts:write': 'Post to the blog as you' }`. The
   * package fixes no scope names; a scope not listed here is refused.
   */
  scopes: Record<string, string>;
  /** The scope the userinfo endpoint needs. Default `'profile:read'`. */
  userinfoScope?: string;
  /** The `name` userinfo returns. Default: the username, else `user-<id>`. */
  userinfoName?: (user: AuthUser) => string;
  /** Access token lifetime in seconds. Default 1 hour. */
  accessTokenTtlSec?: number;
  /** Refresh token lifetime in seconds. Default 60 days. */
  refreshTokenTtlSec?: number;
  /**
   * Leeway for a refresh token that was just replaced, in seconds. Default 0.
   *
   * A refresh token works once; using it again revokes the whole connection,
   * because the package cannot tell the real client from a thief. That also
   * hits an honest client whose refresh answer was lost on the way, or that
   * sent two refreshes at once: its user has to connect again.
   *
   * With a leeway, a refresh token replaced less than this long ago is honoured
   * again and gets a fresh pair. The cost: a stolen refresh token replayed
   * inside the window is not noticed. Keep it short (10 to 60 seconds).
   */
  refreshLeewaySec?: number;
  /**
   * Called whenever a user's connection to a client is revoked, with why:
   * `refresh_token_reused` or `code_replayed` (possible theft: worth an email
   * to the user), `account_unavailable`, `client_revoked`, `user_revoked`,
   * `app_revoked`. Use it to tell the user or to log. Whatever it throws is
   * ignored.
   */
  onGrantRevoked?: (event: OAuthGrantRevokedEvent) => void | Promise<void>;
  /**
   * Called when a user has connected a client and its first tokens are issued.
   * Use it to tell the user ("Factiii was connected to your account") or to
   * log. Whatever it throws is ignored.
   */
  onGrantIssued?: (event: { userId: number; clientId: string; scopes: string[] }) => void | Promise<void>;
  /**
   * Caps `GET /oauth/authorize` per IP (30 a minute). It is the one endpoint
   * anyone can call without a secret, and each valid call stores a row. Pass
   * your shared limiter, the same shape as `emailLogin.rateLimit`. Without it
   * there is no cap here: limit the route at your proxy instead.
   */
  rateLimit?: RateLimit;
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
