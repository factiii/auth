export type { AuthRouter, DeviceAuthRouter, StandardAuthRouter } from './router';
export { createAuthRouter } from './router';
export type { ClientCookiePayload, CookieSettings } from './types';
export type {
  AuthConfig,
  AuthFeatures,
  EmailLoginAppConfig,
  EmailLoginConfig,
  OAuthProviderConfig,
  SchemaExtensions,
  TokenSettings,
  TwoFaMode,
} from './types/config';
export type { ResolvedAuthConfig, ResolvedEmailLoginConfig } from './utilities/config';
export type { AuthHooks, LoginPlatform, PasskeyRegisterInput } from './types/hooks';
export type {
  AuthenticationResponseJSON,
  PasskeyChallengeType,
  PasskeyCredential,
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialRequestOptionsJSON,
  RegistrationResponseJSON,
  StoredPasskeyCredential,
  WebAuthnConfig,
} from './types/passkey';
export type { TrpcBuilder, TrpcContext } from './types/trpc';
export type { CreateHTTPContextOptions } from '@trpc/server/adapters/standalone';
export {
  createAuthConfig,
  defaultAuthConfig,
  defaultCookieSettings,
  defaultStorageKeys,
  defaultTokenSettings,
} from './utilities/config';

export type { OAuthKeys, OAuthProvider, OAuthResult } from './utilities/oauth';
export { createOAuthVerifier, OAuthVerificationError } from './utilities/oauth';

export { createAuthGuard } from './middleware/authGuard';

export type {
  EmailAdapter,
  LoginEmailParams,
  PasswordResetEmailOptions,
} from './adapters/email';
export { createConsoleEmailAdapter, createNoopEmailAdapter } from './adapters/email';

export type {
  AuthEmailLoginAttempt,
  AuthMagicLink,
  AuthOTP,
  AuthPasswordReset,
  AuthSession,
  AuthUser,
  CreateEmailLoginAttemptData,
  CreateSessionData,
  CreateUserData,
  DatabaseAdapter,
  SessionWithUser,
} from './adapters/database';
export type { DeviceAuthAdapter, SessionWithDevice } from './adapters/deviceAuth';
export type { PasskeyAdapter } from './adapters/passkey';
export type { OAuthAccountAdapter } from './adapters/oauthAccount';
export type {
  OAuthClientChanges,
  OAuthClientRecord,
  OAuthCodeRecord,
  OAuthGrantFilter,
  OAuthProviderAdapter,
  OAuthRequestRecord,
  OAuthTokenRecord,
} from './adapters/oauthProvider';
export { createPrismaOAuthProviderAdapter } from './adapters/prismaOAuthProvider';
export { createPrismaAdapter, createPrismaDeviceAdapter } from './adapters/prismaAdapter';
export type { PrismaPasskeyAdapterOptions } from './adapters/prismaMultiMethod';
export {
  createPrismaOAuthAccountAdapter,
  createPrismaPasskeyAdapter,
} from './adapters/prismaMultiMethod';

export { detectBrowser, isMobileDevice, isNativeApp } from './utilities/browser';
export type { CreateMagicLinkParams, CreateMagicLinkResult } from './utilities/magicLink';
export { createMagicLink } from './utilities/magicLink';
export {
  emailLoginPeekLinkSchema,
  emailLoginRequestSchema,
  emailLoginVerifyCodeSchema,
  emailLoginVerifyLinkSchema,
  maskEmail,
  normalizeLoginEmail,
} from './procedures/emailLogin';
export type { DeviceStepOutcome, FirstFactor } from './procedures/twoFa/deviceStep';
export { requiresDeviceStep } from './procedures/twoFa/deviceStep';
export {
  clearAuthCookie,
  clearAuthCookies,
  DEFAULT_STORAGE_KEYS,
  parseAuthCookie,
  parseClientCookie,
  parseClientCookiePayload,
  setAuthCookie,
  setAuthCookies,
  setClientCookie,
  signClientCookie,
  signedOutCookieName,
} from './utilities/cookies';
export {
  createAuthToken,
  decodeToken,
  isTokenExpiredError,
  isTokenInvalidError,
  verifyAuthToken,
} from './utilities/jwt';
export { comparePassword, hashPassword, validatePasswordStrength } from './utilities/password';
export type {
  LoginMethodCount,
  LoginMethodRemoval,
  ResolvedLoginMethods,
} from './utilities/loginMethods';
export {
  assertKeepsLoginMethod,
  countLoginMethods,
  resolveLoginMethods,
} from './utilities/loginMethods';
export type { CreateSessionWithTokenParams, SessionWithTokenResult } from './utilities/session';
export { createSessionWithToken, createSessionWithTokenAndCookie } from './utilities/session';
export {
  cleanBase32String,
  generateOtp,
  generateTotpCode,
  generateTotpSecret,
  verifyTotp,
} from './utilities/totp';

export type {
  ChangePasswordInput,
  LoginInput,
  OAuthLoginInput,
  ResetPasswordInput,
  SignupInput,
  TwoFaVerifyInput,
  VerifyEmailInput,
} from './validators';
export {
  biometricVerifySchema,
  changePasswordSchema,
  endAllSessionsSchema,
  loginSchema,
  oAuthLoginSchema,
  requestPasswordResetSchema,
  resetPasswordSchema,
  signupSchema,
  signupSchemaOptionalUsername,
  twoFaResetSchema,
  twoFaVerifySchema,
  usernameSchema,
  verifyEmailSchema,
} from './validators';

export {
  AUTH_REQUIRED_ENV_VARS,
  AUTH_OAUTH_ENV_VARS,
  AUTH_EMAIL_LOGIN_ENV_VARS,
  AUTH_ALL_SECRET_NAMES,
  AUTH_DEFAULT_FEATURES,
  AUTH_CONFIG_SCHEMA,
  AUTH_PRISMA_MODELS,
  AUTH_PRISMA_MODELS_STANDARD,
  AUTH_PRISMA_MODELS_DEVICE,
  getAuthPrismaModels,
  stackPlugin,
} from './stack-plugin';
