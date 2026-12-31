/**
 * The OAuth 2.0 provider's rules, with no HTTP and no tRPC in it. The handlers
 * (`./handlers`) and the tRPC procedures (`../procedures/oauthProvider`) are
 * thin shells over this, so both follow one set of rules.
 *
 * The design is in `.spec/oauth-provider.md`.
 */
import { createHash, randomBytes, timingSafeEqual } from 'crypto';

import type { AuthUser, DatabaseAdapter } from '../adapters/database';
import type {
  OAuthClientChanges,
  OAuthClientRecord,
  OAuthProviderAdapter,
  OAuthRequestRecord,
  OAuthTokenRecord,
} from '../adapters/oauthProvider';
import type { OAuthProviderConfig } from '../types/config';

const REQUEST_TTL_MS = 10 * 60 * 1000;
const CODE_TTL_MS = 60 * 1000;
const DEFAULT_ACCESS_TTL_SEC = 60 * 60;
const DEFAULT_REFRESH_TTL_SEC = 60 * 24 * 60 * 60;
/** `lastUsedAt` is written at most this often, so a busy token is not a write per call. */
const TOUCH_EVERY_MS = 60 * 1000;
const DEFAULT_USERINFO_SCOPE = 'profile:read';
/** `state` is stored with the request, so it gets a ceiling. Real ones are well under it. */
const MAX_STATE_LENGTH = 2048;

/** The S256 challenge is base64url of a SHA-256: always 43 characters. */
const CODE_CHALLENGE = /^[A-Za-z0-9_-]{43}$/;
/** RFC 7636 §4.1. */
const CODE_VERIFIER = /^[A-Za-z0-9._~-]{43,128}$/;
/** RFC 6749 §3.3: a scope token is printable ASCII without space, `"` or `\`. */
const SCOPE_TOKEN = /^[\x21\x23-\x5B\x5D-\x7E]+$/;
/** What `*` in a registered redirect URI stands for: one host label, never a dot. */
const WILDCARD_LABEL = '[a-z0-9-]+';
const BLOCKED_STATUSES = new Set(['DEACTIVATED', 'BANNED', 'DELETED']);

/**
 * Why a request was refused, in more detail than OAuth's own `error`. Sent as
 * `error_reason` beside `error`, so a client app can tell "refresh and try
 * again" from "this connection is gone, ask the user to reconnect" without
 * parsing a sentence. `oauthReasonNeedsReconnect` gives the answer.
 */
export type OAuthErrorReason =
  // Authorization code
  | 'code_invalid'
  | 'code_expired'
  | 'code_reused'
  | 'redirect_uri_mismatch'
  | 'pkce_failed'
  // Refresh token
  | 'refresh_token_invalid'
  | 'refresh_token_expired'
  | 'refresh_token_reused'
  // Access token
  | 'token_invalid'
  | 'token_expired'
  | 'token_superseded'
  | 'insufficient_scope'
  // Either
  | 'grant_revoked'
  | 'account_unavailable';

/**
 * True when nothing the client holds will work again and the user has to
 * connect again. False for the ones a client fixes itself: `token_expired` and
 * `token_superseded` (refresh, or use the newest pair), `insufficient_scope`
 * (ask for the scope), and the authorization-code errors (start the flow again;
 * there is no connection yet to lose).
 */
export function oauthReasonNeedsReconnect(reason: string | undefined): boolean {
  return (
    reason === 'refresh_token_invalid' ||
    reason === 'refresh_token_expired' ||
    reason === 'refresh_token_reused' ||
    reason === 'token_invalid' ||
    reason === 'grant_revoked' ||
    reason === 'account_unavailable'
  );
}

/** Why a grant was revoked, as `oauthProvider.onGrantRevoked` hears it. */
export type OAuthRevokeReason =
  /** A refresh token was used twice (outside any leeway). Possible theft. */
  | 'refresh_token_reused'
  /** An authorization code was used twice. Possible theft. */
  | 'code_replayed'
  /** The account is deactivated, banned, deleted or gone. */
  | 'account_unavailable'
  /** The client called the revoke endpoint (the user disconnected on its side). */
  | 'client_revoked'
  /** The user disconnected the app here (`auth.oauth.revokeGrant`). */
  | 'user_revoked'
  /** The app called `revokeAllForUser`. */
  | 'app_revoked';

export interface OAuthGrantRevokedEvent {
  userId: number;
  clientId: string;
  reason: OAuthRevokeReason;
}

/** An error the token, revoke and userinfo endpoints answer as RFC 6749 JSON. */
export class OAuthError extends Error {
  constructor(
    public readonly error: string,
    public readonly description: string,
    public readonly status: number = 400,
    public readonly reason?: OAuthErrorReason
  ) {
    super(description);
    this.name = 'OAuthError';
  }
}

/** `invalid_grant`, with the reason a client app can act on. */
const invalidGrant = (reason: OAuthErrorReason, description: string): OAuthError =>
  new OAuthError('invalid_grant', description, 400, reason);

/** What `checkAccessToken` found. */
export type OAuthAccessCheck =
  { ok: true; access: OAuthAccess } | { ok: false; reason: OAuthErrorReason };

/** A request that could not be found, has expired, or belongs to someone else. */
export class OAuthRequestNotFoundError extends Error {
  constructor() {
    super('This request was not found or has expired.');
    this.name = 'OAuthRequestNotFoundError';
  }
}

/** What a valid access token stands for. */
export interface OAuthAccess {
  userId: number;
  clientId: string;
  scopes: string[];
}

export interface OAuthTokenResponse {
  access_token: string;
  token_type: 'Bearer';
  expires_in: number;
  refresh_token: string;
  scope: string;
}

export interface OAuthPendingRequest {
  client: { id: string; name: string };
  scopes: Array<{ name: string; description: string }>;
  redirectHost: string;
}

/** A registered client, as `listClients` returns it. Never the secret. */
export interface OAuthClientInfo {
  clientId: string;
  name: string;
  redirectUris: string[];
  scopes: string[];
  createdAt: Date;
}

export interface OAuthGrant {
  clientId: string;
  clientName: string;
  scopes: string[];
  createdAt: Date;
  lastUsedAt: Date | null;
}

/** Where `GET /oauth/authorize` sends the browser, or the page it shows instead. */
export type AuthorizeOutcome =
  { kind: 'redirect'; url: string } | { kind: 'error'; message: string };

export interface OAuthProviderServiceInput {
  database: DatabaseAdapter;
  oauthProvider: OAuthProviderConfig;
  /** Tests only. */
  now?: () => Date;
}

export const sha256Hex = (value: string): string =>
  createHash('sha256').update(value).digest('hex');

const randomToken = (): string => randomBytes(32).toString('base64url');

function safeEqual(a: string, b: string): boolean {
  const left = Buffer.from(a);
  const right = Buffer.from(b);
  return left.length === right.length && timingSafeEqual(left, right);
}

const splitList = (value: string): string[] => value.split(' ').filter(Boolean);

/**
 * A registered redirect URI is an absolute https URL with no fragment (http is
 * allowed for localhost only). It may hold one `*`, standing for one whole host
 * label, with at least two fixed labels after it — `https://web-*.factiii.org/cb`
 * is fine, `https://*.org/cb` and `https://factiii.org/*` are not.
 */
export function assertRegistrableRedirectUri(uri: string): void {
  const refuse = (why: string) => new Error(`@factiii/auth: redirect URI "${uri}" ${why}.`);
  if (/\s/.test(uri)) throw refuse('contains whitespace');
  const stars = uri.split('*').length - 1;
  if (stars > 1) throw refuse('has more than one wildcard');

  // "x" is a valid label, so the URL parses the same with the wildcard filled in.
  let url: URL;
  try {
    url = new URL(uri.replace('*', 'x'));
  } catch {
    throw refuse('is not an absolute URL');
  }
  if (url.hash || uri.includes('#')) throw refuse('must not have a fragment');
  if (url.username || url.password) throw refuse('must not carry credentials');
  const local = url.hostname === 'localhost' || url.hostname === '127.0.0.1';
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && local)) {
    throw refuse('must be https (http is allowed for localhost only)');
  }

  if (stars === 1) {
    const authority = uri.slice(uri.indexOf('://') + 3).split(/[/?]/)[0];
    const host = authority.split(':')[0];
    if (!host.includes('*')) throw refuse('may use a wildcard in the host only');
    const labels = host.split('.');
    const at = labels.findIndex((label) => label.includes('*'));
    if (labels.length - at - 1 < 2) {
      throw refuse('needs at least two fixed host labels after the wildcard');
    }
  }
}

/** Exact match, or the single-label wildcard when the registered URI has a `*`. */
export function redirectUriMatches(registered: string, candidate: string): boolean {
  if (!registered.includes('*')) return registered === candidate;
  const pattern = registered
    .split('*')
    .map((part) => part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))
    .join(WILDCARD_LABEL);
  return new RegExp(`^${pattern}$`).test(candidate);
}

export class OAuthProviderService {
  private readonly adapter: OAuthProviderAdapter;
  private readonly database: DatabaseAdapter;
  private readonly settings: OAuthProviderConfig;
  private readonly now: () => Date;
  private readonly accessTtlMs: number;
  private readonly refreshTtlMs: number;
  private readonly refreshLeewayMs: number;

  constructor(input: OAuthProviderServiceInput) {
    this.settings = input.oauthProvider;
    this.adapter = input.oauthProvider.adapter;
    this.database = input.database;
    this.now = input.now ?? (() => new Date());
    this.accessTtlMs = (this.settings.accessTokenTtlSec ?? DEFAULT_ACCESS_TTL_SEC) * 1000;
    this.refreshTtlMs = (this.settings.refreshTokenTtlSec ?? DEFAULT_REFRESH_TTL_SEC) * 1000;
    this.refreshLeewayMs = Math.max(0, this.settings.refreshLeewaySec ?? 0) * 1000;
  }

  get userinfoScope(): string {
    return this.settings.userinfoScope ?? DEFAULT_USERINFO_SCOPE;
  }

  // ── Clients ────────────────────────────────────────────────────────────────

  /**
   * Register a client. The secret is returned here and nowhere else — only its
   * hash is stored. Call it from your own admin procedure or a script.
   */
  async createClient(input: {
    name: string;
    redirectUris: string[];
    scopes: string[];
  }): Promise<{ clientId: string; clientSecret: string }> {
    if (!input.name.trim()) throw new Error('@factiii/auth: an OAuth client needs a name.');
    if (input.redirectUris.length === 0) {
      throw new Error('@factiii/auth: an OAuth client needs at least one redirect URI.');
    }
    input.redirectUris.forEach(assertRegistrableRedirectUri);
    const scopes = this.checkedScopes(input.scopes);

    const clientId = randomBytes(16).toString('hex');
    const clientSecret = randomToken();
    await this.adapter.createClient({
      id: clientId,
      secretHash: sha256Hex(clientSecret),
      name: input.name.trim(),
      redirectUris: input.redirectUris.join(' '),
      scopes: scopes.join(' '),
      createdAt: this.now(),
    });
    return { clientId, clientSecret };
  }

  /** Every registered client, without the secret hashes. */
  async listClients(): Promise<OAuthClientInfo[]> {
    return (await this.adapter.listClients()).map((client) => ({
      clientId: client.id,
      name: client.name,
      redirectUris: splitList(client.redirectUris),
      scopes: splitList(client.scopes),
      createdAt: client.createdAt,
    }));
  }

  /**
   * Change a client's name, redirect URIs or scopes. Tokens already issued
   * keep the scopes they were granted: to take a scope away from live
   * connections too, delete the client or revoke its grants.
   */
  async updateClient(
    clientId: string,
    changes: { name?: string; redirectUris?: string[]; scopes?: string[] }
  ): Promise<void> {
    const patch: OAuthClientChanges = {};
    if (changes.name !== undefined) {
      if (!changes.name.trim()) throw new Error('@factiii/auth: an OAuth client needs a name.');
      patch.name = changes.name.trim();
    }
    if (changes.redirectUris !== undefined) {
      if (changes.redirectUris.length === 0) {
        throw new Error('@factiii/auth: an OAuth client needs at least one redirect URI.');
      }
      changes.redirectUris.forEach(assertRegistrableRedirectUri);
      patch.redirectUris = changes.redirectUris.join(' ');
    }
    if (changes.scopes !== undefined) {
      patch.scopes = this.checkedScopes(changes.scopes).join(' ');
    }
    // Nothing to change is not an update; only say whether the client exists.
    const exists =
      Object.keys(patch).length === 0
        ? (await this.adapter.findClient(clientId)) !== null
        : await this.adapter.updateClient(clientId, patch);
    if (!exists) throw new Error(`@factiii/auth: no OAuth client "${clientId}".`);
  }

  /**
   * Replace a client's secret, for when it leaked or on a schedule. The old
   * secret stops working at once; the new one is returned here and nowhere
   * else. Existing connections keep working once the client uses the new
   * secret.
   */
  async rotateClientSecret(clientId: string): Promise<{ clientSecret: string }> {
    const clientSecret = randomToken();
    if (!(await this.adapter.updateClient(clientId, { secretHash: sha256Hex(clientSecret) }))) {
      throw new Error(`@factiii/auth: no OAuth client "${clientId}".`);
    }
    return { clientSecret };
  }

  /** Remove a client: every connection to it is revoked, then the client goes. */
  async deleteClient(clientId: string): Promise<void> {
    await this.adapter.revokeTokens({ clientId }, this.now());
    await this.adapter.deleteUnusedCodes({ clientId });
    await this.adapter.deleteClient(clientId);
  }

  private checkedScopes(scopes: string[]): string[] {
    if (scopes.length === 0) {
      throw new Error('@factiii/auth: an OAuth client needs at least one scope.');
    }
    for (const scope of scopes) {
      if (!(scope in this.settings.scopes)) {
        throw new Error(`@factiii/auth: scope "${scope}" is not in \`oauthProvider.scopes\`.`);
      }
    }
    return [...new Set(scopes)];
  }

  /** The client, when the id exists and the secret is right. `invalid_client` otherwise. */
  async authenticateClient(
    clientId: string | undefined,
    clientSecret: string | undefined
  ): Promise<OAuthClientRecord> {
    const refused = new OAuthError('invalid_client', 'Client authentication failed.', 401);
    if (!clientId || !clientSecret) throw refused;
    const client = await this.adapter.findClient(clientId);
    // Hash and compare even when the client is unknown, so the answer takes as
    // long either way.
    const matches = safeEqual(sha256Hex(clientSecret), client?.secretHash ?? sha256Hex(''));
    if (!client || !matches) throw refused;
    return client;
  }

  // ── Authorize ──────────────────────────────────────────────────────────────

  /**
   * `GET /oauth/authorize`. The client and the redirect URI are checked first:
   * until both are known to be good there is nowhere safe to redirect, so those
   * failures are shown as a page. Everything after goes back to the client.
   */
  async startAuthorization(params: URLSearchParams): Promise<AuthorizeOutcome> {
    const clientId = params.get('client_id');
    const redirectUri = params.get('redirect_uri');
    if (!clientId) return { kind: 'error', message: 'This link is missing its client_id.' };
    const client = await this.adapter.findClient(clientId);
    if (!client) return { kind: 'error', message: 'This app is not registered.' };
    if (!redirectUri) return { kind: 'error', message: 'This link is missing its redirect_uri.' };
    const allowed = splitList(client.redirectUris).some((registered) =>
      redirectUriMatches(registered, redirectUri)
    );
    if (!allowed) {
      return {
        kind: 'error',
        message: 'This link sends you to an address the app has not registered.',
      };
    }

    const state = params.get('state');
    if (state !== null && state.length > MAX_STATE_LENGTH) {
      return { kind: 'error', message: 'This link carries a state value that is too long.' };
    }
    const back = (error: string, description: string): AuthorizeOutcome => ({
      kind: 'redirect',
      url: appendQuery(redirectUri, { error, error_description: description, state }),
    });

    if (params.get('response_type') !== 'code') {
      return back('unsupported_response_type', 'Only response_type=code is supported.');
    }
    const challenge = params.get('code_challenge');
    if (!challenge || params.get('code_challenge_method') !== 'S256') {
      return back('invalid_request', 'PKCE with code_challenge_method=S256 is required.');
    }
    if (!CODE_CHALLENGE.test(challenge)) {
      return back('invalid_request', 'code_challenge is not a S256 challenge.');
    }

    const scopes = [...new Set(splitList(params.get('scope') ?? ''))];
    const clientScopes = new Set(splitList(client.scopes));
    const badScope =
      scopes.length === 0 ||
      scopes.some(
        (scope) =>
          !SCOPE_TOKEN.test(scope) || !(scope in this.settings.scopes) || !clientScopes.has(scope)
      );
    if (badScope) {
      return back(
        'invalid_scope',
        'Ask for at least one scope, and only scopes this app is allowed.'
      );
    }

    const id = randomToken();
    await this.adapter.createRequest({
      id,
      clientId: client.id,
      redirectUri,
      scopes: scopes.join(' '),
      codeChallenge: challenge,
      state,
      userId: null,
      expiresAt: new Date(this.now().getTime() + REQUEST_TTL_MS),
    });
    return { kind: 'redirect', url: this.settings.consentUrl(id) };
  }

  // ── Consent ────────────────────────────────────────────────────────────────

  /**
   * The request, for `userId` only. It belongs to the first signed-in user who
   * asks for it (the browser may reach /authorize before sign-in). A missing
   * request, an expired one, and one that is someone else's all throw the same
   * error, so the answer says nothing about which it was.
   */
  private async requestFor(
    requestId: string,
    userId: number,
    opts: { bind: boolean }
  ): Promise<OAuthRequestRecord> {
    const request = await this.adapter.findRequest(requestId);
    if (!request || request.expiresAt.getTime() <= this.now().getTime()) {
      throw new OAuthRequestNotFoundError();
    }
    if (request.userId === null) {
      if (!opts.bind) throw new OAuthRequestNotFoundError();
      if (await this.adapter.bindRequestUser(requestId, userId)) {
        return { ...request, userId };
      }
      // Someone else got there first; read who.
      const again = await this.adapter.findRequest(requestId);
      if (!again || again.userId !== userId) throw new OAuthRequestNotFoundError();
      return again;
    }
    if (request.userId !== userId) throw new OAuthRequestNotFoundError();
    return request;
  }

  async pendingRequest(requestId: string, userId: number): Promise<OAuthPendingRequest> {
    const request = await this.requestFor(requestId, userId, { bind: true });
    const client = await this.adapter.findClient(request.clientId);
    if (!client) throw new OAuthRequestNotFoundError();
    return {
      client: { id: client.id, name: client.name },
      scopes: splitList(request.scopes).map((name) => ({
        name,
        description: this.settings.scopes[name] ?? name,
      })),
      redirectHost: new URL(request.redirectUri).host,
    };
  }

  /**
   * The user's answer. Only the user the request is already bound to (by
   * `pendingRequest`, which the consent page calls to draw itself) can decide,
   * and a request can be decided once.
   */
  async decide(
    requestId: string,
    userId: number,
    approve: boolean
  ): Promise<{ redirectUrl: string }> {
    const request = await this.requestFor(requestId, userId, { bind: false });
    if (!(await this.adapter.deleteRequest(requestId))) throw new OAuthRequestNotFoundError();

    if (!approve) {
      return {
        redirectUrl: appendQuery(request.redirectUri, {
          error: 'access_denied',
          error_description: 'The user did not approve the request.',
          state: request.state,
        }),
      };
    }

    const code = randomToken();
    await this.adapter.createCode({
      codeHash: sha256Hex(code),
      familyId: randomToken(),
      clientId: request.clientId,
      userId,
      scopes: request.scopes,
      codeChallenge: request.codeChallenge,
      redirectUri: request.redirectUri,
      expiresAt: new Date(this.now().getTime() + CODE_TTL_MS),
      usedAt: null,
    });
    return { redirectUrl: appendQuery(request.redirectUri, { code, state: request.state }) };
  }

  // ── Token endpoint ─────────────────────────────────────────────────────────

  async exchangeCode(
    client: OAuthClientRecord,
    input: { code?: string; redirectUri?: string; codeVerifier?: string }
  ): Promise<OAuthTokenResponse> {
    if (!input.code || !input.redirectUri || !input.codeVerifier) {
      throw new OAuthError('invalid_request', 'code, redirect_uri and code_verifier are required.');
    }
    const codeHash = sha256Hex(input.code);
    const code = await this.adapter.findCode(codeHash);
    // Unknown, and another client's: one answer, so a client learns nothing
    // about codes that are not its own.
    if (!code || code.clientId !== client.id) {
      throw invalidGrant('code_invalid', 'The code is not valid.');
    }

    // A code that comes back a second time may have been stolen: whoever used
    // it first holds tokens, so those go (RFC 6749 §4.1.2).
    if (code.usedAt !== null || !(await this.adapter.markCodeUsed(codeHash, this.now()))) {
      await this.revokeFamily(code.familyId, code.userId, code.clientId, 'code_replayed');
      throw invalidGrant(
        'code_reused',
        'The code was already used. Any tokens it issued are revoked; start again.'
      );
    }
    if (code.expiresAt.getTime() <= this.now().getTime()) {
      throw invalidGrant('code_expired', 'The code has expired. Start again.');
    }
    if (code.redirectUri !== input.redirectUri) {
      throw invalidGrant(
        'redirect_uri_mismatch',
        'redirect_uri is not the one the code was issued for.'
      );
    }
    if (
      !CODE_VERIFIER.test(input.codeVerifier) ||
      !safeEqual(
        createHash('sha256').update(input.codeVerifier).digest('base64url'),
        code.codeChallenge
      )
    ) {
      throw invalidGrant('pkce_failed', 'code_verifier does not match the code_challenge.');
    }
    if (!(await this.allowedUser(code.userId))) {
      throw invalidGrant('account_unavailable', 'The account is not available.');
    }

    const response = await this.issue({
      familyId: code.familyId,
      clientId: client.id,
      userId: code.userId,
      scopes: code.scopes,
      grantedAt: this.now(),
      lastUsedAt: null,
    });
    if (this.settings.onGrantIssued) {
      try {
        await this.settings.onGrantIssued({
          userId: code.userId,
          clientId: client.id,
          scopes: splitList(code.scopes),
        });
      } catch {
        // The app's hook; a failed notice must not fail the connection.
      }
    }
    return response;
  }

  async refresh(
    client: OAuthClientRecord,
    input: { refreshToken?: string }
  ): Promise<OAuthTokenResponse> {
    if (!input.refreshToken) {
      throw new OAuthError('invalid_request', 'refresh_token is required.');
    }
    const revoked = invalidGrant(
      'grant_revoked',
      'This connection was revoked. The user must connect again.'
    );
    const reused = invalidGrant(
      'refresh_token_reused',
      'This refresh token was already used, so the connection is revoked. The user must connect again.'
    );

    const token = await this.adapter.findTokenByRefreshHash(sha256Hex(input.refreshToken));
    if (!token || token.clientId !== client.id) {
      throw invalidGrant('refresh_token_invalid', 'The refresh token is not valid.');
    }
    if (token.revokedAt !== null) throw revoked;

    // Losing the `markTokenReplaced` race means another request with this same
    // token replaced it a moment ago.
    let replacedAt = token.replacedAt;
    if (replacedAt === null && !(await this.adapter.markTokenReplaced(token.id, this.now()))) {
      replacedAt = this.now();
    }
    if (replacedAt !== null) {
      // An already-replaced refresh token means two parties hold the chain, and
      // the library cannot tell which is the real one, so the whole family
      // goes. By default there is no leeway: a client must refresh one at a
      // time. With `refreshLeewaySec`, a token replaced that recently is
      // honoured again instead (a lost response, or two refreshes at once) —
      // and a thief who replays inside the window is not noticed.
      const withinLeeway =
        this.refreshLeewayMs > 0 &&
        this.now().getTime() - replacedAt.getTime() < this.refreshLeewayMs;
      if (!withinLeeway) {
        await this.revokeFamily(
          token.familyId,
          token.userId,
          token.clientId,
          'refresh_token_reused'
        );
        throw reused;
      }
    }
    if (token.refreshExpiresAt.getTime() <= this.now().getTime()) {
      throw invalidGrant(
        'refresh_token_expired',
        'The refresh token has expired. The user must connect again.'
      );
    }
    if (!(await this.allowedUser(token.userId))) {
      await this.revokeFamily(token.familyId, token.userId, token.clientId, 'account_unavailable');
      throw invalidGrant('account_unavailable', 'The account is not available.');
    }

    const response = await this.issue({
      familyId: token.familyId,
      clientId: token.clientId,
      userId: token.userId,
      scopes: token.scopes,
      grantedAt: token.grantedAt,
      lastUsedAt: this.now(),
    });

    // A second refresh with the same token, sent at the same moment, loses the
    // `markTokenReplaced` race and revokes the family — possibly before the
    // pair above was written, which would leave that pair alive. Look again:
    // if the family was revoked meanwhile, the new pair goes too.
    const after = await this.adapter.findTokenByRefreshHash(sha256Hex(input.refreshToken));
    if (!after || after.revokedAt !== null) {
      await this.adapter.revokeTokens({ familyId: token.familyId }, this.now());
      throw reused;
    }
    return response;
  }

  private async issue(grant: {
    familyId: string;
    clientId: string;
    userId: number;
    scopes: string;
    grantedAt: Date;
    lastUsedAt: Date | null;
  }): Promise<OAuthTokenResponse> {
    const accessToken = randomToken();
    const refreshToken = randomToken();
    const at = this.now();
    await this.adapter.createToken({
      id: randomToken(),
      ...grant,
      accessTokenHash: sha256Hex(accessToken),
      refreshTokenHash: sha256Hex(refreshToken),
      accessExpiresAt: new Date(at.getTime() + this.accessTtlMs),
      refreshExpiresAt: new Date(at.getTime() + this.refreshTtlMs),
      createdAt: at,
      replacedAt: null,
      revokedAt: null,
    });
    return {
      access_token: accessToken,
      token_type: 'Bearer',
      expires_in: Math.floor(this.accessTtlMs / 1000),
      refresh_token: refreshToken,
      // Consent is all-or-nothing, so this is always every scope asked for.
      scope: grant.scopes,
    };
  }

  /**
   * RFC 7009. Either token of a pair revokes the whole grant. A token that is
   * unknown, or another client's, is answered the same as a success.
   */
  async revokeToken(client: OAuthClientRecord, token: string | undefined): Promise<void> {
    if (!token) return;
    const hash = sha256Hex(token);
    const found =
      (await this.adapter.findTokenByRefreshHash(hash)) ??
      (await this.adapter.findTokenByAccessHash(hash));
    if (!found || found.clientId !== client.id) return;
    const wasLive = found.revokedAt === null;
    await this.adapter.revokeTokens({ familyId: found.familyId }, this.now());
    if (wasLive) await this.tellRevoked(found.userId, found.clientId, 'client_revoked');
  }

  private async revokeFamily(
    familyId: string,
    userId: number,
    clientId: string,
    reason: OAuthRevokeReason
  ): Promise<void> {
    await this.adapter.revokeTokens({ familyId }, this.now());
    await this.tellRevoked(userId, clientId, reason);
  }

  /**
   * Tell the app a grant was revoked, so it can tell the user. The hook is the
   * app's code: whatever it throws is dropped, because a failed email must not
   * turn a revoke into an error.
   */
  private async tellRevoked(
    userId: number,
    clientId: string,
    reason: OAuthRevokeReason
  ): Promise<void> {
    if (!this.settings.onGrantRevoked) return;
    try {
      await this.settings.onGrantRevoked({ userId, clientId, reason });
    } catch {
      // Deliberately ignored; see above.
    }
  }

  // ── Resource side ──────────────────────────────────────────────────────────

  /**
   * The same check as `verifyAccessToken`, but a refusal says why:
   * `token_expired` and `token_superseded` (refresh, or use the newest pair),
   * against `token_invalid`, `grant_revoked` and `account_unavailable` (the
   * user must connect again). The account is read on every call, so a ban
   * takes effect before anyone revokes anything.
   */
  async checkAccessToken(accessToken: string): Promise<OAuthAccessCheck> {
    const no = (reason: OAuthErrorReason): OAuthAccessCheck => ({ ok: false, reason });
    if (!accessToken) return no('token_invalid');
    const token = await this.adapter.findTokenByAccessHash(sha256Hex(accessToken));
    if (!token) return no('token_invalid');
    if (token.revokedAt !== null) return no('grant_revoked');
    if (token.replacedAt !== null) return no('token_superseded');
    const at = this.now();
    if (token.accessExpiresAt.getTime() <= at.getTime()) return no('token_expired');
    if (!(await this.allowedUser(token.userId))) return no('account_unavailable');

    if (!token.lastUsedAt || at.getTime() - token.lastUsedAt.getTime() >= TOUCH_EVERY_MS) {
      await this.adapter.touchToken(token.id, at);
    }
    return {
      ok: true,
      access: { userId: token.userId, clientId: token.clientId, scopes: splitList(token.scopes) },
    };
  }

  /**
   * What the access token stands for, or null when it is unknown, expired,
   * revoked, replaced by a refresh, or its account is deactivated, banned or
   * deleted.
   */
  async verifyAccessToken(accessToken: string): Promise<OAuthAccess | null> {
    const check = await this.checkAccessToken(accessToken);
    return check.ok ? check.access : null;
  }

  /** `{ sub, name }` for the userinfo endpoint. Null when the account is gone. */
  async userinfo(userId: number): Promise<{ sub: string; name: string } | null> {
    const user = await this.allowedUser(userId);
    if (!user) return null;
    const name = this.settings.userinfoName
      ? this.settings.userinfoName(user)
      : (user.username ?? `user-${user.id}`);
    return { sub: String(user.id), name };
  }

  private async allowedUser(userId: number): Promise<AuthUser | null> {
    const user = await this.database.user.findById(userId);
    if (!user || BLOCKED_STATUSES.has(user.status)) return null;
    return user;
  }

  // ── Connected apps ─────────────────────────────────────────────────────────

  /** One entry per client the user has a live grant with. */
  async myGrants(userId: number): Promise<OAuthGrant[]> {
    const at = this.now().getTime();
    const live = (await this.adapter.listLiveTokens(userId)).filter(
      (token) => token.refreshExpiresAt.getTime() > at
    );
    const byClient = new Map<string, OAuthTokenRecord[]>();
    for (const token of live) {
      byClient.set(token.clientId, [...(byClient.get(token.clientId) ?? []), token]);
    }

    const grants: OAuthGrant[] = [];
    for (const [clientId, tokens] of byClient) {
      const client = await this.adapter.findClient(clientId);
      const used = tokens.flatMap((token) =>
        token.lastUsedAt ? [token.lastUsedAt.getTime()] : []
      );
      grants.push({
        clientId,
        clientName: client?.name ?? clientId,
        scopes: [...new Set(tokens.flatMap((token) => splitList(token.scopes)))],
        createdAt: new Date(Math.min(...tokens.map((token) => token.grantedAt.getTime()))),
        lastUsedAt: used.length ? new Date(Math.max(...used)) : null,
      });
    }
    return grants.sort((a, b) => a.createdAt.getTime() - b.createdAt.getTime());
  }

  /** Disconnect one app: every token for this user and client, and any code not yet exchanged. */
  async revokeGrant(userId: number, clientId: string): Promise<void> {
    const wasLive = (await this.adapter.listLiveTokens(userId)).some(
      (token) => token.clientId === clientId
    );
    await this.adapter.revokeTokens({ userId, clientId }, this.now());
    await this.adapter.deleteUnusedCodes({ userId, clientId });
    if (wasLive) await this.tellRevoked(userId, clientId, 'user_revoked');
  }

  /** Disconnect every app. For account deletion and bans. */
  async revokeAllForUser(userId: number): Promise<void> {
    const clientIds = new Set(
      (await this.adapter.listLiveTokens(userId)).map((token) => token.clientId)
    );
    await this.adapter.revokeTokens({ userId }, this.now());
    await this.adapter.deleteUnusedCodes({ userId });
    for (const clientId of clientIds) await this.tellRevoked(userId, clientId, 'app_revoked');
  }
}

/** Add parameters to a URL that may already have a query, skipping null ones. */
function appendQuery(base: string, params: Record<string, string | null>): string {
  const url = new URL(base);
  for (const [key, value] of Object.entries(params)) {
    if (value !== null) url.searchParams.set(key, value);
  }
  return url.toString();
}
