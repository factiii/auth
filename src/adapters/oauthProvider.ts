/**
 * OAuth 2.0 provider storage adapter for @factiii/auth.
 *
 * Required (and only used) when `features.oauthProvider` is enabled. The package
 * runs the protocol (authorize, consent, token, refresh, revoke); this adapter
 * only stores rows and looks them up. Every id, hash and timestamp is made by
 * the package and passed in, so an adapter generates nothing.
 *
 * See `prisma/schema.*.prisma` for the reference `OAuthClient`, `OAuthRequest`,
 * `OAuthCode` and `OAuthToken` models, and the README for the drizzle tables.
 *
 * Lists (redirect URIs, scopes) are space-separated text, the way OAuth writes
 * scopes, so no array column is needed.
 */

export interface OAuthClientRecord {
  /** The public `client_id`. */
  id: string;
  /** SHA-256 (hex) of the client secret. The secret itself is never stored. */
  secretHash: string;
  name: string;
  /** Space-separated. An entry may hold one `*` in its host (a single label). */
  redirectUris: string;
  /** Space-separated scopes this client may ask for. */
  scopes: string;
  createdAt: Date;
}

/** The fields of a client that can change after it is registered. */
export type OAuthClientChanges = Partial<
  Pick<OAuthClientRecord, 'secretHash' | 'name' | 'redirectUris' | 'scopes'>
>;

/** A consent request waiting for the user's answer. */
export interface OAuthRequestRecord {
  id: string;
  clientId: string;
  redirectUri: string;
  scopes: string;
  codeChallenge: string;
  state: string | null;
  /** Null until the first signed-in user opens the consent page. */
  userId: number | null;
  expiresAt: Date;
}

export interface OAuthCodeRecord {
  /** SHA-256 (hex) of the authorization code. */
  codeHash: string;
  /** The token family this code issues into; a replayed code revokes it. */
  familyId: string;
  clientId: string;
  userId: number;
  scopes: string;
  codeChallenge: string;
  redirectUri: string;
  expiresAt: Date;
  usedAt: Date | null;
}

/**
 * One access + refresh token pair. A refresh writes a new row in the same
 * family and stamps `replacedAt` on the old one, so a refresh token that comes
 * back after it was replaced is recognised and the family revoked.
 */
export interface OAuthTokenRecord {
  id: string;
  familyId: string;
  clientId: string;
  userId: number;
  scopes: string;
  accessTokenHash: string;
  refreshTokenHash: string;
  accessExpiresAt: Date;
  refreshExpiresAt: Date;
  /** When the user approved; copied forward on every refresh. */
  grantedAt: Date;
  createdAt: Date;
  lastUsedAt: Date | null;
  replacedAt: Date | null;
  revokedAt: Date | null;
}

/** Which rows a revoke or delete covers. Every field given must match. */
export interface OAuthGrantFilter {
  familyId?: string;
  userId?: number;
  clientId?: string;
}

export interface OAuthProviderAdapter {
  createClient(client: OAuthClientRecord): Promise<void>;
  findClient(id: string): Promise<OAuthClientRecord | null>;
  listClients(): Promise<OAuthClientRecord[]>;
  /** Change the given fields of a client. True when the client exists. */
  updateClient(id: string, changes: OAuthClientChanges): Promise<boolean>;
  /** Delete the client row only; the package revokes its tokens first. */
  deleteClient(id: string): Promise<void>;

  createRequest(request: OAuthRequestRecord): Promise<void>;
  findRequest(id: string): Promise<OAuthRequestRecord | null>;
  /**
   * Set `userId` only if it is still null, in one statement. True when this
   * call set it. Two users racing for one request must not both win.
   */
  bindRequestUser(id: string, userId: number): Promise<boolean>;
  /** Delete the request. True when a row was deleted, so a decision counts once. */
  deleteRequest(id: string): Promise<boolean>;

  createCode(code: OAuthCodeRecord): Promise<void>;
  findCode(codeHash: string): Promise<OAuthCodeRecord | null>;
  /**
   * Stamp `usedAt` only if it is still null, in one statement. True when this
   * call stamped it. A code exchanged twice at once must be honoured once.
   */
  markCodeUsed(codeHash: string, at: Date): Promise<boolean>;
  /** Delete codes not yet exchanged (`usedAt` null) that match the filter. */
  deleteUnusedCodes(filter: OAuthGrantFilter): Promise<void>;

  createToken(token: OAuthTokenRecord): Promise<void>;
  findTokenByAccessHash(accessTokenHash: string): Promise<OAuthTokenRecord | null>;
  findTokenByRefreshHash(refreshTokenHash: string): Promise<OAuthTokenRecord | null>;
  /**
   * Stamp `replacedAt` only if it and `revokedAt` are both still null, in one
   * statement. True when this call stamped it. Two refreshes with the same
   * token must not both get a new pair.
   */
  markTokenReplaced(id: string, at: Date): Promise<boolean>;
  /** Stamp `revokedAt` on every matching row that is not revoked yet. */
  revokeTokens(filter: OAuthGrantFilter, at: Date): Promise<void>;
  touchToken(id: string, at: Date): Promise<void>;
  /** The user's rows with `revokedAt` and `replacedAt` both null. */
  listLiveTokens(userId: number): Promise<OAuthTokenRecord[]>;

  /**
   * Housekeeping, optional: delete requests, codes and tokens that expired
   * before `before` (for tokens, `refreshExpiresAt`). Call it from a job.
   */
  deleteExpired?(before: Date): Promise<void>;
}
