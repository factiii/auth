/**
 * An `OAuthProviderAdapter` that keeps everything in this process. For tests
 * and local development only: it forgets on restart and is not shared between
 * processes.
 */
import type {
  OAuthClientRecord,
  OAuthCodeRecord,
  OAuthGrantFilter,
  OAuthProviderAdapter,
  OAuthRequestRecord,
  OAuthTokenRecord,
} from '../adapters/oauthProvider';

const matches = (
  row: { familyId?: string; userId: number | null; clientId: string },
  filter: OAuthGrantFilter
): boolean =>
  (filter.familyId === undefined || row.familyId === filter.familyId) &&
  (filter.userId === undefined || row.userId === filter.userId) &&
  (filter.clientId === undefined || row.clientId === filter.clientId);

export function createMemoryOAuthProviderAdapter(): OAuthProviderAdapter {
  const clients = new Map<string, OAuthClientRecord>();
  const requests = new Map<string, OAuthRequestRecord>();
  const codes = new Map<string, OAuthCodeRecord>();
  const tokens = new Map<string, OAuthTokenRecord>();

  const copy = <T>(row: T | undefined): T | null => (row ? { ...row } : null);
  const findToken = (pick: (token: OAuthTokenRecord) => boolean) =>
    copy([...tokens.values()].find(pick));

  return {
    async createClient(client) {
      clients.set(client.id, { ...client });
    },
    async findClient(id) {
      return copy(clients.get(id));
    },
    async listClients() {
      return [...clients.values()].map((client) => ({ ...client }));
    },
    async updateClient(id, changes) {
      const client = clients.get(id);
      if (!client) return false;
      Object.assign(client, changes);
      return true;
    },
    async deleteClient(id) {
      clients.delete(id);
    },

    async createRequest(request) {
      requests.set(request.id, { ...request });
    },
    async findRequest(id) {
      return copy(requests.get(id));
    },
    async bindRequestUser(id, userId) {
      const request = requests.get(id);
      if (!request || request.userId !== null) return false;
      request.userId = userId;
      return true;
    },
    async deleteRequest(id) {
      return requests.delete(id);
    },

    async createCode(code) {
      codes.set(code.codeHash, { ...code });
    },
    async findCode(codeHash) {
      return copy(codes.get(codeHash));
    },
    async markCodeUsed(codeHash, at) {
      const code = codes.get(codeHash);
      if (!code || code.usedAt !== null) return false;
      code.usedAt = at;
      return true;
    },
    async deleteUnusedCodes(filter) {
      for (const [hash, code] of codes) {
        if (code.usedAt === null && matches(code, filter)) codes.delete(hash);
      }
    },

    async createToken(token) {
      tokens.set(token.id, { ...token });
    },
    async findTokenByAccessHash(accessTokenHash) {
      return findToken((token) => token.accessTokenHash === accessTokenHash);
    },
    async findTokenByRefreshHash(refreshTokenHash) {
      return findToken((token) => token.refreshTokenHash === refreshTokenHash);
    },
    async markTokenReplaced(id, at) {
      const token = tokens.get(id);
      if (!token || token.replacedAt !== null || token.revokedAt !== null) return false;
      token.replacedAt = at;
      return true;
    },
    async revokeTokens(filter, at) {
      for (const token of tokens.values()) {
        if (token.revokedAt === null && matches(token, filter)) token.revokedAt = at;
      }
    },
    async touchToken(id, at) {
      const token = tokens.get(id);
      if (token) token.lastUsedAt = at;
    },
    async listLiveTokens(userId) {
      return [...tokens.values()]
        .filter(
          (token) =>
            token.userId === userId && token.revokedAt === null && token.replacedAt === null
        )
        .map((token) => ({ ...token }));
    },

    async deleteExpired(before) {
      const cutoff = before.getTime();
      for (const [id, request] of requests) {
        if (request.expiresAt.getTime() < cutoff) requests.delete(id);
      }
      for (const [hash, code] of codes) {
        if (code.expiresAt.getTime() < cutoff) codes.delete(hash);
      }
      for (const [id, token] of tokens) {
        if (token.refreshExpiresAt.getTime() < cutoff) tokens.delete(id);
      }
    },
  };
}
