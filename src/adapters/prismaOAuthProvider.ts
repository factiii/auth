/**
 * OAuth provider storage backed by Prisma — fully generic, no options. Targets
 * the reference `OAuthClient`, `OAuthRequest`, `OAuthCode` and `OAuthToken`
 * models in `prisma/schema.*.prisma`. Pass as `oauthProvider.adapter` on
 * AuthConfig.
 */
import type {
  OAuthClientRecord,
  OAuthCodeRecord,
  OAuthGrantFilter,
  OAuthProviderAdapter,
  OAuthRequestRecord,
  OAuthTokenRecord,
} from './oauthProvider';

type PrismaDelegate = Record<string, (...args: unknown[]) => Promise<unknown>>;
interface OAuthProviderPrisma {
  oAuthClient: PrismaDelegate;
  oAuthRequest: PrismaDelegate;
  oAuthCode: PrismaDelegate;
  oAuthToken: PrismaDelegate;
}

/** Only the fields given, so an absent one does not become `where: { x: undefined }`. */
function whereOf(filter: OAuthGrantFilter): Record<string, unknown> {
  const where: Record<string, unknown> = {};
  if (filter.familyId !== undefined) where.familyId = filter.familyId;
  if (filter.userId !== undefined) where.userId = filter.userId;
  if (filter.clientId !== undefined) where.clientId = filter.clientId;
  return where;
}

const changed = (result: unknown): boolean => (result as { count: number }).count > 0;

export function createPrismaOAuthProviderAdapter(prisma: unknown): OAuthProviderAdapter {
  const db = prisma as OAuthProviderPrisma;
  return {
    async createClient(client) {
      await db.oAuthClient.create({ data: client });
    },
    async findClient(id) {
      return (await db.oAuthClient.findUnique({ where: { id } })) as OAuthClientRecord | null;
    },
    async listClients() {
      return (await db.oAuthClient.findMany({
        orderBy: { createdAt: 'asc' },
      })) as OAuthClientRecord[];
    },
    async updateClient(id, changes) {
      return changed(await db.oAuthClient.updateMany({ where: { id }, data: changes }));
    },
    async deleteClient(id) {
      await db.oAuthClient.deleteMany({ where: { id } });
    },

    async createRequest(request) {
      await db.oAuthRequest.create({ data: request });
    },
    async findRequest(id) {
      return (await db.oAuthRequest.findUnique({ where: { id } })) as OAuthRequestRecord | null;
    },
    async bindRequestUser(id, userId) {
      return changed(
        await db.oAuthRequest.updateMany({ where: { id, userId: null }, data: { userId } })
      );
    },
    async deleteRequest(id) {
      return changed(await db.oAuthRequest.deleteMany({ where: { id } }));
    },

    async createCode(code) {
      await db.oAuthCode.create({ data: code });
    },
    async findCode(codeHash) {
      return (await db.oAuthCode.findUnique({ where: { codeHash } })) as OAuthCodeRecord | null;
    },
    async markCodeUsed(codeHash, at) {
      return changed(
        await db.oAuthCode.updateMany({ where: { codeHash, usedAt: null }, data: { usedAt: at } })
      );
    },
    async deleteUnusedCodes(filter) {
      await db.oAuthCode.deleteMany({ where: { ...whereOf(filter), usedAt: null } });
    },

    async createToken(token) {
      await db.oAuthToken.create({ data: token });
    },
    async findTokenByAccessHash(accessTokenHash) {
      return (await db.oAuthToken.findUnique({
        where: { accessTokenHash },
      })) as OAuthTokenRecord | null;
    },
    async findTokenByRefreshHash(refreshTokenHash) {
      return (await db.oAuthToken.findUnique({
        where: { refreshTokenHash },
      })) as OAuthTokenRecord | null;
    },
    async markTokenReplaced(id, at) {
      return changed(
        await db.oAuthToken.updateMany({
          where: { id, replacedAt: null, revokedAt: null },
          data: { replacedAt: at },
        })
      );
    },
    async revokeTokens(filter, at) {
      await db.oAuthToken.updateMany({
        where: { ...whereOf(filter), revokedAt: null },
        data: { revokedAt: at },
      });
    },
    async touchToken(id, at) {
      await db.oAuthToken.updateMany({ where: { id }, data: { lastUsedAt: at } });
    },
    async listLiveTokens(userId) {
      return (await db.oAuthToken.findMany({
        where: { userId, revokedAt: null, replacedAt: null },
      })) as OAuthTokenRecord[];
    },

    async deleteExpired(before) {
      await db.oAuthRequest.deleteMany({ where: { expiresAt: { lt: before } } });
      await db.oAuthCode.deleteMany({ where: { expiresAt: { lt: before } } });
      await db.oAuthToken.deleteMany({ where: { refreshExpiresAt: { lt: before } } });
    },
  };
}
