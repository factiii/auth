/**
 * OAuth provider storage backed by Drizzle (PostgreSQL). The package ships no
 * table definitions: define the four tables in your own schema (the README has
 * them to copy), run your migration, and pass them here. Column property names
 * must match the record fields in `./oauthProvider`.
 */
import { and, asc, eq, isNull, lt, type SQL } from 'drizzle-orm';
import type { AnyPgTable, PgDatabase, PgQueryResultHKT } from 'drizzle-orm/pg-core';

import type {
  OAuthClientRecord,
  OAuthCodeRecord,
  OAuthGrantFilter,
  OAuthProviderAdapter,
  OAuthRequestRecord,
  OAuthTokenRecord,
} from './oauthProvider';

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type DrizzleTable = AnyPgTable & Record<string, any>;
type AnyPgDatabase = PgDatabase<PgQueryResultHKT, Record<string, unknown>>;

export interface DrizzleOAuthProviderTables {
  oauthClients: DrizzleTable;
  oauthRequests: DrizzleTable;
  oauthCodes: DrizzleTable;
  oauthTokens: DrizzleTable;
}

export function createDrizzleOAuthProviderAdapter(
  db: AnyPgDatabase,
  tables: DrizzleOAuthProviderTables
): OAuthProviderAdapter {
  const { oauthClients, oauthRequests, oauthCodes, oauthTokens } = tables;

  const first = <T>(rows: unknown[]): T | null => (rows[0] as T | undefined) ?? null;

  const grantConditions = (table: DrizzleTable, filter: OAuthGrantFilter): SQL[] => {
    const conditions: SQL[] = [];
    if (filter.familyId !== undefined) conditions.push(eq(table.familyId, filter.familyId));
    if (filter.userId !== undefined) conditions.push(eq(table.userId, filter.userId));
    if (filter.clientId !== undefined) conditions.push(eq(table.clientId, filter.clientId));
    return conditions;
  };

  return {
    async createClient(client) {
      await db.insert(oauthClients).values(client);
    },
    async findClient(id) {
      return first<OAuthClientRecord>(
        await db.select().from(oauthClients).where(eq(oauthClients.id, id)).limit(1)
      );
    },

    async listClients() {
      return (await db
        .select()
        .from(oauthClients)
        .orderBy(asc(oauthClients.createdAt))) as unknown as OAuthClientRecord[];
    },
    async updateClient(id, changes) {
      const rows = await db
        .update(oauthClients)
        .set(changes)
        .where(eq(oauthClients.id, id))
        .returning({ id: oauthClients.id });
      return rows.length > 0;
    },
    async deleteClient(id) {
      await db.delete(oauthClients).where(eq(oauthClients.id, id));
    },

    async createRequest(request) {
      await db.insert(oauthRequests).values(request);
    },
    async findRequest(id) {
      return first<OAuthRequestRecord>(
        await db.select().from(oauthRequests).where(eq(oauthRequests.id, id)).limit(1)
      );
    },
    async bindRequestUser(id, userId) {
      const rows = await db
        .update(oauthRequests)
        .set({ userId })
        .where(and(eq(oauthRequests.id, id), isNull(oauthRequests.userId)))
        .returning({ id: oauthRequests.id });
      return rows.length > 0;
    },
    async deleteRequest(id) {
      const rows = await db
        .delete(oauthRequests)
        .where(eq(oauthRequests.id, id))
        .returning({ id: oauthRequests.id });
      return rows.length > 0;
    },

    async createCode(code) {
      await db.insert(oauthCodes).values(code);
    },
    async findCode(codeHash) {
      return first<OAuthCodeRecord>(
        await db.select().from(oauthCodes).where(eq(oauthCodes.codeHash, codeHash)).limit(1)
      );
    },
    async markCodeUsed(codeHash, at) {
      const rows = await db
        .update(oauthCodes)
        .set({ usedAt: at })
        .where(and(eq(oauthCodes.codeHash, codeHash), isNull(oauthCodes.usedAt)))
        .returning({ codeHash: oauthCodes.codeHash });
      return rows.length > 0;
    },
    async deleteUnusedCodes(filter) {
      await db
        .delete(oauthCodes)
        .where(and(isNull(oauthCodes.usedAt), ...grantConditions(oauthCodes, filter)));
    },

    async createToken(token) {
      await db.insert(oauthTokens).values(token);
    },
    async findTokenByAccessHash(accessTokenHash) {
      return first<OAuthTokenRecord>(
        await db
          .select()
          .from(oauthTokens)
          .where(eq(oauthTokens.accessTokenHash, accessTokenHash))
          .limit(1)
      );
    },
    async findTokenByRefreshHash(refreshTokenHash) {
      return first<OAuthTokenRecord>(
        await db
          .select()
          .from(oauthTokens)
          .where(eq(oauthTokens.refreshTokenHash, refreshTokenHash))
          .limit(1)
      );
    },
    async markTokenReplaced(id, at) {
      const rows = await db
        .update(oauthTokens)
        .set({ replacedAt: at })
        .where(
          and(eq(oauthTokens.id, id), isNull(oauthTokens.replacedAt), isNull(oauthTokens.revokedAt))
        )
        .returning({ id: oauthTokens.id });
      return rows.length > 0;
    },
    async revokeTokens(filter, at) {
      await db
        .update(oauthTokens)
        .set({ revokedAt: at })
        .where(and(isNull(oauthTokens.revokedAt), ...grantConditions(oauthTokens, filter)));
    },
    async touchToken(id, at) {
      await db.update(oauthTokens).set({ lastUsedAt: at }).where(eq(oauthTokens.id, id));
    },
    async listLiveTokens(userId) {
      return (await db
        .select()
        .from(oauthTokens)
        .where(
          and(
            eq(oauthTokens.userId, userId),
            isNull(oauthTokens.revokedAt),
            isNull(oauthTokens.replacedAt)
          )
        )) as unknown as OAuthTokenRecord[];
    },

    async deleteExpired(before) {
      await db.delete(oauthRequests).where(lt(oauthRequests.expiresAt, before));
      await db.delete(oauthCodes).where(lt(oauthCodes.expiresAt, before));
      await db.delete(oauthTokens).where(lt(oauthTokens.refreshExpiresAt, before));
    },
  };
}
