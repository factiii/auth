import { initTRPC } from '@trpc/server';
import { createHash } from 'crypto';
import type { IncomingMessage, ServerResponse } from 'http';
import { Readable } from 'stream';
import { describe, expect, it, vi } from 'vitest';

import { createDrizzleOAuthProviderAdapter } from '../src/adapters/drizzleOAuthProvider';
import type { OAuthProviderAdapter } from '../src/adapters/oauthProvider';
import { createPrismaOAuthProviderAdapter } from '../src/adapters/prismaOAuthProvider';
import { createOAuthHandlers, type OAuthRequest } from '../src/oauthProvider/handlers';
import { createMemoryOAuthProviderAdapter } from '../src/oauthProvider/memoryAdapter';
import {
  assertRegistrableRedirectUri,
  oauthReasonNeedsReconnect,
  OAuthProviderService,
  type OAuthGrantRevokedEvent,
  redirectUriMatches,
} from '../src/oauthProvider/service';
import { OAuthProviderProcedureFactory } from '../src/procedures/oauthProvider';
import type { AuthProcedure, TrpcContext } from '../src/types/trpc';
import { createAuthConfig, type ResolvedAuthConfig } from '../src/utilities/config';

const SCOPES = { 'posts:write': 'Post to the blog as you', 'profile:read': 'See your username' };
const PROD_URI = 'https://factiii.com/api/greasemoto/callback';
const PREVIEW_PATTERN = 'https://web-*.factiii.org/api/greasemoto/callback';
const VERIFIER = 'a'.repeat(64);
const CHALLENGE = createHash('sha256').update(VERIFIER).digest('base64url');
const ALICE = 7;
const BOB = 8;

// ── A provider over in-memory storage, two users and a clock the test moves ──

async function setup(
  opts: {
    refreshLeewaySec?: number;
    onGrantRevoked?: (event: OAuthGrantRevokedEvent) => void;
    onGrantIssued?: (event: { userId: number; clientId: string; scopes: string[] }) => void;
  } = {}
) {
  // Starts at the real time: the tRPC procedures build their own service, which
  // reads the real clock.
  let clock = Date.now();
  const users = new Map<number, { id: number; status: string; username: string | null }>([
    [ALICE, { id: ALICE, status: 'ACTIVE', username: 'alice' }],
    [BOB, { id: BOB, status: 'ACTIVE', username: null }],
  ]);
  const adapter = createMemoryOAuthProviderAdapter();
  const touchToken = vi.spyOn(adapter, 'touchToken');
  const service = new OAuthProviderService({
    database: { user: { findById: async (id: number) => users.get(id) ?? null } } as never,
    oauthProvider: {
      adapter,
      consentUrl: (requestId) => `/oauth/consent?request=${requestId}`,
      scopes: SCOPES,
      ...opts,
    },
    now: () => new Date(clock),
  });
  const handlers = createOAuthHandlers(service);
  const client = await service.createClient({
    name: 'Factiii',
    redirectUris: [PROD_URI],
    scopes: ['posts:write', 'profile:read'],
  });

  return {
    adapter,
    service,
    handlers,
    client,
    users,
    touchToken,
    advance: (ms: number) => {
      clock += ms;
    },
  };
}
type Env = Awaited<ReturnType<typeof setup>>;

// ── Node request/response stand-ins, so no port is opened ───────────────────

interface Reply {
  status: number;
  headers: Record<string, string>;
  body: string;
  json: () => Record<string, unknown>;
}

async function call(
  handler: (req: IncomingMessage, res: ServerResponse) => unknown,
  opts: { method?: string; url?: string; headers?: Record<string, string>; form?: Record<string, string> }
): Promise<Reply & { req: OAuthRequest }> {
  const body = opts.form ? new URLSearchParams(opts.form).toString() : '';
  const req = Object.assign(Readable.from(body ? [Buffer.from(body)] : []), {
    method: opts.method ?? 'GET',
    url: opts.url ?? '/',
    headers: opts.headers ?? {},
  }) as unknown as OAuthRequest;

  return new Promise((resolve) => {
    const reply = { status: 0, headers: {} as Record<string, string>, body: '' };
    const res = {
      writeHead(status: number, headers: Record<string, string> = {}) {
        reply.status = status;
        reply.headers = Object.fromEntries(
          Object.entries(headers).map(([key, value]) => [key.toLowerCase(), value])
        );
        return res;
      },
      end(chunk?: string) {
        reply.body = chunk ?? '';
        resolve({ ...reply, json: () => JSON.parse(reply.body), req });
      },
    };
    void handler(req, res as unknown as ServerResponse);
  });
}

const authorizeUrl = (env: Env, over: Record<string, string | null> = {}) => {
  const params: Record<string, string | null> = {
    response_type: 'code',
    client_id: env.client.clientId,
    redirect_uri: PROD_URI,
    scope: 'posts:write profile:read',
    state: 'xyz',
    code_challenge: CHALLENGE,
    code_challenge_method: 'S256',
    ...over,
  };
  const query = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) if (value !== null) query.set(key, value);
  return `/oauth/authorize?${query}`;
};

/** /authorize → the request id from the consent redirect. */
async function startRequest(env: Env, over: Record<string, string | null> = {}) {
  const reply = await call(env.handlers.authorize, { url: authorizeUrl(env, over) });
  expect(reply.status).toBe(302);
  expect(reply.headers.location).toMatch(/^\/oauth\/consent\?request=/);
  return reply.headers.location.split('request=')[1];
}

/** /authorize → consent page → approve → the code from the callback URL. */
async function approvedCode(env: Env, userId = ALICE, over: Record<string, string | null> = {}) {
  const requestId = await startRequest(env, over);
  await env.service.pendingRequest(requestId, userId);
  const { redirectUrl } = await env.service.decide(requestId, userId, true);
  return new URL(redirectUrl).searchParams.get('code') as string;
}

const tokenCall = (env: Env, form: Record<string, string>, secret = env.client.clientSecret) =>
  call(env.handlers.token, {
    method: 'POST',
    form: { client_id: env.client.clientId, client_secret: secret, ...form },
  });

const exchange = (env: Env, code: string, over: Record<string, string> = {}) =>
  tokenCall(env, {
    grant_type: 'authorization_code',
    code,
    redirect_uri: PROD_URI,
    code_verifier: VERIFIER,
    ...over,
  });

const refresh = (env: Env, refreshToken: string) =>
  tokenCall(env, { grant_type: 'refresh_token', refresh_token: refreshToken });

async function tokens(env: Env, userId = ALICE) {
  const reply = await exchange(env, await approvedCode(env, userId));
  expect(reply.status).toBe(200);
  return reply.json() as { access_token: string; refresh_token: string };
}

const bearer = (token: string) => ({ authorization: `Bearer ${token}` });

// ─────────────────────────────────────────────────────────────────────────────

describe('the whole flow', () => {
  it('authorize → consent → code → tokens → userinfo → refresh', async () => {
    const env = await setup();
    const requestId = await startRequest(env);

    expect(await env.service.pendingRequest(requestId, ALICE)).toEqual({
      client: { id: env.client.clientId, name: 'Factiii' },
      scopes: [
        { name: 'posts:write', description: 'Post to the blog as you' },
        { name: 'profile:read', description: 'See your username' },
      ],
      redirectHost: 'factiii.com',
    });

    const { redirectUrl } = await env.service.decide(requestId, ALICE, true);
    const callback = new URL(redirectUrl);
    expect(callback.origin + callback.pathname).toBe(PROD_URI);
    expect(callback.searchParams.get('state')).toBe('xyz');

    const reply = await exchange(env, callback.searchParams.get('code') as string);
    expect(reply.status).toBe(200);
    expect(reply.headers['cache-control']).toBe('no-store');
    const first = reply.json();
    expect(first).toMatchObject({
      token_type: 'Bearer',
      expires_in: 3600,
      scope: 'posts:write profile:read',
    });

    expect(await env.service.verifyAccessToken(first.access_token as string)).toEqual({
      userId: ALICE,
      clientId: env.client.clientId,
      scopes: ['posts:write', 'profile:read'],
    });

    const info = await call(env.handlers.userinfo, {
      headers: bearer(first.access_token as string),
    });
    expect(info.json()).toEqual({ sub: '7', name: 'alice' });

    const second = (await refresh(env, first.refresh_token as string)).json();
    expect(second.scope).toBe('posts:write profile:read');
    expect(second.access_token).not.toBe(first.access_token);
    // The pair a refresh replaces stops working.
    expect(await env.service.verifyAccessToken(first.access_token as string)).toBeNull();
    expect(await env.service.verifyAccessToken(second.access_token as string)).not.toBeNull();
  });

  it('stores no token, code or client secret in the clear', async () => {
    const env = await setup();
    const code = await approvedCode(env);
    const issued = (await exchange(env, code)).json();
    const stored = JSON.stringify([
      await env.adapter.findClient(env.client.clientId),
      await env.adapter.listLiveTokens(ALICE),
    ]);
    for (const secret of [env.client.clientSecret, issued.access_token, issued.refresh_token, code]) {
      expect(stored).not.toContain(secret as string);
    }
  });

  it('a denied request goes back with access_denied and the state', async () => {
    const env = await setup();
    const requestId = await startRequest(env);
    await env.service.pendingRequest(requestId, ALICE);
    const { redirectUrl } = await env.service.decide(requestId, ALICE, false);
    const callback = new URL(redirectUrl);
    expect(callback.searchParams.get('error')).toBe('access_denied');
    expect(callback.searchParams.get('state')).toBe('xyz');
    expect(callback.searchParams.get('code')).toBeNull();
  });
});

describe('GET /oauth/authorize', () => {
  it('shows a page, and never redirects, for an unknown client or redirect URI', async () => {
    const env = await setup();
    for (const over of [
      { client_id: 'nope' },
      { client_id: null },
      { redirect_uri: 'https://evil.example/callback' },
      { redirect_uri: null },
      { redirect_uri: `${PROD_URI}/extra` },
    ]) {
      const reply = await call(env.handlers.authorize, { url: authorizeUrl(env, over) });
      expect(reply.status).toBe(400);
      expect(reply.headers.location).toBeUndefined();
      expect(reply.headers['content-type']).toContain('text/html');
    }
  });

  it('sends protocol errors back to the client with the state', async () => {
    const env = await setup();
    const cases: Array<[Record<string, string | null>, string]> = [
      [{ response_type: 'token' }, 'unsupported_response_type'],
      [{ code_challenge: null }, 'invalid_request'],
      [{ code_challenge_method: 'plain' }, 'invalid_request'],
      [{ code_challenge_method: null }, 'invalid_request'],
      [{ code_challenge: 'short' }, 'invalid_request'],
      [{ scope: 'posts:write admin' }, 'invalid_scope'],
      [{ scope: '' }, 'invalid_scope'],
      [{ scope: null }, 'invalid_scope'],
    ];
    for (const [over, error] of cases) {
      const reply = await call(env.handlers.authorize, { url: authorizeUrl(env, over) });
      expect(reply.status).toBe(302);
      const back = new URL(reply.headers.location);
      expect(back.origin + back.pathname).toBe(PROD_URI);
      expect(back.searchParams.get('error')).toBe(error);
      expect(back.searchParams.get('state')).toBe('xyz');
    }
  });

  it('refuses a scope the app declares but this client was not given', async () => {
    const env = await setup();
    const narrow = await env.service.createClient({
      name: 'Reader',
      redirectUris: [PROD_URI],
      scopes: ['profile:read'],
    });
    const reply = await call(env.handlers.authorize, {
      url: authorizeUrl(env, { client_id: narrow.clientId, scope: 'posts:write' }),
    });
    expect(new URL(reply.headers.location).searchParams.get('error')).toBe('invalid_scope');
  });

  it('puts only the request id in the consent URL', async () => {
    const env = await setup();
    const reply = await call(env.handlers.authorize, { url: authorizeUrl(env) });
    expect(reply.headers.location).not.toContain(env.client.clientId);
    expect(reply.headers.location).not.toContain('factiii.com');
  });
});

describe('redirect URIs', () => {
  it('matches exactly unless the registered URI has a wildcard', () => {
    expect(redirectUriMatches(PROD_URI, PROD_URI)).toBe(true);
    expect(redirectUriMatches(PROD_URI, `${PROD_URI}?x=1`)).toBe(false);
    expect(redirectUriMatches(PROD_URI, PROD_URI.replace('https', 'http'))).toBe(false);
  });

  it('lets the wildcard stand for one host label only', () => {
    const ok = (uri: string) => redirectUriMatches(PREVIEW_PATTERN, uri);
    expect(ok('https://web-ab12.factiii.org/api/greasemoto/callback')).toBe(true);
    expect(ok('https://web-a.b.factiii.org/api/greasemoto/callback')).toBe(false);
    expect(ok('https://web-.factiii.org/api/greasemoto/callback')).toBe(false);
    expect(ok('https://web-x.evil.org/api/greasemoto/callback')).toBe(false);
    expect(ok('https://web-x.factiii.org.evil.com/api/greasemoto/callback')).toBe(false);
    expect(ok('https://web-x/@evil.com/.factiii.org/api/greasemoto/callback')).toBe(false);
    expect(ok('https://web-x.factiii.org/api/greasemoto/callback/more')).toBe(false);
    expect(ok('https://web-AB.factiii.org/api/greasemoto/callback')).toBe(false);
  });

  it('refuses to register an unsafe URI', () => {
    for (const uri of [
      'http://factiii.com/callback',
      'https://factiii.com/callback#frag',
      'https://*.org/callback',
      'https://*.*.factiii.org/callback',
      'https://factiii.com/*',
      'https://user:pw@factiii.com/callback',
      'factiii.com/callback',
      'javascript:alert(1)',
    ]) {
      expect(() => assertRegistrableRedirectUri(uri), uri).toThrow();
    }
    for (const uri of [PROD_URI, PREVIEW_PATTERN, 'http://localhost:3000/callback']) {
      expect(() => assertRegistrableRedirectUri(uri), uri).not.toThrow();
    }
  });

  it('issues a code for a preview address through the wildcard client', async () => {
    const env = await setup();
    const dev = await env.service.createClient({
      name: 'Factiii (dev)',
      redirectUris: [PREVIEW_PATTERN],
      scopes: ['posts:write'],
    });
    const preview = 'https://web-ab12.factiii.org/api/greasemoto/callback';
    const requestId = await startRequest(env, {
      client_id: dev.clientId,
      redirect_uri: preview,
      scope: 'posts:write',
    });
    expect((await env.service.pendingRequest(requestId, ALICE)).redirectHost).toBe(
      'web-ab12.factiii.org'
    );
  });

  it('createClient refuses a scope the app does not declare', async () => {
    const env = await setup();
    await expect(
      env.service.createClient({ name: 'X', redirectUris: [PROD_URI], scopes: ['admin'] })
    ).rejects.toThrow(/not in `oauthProvider.scopes`/);
  });
});

describe('consent requests', () => {
  it('belong to the first signed-in user who opens them', async () => {
    const env = await setup();
    const requestId = await startRequest(env);
    await env.service.pendingRequest(requestId, ALICE);
    await expect(env.service.pendingRequest(requestId, BOB)).rejects.toThrow(/not found/);
    await expect(env.service.decide(requestId, BOB, true)).rejects.toThrow(/not found/);
    // Still Alice's.
    await expect(env.service.pendingRequest(requestId, ALICE)).resolves.toBeTruthy();
  });

  it('cannot be decided before the consent page has shown them', async () => {
    const env = await setup();
    const requestId = await startRequest(env);
    await expect(env.service.decide(requestId, ALICE, true)).rejects.toThrow(/not found/);
  });

  it('expire after 10 minutes, with the same answer as a missing one', async () => {
    const env = await setup();
    const requestId = await startRequest(env);
    await env.service.pendingRequest(requestId, ALICE);
    env.advance(10 * 60 * 1000);
    const expired = await env.service.pendingRequest(requestId, ALICE).catch((e: Error) => e.message);
    const missing = await env.service.pendingRequest('nope', ALICE).catch((e: Error) => e.message);
    expect(expired).toBe(missing);
    await expect(env.service.decide(requestId, ALICE, true)).rejects.toThrow(/not found/);
  });

  it('can be decided once', async () => {
    const env = await setup();
    const requestId = await startRequest(env);
    await env.service.pendingRequest(requestId, ALICE);
    await env.service.decide(requestId, ALICE, true);
    await expect(env.service.decide(requestId, ALICE, true)).rejects.toThrow(/not found/);
  });
});

describe('POST /oauth/token: authorization_code', () => {
  it('refuses a wrong verifier, redirect URI, or another client', async () => {
    const env = await setup();
    const other = await env.service.createClient({
      name: 'Other',
      redirectUris: [PROD_URI],
      scopes: ['posts:write'],
    });
    const attempts: Array<(code: string) => Promise<Awaited<ReturnType<typeof call>>>> = [
      (code) => exchange(env, code, { code_verifier: 'b'.repeat(64) }),
      (code) => exchange(env, code, { code_verifier: 'short' }),
      (code) => exchange(env, code, { redirect_uri: 'https://factiii.com/other' }),
      (code) =>
        exchange(env, code, { client_id: other.clientId, client_secret: other.clientSecret }),
    ];
    for (const attempt of attempts) {
      const reply = await attempt(await approvedCode(env));
      expect(reply.status).toBe(400);
      expect(reply.json().error).toBe('invalid_grant');
    }
  });

  it('expires a code after 60 seconds', async () => {
    const env = await setup();
    const code = await approvedCode(env);
    env.advance(60 * 1000);
    expect((await exchange(env, code)).json().error).toBe('invalid_grant');
  });

  it('honours a code once; a replay revokes the tokens it issued', async () => {
    const env = await setup();
    const code = await approvedCode(env);
    const issued = (await exchange(env, code)).json();
    expect(await env.service.verifyAccessToken(issued.access_token as string)).not.toBeNull();

    expect((await exchange(env, code)).json().error).toBe('invalid_grant');
    expect(await env.service.verifyAccessToken(issued.access_token as string)).toBeNull();
    expect((await refresh(env, issued.refresh_token as string)).json().error).toBe('invalid_grant');
  });

  it('gives tokens to only one of two exchanges sent at once', async () => {
    const env = await setup();
    const code = await approvedCode(env);
    const replies = await Promise.all([exchange(env, code), exchange(env, code)]);
    expect(replies.filter((reply) => reply.status === 200)).toHaveLength(1);
  });

  it('answers invalid_client for a wrong or missing secret, unknown client included', async () => {
    const env = await setup();
    const code = await approvedCode(env);
    for (const form of [
      { client_secret: 'wrong' },
      { client_secret: '' },
      { client_id: 'nope' },
    ]) {
      const reply = await exchange(env, code, form);
      expect(reply.status).toBe(401);
      expect(reply.json().error).toBe('invalid_client');
    }
    // A failed client check does not burn the code.
    expect((await exchange(env, code)).status).toBe(200);
  });

  it('takes client credentials from a Basic header', async () => {
    const env = await setup();
    const basic = Buffer.from(`${env.client.clientId}:${env.client.clientSecret}`).toString('base64');
    const reply = await call(env.handlers.token, {
      method: 'POST',
      headers: { authorization: `Basic ${basic}` },
      form: {
        grant_type: 'authorization_code',
        code: await approvedCode(env),
        redirect_uri: PROD_URI,
        code_verifier: VERIFIER,
      },
    });
    expect(reply.status).toBe(200);
  });

  it('refuses other grant types and other methods', async () => {
    const env = await setup();
    const reply = await tokenCall(env, { grant_type: 'password', username: 'a', password: 'b' });
    expect(reply.json().error).toBe('unsupported_grant_type');
    expect((await call(env.handlers.token, { method: 'GET' })).status).toBe(405);
  });

  it('gives no tokens for a code whose account was banned since consent', async () => {
    const env = await setup();
    const code = await approvedCode(env);
    env.users.get(ALICE)!.status = 'BANNED';
    expect((await exchange(env, code)).json().error).toBe('invalid_grant');
  });
});

describe('POST /oauth/token: refresh_token', () => {
  it('rotates: each refresh token works once', async () => {
    const env = await setup();
    const first = await tokens(env);
    const second = (await refresh(env, first.refresh_token)).json();
    const third = (await refresh(env, second.refresh_token as string)).json();
    expect(third.access_token).toBeTruthy();
    expect(new Set([first.refresh_token, second.refresh_token, third.refresh_token]).size).toBe(3);
  });

  it('a reused refresh token revokes the whole family', async () => {
    const env = await setup();
    const first = await tokens(env);
    const second = (await refresh(env, first.refresh_token)).json();

    const reused = await refresh(env, first.refresh_token);
    expect(reused.status).toBe(400);
    expect(reused.json().error).toBe('invalid_grant');
    expect(await env.service.verifyAccessToken(second.access_token as string)).toBeNull();
    expect((await refresh(env, second.refresh_token as string)).json().error).toBe('invalid_grant');
    expect(await env.service.myGrants(ALICE)).toEqual([]);
  });

  it('two refreshes at once: one wins, and the grant is then dead (no grace window)', async () => {
    const env = await setup();
    const first = await tokens(env);
    const replies = await Promise.all([
      refresh(env, first.refresh_token),
      refresh(env, first.refresh_token),
    ]);
    const won = replies.filter((reply) => reply.status === 200);
    expect(won.length).toBeLessThanOrEqual(1);
    for (const reply of won) {
      expect(await env.service.verifyAccessToken(reply.json().access_token as string)).toBeNull();
    }
    expect(await env.service.myGrants(ALICE)).toEqual([]);
  });

  it('expires after 60 days and belongs to its client', async () => {
    const env = await setup();
    const other = await env.service.createClient({
      name: 'Other',
      redirectUris: [PROD_URI],
      scopes: ['posts:write'],
    });
    const first = await tokens(env);
    const stolen = await tokenCall(
      env,
      {
        grant_type: 'refresh_token',
        refresh_token: first.refresh_token,
        client_id: other.clientId,
      },
      other.clientSecret
    );
    expect(stolen.json().error).toBe('invalid_grant');

    env.advance(60 * 24 * 60 * 60 * 1000);
    expect((await refresh(env, first.refresh_token)).json().error).toBe('invalid_grant');
  });

  it('keeps the grant date across refreshes', async () => {
    const env = await setup();
    const first = await tokens(env);
    const granted = (await env.service.myGrants(ALICE))[0].createdAt;
    env.advance(5 * 24 * 60 * 60 * 1000);
    await refresh(env, first.refresh_token);
    const [grant] = await env.service.myGrants(ALICE);
    expect(grant.createdAt).toEqual(granted);
    expect(grant.lastUsedAt!.getTime()).toBeGreaterThan(granted.getTime());
  });
});

describe('access tokens', () => {
  it('expire after an hour', async () => {
    const env = await setup();
    const { access_token } = await tokens(env);
    env.advance(60 * 60 * 1000 - 1);
    expect(await env.service.verifyAccessToken(access_token)).not.toBeNull();
    env.advance(1);
    expect(await env.service.verifyAccessToken(access_token)).toBeNull();
  });

  it('stop at once for a banned, deactivated or deleted account, and a missing one', async () => {
    for (const status of ['BANNED', 'DEACTIVATED', 'DELETED']) {
      const env = await setup();
      const issued = await tokens(env);
      env.users.get(ALICE)!.status = status;
      expect(await env.service.verifyAccessToken(issued.access_token), status).toBeNull();
      expect((await refresh(env, issued.refresh_token)).json().error).toBe('invalid_grant');
    }
    const env = await setup();
    const issued = await tokens(env);
    env.users.delete(ALICE);
    expect(await env.service.verifyAccessToken(issued.access_token)).toBeNull();
  });

  it('write lastUsedAt at most once a minute', async () => {
    const env = await setup();
    const { access_token } = await tokens(env);
    await env.service.verifyAccessToken(access_token);
    await env.service.verifyAccessToken(access_token);
    expect(env.touchToken).toHaveBeenCalledTimes(1);
    env.advance(59 * 1000);
    await env.service.verifyAccessToken(access_token);
    expect(env.touchToken).toHaveBeenCalledTimes(1);
    env.advance(1000);
    await env.service.verifyAccessToken(access_token);
    expect(env.touchToken).toHaveBeenCalledTimes(2);
  });

  it('are not accepted as refresh tokens, nor the reverse', async () => {
    const env = await setup();
    const issued = await tokens(env);
    expect(await env.service.verifyAccessToken(issued.refresh_token)).toBeNull();
    expect((await refresh(env, issued.access_token)).json().error).toBe('invalid_grant');
  });
});

describe('requireOAuth and userinfo', () => {
  const guard = (env: Env, scope: string, headers: Record<string, string>) =>
    new Promise<{ next: boolean; reply?: Reply; req: OAuthRequest }>((resolve) => {
      void call(
        (req, res) =>
          env.handlers.requireOAuth(scope)(req as OAuthRequest, res, () =>
            resolve({ next: true, req: req as OAuthRequest })
          ),
        { method: 'POST', headers }
      ).then((reply) => resolve({ next: false, reply, req: reply.req }));
    });

  it('passes a token with the scope and sets req.oauth', async () => {
    const env = await setup();
    const { access_token } = await tokens(env);
    const result = await guard(env, 'posts:write', bearer(access_token));
    expect(result.next).toBe(true);
    expect(result.req.oauth).toEqual({
      userId: ALICE,
      clientId: env.client.clientId,
      scopes: ['posts:write', 'profile:read'],
    });
  });

  it('answers 401 invalid_token for a missing, malformed or unknown token', async () => {
    const env = await setup();
    for (const headers of [{}, { authorization: 'Bearer nope' }, { authorization: 'Token x' }]) {
      const result = await guard(env, 'posts:write', headers);
      expect(result.next).toBe(false);
      expect(result.reply!.status).toBe(401);
      expect(result.reply!.headers['www-authenticate']).toBe('Bearer error="invalid_token"');
    }
  });

  it('answers 403 insufficient_scope when the scope was not granted', async () => {
    const env = await setup();
    const code = await approvedCode(env, ALICE, { scope: 'profile:read' });
    const { access_token } = (await exchange(env, code)).json() as { access_token: string };

    const result = await guard(env, 'posts:write', bearer(access_token));
    expect(result.reply!.status).toBe(403);
    expect(result.reply!.headers['www-authenticate']).toContain('error="insufficient_scope"');
  });

  it('userinfo needs profile:read, and never returns an email', async () => {
    const env = await setup();
    const code = await approvedCode(env, BOB, { scope: 'posts:write' });
    const narrow = (await exchange(env, code)).json() as { access_token: string };
    expect((await call(env.handlers.userinfo, { headers: bearer(narrow.access_token) })).status).toBe(403);
    expect((await call(env.handlers.userinfo, {})).status).toBe(401);

    const full = await tokens(env, BOB);
    const info = await call(env.handlers.userinfo, { headers: bearer(full.access_token) });
    // Bob has no username: a stable placeholder, not his email.
    expect(info.json()).toEqual({ sub: '8', name: 'user-8' });
  });
});

describe('revoking', () => {
  const revoke = (env: Env, token: string, secret = env.client.clientSecret) =>
    call(env.handlers.revoke, {
      method: 'POST',
      form: { client_id: env.client.clientId, client_secret: secret, token },
    });

  it('POST /oauth/revoke kills the grant from either token', async () => {
    for (const which of ['access_token', 'refresh_token'] as const) {
      const env = await setup();
      const issued = await tokens(env);
      expect((await revoke(env, issued[which])).status).toBe(200);
      expect(await env.service.verifyAccessToken(issued.access_token)).toBeNull();
      expect((await refresh(env, issued.refresh_token)).json().error).toBe('invalid_grant');
    }
  });

  it('answers 200 for an unknown token and 401 for a bad client', async () => {
    const env = await setup();
    const issued = await tokens(env);
    expect((await revoke(env, 'nope')).status).toBe(200);
    expect((await revoke(env, issued.access_token, 'wrong')).status).toBe(401);
    expect(await env.service.verifyAccessToken(issued.access_token)).not.toBeNull();
  });

  it("does not let one client revoke another's token", async () => {
    const env = await setup();
    const other = await env.service.createClient({
      name: 'Other',
      redirectUris: [PROD_URI],
      scopes: ['posts:write'],
    });
    const issued = await tokens(env);
    const reply = await call(env.handlers.revoke, {
      method: 'POST',
      form: { client_id: other.clientId, client_secret: other.clientSecret, token: issued.access_token },
    });
    expect(reply.status).toBe(200);
    expect(await env.service.verifyAccessToken(issued.access_token)).not.toBeNull();
  });

  it('revokeGrant disconnects one app, tokens and unexchanged codes both', async () => {
    const env = await setup();
    const other = await env.service.createClient({
      name: 'Other',
      redirectUris: [PROD_URI],
      scopes: ['posts:write'],
    });
    const mine = await tokens(env);
    const pendingCode = await approvedCode(env);
    const otherCode = await approvedCode(env, ALICE, { client_id: other.clientId, scope: 'posts:write' });
    const theirs = (
      await exchange(env, otherCode, { client_id: other.clientId, client_secret: other.clientSecret })
    ).json() as { access_token: string };
    const bobs = await tokens(env, BOB);

    expect((await env.service.myGrants(ALICE)).map((grant) => grant.clientName)).toEqual([
      'Factiii',
      'Other',
    ]);
    await env.service.revokeGrant(ALICE, env.client.clientId);

    expect(await env.service.verifyAccessToken(mine.access_token)).toBeNull();
    expect((await exchange(env, pendingCode)).json().error).toBe('invalid_grant');
    expect(await env.service.verifyAccessToken(theirs.access_token)).not.toBeNull();
    expect(await env.service.verifyAccessToken(bobs.access_token)).not.toBeNull();
    expect((await env.service.myGrants(ALICE)).map((grant) => grant.clientName)).toEqual(['Other']);
  });

  it('revokeAllForUser disconnects every app for that user only', async () => {
    const env = await setup();
    const mine = await tokens(env);
    const bobs = await tokens(env, BOB);
    await env.service.revokeAllForUser(ALICE);
    expect(await env.service.verifyAccessToken(mine.access_token)).toBeNull();
    expect(await env.service.myGrants(ALICE)).toEqual([]);
    expect(await env.service.verifyAccessToken(bobs.access_token)).not.toBeNull();
  });
});

describe('auth.oauth.* procedures', () => {
  async function trpc(features: { oauthProvider: boolean }) {
    const env = await setup();
    const config = createAuthConfig({
      database: { user: { findById: async (id: number) => env.users.get(id) ?? null } },
      secrets: { jwt: 'test-secret-key' },
      features,
      oauthProvider: {
        adapter: env.adapter,
        consentUrl: (id: string) => `/oauth/consent?request=${id}`,
        scopes: SCOPES,
      },
    } as unknown as Parameters<typeof createAuthConfig>[0]) as ResolvedAuthConfig;
    const t = initTRPC.context<TrpcContext>().create();
    const procs = new OAuthProviderProcedureFactory(
      config,
      t.procedure as unknown as AuthProcedure
    ).createOAuthProviderProcedures();
    const as = (userId: number) =>
      t.createCallerFactory(t.router(procs))({ userId } as unknown as TrpcContext);
    return { env, as };
  }

  it('run the consent page and the connected-apps list', async () => {
    const { env, as } = await trpc({ oauthProvider: true });
    const requestId = await startRequest(env);

    const pending = await as(ALICE).pendingRequest({ requestId });
    expect(pending.client.name).toBe('Factiii');
    await expect(as(BOB).pendingRequest({ requestId })).rejects.toMatchObject({ code: 'NOT_FOUND' });
    await expect(as(BOB).decide({ requestId, approve: true })).rejects.toMatchObject({
      code: 'NOT_FOUND',
    });

    const { redirectUrl } = await as(ALICE).decide({ requestId, approve: true });
    const code = new URL(redirectUrl).searchParams.get('code') as string;
    expect((await exchange(env, code)).status).toBe(200);

    const grants = await as(ALICE).myGrants();
    expect(grants).toHaveLength(1);
    expect(grants[0]).toMatchObject({
      clientId: env.client.clientId,
      clientName: 'Factiii',
      scopes: ['posts:write', 'profile:read'],
      lastUsedAt: null,
    });
    expect(await as(BOB).myGrants()).toEqual([]);

    await as(BOB).revokeGrant({ clientId: env.client.clientId });
    expect(await as(ALICE).myGrants()).toHaveLength(1);
    await as(ALICE).revokeGrant({ clientId: env.client.clientId });
    expect(await as(ALICE).myGrants()).toEqual([]);
  });

  it('answer NOT_FOUND when the feature is off', async () => {
    const { as } = await trpc({ oauthProvider: false });
    await expect(as(ALICE).myGrants()).rejects.toMatchObject({ code: 'NOT_FOUND' });
  });
});

describe('config', () => {
  const base = { database: {}, secrets: { jwt: 'test-secret-key' } };
  const make = (over: Record<string, unknown>) =>
    createAuthConfig({ ...base, ...over } as unknown as Parameters<typeof createAuthConfig>[0]);
  const good = {
    adapter: createMemoryOAuthProviderAdapter(),
    consentUrl: (id: string) => `/c?r=${id}`,
    scopes: SCOPES,
  };

  it('is off by default and needs nothing', () => {
    expect(make({}).features.oauthProvider).toBe(false);
  });

  it('refuses to start with the feature on and a piece missing', () => {
    const on = { features: { oauthProvider: true } };
    expect(() => make(on)).toThrow(/no `oauthProvider` config/);
    expect(() => make({ ...on, oauthProvider: { ...good, adapter: undefined } })).toThrow(/adapter/);
    expect(() => make({ ...on, oauthProvider: { ...good, consentUrl: '/c' } })).toThrow(/consentUrl/);
    expect(() => make({ ...on, oauthProvider: { ...good, scopes: {} } })).toThrow(/lists no scope/);
    expect(() =>
      make({ ...on, oauthProvider: { ...good, scopes: { 'two words': 'x' } } })
    ).toThrow(/does not allow/);
    expect(() => make({ ...on, oauthProvider: good })).not.toThrow();
  });
});

describe('adapter parity', () => {
  it('memory, Prisma and Drizzle adapters expose the same methods', () => {
    const methods = (adapter: OAuthProviderAdapter) => Object.keys(adapter).sort();
    const memory = methods(createMemoryOAuthProviderAdapter());
    expect(methods(createPrismaOAuthProviderAdapter({}))).toEqual(memory);
    expect(
      methods(
        createDrizzleOAuthProviderAdapter({} as never, {
          oauthClients: {},
          oauthRequests: {},
          oauthCodes: {},
          oauthTokens: {},
        } as never)
      )
    ).toEqual(memory);
  });

  it('the Prisma adapter makes its three once-only writes conditional', async () => {
    const calls: Array<[string, unknown]> = [];
    const delegate = (name: string) =>
      new Proxy(
        {},
        {
          get: (_target, method: string) => async (args: unknown) => {
            calls.push([`${name}.${method}`, args]);
            return { count: 1 };
          },
        }
      );
    const adapter = createPrismaOAuthProviderAdapter({
      oAuthClient: delegate('oAuthClient'),
      oAuthRequest: delegate('oAuthRequest'),
      oAuthCode: delegate('oAuthCode'),
      oAuthToken: delegate('oAuthToken'),
    });
    const at = new Date();
    expect(await adapter.bindRequestUser('r', ALICE)).toBe(true);
    expect(await adapter.markCodeUsed('c', at)).toBe(true);
    expect(await adapter.markTokenReplaced('t', at)).toBe(true);
    await adapter.revokeTokens({ userId: ALICE }, at);
    expect(calls).toEqual([
      ['oAuthRequest.updateMany', { where: { id: 'r', userId: null }, data: { userId: ALICE } }],
      ['oAuthCode.updateMany', { where: { codeHash: 'c', usedAt: null }, data: { usedAt: at } }],
      [
        'oAuthToken.updateMany',
        { where: { id: 't', replacedAt: null, revokedAt: null }, data: { replacedAt: at } },
      ],
      ['oAuthToken.updateMany', { where: { userId: ALICE, revokedAt: null }, data: { revokedAt: at } }],
    ]);
  });
});

describe('refresh leeway (opt-in)', () => {
  it('is off by default: a replaced refresh token revokes the connection even a moment later', async () => {
    const env = await setup();
    const first = await tokens(env);
    await refresh(env, first.refresh_token);
    env.advance(1000);
    expect((await refresh(env, first.refresh_token)).json().error_reason).toBe(
      'refresh_token_reused'
    );
    expect(await env.service.myGrants(ALICE)).toEqual([]);
  });

  it('honours a just-replaced refresh token again inside the window', async () => {
    const env = await setup({ refreshLeewaySec: 30 });
    const first = await tokens(env);
    const second = (await refresh(env, first.refresh_token)).json();

    // The answer above was "lost": the client asks again with the old token.
    env.advance(29 * 1000);
    const again = await refresh(env, first.refresh_token);
    expect(again.status).toBe(200);
    const third = again.json();
    expect(third.refresh_token).not.toBe(second.refresh_token);
    expect(await env.service.verifyAccessToken(third.access_token as string)).not.toBeNull();
    // The connection survived, and the chain carries on from the new pair.
    expect(await env.service.myGrants(ALICE)).toHaveLength(1);
    expect((await refresh(env, third.refresh_token as string)).status).toBe(200);
  });

  it('lets two refreshes sent at once both succeed', async () => {
    const env = await setup({ refreshLeewaySec: 30 });
    const first = await tokens(env);
    const replies = await Promise.all([
      refresh(env, first.refresh_token),
      refresh(env, first.refresh_token),
    ]);
    expect(replies.map((reply) => reply.status)).toEqual([200, 200]);
    for (const reply of replies) {
      expect(await env.service.verifyAccessToken(reply.json().access_token as string)).not.toBeNull();
    }
  });

  it('still revokes the connection once the window has passed', async () => {
    const env = await setup({ refreshLeewaySec: 30 });
    const first = await tokens(env);
    const second = (await refresh(env, first.refresh_token)).json();
    env.advance(30 * 1000);
    const late = await refresh(env, first.refresh_token);
    expect(late.json()).toMatchObject({
      error: 'invalid_grant',
      error_reason: 'refresh_token_reused',
      reconnect: true,
    });
    expect(await env.service.verifyAccessToken(second.access_token as string)).toBeNull();
  });

  it('does not bring a revoked connection back', async () => {
    const env = await setup({ refreshLeewaySec: 30 });
    const first = await tokens(env);
    await refresh(env, first.refresh_token);
    await env.service.revokeGrant(ALICE, env.client.clientId);
    expect((await refresh(env, first.refresh_token)).json().error_reason).toBe('grant_revoked');
  });
});

describe('error reasons: refresh, start again, or reconnect', () => {
  it('token endpoint says why a code was refused, and never asks for a reconnect', async () => {
    const env = await setup();
    const reasonOf = async (reply: Promise<Awaited<ReturnType<typeof call>>>) => {
      const body = (await reply).json();
      expect(body.error).toBe('invalid_grant');
      expect(body.error_description).toBeTruthy();
      expect(body.reconnect).toBe(false);
      return body.error_reason;
    };
    expect(await reasonOf(exchange(env, 'nope'))).toBe('code_invalid');
    expect(
      await reasonOf(exchange(env, await approvedCode(env), { code_verifier: 'b'.repeat(64) }))
    ).toBe('pkce_failed');
    expect(
      await reasonOf(
        exchange(env, await approvedCode(env), { redirect_uri: 'https://factiii.com/other' })
      )
    ).toBe('redirect_uri_mismatch');

    const expired = await approvedCode(env);
    env.advance(60 * 1000);
    expect(await reasonOf(exchange(env, expired))).toBe('code_expired');

    const used = await approvedCode(env);
    await exchange(env, used);
    expect(await reasonOf(exchange(env, used))).toBe('code_reused');
  });

  it('token endpoint says why a refresh was refused; each one needs a reconnect', async () => {
    const reasonOf = async (reply: Promise<Awaited<ReturnType<typeof call>>>) => {
      const body = (await reply).json();
      expect(body.error).toBe('invalid_grant');
      expect(body.reconnect).toBe(true);
      return body.error_reason;
    };
    let env = await setup();
    expect(await reasonOf(refresh(env, 'nope'))).toBe('refresh_token_invalid');

    let issued = await tokens(env);
    await refresh(env, issued.refresh_token);
    expect(await reasonOf(refresh(env, issued.refresh_token))).toBe('refresh_token_reused');
    // The family is revoked now, so the next try reads as revoked.
    expect(await reasonOf(refresh(env, issued.refresh_token))).toBe('grant_revoked');

    env = await setup();
    issued = await tokens(env);
    env.advance(60 * 24 * 60 * 60 * 1000);
    expect(await reasonOf(refresh(env, issued.refresh_token))).toBe('refresh_token_expired');

    env = await setup();
    issued = await tokens(env);
    env.users.get(ALICE)!.status = 'BANNED';
    expect(await reasonOf(refresh(env, issued.refresh_token))).toBe('account_unavailable');

    env = await setup();
    issued = await tokens(env);
    await env.service.revokeGrant(ALICE, env.client.clientId);
    expect(await reasonOf(refresh(env, issued.refresh_token))).toBe('grant_revoked');
  });

  it('a guarded route tells an expired token (refresh) from a dead connection (reconnect)', async () => {
    const env = await setup();
    const guarded = async (token: string) => {
      const reply = await call(
        (req, res) => env.handlers.requireOAuth('posts:write')(req as OAuthRequest, res, () => {}),
        { method: 'POST', headers: bearer(token) }
      );
      expect(reply.status).toBe(401);
      expect(reply.headers['www-authenticate']).toBe('Bearer error="invalid_token"');
      const body = reply.json();
      expect(body.error).toBe('invalid_token');
      return [body.error_reason, body.reconnect];
    };

    expect(await guarded('nope')).toEqual(['token_invalid', true]);

    const first = await tokens(env);
    env.advance(60 * 60 * 1000);
    expect(await guarded(first.access_token)).toEqual(['token_expired', false]);

    const second = (await refresh(env, first.refresh_token)).json() as { access_token: string };
    expect(await guarded(first.access_token)).toEqual(['token_superseded', false]);

    env.users.get(ALICE)!.status = 'BANNED';
    expect(await guarded(second.access_token)).toEqual(['account_unavailable', true]);
    env.users.get(ALICE)!.status = 'ACTIVE';

    await env.service.revokeGrant(ALICE, env.client.clientId);
    expect(await guarded(second.access_token)).toEqual(['grant_revoked', true]);
  });

  it('insufficient scope is a 403 that needs no reconnect', async () => {
    const env = await setup();
    const code = await approvedCode(env, ALICE, { scope: 'profile:read' });
    const { access_token } = (await exchange(env, code)).json() as { access_token: string };
    const reply = await call(
      (req, res) => env.handlers.requireOAuth('posts:write')(req as OAuthRequest, res, () => {}),
      { method: 'POST', headers: bearer(access_token) }
    );
    expect(reply.status).toBe(403);
    expect(reply.json()).toMatchObject({
      error: 'insufficient_scope',
      error_reason: 'insufficient_scope',
      reconnect: false,
    });
  });

  it('oauthReasonNeedsReconnect matches what the endpoints send', () => {
    expect(oauthReasonNeedsReconnect('grant_revoked')).toBe(true);
    expect(oauthReasonNeedsReconnect('refresh_token_reused')).toBe(true);
    expect(oauthReasonNeedsReconnect('token_expired')).toBe(false);
    expect(oauthReasonNeedsReconnect('code_expired')).toBe(false);
    expect(oauthReasonNeedsReconnect(undefined)).toBe(false);
  });

  it('invalid_client carries no reason and no reconnect', async () => {
    const env = await setup();
    const body = (await exchange(env, 'x', { client_secret: 'wrong' })).json();
    expect(body).toEqual({
      error: 'invalid_client',
      error_description: 'Client authentication failed.',
      reconnect: false,
    });
  });
});

describe('onGrantRevoked', () => {
  async function watched() {
    const events: OAuthGrantRevokedEvent[] = [];
    const env = await setup({ onGrantRevoked: (event) => void events.push(event) });
    return { env, events };
  }

  it('hears every way a connection ends, with the reason', async () => {
    const { env, events } = await watched();
    const clientId = env.client.clientId;
    const last = () => events[events.length - 1];

    let issued = await tokens(env);
    await refresh(env, issued.refresh_token);
    await refresh(env, issued.refresh_token);
    expect(last()).toEqual({ userId: ALICE, clientId, reason: 'refresh_token_reused' });

    const code = await approvedCode(env);
    await exchange(env, code);
    await exchange(env, code);
    expect(last().reason).toBe('code_replayed');

    issued = await tokens(env);
    await env.service.revokeGrant(ALICE, clientId);
    expect(last().reason).toBe('user_revoked');

    issued = await tokens(env);
    await call(env.handlers.revoke, {
      method: 'POST',
      form: { client_id: clientId, client_secret: env.client.clientSecret, token: issued.access_token },
    });
    expect(last().reason).toBe('client_revoked');

    await tokens(env);
    await env.service.revokeAllForUser(ALICE);
    expect(last().reason).toBe('app_revoked');

    issued = await tokens(env);
    env.users.get(ALICE)!.status = 'BANNED';
    await refresh(env, issued.refresh_token);
    expect(last().reason).toBe('account_unavailable');
    expect(events).toHaveLength(6);
  });

  it('stays quiet when there was nothing to revoke', async () => {
    const { env, events } = await watched();
    await env.service.revokeGrant(ALICE, env.client.clientId);
    await env.service.revokeAllForUser(ALICE);
    const issued = await tokens(env);
    await env.service.revokeGrant(ALICE, env.client.clientId);
    await call(env.handlers.revoke, {
      method: 'POST',
      form: {
        client_id: env.client.clientId,
        client_secret: env.client.clientSecret,
        token: issued.access_token,
      },
    });
    expect(events.map((event) => event.reason)).toEqual(['user_revoked']);
  });

  it('a hook that throws does not turn a revoke into an error', async () => {
    const env = await setup({
      onGrantRevoked: () => {
        throw new Error('mail server down');
      },
    });
    const issued = await tokens(env);
    await expect(env.service.revokeGrant(ALICE, env.client.clientId)).resolves.toBeUndefined();
    expect(await env.service.verifyAccessToken(issued.access_token)).toBeNull();
  });
});

describe('managing clients', () => {
  it('lists clients without their secret hashes', async () => {
    const env = await setup();
    const listed = await env.service.listClients();
    expect(listed).toEqual([
      {
        clientId: env.client.clientId,
        name: 'Factiii',
        redirectUris: [PROD_URI],
        scopes: ['posts:write', 'profile:read'],
        createdAt: expect.any(Date),
      },
    ]);
    expect(JSON.stringify(listed)).not.toContain('secretHash');
  });

  it('rotating the secret kills the old one at once and keeps connections', async () => {
    const env = await setup();
    const issued = await tokens(env);
    const { clientSecret } = await env.service.rotateClientSecret(env.client.clientId);
    expect(clientSecret).not.toBe(env.client.clientSecret);

    expect((await refresh(env, issued.refresh_token)).status).toBe(401);
    const withNew = await tokenCall(
      env,
      { grant_type: 'refresh_token', refresh_token: issued.refresh_token },
      clientSecret
    );
    expect(withNew.status).toBe(200);
    await expect(env.service.rotateClientSecret('nope')).rejects.toThrow(/no OAuth client/);
  });

  it('updates redirect URIs and scopes, with the same checks as createClient', async () => {
    const env = await setup();
    const id = env.client.clientId;
    await env.service.updateClient(id, { name: 'Factiii 2', redirectUris: [PROD_URI, PREVIEW_PATTERN] });
    expect((await env.service.listClients())[0]).toMatchObject({
      name: 'Factiii 2',
      redirectUris: [PROD_URI, PREVIEW_PATTERN],
      scopes: ['posts:write', 'profile:read'],
    });
    await startRequest(env, { redirect_uri: 'https://web-ab12.factiii.org/api/greasemoto/callback' });

    await expect(env.service.updateClient(id, { redirectUris: ['http://evil.example/x'] })).rejects.toThrow();
    await expect(env.service.updateClient(id, { scopes: ['admin'] })).rejects.toThrow();
    await expect(env.service.updateClient(id, { scopes: [] })).rejects.toThrow();
    await expect(env.service.updateClient('nope', { name: 'x' })).rejects.toThrow(/no OAuth client/);
    await expect(env.service.updateClient('nope', {})).rejects.toThrow(/no OAuth client/);
    await expect(env.service.updateClient(id, {})).resolves.toBeUndefined();

    // A scope taken away can no longer be asked for.
    await env.service.updateClient(id, { scopes: ['profile:read'] });
    const reply = await call(env.handlers.authorize, { url: authorizeUrl(env) });
    expect(new URL(reply.headers.location).searchParams.get('error')).toBe('invalid_scope');
  });

  it('deleting a client revokes every connection to it', async () => {
    const env = await setup();
    const issued = await tokens(env);
    const pendingCode = await approvedCode(env);
    await env.service.deleteClient(env.client.clientId);

    expect(await env.service.verifyAccessToken(issued.access_token)).toBeNull();
    expect((await refresh(env, issued.refresh_token)).status).toBe(401);
    expect((await exchange(env, pendingCode)).status).toBe(401);
    expect(await env.service.myGrants(ALICE)).toEqual([]);
    expect(await env.service.listClients()).toEqual([]);
    expect((await call(env.handlers.authorize, { url: authorizeUrl(env) })).status).toBe(400);
  });
});

describe('onGrantIssued', () => {
  it('fires once when a user connects, not on refresh, and may throw', async () => {
    const events: unknown[] = [];
    const env = await setup({
      onGrantIssued: (event) => {
        events.push(event);
        throw new Error('mail server down');
      },
    });
    const issued = await tokens(env);
    await refresh(env, issued.refresh_token);
    expect(events).toEqual([
      { userId: ALICE, clientId: env.client.clientId, scopes: ['posts:write', 'profile:read'] },
    ]);
  });
});

describe('limits on the open endpoint', () => {
  it('caps GET /oauth/authorize per IP when the app gives a limiter', async () => {
    const env = await setup();
    const seen: string[] = [];
    let allowed = true;
    const limited = createOAuthHandlers(env.service, {
      rateLimit: async (key, max, windowSec) => {
        seen.push(`${key}|${max}|${windowSec}`);
        return allowed;
      },
    });
    const headers = { 'x-forwarded-for': '203.0.113.9, 10.0.0.1' };
    expect((await call(limited.authorize, { url: authorizeUrl(env), headers })).status).toBe(302);
    allowed = false;
    const blocked = await call(limited.authorize, { url: authorizeUrl(env), headers });
    expect(blocked.status).toBe(429);
    expect(blocked.headers['retry-after']).toBe('60');
    expect(seen).toEqual(['oauth-authorize:203.0.113.9|30|60', 'oauth-authorize:203.0.113.9|30|60']);
  });

  it('refuses an oversized state without storing or redirecting', async () => {
    const env = await setup();
    const reply = await call(env.handlers.authorize, {
      url: authorizeUrl(env, { state: 'x'.repeat(2049) }),
    });
    expect(reply.status).toBe(400);
    expect(reply.headers.location).toBeUndefined();
  });
});
