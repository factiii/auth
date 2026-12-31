import { createHash, randomBytes } from 'node:crypto';

import { test, expect, type APIRequestContext, type Page } from '@playwright/test';

import { API_URL, APP_URL } from '../ports';

/**
 * This app as an OAuth 2.0 provider, driven the way another app would drive
 * it: the browser goes to /oauth/authorize, the user answers on the consent
 * page, and the "other app" (this test, standing in for its server) exchanges
 * the code and calls the API with the token.
 */

const REDIRECT_URI = `${API_URL}/test/oauth/callback`;

interface Client {
  clientId: string;
  clientSecret: string;
}

interface Tokens {
  access_token: string;
  refresh_token: string;
  token_type: string;
  expires_in: number;
  scope: string;
}

async function createUserAndLogin(page: Page): Promise<{ username: string }> {
  const stamp = `${Date.now()}${Math.random().toString(36).slice(2, 8)}`;
  const username = `oauth${stamp}`;
  await page.goto('/');
  await page.fill('#username', username);
  await page.fill('#email', `${username}@example.com`);
  await page.fill('#password', 'OAuthPwd123');
  await page.click('#submit-btn');
  await expect(page.locator('.dashboard')).toBeVisible();
  return { username };
}

async function registerClient(request: APIRequestContext): Promise<Client> {
  const response = await request.post(`${API_URL}/test/oauth/client`);
  expect(response.ok()).toBe(true);
  return (await response.json()) as Client;
}

function pkce(): { verifier: string; challenge: string } {
  const verifier = randomBytes(32).toString('base64url');
  return { verifier, challenge: createHash('sha256').update(verifier).digest('base64url') };
}

function authorizeUrl(
  client: Client,
  challenge: string,
  extra: Record<string, string> = {}
): string {
  const params = new URLSearchParams({
    response_type: 'code',
    client_id: client.clientId,
    redirect_uri: REDIRECT_URI,
    scope: 'profile:read notes:write',
    state: 'state-123',
    code_challenge: challenge,
    code_challenge_method: 'S256',
    ...extra,
  });
  return `${API_URL}/oauth/authorize?${params.toString()}`;
}

/** Browser: authorize, answer on the consent page, land on the other app's callback. */
async function authorizeAndAnswer(
  page: Page,
  client: Client,
  challenge: string,
  answer: 'allow' | 'deny'
): Promise<URL> {
  await page.goto(authorizeUrl(client, challenge));
  await expect(page.getByTestId('consent')).toBeVisible();
  await page.getByTestId(answer === 'allow' ? 'consent-allow' : 'consent-deny').click();
  await page.waitForURL(`${REDIRECT_URI}**`);
  return new URL(page.url());
}

function tokenRequest(request: APIRequestContext, client: Client, form: Record<string, string>) {
  return request.post(`${API_URL}/oauth/token`, {
    form: { client_id: client.clientId, client_secret: client.clientSecret, ...form },
  });
}

/** Browser consent, then the code exchange: a connected app with its tokens. */
async function connect(
  page: Page,
  request: APIRequestContext
): Promise<{ client: Client; tokens: Tokens }> {
  const client = await registerClient(request);
  const { verifier, challenge } = pkce();
  const callback = await authorizeAndAnswer(page, client, challenge, 'allow');
  const response = await tokenRequest(request, client, {
    grant_type: 'authorization_code',
    code: callback.searchParams.get('code') ?? '',
    redirect_uri: REDIRECT_URI,
    code_verifier: verifier,
  });
  expect(response.status()).toBe(200);
  return { client, tokens: (await response.json()) as Tokens };
}

function postNote(request: APIRequestContext, accessToken: string) {
  return request.post(`${API_URL}/v1/notes`, {
    headers: { Authorization: `Bearer ${accessToken}` },
  });
}

test.describe('OAuth provider', () => {
  test('connects an app: consent, code exchange, userinfo and a scoped API call', async ({
    page,
    request,
  }) => {
    const { username } = await createUserAndLogin(page);
    const client = await registerClient(request);
    const { verifier, challenge } = pkce();

    await page.goto(authorizeUrl(client, challenge));

    // The consent page shows who is asking and for what, from the server.
    await expect(page).toHaveURL(new RegExp(`^${APP_URL}/oauth/consent\\?request=`));
    await expect(page.getByTestId('consent-client')).toHaveText('Test Connected App');
    await expect(page.getByTestId('consent-host')).toHaveText(new URL(REDIRECT_URI).host);
    await expect(page.getByTestId('consent-scopes')).toContainText('See your username');
    await expect(page.getByTestId('consent-scopes')).toContainText('Add notes to your account');

    await page.getByTestId('consent-allow').click();
    await page.waitForURL(`${REDIRECT_URI}**`);
    const callback = new URL(page.url());
    expect(callback.searchParams.get('state')).toBe('state-123');
    const code = callback.searchParams.get('code');
    expect(code).toBeTruthy();

    const exchange = await tokenRequest(request, client, {
      grant_type: 'authorization_code',
      code: code!,
      redirect_uri: REDIRECT_URI,
      code_verifier: verifier,
    });
    expect(exchange.status()).toBe(200);
    const tokens = (await exchange.json()) as Tokens;
    expect(tokens.token_type).toBe('Bearer');
    expect(tokens.scope.split(' ').sort()).toEqual(['notes:write', 'profile:read']);

    const userinfo = await request.get(`${API_URL}/oauth/userinfo`, {
      headers: { Authorization: `Bearer ${tokens.access_token}` },
    });
    expect(userinfo.status()).toBe(200);
    expect((await userinfo.json()).name).toBe(username);

    const note = await postNote(request, tokens.access_token);
    expect(note.status()).toBe(200);
    expect((await note.json()).clientId).toBe(client.clientId);

    // The app is listed on the user's connected-apps page.
    await page.goto('/connected-apps');
    await expect(page.getByTestId('connected-app')).toContainText('Test Connected App');

    // A code works once.
    const replay = await tokenRequest(request, client, {
      grant_type: 'authorization_code',
      code: code!,
      redirect_uri: REDIRECT_URI,
      code_verifier: verifier,
    });
    expect(replay.status()).toBe(400);
    expect((await replay.json()).error).toBe('invalid_grant');

    // A replayed code is a sign of theft: what the first use issued dies too.
    const after = await postNote(request, tokens.access_token);
    expect(after.status()).toBe(401);
    expect((await after.json()).reconnect).toBe(true);
  });

  test('Cancel on the consent page sends the app access_denied and no code', async ({
    page,
    request,
  }) => {
    await createUserAndLogin(page);
    const client = await registerClient(request);
    const callback = await authorizeAndAnswer(page, client, pkce().challenge, 'deny');

    expect(callback.searchParams.get('error')).toBe('access_denied');
    expect(callback.searchParams.get('state')).toBe('state-123');
    expect(callback.searchParams.get('code')).toBeNull();

    await page.goto('/connected-apps');
    await expect(page.getByTestId('connected-apps-empty')).toBeVisible();
  });

  test('a redirect URI that is not registered gets an error page, never a redirect', async ({
    page,
    request,
  }) => {
    await createUserAndLogin(page);
    const client = await registerClient(request);
    const response = await page.goto(
      authorizeUrl(client, pkce().challenge, { redirect_uri: 'https://evil.example/cb' })
    );

    expect(response?.status()).toBe(400);
    expect(new URL(page.url()).origin).toBe(API_URL);
  });

  test('the code is refused with the wrong PKCE verifier', async ({ page, request }) => {
    await createUserAndLogin(page);
    const client = await registerClient(request);
    const callback = await authorizeAndAnswer(page, client, pkce().challenge, 'allow');

    const response = await tokenRequest(request, client, {
      grant_type: 'authorization_code',
      code: callback.searchParams.get('code') ?? '',
      redirect_uri: REDIRECT_URI,
      code_verifier: pkce().verifier,
    });
    expect(response.status()).toBe(400);
    expect((await response.json()).error).toBe('invalid_grant');
  });

  test('a consent request belongs to the user who opened it', async ({ page, browser, request }) => {
    await createUserAndLogin(page);
    const client = await registerClient(request);
    await page.goto(authorizeUrl(client, pkce().challenge));
    await expect(page.getByTestId('consent')).toBeVisible();
    const consentUrl = page.url();

    // Someone else, signed in to their own account, opens the same link.
    const otherContext = await browser.newContext();
    const other = await otherContext.newPage();
    await createUserAndLogin(other);
    await other.goto(consentUrl);
    await expect(other.getByTestId('consent-error')).toBeVisible();
    await expect(other.getByTestId('consent-allow')).toHaveCount(0);
    await otherContext.close();
  });

  test('an expired access token is refused as token_expired and a refresh rotates the pair', async ({
    page,
    request,
  }) => {
    await createUserAndLogin(page);
    const { client, tokens } = await connect(page, request);

    // The e2e server issues 3-second access tokens.
    await expect
      .poll(async () => (await postNote(request, tokens.access_token)).status(), { timeout: 10_000 })
      .toBe(401);
    const expired = await (await postNote(request, tokens.access_token)).json();
    expect(expired.error_reason).toBe('token_expired');
    expect(expired.reconnect).toBe(false);

    const refreshed = await tokenRequest(request, client, {
      grant_type: 'refresh_token',
      refresh_token: tokens.refresh_token,
    });
    expect(refreshed.status()).toBe(200);
    const next = (await refreshed.json()) as Tokens;
    expect(next.access_token).not.toBe(tokens.access_token);
    expect(next.refresh_token).not.toBe(tokens.refresh_token);
    expect((await postNote(request, next.access_token)).status()).toBe(200);
  });

  test('using a refresh token twice ends the connection and says to reconnect', async ({
    page,
    request,
  }) => {
    await createUserAndLogin(page);
    const { client, tokens } = await connect(page, request);

    const first = await tokenRequest(request, client, {
      grant_type: 'refresh_token',
      refresh_token: tokens.refresh_token,
    });
    expect(first.status()).toBe(200);
    const next = (await first.json()) as Tokens;

    // No leeway is configured here, so the second use is treated as theft.
    const reuse = await tokenRequest(request, client, {
      grant_type: 'refresh_token',
      refresh_token: tokens.refresh_token,
    });
    expect(reuse.status()).toBe(400);
    const body = await reuse.json();
    expect(body.error).toBe('invalid_grant');
    expect(body.reconnect).toBe(true);

    // The pair issued by the first refresh died with the family.
    const after = await postNote(request, next.access_token);
    expect(after.status()).toBe(401);
    expect((await after.json()).reconnect).toBe(true);

    await page.goto('/connected-apps');
    await expect(page.getByTestId('connected-apps-empty')).toBeVisible();
  });

  test('Disconnect on the connected-apps page stops the app at once', async ({ page, request }) => {
    await createUserAndLogin(page);
    const { client, tokens } = await connect(page, request);
    expect((await postNote(request, tokens.access_token)).status()).toBe(200);

    await page.goto('/connected-apps');
    await page.getByTestId('disconnect-app').click();
    await expect(page.getByTestId('connected-apps-empty')).toBeVisible();

    const call = await postNote(request, tokens.access_token);
    expect(call.status()).toBe(401);
    const body = await call.json();
    expect(body.error_reason).toBe('grant_revoked');
    expect(body.reconnect).toBe(true);

    const refresh = await tokenRequest(request, client, {
      grant_type: 'refresh_token',
      refresh_token: tokens.refresh_token,
    });
    expect(refresh.status()).toBe(400);
    expect((await refresh.json()).reconnect).toBe(true);
  });

  test('a revoke from the app removes it from the connected-apps page', async ({ page, request }) => {
    await createUserAndLogin(page);
    const { client, tokens } = await connect(page, request);

    await page.goto('/connected-apps');
    await expect(page.getByTestId('connected-app')).toHaveCount(1);

    const revoke = await request.post(`${API_URL}/oauth/revoke`, {
      form: {
        client_id: client.clientId,
        client_secret: client.clientSecret,
        token: tokens.refresh_token,
      },
    });
    expect(revoke.status()).toBe(200);

    await page.reload();
    await expect(page.getByTestId('connected-apps-empty')).toBeVisible();
    expect((await postNote(request, tokens.access_token)).status()).toBe(401);
  });

  test('a token without the scope is refused with 403', async ({ page, request }) => {
    await createUserAndLogin(page);
    const client = await registerClient(request);
    const { verifier, challenge } = pkce();
    await page.goto(authorizeUrl(client, challenge, { scope: 'profile:read' }));
    await page.getByTestId('consent-allow').click();
    await page.waitForURL(`${REDIRECT_URI}**`);
    const exchange = await tokenRequest(request, client, {
      grant_type: 'authorization_code',
      code: new URL(page.url()).searchParams.get('code') ?? '',
      redirect_uri: REDIRECT_URI,
      code_verifier: verifier,
    });
    const tokens = (await exchange.json()) as Tokens;

    const note = await postNote(request, tokens.access_token);
    expect(note.status()).toBe(403);
    expect((await note.json()).error).toBe('insufficient_scope');
  });
});
