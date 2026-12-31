/**
 * The OAuth endpoints as plain Node handlers, `(req, res) => Promise<void>`, so
 * they mount in Express (`app.post('/oauth/token', provider.token)`), in a bare
 * `http.createServer`, or anywhere else that hands over Node's request and
 * response. No framework is imported here.
 *
 * `token` and `revoke` take `application/x-www-form-urlencoded` and read the
 * body themselves, so no body parser is needed. If one already ran (it left an
 * object on `req.body`), that is used instead.
 */
import type { IncomingMessage, ServerResponse } from 'http';

import { TOO_MANY_TRIES, type RateLimit } from '../utilities/rateLimit';
import { getClientIp } from '../utilities/trpc';
import {
  OAuthError,
  oauthReasonNeedsReconnect,
  type OAuthAccess,
  type OAuthErrorReason,
  type OAuthProviderService,
} from './service';

/** `GET /oauth/authorize` per IP, when the app gave a limiter. */
const AUTHORIZE_MAX = 30;
const AUTHORIZE_WINDOW_SEC = 60;

/** A body larger than this is not a token request. */
const MAX_BODY_BYTES = 16 * 1024;

export type OAuthHandler = (req: IncomingMessage, res: ServerResponse) => Promise<void>;

/** The request as `requireOAuth` leaves it for the route that follows. */
export type OAuthRequest = IncomingMessage & { oauth?: OAuthAccess };

export type OAuthMiddleware = (
  req: OAuthRequest,
  res: ServerResponse,
  next: (error?: unknown) => void
) => void;

function sendJson(
  res: ServerResponse,
  status: number,
  body: unknown,
  headers: Record<string, string> = {}
): void {
  res.writeHead(status, {
    'Content-Type': 'application/json;charset=UTF-8',
    'Cache-Control': 'no-store',
    Pragma: 'no-cache',
    ...headers,
  });
  res.end(JSON.stringify(body));
}

function sendOAuthError(res: ServerResponse, error: unknown): void {
  if (error instanceof OAuthError) {
    const headers: Record<string, string> =
      error.error === 'invalid_client' ? { 'WWW-Authenticate': 'Basic realm="oauth"' } : {};
    sendJson(res, error.status, errorBody(error.error, error.description, error.reason), headers);
    return;
  }
  sendJson(res, 500, { error: 'server_error', error_description: 'Something went wrong.' });
}

/**
 * Every error body has the same four fields. `error` is OAuth's own code;
 * `error_reason` is the finer one a client app switches on; `reconnect` says
 * whether the user has to connect again (true) or the client can recover by
 * itself (false).
 */
function errorBody(error: string, description: string, reason?: OAuthErrorReason) {
  return {
    error,
    error_description: description,
    ...(reason ? { error_reason: reason } : {}),
    reconnect: oauthReasonNeedsReconnect(reason),
  };
}

const BEARER_DESCRIPTIONS: Partial<Record<OAuthErrorReason, string>> = {
  token_invalid: 'The access token is missing or not valid.',
  token_expired: 'The access token has expired. Refresh it and try again.',
  token_superseded: 'This access token was replaced by a refresh. Use the newest one.',
  grant_revoked: 'This connection was revoked. The user must connect again.',
  account_unavailable: 'The account is not available.',
};

/** A bearer failure, the way RFC 6750 §3 says to answer one. */
function sendInvalidToken(res: ServerResponse, reason: OAuthErrorReason): void {
  const description = BEARER_DESCRIPTIONS[reason] ?? 'The access token is not valid.';
  sendJson(res, 401, errorBody('invalid_token', description, reason), {
    'WWW-Authenticate': 'Bearer error="invalid_token"',
  });
}

function sendInsufficientScope(res: ServerResponse, scope: string): void {
  sendJson(
    res,
    403,
    errorBody('insufficient_scope', `This needs the "${scope}" scope.`, 'insufficient_scope'),
    { 'WWW-Authenticate': `Bearer error="insufficient_scope", scope="${scope}"` }
  );
}

function methodNotAllowed(res: ServerResponse, allow: string): void {
  res.writeHead(405, { Allow: allow });
  res.end();
}

async function readForm(req: IncomingMessage): Promise<URLSearchParams> {
  const parsed = (req as IncomingMessage & { body?: unknown }).body;
  if (parsed && typeof parsed === 'object' && !Buffer.isBuffer(parsed)) {
    const params = new URLSearchParams();
    for (const [key, value] of Object.entries(parsed as Record<string, unknown>)) {
      if (typeof value === 'string') params.set(key, value);
    }
    return params;
  }

  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk as string);
    size += buffer.length;
    if (size > MAX_BODY_BYTES) {
      throw new OAuthError('invalid_request', 'The request body is too large.', 413);
    }
    chunks.push(buffer);
  }
  return new URLSearchParams(Buffer.concat(chunks).toString('utf8'));
}

/**
 * Client credentials from the `Authorization: Basic` header (RFC 6749 §2.3.1,
 * both halves form-encoded) or, failing that, from the body.
 */
function clientCredentials(
  req: IncomingMessage,
  form: URLSearchParams
): { id: string | undefined; secret: string | undefined } {
  const header = req.headers.authorization;
  if (header && /^basic /i.test(header)) {
    const decoded = Buffer.from(header.slice(6).trim(), 'base64').toString('utf8');
    const colon = decoded.indexOf(':');
    if (colon > 0) {
      try {
        return {
          id: decodeURIComponent(decoded.slice(0, colon)),
          secret: decodeURIComponent(decoded.slice(colon + 1)),
        };
      } catch {
        return { id: undefined, secret: undefined };
      }
    }
  }
  return { id: form.get('client_id') ?? undefined, secret: form.get('client_secret') ?? undefined };
}

/** The token from `Authorization: Bearer …`, or null. */
export function bearerToken(authorization: string | string[] | undefined): string | null {
  const header = Array.isArray(authorization) ? authorization[0] : authorization;
  const match = header ? /^bearer +(\S+)$/i.exec(header.trim()) : null;
  return match ? match[1] : null;
}

const escapeHtml = (text: string): string =>
  text.replace(/[&<>"']/g, (char) => `&#${char.charCodeAt(0)};`);

export function createOAuthHandlers(
  service: OAuthProviderService,
  opts: { rateLimit?: RateLimit } = {}
) {
  const authorize: OAuthHandler = async (req, res) => {
    if (req.method !== 'GET') return methodNotAllowed(res, 'GET');
    try {
      // Only the query matters; the base is there so a path-only URL parses.
      if (opts.rateLimit) {
        const ip = getClientIp(req) ?? 'unknown';
        if (!(await opts.rateLimit(`oauth-authorize:${ip}`, AUTHORIZE_MAX, AUTHORIZE_WINDOW_SEC))) {
          res.writeHead(429, {
            'Content-Type': 'text/plain;charset=UTF-8',
            'Retry-After': String(AUTHORIZE_WINDOW_SEC),
          });
          res.end(TOO_MANY_TRIES);
          return;
        }
      }
      const params = new URL(req.url ?? '/', 'http://localhost').searchParams;
      const outcome = await service.startAuthorization(params);
      if (outcome.kind === 'redirect') {
        res.writeHead(302, { Location: outcome.url, 'Cache-Control': 'no-store' });
        res.end();
        return;
      }
      res.writeHead(400, {
        'Content-Type': 'text/html;charset=UTF-8',
        'Cache-Control': 'no-store',
        'X-Frame-Options': 'DENY',
        'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
      });
      res.end(
        '<!doctype html><meta charset="utf-8"><title>Cannot connect</title>' +
          `<p>${escapeHtml(outcome.message)}</p>`
      );
    } catch {
      res.writeHead(500, { 'Content-Type': 'text/plain;charset=UTF-8' });
      res.end('Something went wrong.');
    }
  };

  const token: OAuthHandler = async (req, res) => {
    if (req.method !== 'POST') return methodNotAllowed(res, 'POST');
    try {
      const form = await readForm(req);
      const credentials = clientCredentials(req, form);
      const client = await service.authenticateClient(credentials.id, credentials.secret);

      const grantType = form.get('grant_type');
      if (grantType === 'authorization_code') {
        const response = await service.exchangeCode(client, {
          code: form.get('code') ?? undefined,
          redirectUri: form.get('redirect_uri') ?? undefined,
          codeVerifier: form.get('code_verifier') ?? undefined,
        });
        return sendJson(res, 200, response);
      }
      if (grantType === 'refresh_token') {
        const response = await service.refresh(client, {
          refreshToken: form.get('refresh_token') ?? undefined,
        });
        return sendJson(res, 200, response);
      }
      throw new OAuthError(
        'unsupported_grant_type',
        'Only authorization_code and refresh_token are supported.'
      );
    } catch (error) {
      sendOAuthError(res, error);
    }
  };

  const revoke: OAuthHandler = async (req, res) => {
    if (req.method !== 'POST') return methodNotAllowed(res, 'POST');
    try {
      const form = await readForm(req);
      const credentials = clientCredentials(req, form);
      const client = await service.authenticateClient(credentials.id, credentials.secret);
      await service.revokeToken(client, form.get('token') ?? undefined);
      // RFC 7009 §2.2: 200 whether or not the token was known.
      res.writeHead(200, { 'Cache-Control': 'no-store' });
      res.end();
    } catch (error) {
      sendOAuthError(res, error);
    }
  };

  const userinfo: OAuthHandler = async (req, res) => {
    if (req.method !== 'GET' && req.method !== 'POST') return methodNotAllowed(res, 'GET, POST');
    try {
      const presented = bearerToken(req.headers.authorization);
      const check = await service.checkAccessToken(presented ?? '');
      if (!check.ok) return sendInvalidToken(res, check.reason);
      if (!check.access.scopes.includes(service.userinfoScope)) {
        return sendInsufficientScope(res, service.userinfoScope);
      }
      const info = await service.userinfo(check.access.userId);
      if (!info) return sendInvalidToken(res, 'account_unavailable');
      sendJson(res, 200, info);
    } catch (error) {
      sendOAuthError(res, error);
    }
  };

  /**
   * Guard one of the app's own REST routes: `app.post('/v1/posts',
   * provider.requireOAuth('posts:write'), handler)`. On success the route finds
   * `{ userId, clientId, scopes }` on `req.oauth`.
   */
  const requireOAuth =
    (scope: string): OAuthMiddleware =>
    (req, res, next) => {
      const presented = bearerToken(req.headers.authorization);
      service
        .checkAccessToken(presented ?? '')
        .then((check) => {
          if (!check.ok) return sendInvalidToken(res, check.reason);
          if (!check.access.scopes.includes(scope)) return sendInsufficientScope(res, scope);
          req.oauth = check.access;
          next();
        })
        .catch(next);
    };

  return { authorize, token, revoke, userinfo, requireOAuth };
}
