import { createHTTPServer } from '@trpc/server/adapters/standalone';
import type { CreateHTTPContextOptions } from '@trpc/server/adapters/standalone';
import { PrismaClient } from '@prisma/client';
import { PrismaPg } from '@prisma/adapter-pg';
import { Pool } from 'pg';
import { createAuthRouter, createPrismaOAuthProviderAdapter, type EmailAdapter } from '../../src';
import { createOAuthProvider } from '../../src/oauth-provider';
import type { TrpcContext } from '../../src/types/trpc';

import { API_PORT, API_URL, APP_URL, DATABASE_URL } from '../ports';

// Store tokens for testing - allows tests to retrieve tokens sent via email
const testTokenStore: {
  passwordResetTokens: Map<string, string>; // email -> token
  verificationCodes: Map<string, string>; // email -> code
  otpCodes: Map<string, number>; // email -> otp
} = {
  passwordResetTokens: new Map(),
  verificationCodes: new Map(),
  otpCodes: new Map(),
};

// Test email adapter that stores tokens instead of sending emails
function createTestEmailAdapter(): EmailAdapter {
  return {
    async sendVerificationEmail(email: string, code: string) {
      testTokenStore.verificationCodes.set(email, code);
      console.log(`[TestEmailAdapter] Stored verification code for ${email}. ${code}`);
    },
    async sendPasswordResetEmail(email: string, token: string) {
      testTokenStore.passwordResetTokens.set(email, token);
      console.log(`[TestEmailAdapter] Stored password reset token for ${email}. ${token}`);
    },
    async sendOTPEmail(email: string, otp: number) {
      testTokenStore.otpCodes.set(email, otp);
      console.log(`[TestEmailAdapter] Stored OTP for ${email}. ${otp}`);
    },
    async sendLoginNotification() {
      // No-op for tests
    },
  };
}

function getClientIp(req: CreateHTTPContextOptions['req']): string {
  const forwarded = req.headers['x-forwarded-for'];
  if (typeof forwarded === 'string') {
    return forwarded.split(',')[0].trim();
  }
  return req.socket?.remoteAddress || '127.0.0.1';
}

const createContext = ({ req, res }: CreateHTTPContextOptions): TrpcContext => ({
  headers: req.headers,
  userId: null,
  sessionId: null,
  socketId: null,
  ip: getClientIp(req),
  res
});

  // Create PostgreSQL connection pool
  const pool = new Pool({ connectionString: DATABASE_URL });

  // Create Prisma adapter
  const adapter = new PrismaPg(pool);

  // Create Prisma client with adapter
  const prisma = new PrismaClient({ adapter });


  // One config for the tRPC router and the OAuth provider's HTTP endpoints.
  const authConfig: Parameters<typeof createAuthRouter>[0] = {
    prisma: prisma,
    secrets: {
      jwt: 'test-jwt-secret-for-e2e-testing-only',
    },
    features: {
      twoFa: true,
      // E2E uses the default standard (user-centric TOTP) flow.
      // No deviceAuth needed.
      biometric: false,
      emailVerification: true,
      // This app as an OAuth 2.0 provider: e2e/tests/oauth-provider.spec.ts.
      oauthProvider: true,
    },
    oauthProvider: {
      adapter: createPrismaOAuthProviderAdapter(prisma),
      // The consent page lives in the demo app (e2e/app/src/pages/ConsentPage.tsx).
      consentUrl: (requestId) => `${APP_URL}/oauth/consent?request=${encodeURIComponent(requestId)}`,
      scopes: {
        'profile:read': 'See your username',
        'notes:write': 'Add notes to your account',
      },
      userinfoScope: 'profile:read',
      // Short, so the suite can watch an access token expire and be refreshed.
      accessTokenTtlSec: 3,
    },
    tokenSettings: {
      jwtExpiry: 60, // 60 seconds for testing
      passwordResetExpiryMs: 60 * 60 * 1000, // 1 hour
      otpValidityMs: 15 * 60 * 1000, // 15 minutes
    },
    cookieSettings: {
      secure: false,
      sameSite: 'Lax',
      path: '/',
    },
    emailService: createTestEmailAdapter(),
  };

  const { router: authRouter, t, authProcedure } = createAuthRouter(authConfig);
  const oauth = createOAuthProvider(authConfig);
  // An API route of this app that a connected app may call with its token.
  const requireNotesWrite = oauth.requireOAuth('notes:write');

  export const router = t.mergeRouters(
    authRouter,
    t.router({
      me: authProcedure.query(async ({ ctx }) => {
        const row = await prisma.user.findUnique({
          where: { id: ctx.userId },
          select: { id: true, email: true, username: true, twoFaSecret: true }
        });
        if (!row) return { user: null };
        // Standard mode: 2FA is on iff the user has a TOTP secret. Derive
        // the boolean here so the consumer UI never sees the raw secret.
        const { twoFaSecret, ...rest } = row;
        return { user: { ...rest, twoFaEnabled: twoFaSecret != null } };
      })
    })
  );
  // Test database connection
  prisma.$connect();
  console.log('Connected to database');

  const server = createHTTPServer({
    router,
    createContext,
    onError: ({ error, path }) => {
      // Only log unexpected errors, not validation/auth errors that are expected in tests
      const expectedCodes = ['FORBIDDEN', 'BAD_REQUEST', 'UNAUTHORIZED', 'NOT_FOUND'];
      if (!expectedCodes.includes(error.code)) {
        console.error(`tRPC error on ${path}: [${error.code}] ${error.message} \nStack: ${error}`);
      }
    },
    middleware: (req, res, next) => {
      res.setHeader('Access-Control-Allow-Origin', '*');
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
      res.setHeader('Access-Control-Allow-Credentials', 'true');

      if (req.method === 'OPTIONS') {
        res.writeHead(200);
        res.end();
        return;
      }

      // Health check endpoint for Playwright
      if (req.url === '/' || req.url === '/health') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ status: 'ok' }));
        return;
      }

      // The OAuth 2.0 provider's endpoints, as an app would mount them.
      const path = (req.url ?? '').split('?')[0];
      if (path === '/oauth/authorize' && req.method === 'GET') return void oauth.authorize(req, res);
      if (path === '/oauth/token' && req.method === 'POST') return void oauth.token(req, res);
      if (path === '/oauth/revoke' && req.method === 'POST') return void oauth.revoke(req, res);
      if (path === '/oauth/userinfo' && req.method === 'GET') return void oauth.userinfo(req, res);

      // A route guarded by an OAuth scope: answers who the token acts for.
      if (path === '/v1/notes' && req.method === 'POST') {
        return void requireNotesWrite(req, res, () => {
          const access = (req as typeof req & { oauth: { userId: number; clientId: string } }).oauth;
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: true, userId: access.userId, clientId: access.clientId }));
        });
      }

      // Test-only: register an OAuth client. A real app does this from its
      // admin or a script; the secret is shown once.
      if (path === '/test/oauth/client' && req.method === 'POST') {
        void oauth
          .createClient({
            name: 'Test Connected App',
            redirectUris: [`${API_URL}/test/oauth/callback`],
            scopes: ['profile:read', 'notes:write'],
          })
          .then((client) => {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify(client));
          });
        return;
      }

      // Test-only: where the "other app" receives the browser after consent.
      // The suite reads the code or the error from this page's URL.
      if (path === '/test/oauth/callback') {
        res.writeHead(200, { 'Content-Type': 'text/html' });
        res.end('<h1 id="callback">Callback</h1>');
        return;
      }

      // Test-only endpoint to get stored tokens
      if (req.url?.startsWith('/test/tokens')) {
        const url = new URL(req.url, 'http://localhost');
        const email = url.searchParams.get('email');
        const type = url.searchParams.get('type');

        if (!email) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'email parameter required' }));
          return;
        }

        let token: string | number | undefined;
        if (type === 'passwordReset') {
          token = testTokenStore.passwordResetTokens.get(email);
        } else if (type === 'verification') {
          token = testTokenStore.verificationCodes.get(email);
        } else if (type === 'otp') {
          token = testTokenStore.otpCodes.get(email);
        }

        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ token: token ?? null }));
        return;
      }

      next();
    },
  });

  server.listen(API_PORT);
  console.log(`E2E API server running on ${API_URL}`);
