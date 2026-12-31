/**
 * Where the e2e suite and the demo app listen. One place, so a machine where
 * the defaults are taken can move all three with environment variables:
 * E2E_APP_PORT (the React test client), E2E_API_PORT (the tRPC server) and
 * E2E_DB_PORT (Postgres in e2e/docker-compose.yml). DATABASE_URL, when set,
 * wins over E2E_DB_PORT.
 */
export const APP_PORT = Number(process.env.E2E_APP_PORT ?? 3456);
export const API_PORT = Number(process.env.E2E_API_PORT ?? 3457);
export const DB_PORT = Number(process.env.E2E_DB_PORT ?? 5444);

export const APP_URL = `http://localhost:${APP_PORT}`;
export const API_URL = `http://localhost:${API_PORT}`;
export const DATABASE_URL =
  process.env.DATABASE_URL ?? `postgresql://test:test@localhost:${DB_PORT}/auth_test`;
