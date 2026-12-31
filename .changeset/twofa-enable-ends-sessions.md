---
'@factiii/auth': patch
---

Turning 2FA on in standard mode now ends every other session of the account; the session that enabled it stays signed in. Device mode and password changes already did this. Before, someone already signed in elsewhere stayed signed in after the owner turned 2FA on.

Also for contributors: `e2e/docker-compose.yml` is in the repository (it was never committed, so `pnpm e2e` could not start its database), the e2e ports can be moved with `E2E_APP_PORT`, `E2E_API_PORT` and `E2E_DB_PORT`, `pnpm e2e` now fails when a test fails, and CI runs the Playwright suite on every pull request.
