# Longan Server — authentication and shared-data foundation

This folder is the first server-side foundation for Longan Work System V4.2.1.
The original HTML file is intentionally left unchanged in this commit.

## What is included

- ASP.NET Core 10 server.
- ASP.NET Core Identity with password hashing, lockout, and secure authentication cookies.
- Exactly two application roles: \`Administrator\` and \`Recorder\`.
- No public registration endpoint. The first administrator is created from environment variables.
- SQLite database for accounts, the shared Longan JSON document, and server-side audit events.
- Authenticated API to read and save the existing Longan V2 data shape.
- Optimistic version checking to prevent one user silently overwriting another user's changes.
- Recorder accounts cannot change the configured basket rates; this is enforced on the server.
- Administrator-only account creation and audit-log viewing.
- Login rate limiting, antiforgery validation, request-size limit, HTTPS redirect, and baseline security headers.

## Important integration status

This is a backend foundation, not yet a complete replacement for the current browser-only app.
The current V4.2.1 page still reads and writes \`LONGAN_WORK_SYSTEM_DB\` in browser LocalStorage.
The page must be adapted to:
1. show a login screen before loading work data;
2. obtain an antiforgery token from \`GET /api/security/csrf\`;
3. authenticate with \`POST /api/auth/login\`;
4. load the shared document from \`GET /api/longan/data\`;
5. save changes with \`PUT /api/longan/data\`, including the last returned \`expectedVersion\`;
6. handle HTTP 409 by reloading and reconciling instead of overwriting another user's work.

Do not deploy this as a production system until the browser integration, migration/import flow,
automated tests, database migrations, HTTPS hosting, backups, and recovery procedure are complete.

## Run locally

Install the .NET 10 SDK, then from this folder:

\`\`\`powershell
dotnet restore
$env:LONGAN_ADMIN_USERNAME = "your-admin-username"
$env:LONGAN_ADMIN_PASSWORD = "Use-a-unique-password-of-at-least-12-characters!"
dotnet run
\`\`\`

Use the HTTPS URL printed by ASP.NET Core. The first run creates the SQLite database under
\`App_Data/longan.db\` and seeds the initial Administrator account only when both environment
variables are supplied. There is no built-in default password.

To create another account, sign in as an Administrator and call the protected
\`POST /api/admin/users\` endpoint with role \`Administrator\` or \`Recorder\`.

## API outline

- \`GET /api/health\` — health check.
- \`GET /api/security/csrf\` — antiforgery request token.
- \`POST /api/auth/login\` — login (rate limited).
- \`POST /api/auth/logout\` — logout.
- \`GET /api/auth/me\` — current account and role.
- \`GET /api/longan/data\` — read shared Longan data (both roles).
- \`PUT /api/longan/data\` — save shared Longan data (both roles; server validates version and protected rates).
- \`GET /api/admin/users\` — list accounts (Administrator only).
- \`POST /api/admin/users\` — create an account (Administrator only).
- \`GET /api/admin/audit\` — view server audit events (Administrator only).

## Data compatibility

The API stores the existing V4.2.1 data document as JSON and requires \`appVersion: 2\` plus
the current arrays and settings structure. This avoids prematurely redesigning the existing
worker, assignment, attendance, work-record, basket, and inspection data model.

The current HTML has recovery safeguards for LocalStorage. Those safeguards do not automatically
migrate browser data to this server. A separate verified import flow must be implemented before
moving real records.

## Security notes

- Keep the initial administrator password in deployment secrets/environment variables, never in Git.
- Use HTTPS for every deployed request.
- Persist and protect ASP.NET Core Data Protection keys when hosting or moving the server.
- The current legacy HTML uses inline JavaScript and inline CSS. The temporary Content Security
  Policy allows inline scripts/styles to preserve compatibility; replace this with nonce/hash-based
  policy or external assets during frontend integration.
- SQLite is a reasonable first single-server database. If multiple server instances are needed,
  move to a managed shared database and configure shared Data Protection keys.
- \`EnsureCreated\` is used only for this first development scaffold. Replace it with reviewed EF
  Core migrations before production use.
