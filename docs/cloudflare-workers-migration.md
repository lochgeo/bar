# Migrating BAR to a free Cloudflare backend

Status: **planned / not implemented**. This document is the implementation guide for running BAR on **Cloudflare Workers + D1 + Workers Static Assets** on Cloudflare's free plan, while keeping the existing Node + SQLite + Docker setup working for local use and self-hosting.

Last reviewed: December 2026. Re-check Cloudflare limits and APIs before starting; they are linked throughout.

---

## Why this migration is needed

The current backend cannot run on Cloudflare Workers unchanged:

| Current piece | Where it lives | Why it does not fit Workers | Cloudflare replacement |
| --- | --- | --- | --- |
| HTTP server | `server/http.ts`, `server/app.ts` | Built on Node's `http` `IncomingMessage`/`ServerResponse` | Worker `fetch(request, env, ctx)` handler |
| Database | `server/store.ts` using `node:sqlite` | `node:sqlite` is a non-functional stub on Workers (`nodejs_compat`), and Workers have no persistent local disk | D1 binding (`env.DB`), async API |
| Rate limiter | `server/rate-limit.ts` in-memory map | Isolates are ephemeral and distributed; counters reset/miss | D1-backed fixed-window/token-bucket table |
| Cleanup timer | `setInterval` in `createBarApp` | No long-lived timer between requests | Lazy cleanup on access + Cron Trigger (free plan: up to 5 cron triggers per account) |
| Static files | `server/static.ts` reading `dist/web` | No general filesystem for serving assets | Workers Static Assets |
| Config / env | `server/config.ts` | `process.env` / filesystem pepper file | Worker `vars` + secrets (`env.DB`, `env.BAR_SCOPE_PEPPER`) |

The browser cryptography, API contract, error codes, frontend, and HTML/CSS/JS bundle do **not** change. The Worker is a second runtime adapter for the same backend logic. Keep the Node server as the default self-hosted runtime and as a reference implementation while porting.

---

## Free-tier budget (checked December 2026)

Sources: [Workers limits](https://developers.cloudflare.com/workers/platform/limits/), [D1 pricing](https://developers.cloudflare.com/d1/platform/pricing/), [Static Assets billing](https://developers.cloudflare.com/workers/static-assets/billing-and-limitations/).

- **Workers Free, per account:** 100,000 Worker requests/day (resets 00:00 UTC); 10 ms CPU time per HTTP request; 128 MB memory; 50 subrequests/request; 5 Cron Triggers.
- **Static Assets:** requests to static files are **free and unlimited**; up to 20,000 files per Worker version, 25 MiB each.
- **D1 Free:** 5 million rows read/day; 100,000 rows written/day; 5 GB total storage; 10 databases; no data-transfer/egress charge.
- **Key point:** only `/api/*` requests invoke the Worker if `run_worker_first` is limited to `/api/*`; pages, fonts, CSS, JS, and favicon are served as free static assets.
- **Cloudflare DNS/HTTPS:** `*.workers.dev` is free. Custom domains cost only whatever the domain itself costs.
- **No paid add-ons needed:** no R2, Queues, Durable Objects, or larger runners are required.

A typical secret flow is 3–4 Worker requests (meta, prepare, burn, maybe retry) and a handful of D1 reads/writes, so the free limits are far above normal small-team use. Watch out for account-wide sharing: if the same Cloudflare account has other Workers or D1 databases, they share these free daily limits. Free-plan limits fail closed until reset rather than billing, but verify current behavior before launch.

> **Why D1 is mandatory:** Workers' `node:sqlite` module is listed as a non-functional stub under `nodejs_compat` in the [Node.js compatibility docs](https://developers.cloudflare.com/workers/runtime-apis/nodejs/). Do not plan on using it for persistence.

---

## Target layout

Add a new Worker adapter without breaking the Node app:

```
worker/
  index.ts          Worker fetch handler + routing + static asset fallback
  app.ts            Same API handlers/response shapes, Web Crypto instead of node:crypto
  store.ts          Async D1 store implementing the same operations as server/store.ts
  rate-limit.ts     D1-backed rate limiter
  http.ts           JSON/error helpers, security headers, body size limits
migrations/
  0001_initial.sql  secrets, secret_recipients, rate_limits
wrangler.jsonc      Worker, assets, D1 binding, cron trigger
tests/workers/      D1/Worker integration tests (or tests with Miniflare)
.dev.vars.example   Local-only Worker secrets example (never commit .dev.vars)
```

Keep `shared/` as the source of truth for constants and validation. Split out client-only crypto before pointing Wrangler at the Worker:

- `shared/crypto.ts` currently imports `hash-wasm` at the top level for Argon2id. The server/Worker only needs base64url, header/envelope parsing, constants, and validation helpers. Move those into a pure module (for example `shared/codec.ts` / `shared/vault-format.ts`) that does **not** import `hash-wasm`, then let browser-only crypto re-export from it.
- Benefits: smaller Worker bundle, no WASM in the Worker, and the Node server stops needing client crypto dependencies at startup.

Add `.wrangler/` and `.dev.vars` to `.gitignore` before running Wrangler locally.

---

## Step-by-step implementation

### 1. D1 schema and migration

Create `migrations/0001_initial.sql` mirroring the Node schema plus a rate-limit table:

```sql
CREATE TABLE IF NOT EXISTS secrets (
  id TEXT PRIMARY KEY,
  version INTEGER NOT NULL,
  mode TEXT NOT NULL CHECK (mode IN ('link', 'passphrase')),
  salt BLOB NOT NULL,
  kdf_memory_kib INTEGER,
  kdf_iterations INTEGER,
  kdf_parallelism INTEGER,
  iv BLOB NOT NULL,
  ciphertext BLOB NOT NULL,
  verifier BLOB NOT NULL,
  token_hash BLOB NOT NULL,
  requires_recipient INTEGER NOT NULL CHECK (requires_recipient IN (0, 1)),
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_secrets_expires_at ON secrets (expires_at);

CREATE TABLE IF NOT EXISTS secret_recipients (
  secret_id TEXT NOT NULL,
  recipient_hash BLOB NOT NULL,
  PRIMARY KEY (secret_id, recipient_hash)
);

-- Fixed-window counters keyed by HMAC(pepper, group|client-ip|window).
CREATE TABLE IF NOT EXISTS rate_limits (
  bucket TEXT PRIMARY KEY,
  window_start INTEGER NOT NULL,
  count INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_rate_limits_window ON rate_limits (window_start);
```

Notes:

- D1 is SQLite, so `CHECK`, `PRIMARY KEY`, indexes, and `RETURNING` work. Keep foreign keys optional; explicitly delete recipient rows on burn to avoid depending on D1 foreign-key pragma settings.
- D1 bindings accept `ArrayBuffer`/`ArrayBufferView` for BLOBs. When reading, normalize returned BLOB values (`ArrayBuffer`/`Uint8Array`) into `Uint8Array` in one helper. Test this with Miniflare/Wrangler before building further.
- If BLOB handling causes friction, an acceptable simplification for D1 is storing binary fields as canonical base64url `TEXT`; the API payloads are already base64url. Do not change the wire format.
- D1 has no equivalent to the local `PRAGMA secure_delete`; plaintext is still never stored, and burned rows are deleted, but do not claim local-file overwrite semantics for D1.

### 2. D1 store (`worker/store.ts`)

Port the operations from `server/store.ts` to D1's async API (`env.DB.prepare(sql).bind(...).first()/all()/run()`, `batch()`):

- **`getRow(id)`** → `SELECT * FROM secrets WHERE id = ?`.
- **`deleteExpired(nowMs)`** → `DELETE FROM secrets WHERE expires_at <= ?` then clean `secret_recipients`/`rate_limits` rows; D1 `batch()` is transactional.
- **`hasRecipient(id, hash)`** → `SELECT 1 FROM secret_recipients WHERE secret_id = ? AND recipient_hash = ?`.
- **`insertSecret(row, recipientHashes)`** → check duplicate ID first (or handle unique constraint), then `batch()` the secret insert and all recipient inserts. Return `409 id_conflict` on a duplicate, matching the Node server.
- **`deleteRow(id)`** → remove from `secrets` and `secret_recipients`.

**Atomic burn is the critical piece.** Because Workers are concurrent and D1 is remote, do not implement burn as "SELECT, check, then DELETE" across multiple round trips. Use one of:

1. **Single conditional `DELETE … RETURNING`** (preferred):
   ```sql
   DELETE FROM secrets
   WHERE id = ?1
     AND expires_at > ?2
     AND token_hash = ?3
     AND (
       requires_recipient = 0
       OR EXISTS (
         SELECT 1 FROM secret_recipients
         WHERE secret_id = ?1 AND recipient_hash = ?4
       )
     )
   RETURNING id, version, mode, salt, kdf_memory_kib, kdf_iterations, kdf_parallelism,
             iv, ciphertext, verifier, token_hash, requires_recipient, created_at, expires_at;
   ```
   Put that together with `DELETE FROM secret_recipients WHERE secret_id = ?1` in a D1 `batch()`. Exactly one concurrent caller can receive the deleted row. If nothing is returned, run a follow-up read-only check to choose the error (`gone`, `invalid_link`, `recipient_not_allowed`) without mutating anything.
2. Or a D1 `batch()` transaction that performs validation and delete, if verified under concurrent tests.

Keep error precedence identical to the Node app:

1. Missing/unknown/expired row → `404 gone` (expired rows may be deleted).
2. Active row, wrong token → `403 invalid_link` (do not reveal recipient-list membership).
3. Missing recipient ID → `400 recipient_required`.
4. Wrong recipient ID → `403 recipient_not_allowed` (row stays intact).
5. Valid → delete, return ciphertext once.

D1 serializes writes to a single primary database, but still write a concurrency test (`Promise.all` of 6 burn requests) to prove only one 200 is returned.

### 3. Worker HTTP layer (`worker/http.ts`, `worker/app.ts`, `worker/index.ts`)

- **Entry point:**
  ```ts
  export default {
    async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
      const url = new URL(request.url);
      if (url.pathname === '/api' || url.pathname.startsWith('/api/')) {
        return handleApi(request, env, url);
      }
      return env.ASSETS.fetch(request);
    },
    async scheduled(_event: ScheduledController, env: Env, ctx: ExecutionContext): Promise<void> {
      // delete expired secrets, recipient rows, stale rate-limit buckets
    },
  };
  ```
- **Routes and payloads:** copy the exact contract from `server/app.ts`:
  - `GET /api/health`
  - `POST /api/secrets`
  - `GET /api/secrets/:id/meta`
  - `POST /api/secrets/:id/prepare`
  - `POST /api/secrets/:id/burn`
- **Body handling:** read `await request.text()` or `arrayBuffer()` with a 64 KiB limit (`MAX_JSON_BODY_BYTES`); check byte length yourself, enforce `Content-Type: application/json`, parse JSON, and return the same `413`/`415`/`400` error shapes. Do not rely solely on `Content-Length`.
- **Web Crypto instead of `node:crypto`:**
  - Recipient HMAC: `crypto.subtle.importKey('raw', pepperKey, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])` then `sign` on `bar/v1/recipient|` + normalized ID. Derive the 32-byte pepper key from the secret string exactly like `server/config.ts` (`SHA-256('bar/v1/scope-pepper|' + value)`), and validate length ≥ 16 characters.
  - Token verification: base64url-decode the token, `crypto.subtle.digest('SHA-256', bytes)`, compare to stored 32-byte `token_hash` with a constant-time byte loop.
  - No Argon2id or AES runs in the Worker; those remain in the browser.
- **Security headers:** port `applySecurityHeaders` from `server/http.ts`:
  - API responses: `Content-Type`, `Cache-Control: no-store`, CSP, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy: no-referrer`, COOP/CORP, `Permissions-Policy`.
  - Static assets: add a `_headers` file in `public/` (copied to `dist/web/_headers`) for the same baseline headers on HTML/assets. Then test headers on `/`, `/assets/*`, and `/s/<id>`. Only add HSTS when serving on HTTPS with a custom domain if desired.
- **Request size and errors:** keep `HttpError`-style helpers and the exact JSON error envelope `{ error: { code, message, field? } }`.
- **Never log** request bodies, tokens, verifiers, ciphertext, or recipient IDs.

### 4. D1-backed rate limiting (`worker/rate-limit.ts`)

In-memory buckets are not reliable across isolates. Use a fixed-window counter in D1:

| Group | Current Node limit | Window |
| --- | --- | --- |
| `create` | 20 | 10 minutes |
| `meta` | 120 | 1 minute |
| `prepare` | 60 | 5 minutes |
| `burn` | 60 | 5 minutes |

Implementation outline:

- Client key: `request.headers.get('CF-Connecting-IP') ?? 'unknown'` (Cloudflare sets this; do not trust arbitrary client `X-Forwarded-For`).
- Avoid storing raw IPs: `bucket = base64url(SHA-256('bar/v1/rate-limit|' + clientKey + '|' + group + '|' + windowStart))` or HMAC with a server key.
- For each request:
  - Compute `windowStart = Math.floor(now / windowMs) * windowMs`.
  - Atomically increment via `INSERT INTO rate_limits (bucket, window_start, count) VALUES (?, ?, 1) ON CONFLICT(bucket) DO UPDATE SET count = CASE WHEN rate_limits.window_start = excluded.window_start THEN rate_limits.count + 1 ELSE 1 END, window_start = excluded.window_start RETURNING window_start, count`. Confirm D1 supports this `RETURNING` form in testing.
  - If `count > capacity`, return `429` with `code: 'rate_limited'` and `Retry-After` seconds until the next window.
- Purge rows older than the longest window opportunistically (for example in the cron sweep and when rate-limit operations occur).
- `rate_limits` writes count toward D1's 100k writes/day; normal use is tiny, but keep the table small. Consider disabling or relaxing only via an explicit env flag, matching `BAR_RATE_LIMIT`.

### 5. Cleanup without `setInterval`

- Keep lazy cleanup on meta/prepare/burn exactly as the Node version does for expired rows.
- Add a Cron Trigger (for example hourly at an off-minute: `17 * * * *`) to call the same cleanup and delete stale rate-limit rows. Cron invocations are free within the 5-trigger account limit and 10 ms CPU limit; deleting expired rows is one indexed statement.
- Test the `scheduled` handler directly in integration tests; it is fine if cleanup runs at most hourly because access paths always enforce expiry.

### 6. Wrangler configuration

Example `wrangler.jsonc` (adjust names and IDs after running `wrangler d1 create`):

```jsonc
{
  "$schema": "./node_modules/wrangler/config-schema.json",
  "name": "bar",
  "main": "worker/index.ts",
  "compatibility_date": "2026-12-19",
  "assets": {
    "directory": "./dist/web",
    "binding": "ASSETS",
    "not_found_handling": "single-page-application",
    "run_worker_first": ["/api/*"]
  },
  "d1_databases": [
    {
      "binding": "DB",
      "database_name": "bar-db",
      "database_id": "<paste from wrangler d1 create>",
      "migrations_dir": "migrations"
    }
  ],
  "triggers": {
    "crons": ["17 * * * *"]
  }
}
```

Notes:

- `assets.directory` points at the same Vite build (`dist/web`). `not_found_handling: "single-page-application"` makes `/s/<id>` serve `index.html`; `run_worker_first: ["/api/*"]` ensures API routes always hit the Worker while all other assets are served directly and for free.
- Set `compatibility_date` to the actual implementation date (Cloudflare recommends using today's date when creating the Worker). The Worker uses Web APIs only, so Node compatibility flags should not be needed; verify with a dry-run bundle.
- If `run_worker_first` is used, remember free-tier behavior: once Worker requests exceed 100k/day, matching routes return 429 instead of falling back to static assets. Only `/api/*` matches, so the app shell and assets still work, but API calls fail until reset.

### 7. Secrets and configuration

- Production: `npx wrangler secret put BAR_SCOPE_PEPPER` with a 32-byte random hex value (`openssl rand -hex 32`). This replaces the generated `scope-pepper.key` file; do not put it in `wrangler.jsonc`, D1, or the repo.
- Local development: create `.dev.vars` (gitignored) with `BAR_SCOPE_PEPPER=...` for `wrangler dev`.
- Optional vars: `BAR_RATE_LIMIT` (`"1"`/`"0"`), `BAR_HSTS` if needed. `BAR_DB_PATH`, `BAR_CLEANUP_INTERVAL_MS`, and `BAR_TRUST_PROXY` do not apply to Workers.
- If the existing Node pepper was used for real data, a new D1 deployment starts empty; no migration of secrets is needed or desired. If importing existing encrypted rows, the D1 deployment must use the **same** pepper to validate recipient IDs, but practically you can start fresh because links expire.

### 8. Local development and deployment commands

Add scripts to `package.json` (once Wrangler is added as a dev dependency):

```jsonc
{
  "scripts": {
    "worker:dev": "npm run build && wrangler dev --port 8788",
    "worker:deploy": "npm run build && wrangler deploy",
    "worker:migrate:local": "wrangler d1 migrations apply bar-db --local",
    "worker:migrate:remote": "wrangler d1 migrations apply bar-db --remote"
  }
}
```

First-time setup:

```bash
npx wrangler login
npx wrangler d1 create bar-db
# Copy database_id into wrangler.jsonc
npx wrangler d1 migrations apply bar-db --local
npm run worker:dev
```

Test locally at `http://localhost:8788`. Use `--remote` migrations only after the local flow passes. Deploy when ready:

```bash
npx wrangler secret put BAR_SCOPE_PEPPER
npm run worker:deploy
```

`wrangler deploy` prints the free `https://bar.<subdomain>.workers.dev` URL. Add a custom domain later in the Cloudflare dashboard if wanted; it is not required.

### 9. Testing plan

Keep the existing 33 Node tests passing and add Worker-focused coverage:

1. **Typecheck:** include `worker/` in `tsconfig.json` (or add a Worker tsconfig) and make sure `npm run typecheck` covers both runtimes.
2. **Shared test vectors:** reuse crypto tests for format parsing. Add Worker API contract tests against a local D1 database (Cloudflare's Vitest Workers pool with `@cloudflare/vitest-pool-workers` + Miniflare, or direct Miniflare bindings). Cover:
   - create → meta → prepare → burn → decrypt → gone
   - link-only and passphrase vaults
   - wrong recipient (`400`/`403`, no burn), wrong token (`403 invalid_link`, no burn), missing recipient, malformed IDs
   - concurrent burns: exactly one `200`, others `404`, row gone
   - expiry at meta/prepare/burn and cron `scheduled` cleanup
   - rate limiting: `429` + `Retry-After`, window rollover, bucket hashing (no raw IP stored)
   - request size `413`, wrong content type `415`, invalid JSON `400`, duplicate ID `409`
   - security headers on API and static responses
   - no plaintext/passphrase/link key/raw token in D1; no ciphertext returned by prepare/meta; burn removes row/ciphertext
3. **CI:** keep the existing GitHub Actions workflow; add Worker tests/typecheck/build to it. The workflow runs on standard `ubuntu-latest` free runners. Do not add paid Cloudflare features.
4. **Browser E2E:** run the existing Playwright flow against `http://localhost:8788` (or a preview deployment):
   - create with passphrase + recipient IDs
   - wrong user ID, wrong passphrase (link survives and reload works)
   - correct reveal, copy link/secret, hide, burned link gone
   - hash stripping after burn, `How it works` dialog, mobile layout
   - confirm Network tab never contains the link fragment or passphrase in requests.
5. **Bundle check:** `wrangler deploy --dry-run --outdir dist/worker` (or `wrangler check startup`) to confirm the Worker bundle is small, contains no `hash-wasm`, and starts quickly.

### 10. Optional CI deployment

Do this only after manual deployment is verified:

- Create a Cloudflare API token limited to the account/zone (Workers Scripts edit + D1 edit as needed) and store it as GitHub secret `CLOUDFLARE_API_TOKEN`; store `CLOUDFLARE_ACCOUNT_ID` as a repository variable/secret.
- Add a deploy job to `.github/workflows/ci.yml` (or a separate workflow) that runs only on `main` after verification, applies `wrangler d1 migrations apply bar-db --remote`, then deploys with `cloudflare/wrangler-action`.
- Public-repo GitHub Actions minutes remain free; Cloudflare deploy API calls are free. Use a protected environment/manual approval if you want to avoid accidental deploys.

---

## Acceptance checklist

The migration is done when all of these are true:

- [ ] `npm run build` still produces the unchanged frontend in `dist/web`.
- [ ] `npm test` still passes all existing Node tests.
- [ ] New Worker/D1 tests pass, including concurrent single-winner burn and no-burn-on-wrong-credentials.
- [ ] `wrangler dev` serves the app at `/`, `/s/<id>`, and `/api/*` with correct SPA fallback and headers.
- [ ] `*.workers.dev` deployment works over HTTPS with `BAR_SCOPE_PEPPER` set as a Worker secret.
- [ ] Static requests do not invoke the Worker (`run_worker_first` only covers `/api/*`), and API requests stay under 10 ms CPU.
- [ ] D1 contains no plaintext, passphrase, link key, raw token, or raw recipient IDs; burned rows and recipient rows are deleted.
- [ ] Cron cleanup and rate limiting work and stay within the free D1 write limits for normal team use.
- [ ] README self-hosting section documents both Node/Docker and the optional Cloudflare deploy; local Node setup remains unchanged.
- [ ] No unexpected Cloudflare products (R2, Queues, Durable Objects, paid plans) are required.

---

## Risks and things to watch

- **Atomic burn semantics:** D1's single-writer model helps, but test concurrent burns and error precedence carefully. A single conditional `DELETE … RETURNING` is safer than read-then-delete.
- **D1 BLOB round-trips:** verify that stored binary fields come back exactly; base64url `TEXT` is a simple fallback if needed.
- **`RETURNING` / upsert support:** D1 generally supports SQLite `RETURNING` and `ON CONFLICT`, but validate the exact queries under Miniflare before relying on them.
- **Rate limit window race:** fixed windows can allow a burst at the boundary; that is acceptable for this app. Do not reintroduce unbounded in-memory state.
- **Cloudflare free tier is account-wide:** 100k Worker requests/day, D1 100k writes/day, and 5 cron triggers are shared with other apps on the same Cloudflare account.
- **Third-party dependency:** the Worker runtime, D1, and Cloudflare account now sit in the trust path. The browser crypto still means Cloudflare cannot read passphrase-protected secrets without the link key and passphrase, but Cloudflare serves the client code, just as your self-hosted Node server does.
- **Keep both runtimes:** do not delete the Node server, Dockerfile, or self-hosting docs. They remain the portable, local-first option.

---

## Effort estimate

Roughly one focused implementation session: add the pure shared codec split, D1 schema and store, Worker handlers/rate limiter, Wrangler config and scripts, Worker tests, then verify locally and deploy manually. No changes to the crypto format or frontend behavior are expected. The two areas to budget the most care for are **atomic burn SQL in D1** and **the D1 rate limiter**.
