# BAR — burn after reading

[![CI](https://github.com/lochgeo/bar/actions/workflows/ci.yml/badge.svg)](https://github.com/lochgeo/bar/actions/workflows/ci.yml)

BAR is a small, self-hostable secret-sharing app for teams. Paste an API key, password, or private note; BAR encrypts it **in the browser**, gives you a link that **opens once**, and then deletes it.

| Create | After the single reveal |
| --- | --- |
| ![BAR create page](docs/create.png) | ![BAR reveal screen showing a burned link](docs/reveal.png) |

- **Zero-knowledge by design.** The plaintext, passphrase, and link key never reach the server.
- **One read, then burned.** The server returns the ciphertext once and deletes the row in the same atomic step.
- **Optional passphrase.** Argon2id stretches it, HKDF mixes it with a random link key, and AES-256-GCM seals the secret. A wrong passphrase does not burn the link.
- **Optional recipient scoping.** Limit a link to a set of user IDs or emails; the server stores only keyed HMAC hashes of them.
- **Expiry.** Unopened links are destroyed after 1 minute to 30 days.
- **Lightweight.** One Node process, built-in SQLite, a static React frontend, no external requests, no accounts, no tracking.

```
npm install
npm run build
npm start
# open http://127.0.0.1:8787
```

Or with Docker: `docker compose up -d --build` (then open `http://127.0.0.1:8787`).

---

## How it works

```
Sender's browser                                BAR server                         Recipient's browser
────────────────                                ──────────                         ───────────────────
1. Generates random K_link (256 bit).
   Encrypts secret with AES-256-GCM.
   Derives read token / tokenHash from K_link.
2. Uploads ciphertext, verifier, tokenHash, ──► Stores ciphertext + hashes.
   expiry, recipient HMACs. No K_link,          Returns link ID.
   passphrase, secret, or raw token.
3. Builds  https://host/s/<id>#k=<K_link>  ──►  Email / chat. Fragment is never
                                                sent in HTTP requests.
                                                1. Reads K_link from #k=.
                                                2. GET meta (no secret served).
                                                3. POST prepare (token + ID) ──► Checks capability + scope,
                                                                                  returns header + verifier.
                                                4. Derives key locally, compares
                                                   verifier. Wrong? Stop; no burn.
                                                5. POST burn (token + ID) ─────► Atomically deletes row,
                                                                                  returns ciphertext once.
                                                6. Decrypts locally. Shows secret.
                                                   Link is now dead for everyone.
```

Opening the page consumes nothing. A wrong passphrase or user ID never burns the secret in the normal client. Only after the recipient's browser verifies the key locally does it ask the server to burn, and the server deletes before returning the ciphertext.

### Cryptography (format `bar-v1`)

All cryptography runs in the browser using Web Crypto and [`hash-wasm`](https://github.com/Daninet/hash-wasm) (Argon2id). No custom cryptographic primitives are implemented.

| Value | How it is derived |
| --- | --- |
| Vault ID `id` | 16 random bytes, base64url (22 chars). Public lookup handle. |
| Link key `K_link` | 32 random bytes, base64url, placed in the URL fragment `#k=…`. |
| Salt | 16 random bytes per vault, stored in the header. |
| `K_pass` | If a passphrase is set: Argon2id(passphrase, salt, **m = 64 MiB, t = 3, p = 1**, 32-byte output). Otherwise 32 zero bytes. |
| Mode | `passphrase` if a passphrase is set, otherwise `link`. Mode is cryptographically bound into every derivation and into the GCM AAD. |
| IKM | `K_link ‖ K_pass` (64 bytes). |
| Context | `v=1\|id=…\|mode=…\|salt=…` plus `kdf=argon2id\|m=…\|t=…\|p=…` for passphrase vaults. |
| Encryption key | `HKDF-SHA-256(IKM, salt, info="bar/v1/encryption\|" + context, 32 bytes)`. |
| Verifier | `HKDF-SHA-256(IKM, salt, info="bar/v1/verifier\|" + context, 32 bytes)`. Stored on the server; used to confirm key/passphrase **before** burning. It does not reveal the encryption key. |
| Read token | `HKDF-SHA-256(K_link, salt="bar/v1/read-token", info="bar/v1/read-token\|id=…", 32 bytes)`. Derived from `K_link` alone so the browser can authorize requests before it knows the header. |
| Ciphertext | AES-256-GCM, random 12-byte IV, 128-bit tag. AAD = `bar/v1/aad\|` + context. Output is stored as a single base64url `ciphertext` (ciphertext ‖ tag). |
| `tokenHash` | SHA-256 of the read token. The server stores only this hash and compares in constant time. |
| Recipient HMAC | `HMAC-SHA-256(server_pepper, "bar/v1/recipient\|" + normalize(id))`, where normalize is NFKC + trim + lowercase. |

Why these choices:

- **The URL fragment is never sent to the server.** Browsers strip `#…` from HTTP requests and `Referer` headers. The link contains no plaintext secret, and the server never needs the key.
- **Passphrase and link key are both required.** A database dump plus the link is still not enough without the passphrase (and a database dump alone has neither `K_link` nor `K_pass`). Argon2id makes offline guessing of a passphrase expensive.
- **The verifier is a public key-confirmation value.** It lets the browser reject a wrong passphrase locally without burning. Because deriving the verifier requires `K_link`, a stolen database cannot be used to test passphrase guesses without also stealing a live link.
- **The read token is separate from the encryption key.** The server briefly sees this token on prepare/burn requests, but it is a one-way HKDF output; it cannot be reversed into `K_link` or the encryption key. A database-only attacker cannot prepare or burn links.
- **Argon2 parameters are bounded and authenticated.** Both browser and server enforce memory/iteration/parallelism limits, and the parameters are part of the context/AAD. A tampered server response cannot force huge memory allocation or swap KDF settings to weaken a vault.
- **AES-GCM authenticates the header.** Changing the ID, mode, salt, or KDF parameters makes decryption fail rather than silently downgrade security.

### What the server stores

| Column | Contents |
| --- | --- |
| `secrets.id`, `version`, `mode` | Public link handle, format version, `link` or `passphrase`. |
| `salt`, `kdf_*` | Public KDF parameters. |
| `iv`, `ciphertext` | AES-GCM nonce and encrypted bytes. |
| `verifier` | Public key-confirmation value. |
| `token_hash` | SHA-256 of the read token. |
| `requires_recipient`, `created_at`, `expires_at` | Policy and timestamps. |
| `secret_recipients.recipient_hash` | HMAC-SHA-256 of normalized user IDs. |

The database never stores the secret, passphrase, link key, read token, or raw recipient IDs.

On burn, SQLite deletes the row (and cascades the recipient hashes) inside a `BEGIN IMMEDIATE` transaction with `secure_delete = ON`, `synchronous = FULL`, and a rollback journal (no WAL), so deleted ciphertext is overwritten rather than left in free pages. An in-memory timer also deletes expired rows; access paths independently reject and delete expired rows. Use full-disk encryption and backups with retention limits for defense in depth.

### Link handling in the browser

- The `#k=…` fragment stays in the address bar while the secret is live, so reloading the page or copying the working link still works.
- After a successful burn (or when the server says the link is gone), the fragment is removed from the URL and the current history entry with `history.replaceState`.
- No key, passphrase, or secret is written to `localStorage`, `sessionStorage`, cookies, or logs.
- The UI has no third-party scripts, fonts, analytics, or images. All fonts are bundled and served from the same origin.

### HTTP security

Every response includes:

- `Content-Security-Policy: default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; …; frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'self'`
- `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`
- `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`
- A restrictive `Permissions-Policy`
- `Cache-Control: no-store` on all API responses; `no-cache` on HTML; immutable caching only for hashed assets
- Optional HSTS (`BAR_HSTS=1`) when served over HTTPS

The app runs entirely same-origin. There is no CORS allowlist, no cookies, and no session.

---

## Threat model

### BAR protects against

- **Database theft or leaked backups**: only ciphertext, verifier, token hashes, and HMAC'd recipient IDs are stored. Without `K_link` (and the passphrase, when set), the ciphertext cannot be opened, and the verifier cannot be used to test passphrase guesses.
- **Secrets sitting in email or chat**: the link contains no secret; it dies after the first successful reveal.
- **Link scanners and preview bots**: fetching the page does not burn anything; the fragment is never sent; a human must enter any required credentials and click **Reveal secret**.
- **Accidental burn from typos**: wrong passphrases and wrong user IDs are rejected locally or by the server before burn.
- **Replay after reading**: the server deletes the row atomically before handing over the ciphertext once. Concurrent burn attempts have exactly one winner.
- **Tampered ciphertext or metadata**: AES-GCM authenticates the ciphertext and the full header. Tampering fails closed.
- **Expired links**: enforced by the server on meta, prepare, burn, and by the cleanup job.
- **Recipient list disclosure from a database dump**: recipient IDs are stored as keyed HMACs using a server-side pepper.

### BAR does not protect against

- **A compromised or malicious server serving modified JavaScript.** The server delivers the client code, so a fully compromised server could change the JS that handles keys. Mitigations are HTTPS, strict CSP, self-hosting, code review, and keeping the built client pinned or independently hosted if that is in your threat model. Like every browser-based E2EE tool, browser crypto protects data at rest and in transit, not against a malicious code delivery channel.
- **A compromised sender or recipient device** (malware, keyloggers, browser extensions, screen capture). Once a secret is displayed, the recipient can copy it, screenshot it, or paste it elsewhere.
- **Anyone holding the full link burning the secret without reading it.** Burn requires the read token derived from `K_link`, not the passphrase. A modified client with the full link can call burn directly. It cannot decrypt the secret without the passphrase, but it can deny access. Someone with only a stolen database cannot do this because they lack `K_link`.
- **Offline passphrase guessing by someone who already has the full link.** The prepare step returns the verifier to a valid link holder, so a link holder can guess passphrases offline against Argon2id. Use a strong, random passphrase and share it over a different channel from the link. BAR has no server-enforced attempt lockout for passphrase guesses.
- **Identity spoofing through recipient IDs.** Recipient IDs are an allowlist check: whoever enters a listed ID can pass that check. They are **not** proof of identity unless BAR runs behind your SSO or auth proxy. The link and passphrase are still required.
- **Denial of service, traffic analysis, or availability.** Anyone can create links up to rate limits, and anyone with a link can burn it. The in-memory rate limiter is per process and resets on restart.
- **Loss of a secret after burn or expiry.** There is no recovery. If the burn response is lost after the server deletes the row, the link is spent even if the browser never displayed the secret; this is the trade-off for a strict single-delivery guarantee.
- **Forensic recovery from disk images or backups.** `secure_delete` overwrites deleted SQLite cells, but OS snapshots, backups, swap, and storage remanence are outside BAR's control. Use disk encryption and short backup retention.

The passphrase is not trimmed or normalized. Unicode is encoded as UTF-8; the same exact input must be entered to unlock.

### Limits

| Item | Limit |
| --- | --- |
| Secret size | 16 KiB (UTF-8 bytes) |
| Passphrase | 8–256 characters when set; optional |
| Expiry | 60 seconds to 30 days; presets 15 min / 1 hour / 1 day / 7 days, or custom |
| Recipient IDs | Up to 50 unique IDs, 254 characters each after normalization |
| Request body | 64 KiB |
| Default Argon2id | 64 MiB memory, 3 iterations, parallelism 1 |

Presets and limits are shared between client and server in `shared/constants.ts`.

---

## Comparison with existing tools

**As of December 2026**, based on each project's public documentation and README (sources at the end of this section). These are all legitimate tools with different goals; several of them directly inspired parts of BAR.

### At a glance

| Tool | Encryption & where the key lives | Passphrase / password model | One-time behavior | Per-recipient scoping | Self-host shape |
| --- | --- | --- | --- | --- | --- |
| **BAR** | Browser AES-256-GCM; `K_link` in URL fragment; Argon2id passphrase mixed via HKDF | Passphrase contributes to the encryption key; never sent to server; wrong passphrase does not burn | Always one successful read; atomic delete + one-time ciphertext return; expiry | Optional user ID/email allowlist, stored as HMACs and checked server-side | One Node process + SQLite + static files |
| **Yopass** | Browser OpenPGP.js; random key in URL fragment | Optional password; Argon2id only with `--argon2`, otherwise iterated SHA-256 | One-time configurable; removed on first retrieval; expiry | OIDC / restricted recipients in the business edition | Rust server + Valkey/Redis/Memcached; larger feature set |
| **PrivateBin** | Browser AES-256-GCM; random key in URL fragment; PBKDF2-HMAC-SHA-256 (100k iterations) | Password mixed with the random key before PBKDF2 | Burn-after-reading is an optional paste setting, not forced | No built-in per-recipient allowlist | Pastebin platform (PHP); comments, files, syntax, many options |
| **1time.io** | Browser AES-256-GCM; key in URL fragment; HKDF also derives a server-side read token | Optional passphrase | One-time by default; configurable up to 10 views; expiry | No user-ID allowlist described | Go API + Redis + nginx/static frontend (3 containers); files to 250 MB, CLI, extension |
| **scrt.link** | Browser AES-256-GCM; key in URL fragment; PBKDF2-HMAC-SHA-256 (100k iterations) | Optional password as second AES-GCM layer; server stores an scrypt hash and locks after 5 attempts, so the password is sent to the server for checking | One-time links, configurable views/files; expiry | Accounts, paid features | SvelteKit + PostgreSQL + object storage; hosted SaaS |
| **Bitwarden Send** | Browser AES-256 with 128-bit Send key in URL fragment; HKDF-SHA-256 | Password is **authentication only** — server validates it and blocks access until correct; not involved in encryption | Configurable access count, expiry, deletion | Email verification optional; creation normally in a Bitwarden account | Full Bitwarden server stack; enterprise-grade and heavier |
| **Password Pusher** | **Server-side** AES-GCM-256 with per-field derived keys | Passphrase lockdown and server-side validation | Configurable views/expiry; audit logs | No browser-held-key model | Mature Rails app with API, files, audit trails |
| **Onetime Secret** | Public docs emphasize encryption in transit and at rest, not a browser-held-key zero-knowledge protocol | Passphrase protection | One-time access, expiry, burn-before-reading | Not documented as key-based scoping | Polished hosted and self-hosted secret-sharing app |

### Detailed notes

#### Yopass

- **What it does well:** mature (since 2014), browser-side OpenPGP encryption, key in the fragment, one-time secrets, files, CLI, translations, read receipts/secret requests/webhooks under a commercial license, and a Rust server backed by Valkey/Redis/Memcached.
- **Crypto model:** the browser generates a random key, encrypts with OpenPGP.js, puts the key in the URL fragment, and the server stores ciphertext plus an expiry. Optional password uses iterated SHA-256 by default; memory-hard Argon2id is available with `--argon2` and is off by default. The server deletes a one-time secret after first retrieval.
- **How BAR differs:** BAR uses Web Crypto directly (AES-256-GCM, HKDF-SHA-256) plus Argon2id by default (64 MiB, t=3) rather than OpenPGP.js and optional Argon2. BAR is one Node process with SQLite instead of Redis/Valkey/Memcached. BAR adds recipient allowlists in the free core, enforces one successful read as the only mode, and separates key confirmation from burning so a wrong passphrase never costs the secret. Yopass is more feature-rich and more battle-tested; BAR is smaller and more focused.

#### PrivateBin

- **What it does well:** a long-standing zero-knowledge pastebin with careful encryption formatting, AAD-authenticated metadata, configurable expiry, burn-after-reading, comments, file attachments, syntax highlighting, translations, and even an optional `#-` fragment form so link scanners must confirm before loading.
- **Crypto model:** random 32-byte key in the fragment; if a password is set, key and password are combined before PBKDF2-HMAC-SHA-256 (100,000 iterations) produces the AES-256-GCM key. Metadata is authenticated as AAD. Burn-after-reading is one option among many.
- **How BAR differs:** BAR is a single-purpose one-time link app, not a pastebin. It avoids the RNG-adjacent string concatenation of key+password in favor of structured key derivation: Argon2id for the passphrase, then HKDF-SHA-256 with a domain-separated context that binds version, ID, mode, salt, and KDF parameters. Every BAR secret is one-time by default and has a browser-side verifier step that prevents typos from burning it. BAR adds recipient scoping. PrivateBin has far more paste features and configuration.

#### 1time.io

- **What it does well:** browser encryption with a random key in the fragment, HKDF-SHA-256 deriving both the AES-256-GCM key and a read token, server storing only a SHA-256 hash of the token, one-time links, optional passphrases, file sharing up to 250 MB, CLI, browser extension, developer protocol, and a Docker Compose self-host setup.
- **How BAR differs:** BAR borrows the read-token-from-link-key idea, which prevents a database dump from opening or burning secrets, then adds several things 1time.io does not describe: a public verifier for non-burning passphrase checks, recipient allowlists with HMAC storage, and a single-process SQLite deployment with no Redis or nginx sidecars. 1time.io is stronger for files, multi-view links, CLI/extension workflows, and large transfers. BAR is narrower: text secrets only, one read only, one container.

#### scrt.link

- **What it does well:** polished hosted product with a detailed public crypto write-up, AES-256-GCM and PBKDF2 in the browser, key in the fragment, lookup IDs, multiple secret types, files, CLI, accounts, teams, billing, and server-enforced password attempt limits (five tries, then lockout).
- **Crypto model:** the browser encrypts with the link key and, when a password is set, wraps the content with a password-derived layer. The password itself is sent to the server so the server can verify an scrypt hash and count attempts; the server still cannot read the content without the fragment key. Its infrastructure uses SvelteKit, PostgreSQL, object storage, and other SaaS services.
- **How BAR differs:** BAR never sends the passphrase to the server and makes it part of the key derivation (`K_link ‖ Argon2id(passphrase) → HKDF → AES-256-GCM`), so the server has no password hash to verify or lock out. scrt.link's server-side attempt cap is a real advantage against online guessing, though its blog notes the outer link-key layer is still essential. BAR is self-hosted-first with one process and SQLite; scrt.link is a broader hosted business product with features BAR does not have.

#### Bitwarden Send

- **What it does well:** backed by a large, security-focused company and mature clients; end-to-end encryption for Send text/files; fine-grained access count, expiry, deletion, optional email verification, and optional separate sharing of the key and link.
- **Crypto model:** a 128-bit Send key is generated client-side and placed in the URL fragment; HKDF-SHA-256 derives the encryption key used for AES-256 encryption of content and metadata. A Send password is explicitly **not involved in encryption**: Bitwarden's server validates it and refuses to return the Send until authentication succeeds. Creating Sends normally happens inside a Bitwarden account/vault.
- **How BAR differs:** BAR makes the passphrase part of the encryption key itself, so a server-side password check is never needed, and no account is required to create or open a link. BAR is dramatically lighter to self-host than the Bitwarden server suite. Bitwarden Send is the more mature, audited, feature-rich product for organizations already in the Bitwarden ecosystem; BAR is a focused, minimal, self-contained burner.

#### Password Pusher

- **What it does well:** mature, feature-rich, with configurable view limits and expiry, files, API, audit logs, passphrase lockdown, and a well-documented security model. It is honest about its limits.
- **Crypto model:** server-side AES-GCM (256-bit) with a unique derived key per encrypted field from a master key. Its documentation explicitly says it does **not** offer client-side/zero-knowledge encryption.
- **How BAR differs:** BAR's defining property is that the server never receives readable secret material; someone with the database or server memory cannot decrypt a passphrase-protected secret without a recipient's link and passphrase. Password Pusher offers operational features BAR does not (views, audit logs, file handling, a mature admin surface). Choose Password Pusher if you need those and trust the server; choose BAR if zero-knowledge is the point.

#### Onetime Secret

- **What it does well:** clean, focused one-time secret sharing with passphrase protection, expiry, burn-before-reading, data minimization, and self-hosting options.
- **Crypto model:** its public security overview emphasizes one-time access, encryption in transit and at rest, passphrases, expiry, and minimization. It does not document a browser-held-key zero-knowledge design comparable to BAR's.
- **How BAR differs:** BAR adds an explicit, auditable browser-side protocol (Argon2id + HKDF + AES-GCM, fragment-held key, verifier, read-token capability) and per-recipient scoping in a small open-source codebase. Onetime Secret is more established as a product, with hosted convenience and its own operational features; review its current security documentation for your compliance requirements.

### Why BAR is different — and better for this brief

If the requirement is exactly *"a lightweight, self-hostable, browser-encrypted, one-time link that a sender can scope to teammates, protect with an optional passphrase, and share by email"*, BAR is a better fit than the alternatives above for these reasons:

1. **The passphrase is never sent to the server and is part of the encryption key.** Bitwarden Send and scrt.link validate passwords on the server; BAR uses Argon2id + HKDF locally, so there is no password hash on the server to steal, attack, or lock out.
2. **The link alone is never enough when a passphrase is set; the passphrase alone is never enough either.** The read token/verifier/salt are server-side, the link key is client-side, the passphrase is in the recipient's head or another channel, and Argon2id makes guessing expensive.
3. **Wrong passphrases do not burn the secret.** The verifier lets the browser check locally before calling the atomic burn. Many one-time flows either burn on fetch (typo loses the secret) or require server-side password handling (server sees the password). BAR separates "can I decrypt?" from "burn it."
4. **One read is the only mode.** There is no multi-view configuration, no accidental public paste lasting days, and no plaintext copy in a database. The server atomically deletes and returns ciphertext once.
5. **Recipient scoping is included in the free core.** Yopass gates comparable recipient restrictions behind a business license, PrivateBin/1time.io don't describe per-recipient allowlists, and Password Pusher/Onetime Secret security models do not provide a browser-held-key equivalent. BAR stores only HMACs and checks scope at both prepare and burn.
6. **Minimal data at rest.** Ciphertext, IV, salt, KDF parameters, verifier, token hash, HMAC'd recipient IDs, timestamps. No plaintext, no keys, no raw IDs, no analytics.
7. **Radically simpler to self-host.** One Node process and a single SQLite file; the frontend is static. No Redis, Postgres, object storage, background workers, or multi-container orchestration. `docker compose up -d --build` is enough for a team instance.
8. **Deliberate, accessible UI and no third-party requests.** Fonts are bundled, CSP forbids external scripts/styles, and link scanners cannot spend the secret just by fetching the page.

### Where other tools are better

"Better" here means better for this specific brief. BAR is **not** universally better:

- **Maturity and independent scrutiny:** Bitwarden, Password Pusher, PrivateBin, Yopass, and Onetime Secret have years of production use, large communities, and more eyes on their code. BAR v1 has not been independently audited.
- **Files and large payloads:** Yopass, 1time.io, PrivateBin, Bitwarden Send, scrt.link, and Password Pusher handle files. BAR is text-only (16 KiB).
- **CLI, SDKs, extensions, integrations:** Yopass, 1time.io, and scrt.link have CLIs/extensions; Password Pusher has a broad API ecosystem. BAR currently has a browser UI and a small JSON API only.
- **Enterprise identity and controls:** OIDC/SSO, verified-email gates, read receipts, audit logs, webhooks, multi-tenant branding, and team management exist in Yopass (licensed), scrt.link, Password Pusher, and Bitwarden. BAR's recipient IDs are an allowlist claim, not authenticated identity.
- **Attempt throttling:** scrt.link and Bitwarden enforce password attempts server-side. BAR's passphrase checking is offline by design; Argon2id slows guessing, but a weak passphrase shared insecurely is still weak.
- **Configurable views and expiry:** 1time.io, PrivateBin, Password Pusher, and Bitwarden Send support multiple views or more granular policies. BAR strictly burns after one successful read.
- **Hosted convenience:** scrt.link, Bitwarden Send, Password Pusher Pro, and Onetime Secret offer hosted services. BAR is self-hosted-only; you run and secure it.

For a team that wants a small, readable, zero-knowledge burner it can run on one box, BAR trades feature breadth for a smaller attack surface and a tighter security model. For file sharing, SSO-enforced identity, or audited enterprise procurement, one of the established tools is the better choice.

### Comparison sources

- Yopass — README and server options: <https://github.com/jhaals/yopass>, <https://yopass.se/docs/server-options>
- PrivateBin — encryption format wiki: <https://github.com/PrivateBin/PrivateBin/wiki/Encryption-format>
- 1time.io — README: <https://github.com/shingrus/1time.io>
- scrt.link — "How Secret Links Work" (Dec 2026): <https://scrt.link/blog/how-secret-links-work>, repository: <https://github.com/stophecom/scrt-link-v2>
- Bitwarden Send — encryption documentation: <https://bitwarden.com/help/send-encryption/>
- Password Pusher — security documentation: <https://docs.pwpush.com/docs/security>
- Onetime Secret — security overview: <https://docs.onetimesecret.com/en/security/>
- OWASP Password Storage Cheat Sheet (Argon2id guidance): <https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html>
- RFC 9106 (Argon2): <https://www.rfc-editor.org/rfc/rfc9106>
- NIST SP 800-38D (GCM): <https://csrc.nist.gov/pubs/sp/800/38/d/final>

---

## API

All API routes are same-origin JSON, `Cache-Control: no-store`. Errors have the shape `{ "error": { "code": "...", "message": "...", "field"?: "..." } }`.

| Method & path | Purpose |
| --- | --- |
| `POST /api/secrets` | Store an encrypted envelope and metadata. Returns `201` with `id`, `expiresAt`, `serverTime`, `requiresRecipient`, `requiresPassphrase`. |
| `GET /api/secrets/:id/meta` | Return active status, expiry, server time, and whether a recipient ID/passphrase is required. `404 gone` if burned, expired, or unknown. |
| `POST /api/secrets/:id/prepare` | Body: `{ token, recipientId? }`. Verifies capability token and recipient allowlist. Returns `{ header, verifier, expiresAt, serverTime }`. Does **not** return ciphertext or burn. |
| `POST /api/secrets/:id/burn` | Same body as prepare. In one transaction verifies, deletes the row, and returns `{ header, iv, ciphertext, expiresAt, serverTime }` once. `404 gone` afterwards. |
| `GET /api/health` | `{ "ok": true }`. |

Create request:

```json
{
  "id": "<22-char base64url>",
  "envelope": {
    "v": 1,
    "mode": "passphrase",
    "salt": "<base64url 16 bytes>",
    "kdf": { "name": "argon2id", "memoryKiB": 65536, "iterations": 3, "parallelism": 1 },
    "iv": "<base64url 12 bytes>",
    "ciphertext": "<base64url AES-GCM ciphertext+tag>"
  },
  "verifier": "<base64url 32 bytes>",
  "tokenHash": "<base64url 32 bytes>",
  "expiresInSeconds": 3600,
  "recipients": ["alex@acme.com", "sam@acme.com"]
}
```

For link-only vaults, `mode` is `"link"` and `kdf` is `null`. The browser and server enforce the same strict shape and limits. The read token is sent only on prepare/burn; the create request only contains its SHA-256 hash.

Common error codes: `invalid_json`, `payload_too_large`, `invalid_id`, `invalid_envelope`, `invalid_expiry`, `invalid_recipients`, `id_conflict`, `gone` (`404`), `invalid_link` (`403`, wrong/forged read token for an active secret), `recipient_required` (`400`), `recipient_not_allowed` (`403`), `rate_limited` (`429` with `Retry-After`), `server_error` (`500`).

Rate limits (in-memory, per client IP): create 20 per 10 minutes; meta 120 per minute; prepare and burn 60 per 5 minutes each. Behind a trusted reverse proxy, set `BAR_TRUST_PROXY=1` so the limiter keys on `X-Forwarded-For`; otherwise every request appears to come from the proxy.

---

## Self-hosting

### Requirements

- Node.js **22.18 or newer** (developed and tested on Node 26). The server runs TypeScript directly using Node's built-in type stripping and uses the built-in `node:sqlite` module, so there is no native database dependency and no backend build step.
- A modern browser with Web Crypto and WebAssembly for Argon2id.
- HTTPS in production. Browser cryptography requires a secure context (HTTPS or localhost), and TLS protects the code and tokens in transit.

### Local production run

```bash
npm ci
npm run build
npm start
```

`npm start` binds to `127.0.0.1:8787` and stores data in `data/bar.sqlite`. Open <http://127.0.0.1:8787>. The server serves the built frontend from `dist/web`.

For a real team instance, set at least:

```bash
export BAR_SCOPE_PEPPER="$(openssl rand -hex 32)"
export HOST=127.0.0.1
export PORT=8787
npm start
```

Put Caddy, nginx, or another TLS-terminating proxy in front. Set `BAR_HSTS=1` once HTTPS works, and `BAR_TRUST_PROXY=1` only if the proxy is trusted and overwrites/sets `X-Forwarded-For`. Example Caddyfile:

```
secrets.example.com {
    reverse_proxy 127.0.0.1:8787
}
```

### Docker

```bash
# Optional but recommended so the HMAC pepper is independent of the data volume:
export BAR_SCOPE_PEPPER="$(openssl rand -hex 32)"
docker compose up -d --build
```

The compose file binds BAR to `127.0.0.1:8787` on the host and keeps SQLite data in the `bar-data` volume. Put a TLS proxy in front, or attach the container to your proxy network and remove the localhost binding. The image runs as the non-root `node` user. If `BAR_SCOPE_PEPPER` is empty, BAR creates `/app/data/scope-pepper.key` next to the database so restarts keep working; setting the environment variable separately keeps the pepper out of data-volume backups.

Without Docker:

```bash
docker build -t bar .
docker run -d --name bar -p 127.0.0.1:8787:8787 \
  -e BAR_SCOPE_PEPPER="$(openssl rand -hex 32)" \
  -v bar-data:/app/data bar
```

### Configuration

| Variable | Default | Description |
| --- | --- | --- |
| `PORT` (or `BAR_PORT`) | `8787` | Listen port. |
| `HOST` (or `BAR_HOST`) | `127.0.0.1` | Listen address. The Docker image sets `0.0.0.0`. |
| `BAR_DB_PATH` | `data/bar.sqlite` | SQLite file. Directory is created automatically. |
| `BAR_SCOPE_PEPPER` | unset | Key (≥ 16 chars; use 32+ random bytes) for HMAC'ing recipient IDs. If unset, a 32-byte `scope-pepper.key` is generated next to the database. |
| `BAR_TRUST_PROXY` | `0` | Set `1` behind a trusted reverse proxy to rate-limit by `X-Forwarded-For`. |
| `BAR_HSTS` | `0` | Set `1` to send HSTS. Only enable behind working HTTPS. |
| `BAR_RATE_LIMIT` | `1` | Set `0` to disable the in-memory limiter. |
| `BAR_CLEANUP_INTERVAL_MS` | `60000` | Expired-row cleanup interval; `0` disables the timer. |

### Deployment notes

- **Backups:** back up the SQLite file (and `scope-pepper.key` if you rely on the generated file). A database backup alone cannot decrypt secrets. Keep the pepper separate from backups when possible.
- **Single instance:** SQLite and the in-memory rate limiter assume one BAR process. Running multiple instances against a shared SQLite file is not supported.
- **Reverse proxy:** forward the original host/proto and protect the admin/ops surface; BAR itself has no admin endpoints. Ensure the proxy does not inject inline scripts that violate BAR's CSP, and do not override CSP unless you keep `'wasm-unsafe-eval'` in `script-src` (Argon2id requires WebAssembly).
- **SSO / real recipient identity:** BAR has no login system. If recipient IDs must represent verified identities, put BAR behind an auth proxy or SSO gateway that injects/validates the user identity, and update the claim handling before relying on it as authentication. In its current form, recipient IDs are an allowlist check, not authentication.

---

## Development

```bash
npm install
npm run dev
# API + WebSocket-free server: http://127.0.0.1:8787
# Vite dev UI with /api proxy: http://localhost:5173
```

| Script | What it does |
| --- | --- |
| `npm run dev` | Runs the API (`node --watch server/index.ts`) and Vite dev server together. |
| `npm run build` | Builds the frontend into `dist/web`. |
| `npm start` | Runs the production server (serves `dist/web` + API). |
| `npm run typecheck` | TypeScript strict check, no emit. |
| `npm test` | Runs the Vitest suite. |
| `npm run test:watch` | Watch mode. |

### Tests

The Vitest suite covers:

- **Crypto (`tests/crypto.test.ts`):** canonical base64url, link-only and passphrase round trips, Argon2id defaults, empty passphrase, wrong passphrase/key, header/mode/parameter downgrade and tamper detection, ciphertext/IV tampering, AAD binding, read-token derivation, input validation, KDF bounds.
- **Server (`tests/server.test.ts`):** create/meta/prepare/burn lifecycle, non-burning failures for wrong passphrase/ID/token, recipient normalization and deduplication, concurrent burn race (one winner), expiry and cleanup, request validation, rate limiting and refill, CSP/security headers, and raw SQLite file inspection confirming no plaintext, passphrase, raw recipient IDs, link key, or token are stored and that burned ciphertext is gone from the file.
- **Helpers and static serving (`tests/unit.test.ts`, `tests/static.test.ts`):** recipient parsing/limits, formatting helpers, SPA fallback, asset caching, 404s, path traversal rejection, and method handling.

Browser flows were exercised against the production build with Playwright: create with passphrase + recipient IDs, wrong user ID, wrong passphrase (link survives and reload still works), correct reveal, copy link, copy secret, hide, reload, hash paste, burned link returns "gone", mobile layouts, and the "How it works" dialog.

GitHub Actions runs the typecheck, test suite, and production build on every push to `main` and every pull request using the standard free `ubuntu-latest` runner. No artifacts, paid runners, or deployment credentials are used.

---

## Project layout

```
shared/       Crypto format, constants, validation (used by browser, server, tests)
server/       Node HTTP server, SQLite store, rate limiter, static file serving
src/          React + Vite frontend
  lib/        API client, clipboard, formatting, countdown
  components/ Brand, stamp, "How it works" dialog (native <dialog>)
  pages/      CreatePage, RevealPage
tests/        Vitest unit/integration tests
public/       Favicon
Dockerfile    Two-stage production image (node:24-alpine)
docker-compose.yml
```

Key files: `shared/crypto.ts` (vault format), `server/app.ts` (API + security headers), `server/store.ts` (SQLite), `src/pages/CreatePage.tsx`, `src/pages/RevealPage.tsx`.

---

## Limitations and possible next steps

> Planning a free hosted deployment? See [docs/cloudflare-workers-migration.md](docs/cloudflare-workers-migration.md) for the Workers + D1 migration plan.

BAR v1 deliberately does only one thing well. Known limits and natural next steps:

- No file/attachment sharing (text up to 16 KiB only).
- No CLI, browser extension, SDK, or email delivery; copy the link and passphrase into separate messages yourself.
- No SSO/OIDC or true identity binding for recipient IDs yet; add an auth proxy or integrate OIDC before treating scope as authentication.
- No server-enforced passphrase attempt cap (offline verification is by design); consider adding optional rate limiting to prepare in a future version, though it cannot stop offline guesses once a verifier is fetched.
- Single-process SQLite only; multi-instance deployments would need a shared database and shared rate limiter.
- No independent security audit yet. Review `shared/crypto.ts` and the server code, and run `npm test` before trusting it with real credentials.
- Link fragments remain in browser history until the link is burned or gone; BAR strips the current entry at that point, but previously synced/copied URLs are outside its control.
- Secret values are temporarily present in browser memory and the clipboard; BAR cannot erase copies made by the OS, clipboard managers, or other apps.
