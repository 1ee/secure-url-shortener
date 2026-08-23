# Hardened API — URL Shortener

A small URL-shortener service used as a vehicle to demonstrate production-grade
backend security practices, not just "make it work" code.

## Why this project exists

Most portfolio backend projects get auth/security bolted on as an afterthought.
This one treats security decisions as the point — every non-obvious choice
below is intentional and explained, so a reviewer can see the reasoning, not
just the code.

## Security features

| Area | What's implemented | Why |
|---|---|---|
| **Auth** | Short-lived JWT access tokens (15m) + long-lived refresh tokens (7d) in an `httpOnly`, `secure`, `sameSite=strict` cookie | Access tokens never touch storage the client can read; refresh tokens can't be exfiltrated via XSS |
| **Refresh rotation** | Every refresh issues a new token and invalidates the old one | Limits the window a stolen refresh token is useful for |
| **Reuse detection** | Replaying an already-rotated refresh token revokes the entire token family | The classic signal of a stolen-and-replayed token — this forces re-authentication instead of silently allowing both the attacker and the legitimate user to stay logged in |
| **Password storage** | bcrypt, cost factor 12 | Higher than the common default (10) as a floor against offline cracking |
| **RBAC** | `requireRole()` middleware gates `GET /api/urls/admin/all`; ownership is checked again at the model layer for deletes | Defense in depth — don't rely on one checkpoint |
| **Input validation** | Zod schemas on every mutating route | Nothing downstream trusts unvalidated input |
| **Rate limiting** | Tighter limit (10/15min) on auth routes vs general API (300/15min) | General limits don't meaningfully slow credential stuffing |
| **SSRF/scheme guard** | Blocks non-http(s) schemes, localhost, and the cloud metadata IP range on submitted target URLs | A URL shortener that redirects anywhere is a classic SSRF vector |
| **Generic auth errors** | Login failure gives one message regardless of whether the email exists | Prevents account enumeration |
| **Audit logging** | Structured, separate-stream logging for auth/security events | Ties back to who/when/what for incident response |
| **Fail-fast config** | Boots refuse to start without a 32+ char JWT secret | Prevents ever running with a default/empty secret |
| **Security headers** | `helmet()`, strict CORS allowlist, small JSON body limit | Standard hardening baseline |

## What's deliberately out of scope (and why it matters that you know that)

This is a portfolio/demo scaffold, not a production deployment:

- **In-memory storage.** Users, URLs, and refresh tokens all live in `Map`s
  and reset on restart. Swap `src/models/*.js` for a real DB — the function
  signatures are the contract to preserve.
- **Single-process refresh store.** If you run more than one instance, the
  refresh token store (`token.service.js`) must move to Redis or similar, or
  rotation/reuse detection breaks across instances.
- **SSRF guard is basic.** It blocks the obvious cases (localhost, link-local
  metadata range) but not DNS rebinding or redirect chains to internal IPs.
  A production version needs to resolve the hostname and check the actual IP.
- **No email verification / account recovery flow.**
- **No refresh token secret rotation strategy** (e.g. key IDs for graceful
  JWT secret rotation).

## Running it

```bash
cp .env.example .env
# generate real secrets:
node -e "console.log(require('crypto').randomBytes(64).toString('hex'))"
# paste into JWT_ACCESS_SECRET and JWT_REFRESH_SECRET (use two different values)

npm install
npm run dev
```

Note: this was scaffolded in a sandbox with no network access, so `npm install`
was never run and the server was never booted end-to-end. What *was* actually
verified:
- Every file passes `node --check` (syntax-valid).
- Every `require()` resolves and every destructured import matches a real
  export — checked programmatically across the whole `src/` tree, not just
  eyeballed.
- `tests/rbac.middleware.test.js` has zero external dependencies and was
  **actually executed** (not just written) — all 3 cases pass.
- `tests/token.service.test.js` exercises the refresh-rotation/reuse-detection
  logic but needs `jsonwebtoken` and `nanoid` installed to run — verify it
  yourself with `npm install && npm test` before relying on it.

## API surface

```
POST   /api/auth/register     { email, password }
POST   /api/auth/login        { email, password } -> { accessToken }, sets refresh cookie
POST   /api/auth/refresh      (uses refresh cookie) -> { accessToken }
POST   /api/auth/logout       revokes refresh token, clears cookie

POST   /api/urls              (auth) { targetUrl } -> { code, shortUrl }
GET    /api/urls              (auth) -> your URLs
GET    /api/urls/admin/all    (auth, admin role) -> every URL, all users
DELETE /api/urls/:code        (auth, owner or admin)
GET    /r/:code               (public) -> 302 redirect
```

## Testing the admin route

There's no self-service way to become an admin via the API — that's
intentional (a public "make me admin" endpoint would defeat the point of
RBAC). For local testing, promote a user directly in `src/models/user.model.js`
after registering, e.g. temporarily set `role = 'admin'` in `createUser`, or
add a one-off script that mutates the in-memory `users` map. When you move to
a real DB, promotion should be a manual/admin-console action, not an API call.

## Tests

```bash
npm test
```

Covers access-token signing/verification and — the part actually worth
testing — refresh rotation and reuse-detection behavior.
