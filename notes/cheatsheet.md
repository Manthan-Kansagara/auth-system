# Auth System Revision Cheat Sheet

Everything on a few pages for the night before.

## Words

| Word | One line |
|---|---|
| Authentication / authorization | Who are you / what may you do |
| 401 / 403 / 404 | Not signed in / not allowed / hidden from you |
| Hash / HMAC / encryption | One way / one way with a key / reversible |
| Salt | Random value per password |
| JWT | Signed, readable, not encrypted |
| CSRF / XSS | Foreign site uses your cookies / foreign code in your page |
| IDOR | Server forgets to check whose object it is |
| OAuth / OIDC | Access to an API / plus identity |
| RBAC / ABAC | Rights by role / by attributes |
| Step-up | Fresh proof before a sensitive action |

## Tools

| Tool | Job |
|---|---|
| FastAPI, Pydantic | API and permission checks, input and output |
| SQLAlchemy, Alembic | Tables, migrations |
| redis | Rate limits, short-lived challenges |
| pwdlib / PyJWT / cryptography | Argon2id / access tokens / Fernet |
| pyotp, segno / webauthn / httpx | App codes, QR / passkeys / Google, GitHub |
| React, TanStack Query, nginx | Pages, server data, one origin and CSP |
| pytest, Vitest, Playwright | API, client, whole product |

## Flows

| Flow | Steps |
|---|---|
| Signup | Form, mail, link **and password**, account is created, signed in |
| Login | Rate limit, hash, active?, second step?, session |
| Refresh | Old token used, new pair; used twice means session closed |
| Reset | Mail, link, new password, all sessions, passkeys, links and keys gone |
| 2FA setup | QR code, first code, 10 backup codes |
| Passkey | Challenge, finger, signature with the real address |
| Social | `state` and PKCE, code, `id_token`, link by verified email |
| API key | Hash, organization, scopes **and** current role |

## Numbers

| Item | Value |
|---|---|
| Access token | 10 minutes |
| Session with / without "remember me" | 30 days / 12 hours |
| Refresh token unused | 14 days |
| Grace period for the same token | 10 seconds |
| Recent proof | 10 minutes |
| 2FA or passkey challenge | 5 minutes |
| Signup / reset / sign-in link | 24 hours / 30 minutes / 15 minutes |
| Email change / invitation | 1 hour / 7 days |
| Password length | 10 to 128 |
| Argon2id | 64 MiB, 3 rounds, 4 lanes |
| Login limits | 5 per email and IP, 50 per IP, both in 15 minutes; 30 per email in 1 hour |
| 2FA tries | 8 in 15 minutes per user |
| API key calls | 300 a minute |

## Storage

| Secret | Stored as |
|---|---|
| Password | Argon2id |
| Refresh token, link, API key | SHA-256 |
| Backup code | HMAC-SHA-256 |
| Authenticator secret / passkey | Encrypted / public key |

## Cookie

`HttpOnly` (no scripts), `Secure` (HTTPS), `SameSite=Strict` (no CSRF), `Path=/api/auth` (sent rarely).

## OAuth values

| Value | Stops |
|---|---|
| `state` and cookie | Being pushed into a foreign account |
| PKCE | Use of a stolen code |
| `nonce` | Use of an old ID token |

## Organization roles

| Action | Owner | Admin | Member | Viewer |
|---|---|---|---|---|
| Read | yes | yes | yes | yes |
| Projects | all | all | own | no |
| People, settings | yes | below admin | no | no |
| Delete organization | yes | no | no | no |

## Rules to remember

1. All sign-ins end in one function.
2. Check permissions on the server, on every request, for every object.
3. Same answer and similar time for known and unknown emails.
4. Use up one-time values in one atomic step.
5. You cannot give rights that you do not have.
6. Long flows: check the session again at the end.
7. Fail closed, and test the attack, not only the good case.
