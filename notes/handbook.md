# Auth System Learning Handbook

How a real product signs people in and decides what they may do: every flow, every tool, and the reason behind each choice. All of it is running code in this repository.

> **Sources:** The code in `backend/` and `frontend/`, its tests, and the standards listed in the last chapter. Output blocks come from real runs of the files in `examples/`. Written in December 2026.

**Contents**

---

<!--pagebreak-->

## 1. The big picture

### 1.1 Two questions

> **In simple words:** At a hotel, the reception checks your passport (who are you?). Your key card then opens your room but not the kitchen (what may you do?).

> **Technical definition:** **Authentication** (authn) proves an identity. **Authorization** (authz) decides whether that identity may do a certain action on a certain object.

| | Authentication | Authorization |
|---|---|---|
| Question | Who are you? | Are you allowed to do this? |
| Happens | At sign-in, then the session is remembered | On **every** request |
| Fails with | `401` | `403`, or `404` to hide that something exists |
| In this project | Chapters 4 to 11 | Chapters 12 to 14 |

### 1.2 The parts

```mermaid
flowchart LR
    B["Browser: React app"] --> N["nginx: files, /api proxy, security headers"]
    N --> A["FastAPI"]
    S["Script with API key"] --> N
    A --> P[("PostgreSQL: users, sessions, roles, audit")]
    A --> R[("Redis: rate limits, challenges")]
    A --> M["Mail server"]
    A --> G["Google, GitHub or demo provider"]
```

| Data | Kept in | Why there |
|---|---|---|
| Users, sessions, roles, keys, audit log | PostgreSQL | Must survive, needs transactions |
| Rate limit counters, 2FA and passkey challenges, OAuth state | Redis | Lives for minutes and expires by itself |
| Access token | Browser memory | Gone when the tab closes; nothing for a script to find in storage |
| Refresh token | `HttpOnly` cookie | JavaScript cannot read it |

### 1.3 What one request passes through

```mermaid
flowchart TB
    Q["Request with Bearer token"] --> O["Origin is ours?"]
    O -->|"no"| X1["403 bad_origin"]
    O -->|"yes"| T["Signature and expiry fine?"]
    T -->|"no"| X2["401"]
    T -->|"yes"| S["Session alive, user active?"]
    S -->|"no"| X2
    S -->|"yes"| P["Permission for this action?"]
    P -->|"no"| X3["403 or 404"]
    P -->|"yes"| W["Service does the work"]
```

The code has the same layers: `api/` handles HTTP, `api/deps.py` holds the checks that routes share, `services/` holds the rules, `models/` the tables.

## 2. Tools and libraries

### 2.1 Backend

> **In simple words:** In security, use well-tested parts and write only the glue. Nobody should invent their own password hash.

| Tool | Used for | Why this one |
|---|---|---|
| **FastAPI** | HTTP API | Dependencies (`Depends`) are a natural place for permission checks |
| **Pydantic** | Checks input, shapes output | A response model lists its fields, so a password hash cannot leak by accident |
| **pydantic-settings** | Configuration from the environment | One typed object; refuses to start with unsafe production values |
| **SQLAlchemy 2** | Database access | Parameters are always bound, which stops SQL injection; row locks are easy |
| **Alembic** | Migrations | Table changes are files in Git, applied in order |
| **psycopg** | PostgreSQL driver | Current driver for PostgreSQL |
| **redis** | Rate limits, short-lived data | Atomic counters and automatic expiry |
| **pwdlib** with Argon2 | Password hashing | Argon2id is the first choice of OWASP; can upgrade old hashes |
| **PyJWT** | Access tokens, checking Google's `id_token` | Small; you must name the allowed algorithms |
| **cryptography** (Fernet) | Encrypts authenticator secrets | These must be read back, so a hash is not possible |
| **pyotp** | Authenticator app codes | Implements RFC 6238 |
| **segno** | QR code as SVG | No image library needed |
| **webauthn** | Passkeys | The format is complex; checking it by hand is risky |
| **httpx** | Calls to Google, GitHub and Have I Been Pwned | Timeouts, and easy to replace in tests |

### 2.2 Frontend

| Tool | Used for | Why this one |
|---|---|---|
| **React** and **TypeScript** | Pages | Text is escaped by default, which blocks most XSS |
| **Vite** | Dev server and build | Its proxy gives one origin, so no CORS setup |
| **React Router** | Pages and guards | `RequireAuth` wraps the private pages |
| **TanStack Query** | Server data | Caching and reloading after changes |
| **@simplewebauthn/browser** | Passkeys in the browser | Converts between JSON and the browser's binary formats |

### 2.3 Around the code

| Tool | Used for |
|---|---|
| **Docker Compose** | Starts everything with one command |
| **nginx** | Serves the app, passes `/api` on, sets the Content Security Policy |
| **Mailpit** | Catches every email in development, at `http://localhost:8025` |
| **Demo provider** (`scripts/demo_idp.py`) | Plays Google, so social login works without an account there |
| **pytest** | API tests against a real PostgreSQL and Redis |
| **Vitest**, **Playwright** | Tests of the API client, and of the whole product in a browser |
| **ruff**, **mypy**, **ESLint**, **Prettier** | Style, types and common security mistakes |
| **pip-audit**, **npm audit** | Known holes in dependencies, on every push |
| **gitleaks** | Secrets in Git, run by hand before publishing |

### 2.4 Why not Auth0, Clerk or Keycloak?

| | Build it, like here | Use a service or Keycloak |
|---|---|---|
| Good | Full control, no price per user, you learn it | Weeks saved, experts watch it |
| Bad | You own every mistake | Cost, dependence, limits on custom flows |

**Remember:** For a company product, a ready solution is often the right answer. Knowing how it works inside helps you to configure it safely.

### 2.5 Run it

```bash
docker compose --profile app up -d --build
# app:   http://localhost:8080
# mails: http://localhost:8025
```

## 3. Data model

```mermaid
flowchart LR
    U["users"] --> S["sessions"] --> RT["refresh_tokens"]
    U --> C["identities, passkeys, backup_codes"]
    U --> UR["user_roles"] --> R["roles"] --> RP["role_permissions"]
    U --> M["memberships"]
    O["organizations"] --> M
    O --> X["invitations, projects"]
    O --> K["api_keys"]
    U --> K
```

An arrow means "has many". Two more tables are not in the picture: `one_time_tokens` (links in emails) and `audit_logs`.

| Decision | Reason |
|---|---|
| Ids are random UUIDs | They reveal no order or count. This is **not** a permission check |
| Email is stored in lower case and is unique | `Ann@x.com` and `ann@x.com` are one person |
| `password_hash` may be empty | People who use Google or passkeys have none |
| Deleting a user deletes sessions, passkeys, keys and other personal rows | `ON DELETE CASCADE` |
| Projects belong to the organization and stay | `ON DELETE SET NULL` for the creator |
| The audit log keeps its rows | `ON DELETE SET NULL` |

**What is stored, and how:**

| Secret | Stored as | Reason |
|---|---|---|
| Password | Argon2id hash | People choose weak ones, so guessing must be slow |
| Refresh token, email link, API key | SHA-256 hash | 256 random bits cannot be guessed; a fast hash is enough |
| Backup code | HMAC-SHA-256 with a server key | About 50 bits: too short for a plain hash |
| Authenticator secret | Encrypted (Fernet) | The server needs the original to compute codes |
| Passkey | Public key | Not a secret at all |

## 4. Signup and email verification

### 4.1 The flow

> **In simple words:** We do not open an account and then ask "is this your address?". We first send a letter. The account opens when someone answers it.

```mermaid
sequenceDiagram
    participant U as Person
    participant A as API
    participant D as PostgreSQL
    participant M as Mail
    U->>A: email, name, password
    A->>A: rate limit, password rules, Argon2 hash
    alt email is new
        A->>D: one-time token with name and password hash
        A->>M: confirm link
    else already registered
        A->>M: you already have an account
    end
    A-->>U: 202, the same in both cases
    U->>A: token from the link, and the password again
    A->>D: token used, user created
    A-->>U: signed in
```

### 4.2 Two problems this solves

**Account enumeration.** If signup said "this email is taken", anyone could test which addresses have accounts. Here the reply is always `202`, and only the owner of the mailbox learns more. The password is hashed before the lookup, so both cases also take about the same time.

**Account pre-hijacking.** An attacker signs up with `victim@example.com` and their own password, and waits. In many systems the victim later signs in with Google and lands in an account whose password the attacker knows. Here no user row exists before the address is proven. The confirm page also asks for the password from the sign-up. An attacker can still send you a confirm link that belongs to *their* password, but your click alone does nothing with it.

**Trap:** Mail scanners open links to check them. A link that acts on a simple `GET` is used up before the person sees it. So the link opens a page, and a button sends the `POST`.

### 4.3 The token travels after `#`

The link looks like `/verify-email#token=...`. The part after `#` is never sent to a server. It does not appear in access logs or in the `Referer` header.

## 5. Passwords

### 5.1 Hashing

> **In simple words:** A hash is a meat grinder: easy one way, impossible to turn back. A good password hash is also slow and different for every person.

> **Technical definition:** **Argon2id** is a memory-hard password hash. It takes a random **salt**, and cost settings for memory, time and parallel lanes.

| Term | Meaning |
|---|---|
| **Salt** | Random value per password, stored inside the hash. Equal passwords get different hashes, so prepared tables are useless |
| **Memory-hard** | Each guess needs a lot of RAM (64 MiB here), which makes graphics cards much less useful |
| **Rehash** | When you raise the cost, the next correct login writes a new hash |

From `examples/01_password_hashing.py`:

**Output:**

```text
format:         $argon2id$v=19$m=65536,t=3,p=4...
same password, same hash? False
verify right:   True
verify wrong:   False
Argon2 is more than 1000 times slower than SHA-256: True
```

`m=65536` is 64 MiB of memory, `t=3` three rounds, `p=4` four lanes.

### 5.2 Rules for a new password

- At least 10 characters, at most 128. The maximum stops people from making the server hash megabytes.
- No rules like "one capital and one symbol": they lead to `Password1!`. NIST advises against them.
- It must not contain the name part of the email address, if that has at least 4 characters.
- Not in a known data breach.

> **Added:** NIST SP 800-63B-4 (2025) asks for at least 15 characters when a password is the only factor, and 8 when it is part of multi-factor sign-in. 10 is a compromise for this project; the number is in `check_password_rules`.

### 5.3 Checking breaches without sending the password

```mermaid
sequenceDiagram
    participant A as API
    participant H as Have I Been Pwned
    A->>A: SHA-1 of the password
    A->>H: only the first 5 characters
    H-->>A: hundreds of endings with counts
    A->>A: is our ending in the list?
```

This trick is called **k-anonymity**. The service cannot know which of the hundreds of passwords we asked about. If it is down, we continue: their outage must not stop our signups.

## 6. Login

### 6.1 The flow

```mermaid
flowchart TB
    I["Email and password"] --> V["Rate limit, then password check"]
    V -->|"wrong"| E["401, or 429 after too many tries"]
    V -->|"correct"| F["finish_login"]
    O["Email link, Google, GitHub, passkey"] --> F
    F -->|"suspended"| E403["403"]
    F -->|"two-step is on"| C["Ask for the code"]
    F -->|"passkey used, or two-step is off"| S["Create session"]
    C --> S
```

**Remember:** Every way in ends in one function, `finish_login`. If each method made its own session, one of them would sooner or later forget the second step.

### 6.2 Same answer, same time

An unknown email and a wrong password give the same message. Time could still tell them apart, because Argon2 is slow and an unknown user has nothing to check. So the code checks a dummy hash:

```python app/core/security.py
    if stored is None:
        _hasher.verify(password, _DUMMY_HASH)
        return False, None
```

### 6.3 Three rate limits

| Counter | Limit | Stops |
|---|---|---|
| Email **and** IP address | 5 in 15 minutes | Guessing one account from one machine |
| IP address | 50 in 15 minutes | **Credential stuffing**: leaked pairs tried on many accounts |
| Email | 30 in 1 hour | One account attacked from many machines |

A correct login clears the first counter.

**The trade-off:** Locking an account after a few failures lets anyone lock you out. The strict limit here is per email *and* address, so an attacker elsewhere blocks mostly themselves. The third limit can still be filled on purpose; the person can then use an email link or a passkey.

Counting must be one step. Two commands, `INCR` and then `EXPIRE`, can be cut apart by a crash, and the counter would never expire. A small Lua script in Redis does both together.

## 7. Sessions and tokens

### 7.1 Two tokens with two jobs

> **In simple words:** The access token is a day pass: guards accept it at a glance, and it is soon worthless. The refresh token is the membership card you show at the desk to get the next pass.

| | Access token | Refresh token |
|---|---|---|
| Form | JWT, signed | Random string |
| Life | 10 minutes | 14 days unused; the session ends after 30 days, or 12 hours without "remember me" |
| Sent | `Authorization: Bearer` on every request | Cookie, only to `/api/auth` |
| Kept in the browser | Memory | `HttpOnly` cookie |
| Used | Many times | **Once** |

### 7.2 Inside the JWT

> **Technical definition:** A **JSON Web Token** has three Base64 parts: header, payload, signature. It is **signed, not encrypted**: anyone can read it, but nobody can change it without the key.

| Claim | Meaning here |
|---|---|
| `sub` | User id |
| `sid` | Session id, so that signing out works |
| `exp`, `iat` | Expiry and creation time |
| `iss`, `aud` | Who made it and for whom |

From `examples/02_jwt.py`:

**Output:**

```text
header:  {'alg': 'HS256', 'typ': 'JWT'}
anyone can read the payload: ['aud', 'exp', 'sub']
good token:        accepted, user 42
changed user id:   refused: InvalidSignatureError
alg none:          refused: InvalidAlgorithmError
expired:           refused: ExpiredSignatureError
```

**Trap:** Never let the token choose its own algorithm. The code passes `algorithms=["HS256"]`; the header of the token is written by the sender.

### 7.3 Does a JWT need the database?

A signature alone cannot answer "did this person sign out a minute ago?". This project reads the session and the user on every request.

| Choice | Gain | Price |
|---|---|---|
| Signature only | No database read; good between many services | A signed-out or suspended user keeps access until the token expires |
| Signature **and** session lookup (here) | Sign-out, suspension and theft detection work at once | One read by primary key per request |

> **Added:** With a lookup on each request, a random session id in a cookie would work as well, and is simpler for one web app. The JWT form is used because it is common in products, serves mobile apps the same way, and lets you drop the lookup later for services that can live with a 10 minute delay.

### 7.4 The cookie

| Flag | Effect |
|---|---|
| `HttpOnly` | Scripts cannot read it, so XSS cannot copy it |
| `Secure` | Only over HTTPS (on in production) |
| `SameSite=Strict` | Not sent when another site starts the request: stops CSRF |
| `Path=/api/auth` | Sent only to the endpoints that need it |
| `Max-Age` | Present only with "remember me" |

> **Technical definition:** **CSRF** (cross-site request forgery): another site makes your browser send a request, and the browser adds your cookies. All normal endpoints here need the `Authorization` header, which no other site can add. The few cookie endpoints are protected by `SameSite` and by a check of the `Origin` header.

### 7.5 Rotation, and catching a thief

```mermaid
sequenceDiagram
    participant O as Owner
    participant A as API
    participant T as Thief
    Note over O,T: the thief copied token 1
    O->>A: refresh with token 1
    A-->>O: token 2
    T->>A: refresh with token 1 again
    A->>A: token 1 was already used
    A-->>T: 401, session closed
    A->>O: warning by email
    O->>A: refresh with token 2
    A-->>O: 401, sign in again
```

The server cannot know which of the two is the thief, so it closes the session for both. The owner can sign in again, the thief cannot.

From `examples/03_refresh_rotation.py`:

**Output:**

```text
1. owner refreshes:       ok
2. thief uses the old one:
   reuse found, session closed
   refused
3. owner refreshes again: refused, must sign in
```

### 7.6 Two tabs at the same moment

Two tabs share one cookie. If both refresh together, the second looks like a thief. Two things prevent false alarms:

- **In the browser**, `navigator.locks` lets only one tab refresh at a time.
- **On the server**, a token that was first used less than 10 seconds ago is still accepted. This also helps when the answer got lost on the way and the browser never received its new cookie.

**The trade-off:** A thief who is that fast gets a valid token too. So when one of the two new tokens is used, the other one counts as used. When the second party shows up after the 10 seconds, the session closes as in 7.5.

### 7.7 Devices

Each session row is one browser. The Devices page lists them, and ends one or all others. A sign-in from a new kind of browser sends an email. Signing in again in the same browser replaces its old session, because the old cookie is overwritten and nobody could close that session any more.

## 8. Email links

### 8.1 One table for all links

| Purpose | Valid | Result |
|---|---|---|
| `signup` | 24 hours | Creates the account, together with the password |
| `magic_link` | 15 minutes | Signs in, and still asks for the second step |
| `reset_password` | 30 minutes | New password, all sessions end |
| `change_email` | 1 hour | New address |

Each token works for one purpose only. Checking and using it is a single `UPDATE`:

```python app/services/token_service.py
    row: OneTimeToken | None = db.scalar(
        update(OneTimeToken)
        .where(*_usable(purpose, token))
        .values(used_at=now())
        .returning(OneTimeToken)
    )
```

If the code first read the row and then changed it, two clicks at the same moment could both pass. This kind of bug is called a **race condition**.

### 8.2 Password reset

- The reply is the same for known and unknown addresses.
- The mail is sent **after** the reply. Otherwise a slower answer would show that the account exists.
- A password that breaks the rules does not use up the link.
- All sessions end, and all other open links of this person stop working.
- Passkeys, linked accounts and API keys are removed. An intruder may have added one of them as a way back in.
- Two-step verification stays on. Else a stolen mailbox would be enough to get in.

### 8.3 Changing the address

The new address must confirm. The old one gets a warning with a link to the reset page, and a reset cancels a change that is not confirmed yet. So the owner has a chance to stop a thief who found an open laptop.

## 9. Two-step verification

### 9.1 Codes from an app

> **In simple words:** The server and your phone share a secret and a clock. Both compute the same 6 digits every 30 seconds, and nothing is sent between them.

> **Technical definition:** **TOTP** (RFC 6238) is an HMAC of the number of 30-second steps since 1970, cut down to 6 digits.

```python examples/04_totp.py
    step = seconds // 30  # both sides count 30-second steps since 1970
    mac = hmac.new(base64.b32decode(secret), struct.pack(">Q", step), hashlib.sha1).digest()
    start = mac[-1] & 0x0F  # the last 4 bits choose where to read
    number = struct.unpack(">I", mac[start : start + 4])[0] & 0x7FFFFFFF
```

**Output:**

```text
59 287082 same as pyotp: True
1111111109 081804 same as pyotp: True
2000000000 279037 same as pyotp: True
```

These are the test values from the RFC, which lists 8 digits; the last 6 are used here.

### 9.2 Turning it on

```mermaid
sequenceDiagram
    participant U as Person
    participant A as API
    U->>A: set up
    A-->>U: QR code with a new secret
    U->>U: scans it with the app
    U->>A: first code
    A->>A: correct? only now it is on
    A-->>U: 10 backup codes, shown once
```

The first code proves that the scan worked. Without that step, people would lock themselves out.

### 9.3 Signing in

After the password, the API returns `mfa_required` and an `mfa_token`. There is no session yet. The token lives in Redis for 5 minutes and is used up only by a correct code, so a typing mistake is no problem.

| Attack | Defence |
|---|---|
| Guess the 6 digits | 8 tries in 15 minutes **per user**. A new password login gives no new tries |
| Use a code a second time | The last used time step is saved; only newer ones count |
| Send one code twice at once | The user row is locked while checking |
| Wrong clock on the phone | One step before and after is accepted |

From `examples/06_rate_limit.py`:

**Output:**

```text
6-digit code: 768 tries a day, 50% chance to guess it after 301 days
```

This is for an attacker who already knows the password, and the failed attempts are in the activity log the whole time.

### 9.4 Backup codes

Ten codes, each works once. They are for a lost phone. Using one sends an email with the number of codes left.

**Trap:** SMS codes are weaker: a **SIM swap** moves your number to the attacker's phone. App codes are better, but a fake site can still ask for one and use it immediately. Only passkeys stop that.

## 10. Passkeys

### 10.1 The idea

> **In simple words:** The site keeps a lock, your device keeps the only key. To sign in, the device opens the lock after it has seen your finger, face or PIN. The key never leaves the device's keychain for the site.

> **Technical definition:** A **passkey** is a **WebAuthn** credential: a key pair made for one website. The server stores the public key, sends a random **challenge**, and checks the signature.

```mermaid
sequenceDiagram
    participant D as Device
    participant B as Browser
    participant A as API
    B->>A: options, please
    A->>A: save a random challenge for 5 minutes
    A-->>B: challenge
    B->>D: sign for this website
    D->>D: finger, face or PIN
    D-->>B: signature
    B->>A: signature, challenge and origin
    A->>A: check with the public key
    A-->>B: signed in
```

### 10.2 Why it cannot be phished

The browser itself writes the real address of the page into the signed data. A signature made on a fake site carries the fake address. From `examples/08_passkey.py`:

**Output:**

```text
real site:     signed in
phishing site: refused: signed for https://app-example.evil
replay:        refused: old challenge
changed data:  refused: bad signature
```

### 10.3 Settings used here

| Setting | Effect |
|---|---|
| Resident key required | The device stores the account, so you need not type an email |
| User verification required | Finger, face or PIN is checked every time |
| Signature counter | A counter that goes back can mean a copied key |

Because the device is something you **have** and the finger or PIN is something you **are** or **know**, a passkey login counts as two factors.

> **Added:** Passkeys that sync through Google, Apple or a password manager often always report a counter of 0. The library accepts that, so the counter helps only with some hardware keys.

## 11. Social login

### 11.1 OAuth and OpenID Connect

> **In simple words:** You do not give the shop your bank password. The bank asks you, and then gives the shop a short note: "yes, this is Ann".

> **Technical definition:** **OAuth 2.0** lets an app get limited access to an API. **OpenID Connect** (OIDC) adds identity on top: a signed `id_token` that says who signed in. Google speaks OIDC. GitHub offers only OAuth for this, so the code asks its API for the user and the emails.

```mermaid
sequenceDiagram
    participant B as Browser
    participant A as Our API
    participant G as Provider
    B->>A: start
    A->>A: save state, nonce, verifier
    A-->>B: redirect, and a cookie for this browser
    B->>G: person signs in and allows
    G-->>B: redirect with code and state
    B->>A: code, state, cookie
    A->>G: code, client secret, verifier
    G-->>A: id_token
    A->>A: check signature, issuer, audience, nonce
    A-->>B: session
```

### 11.2 What each value protects

| Value | Stops |
|---|---|
| `state` with a cookie | **Login CSRF**: an attacker sends you a callback link and you work in *their* account without noticing |
| PKCE (`code_verifier`, `code_challenge`) | Someone who steals the code cannot use it |
| `nonce` | An old `id_token` used again |
| `client_secret` | Someone else acting as our server |
| Exact redirect address | Codes sent to an attacker's site |

From `examples/05_pkce.py`:

**Output:**

```text
matches the RFC: True
thief with the code:   invalid_grant
our server:            tokens
our server, again:     invalid_grant
```

### 11.3 Which account is it?

```mermaid
flowchart TB
    P["Profile from the provider"] --> V["Email verified there?"]
    V -->|"no"| X["Refuse"]
    V -->|"yes"| K["Provider id already linked?"]
    K -->|"yes"| U["Use that user"]
    K -->|"no"| E["User with this email?"]
    E -->|"yes"| L["Link to that user"]
    E -->|"no"| N["New user"]
```

- The link uses the provider's permanent id (`sub`), not the email: emails change.
- Joining by email is safe only because **both** sides have verified it. Two-step verification still applies.
- A signed-in person can also link an account from the Security page. The session is checked **again** at the end, or an intruder could finish after the owner has reset the password.

**Trap:** Linking by an *unverified* email is a classic account takeover. Someone creates an account at the provider with your address and walks into your account here.

## 12. Proving it again

Some actions are dangerous even with a valid session, for example on a laptop left open. They need a sign-in, or a fresh proof, from the last 10 minutes. This is called **step-up authentication** or "sudo mode".

| Needs a recent proof | Does not |
|---|---|
| Turning on 2FA, passkeys, linked accounts | Reading your profile |
| Changing the email, deleting the account | Changing your name |
| New API key, deleting an organization | Projects |
| All changes in the admin area | Looking around in the admin area |

```mermaid
sequenceDiagram
    participant P as Page
    participant C as API client
    participant A as API
    P->>C: delete my account
    C->>A: DELETE /me
    A-->>C: 403 reauth_required
    C->>P: open the dialog
    P->>A: password, or code if 2FA is on
    C->>A: DELETE /me again
    A-->>C: 204
```

With 2FA on, the dialog wants a code, not the password: a stolen password alone must not be enough. People with neither a code nor a password sign in again. Three actions carry their own proof instead: a password change asks for the current password, and turning off 2FA or making new backup codes asks for a code.

## 13. Roles and permissions

### 13.1 Models

| Model | Rule looks like | Good for |
|---|---|---|
| **RBAC**, role-based | Admins may suspend users | Most products |
| **ABAC**, attribute-based | Allowed if department matches and it is a weekday | Complex policies |
| **ReBAC**, relationship-based | Allowed if you are a member of the folder's team | Sharing, as in Google Drive |

This project uses RBAC, plus one relationship: "you created this project".

### 13.2 Ask for permissions, not for roles

```python app/core/permissions.py
class Permission(StrEnum):
    USERS_READ = "users:read"
    USERS_MANAGE = "users:manage"  # suspend, sign out, reset 2FA
    ROLES_MANAGE = "roles:manage"  # create roles and give them to people
    AUDIT_READ = "audit:read"
```

A route asks for `users:manage`, never for "is admin". So a new role such as `auditor` needs no code change. Permissions are read from the database on each request, and a change works at once.

| Built-in role | Permissions |
|---|---|
| `admin` | All four |
| `support` | `users:read`, `audit:read` |

### 13.3 No climbing

> **Technical definition:** **Privilege escalation** is getting rights that nobody gave you.

1. You can give, take or edit only permissions that you have yourself.
2. You cannot act on someone who has a permission you lack. Someone who manages users but not roles cannot reset the 2FA of an admin.
3. You cannot change your own roles.
4. The admin area needs a session with two-step verification.
5. The last active admin cannot delete their account. Suspended admins do not count.

## 14. Organizations and API keys

### 14.1 Roles in an organization

> **Technical definition:** **Multi-tenancy**: many customers share one system, and none may see the data of another.

| Action | Owner | Admin | Member | Viewer | Outsider |
|---|---|---|---|---|---|
| See organization, members, projects | yes | yes | yes | yes | 404 |
| Create projects | yes | yes | yes | 403 | 404 |
| Change projects | all | all | own | 403 | 404 |
| Invite, change roles, settings, activity | yes | below admin | 403 | 403 | 404 |
| Delete the organization | yes | 403 | 403 | 403 | 404 |

"Below admin" is about people: an admin manages members and viewers, not other admins. The tests check these rules against the API, most of them as one table.

### 14.2 The check for every route

```python app/api/deps.py
        member = db.get(Membership, (org_id, caller.user.id))
        # 404, not 403: outsiders must not learn which organizations exist.
        if member is None or (caller.api_key and caller.api_key.org_id != org_id):
            raise not_found("Organization")
```

**Trap:** **IDOR** (insecure direct object reference) is the most common hole in APIs: you ask for `/projects/123` and the server forgets to check whose it is. The path contains an organization *and* a project, so the code must also check that the two belong together. An attacker could otherwise use their own organization in the path and a foreign project id.

### 14.3 Invitations

- The link works only for the invited address, so a forwarded mail is useless.
- It is valid for 7 days. A new invitation replaces the old one.
- Nobody can invite someone to a role above what they may give.
- Leaving is always possible, even if the organization requires two-step verification and you have none.
- An organization always keeps at least one owner. The row is locked during the check, so two owners cannot leave at the same moment.

### 14.4 API keys

> **In simple words:** A key for a robot. It opens one door, works until a date, and you can take it away without changing your own key.

```mermaid
flowchart TB
    K["ak_..."] --> H["SHA-256, look up"] --> V["Active, not expired, right organization?"] --> E["Scopes of the key AND current role of its owner"] --> R["Allowed or 403"]
```

| Rule | Reason |
|---|---|
| Shown once, stored as a hash | A stolen database holds no working keys |
| Prefix `ak_` and first characters are kept | People recognise the key; scanners can find leaked ones |
| Scopes `projects:read`, `projects:write` | **Least privilege** |
| Rights are cut with the owner's role on each call | Someone moved to viewer has no strong key left |
| Never works for account, member or admin pages | A leaked key cannot take over the account |
| Deleted when the person leaves | It would wake up if they came back |

## 15. Admin area and audit log

The admin area can search people, suspend, sign out, reset 2FA, manage roles and read the log. Suspending ends all sessions, and signing in is then refused even with the right password.

> **Technical definition:** An **audit log** answers "who did what, when, from where". It is for investigations, unlike debug logs.

| Rule | Reason |
|---|---|
| Written in the same transaction as the change | There is never one without the other |
| Rows survive the deletion of the user | The history must not disappear with the person |
| No passwords, codes or tokens | A log is read by many people |

Event names have a common start, such as `login.success` and `login.failed`, so the filter `login.` finds both.

## 16. The frontend

### 16.1 After a page load

```mermaid
flowchart TB
    L["Page opens, memory is empty"] --> R["POST /auth/refresh with the cookie"]
    R -->|"200"| M["GET /me, show the app"]
    R -->|"401"| S["Show sign-in"]
    R -->|"no answer or 5xx"| E["Show an error, do not sign out"]
```

### 16.2 One function for all calls

`api()` in `src/api/client.ts` does what every page would otherwise repeat:

| Answer | Reaction |
|---|---|
| `401`, token too old | Refresh once, even if ten requests fail together, then repeat |
| `401`, refresh fails too | Sign out in all tabs (`BroadcastChannel`) |
| `403 reauth_required` | Open the "Confirm that it is you" dialog, then repeat |
| Anything else | Error with a code and a message for people |

**Remember:** `RequireAuth` and hidden buttons are for comfort. Anyone can call the API without your page, so only the checks on the server count.

### 16.3 Where to keep the token

| Place | Readable by injected script? | Survives reload? |
|---|---|---|
| `localStorage` | Yes, and can be copied away | Yes |
| Memory | Hard to find, but the script can act while the page is open | No |
| `HttpOnly` cookie | No, but the script can send requests with it | Yes |

No place is safe if an attacker's script runs in your page. So the first defence is to not let it run: React escapes text, and the **Content Security Policy** from nginx allows only the site's own scripts.

## 17. Attacks and defences

| Attack | Defence here |
|---|---|
| Password guessing | Three rate limits, slow hash |
| Credential stuffing | Limit per address, breach check, 2FA |
| Stolen database | Hashes, HMAC, encryption with a key outside the database |
| Account enumeration | Same reply, similar time, mail after the reply |
| Pre-hijacking | No account before the address is proven |
| XSS | React, CSP, token not in storage, `HttpOnly` |
| CSRF | Bearer header, `SameSite`, `Origin` check |
| Clickjacking | `frame-ancestors 'none'` |
| Stolen refresh token | Rotation with reuse detection |
| Phishing | Passkeys |
| Login CSRF in OAuth | `state` tied to a cookie |
| IDOR | Organization and object are both checked |
| Privilege escalation | You cannot give what you do not have |
| SQL injection | Bound parameters; `%` is escaped in searches |
| Leaked API key | Scopes, one organization, expiry, revoke |
| Open laptop | Recent proof for sensitive actions, warning mails |

## 18. Testing

| Kind | Tool | What it proves |
|---|---|---|
| API | pytest, real PostgreSQL and Redis | Each rule, including the attack that it should stop |
| API client | Vitest | One refresh for many requests, step-up, no false sign-out |
| Whole product | Playwright in Chrome | Flows as a person sees them, with real emails and a virtual passkey device |

Ideas worth copying:

- **Test the attack, not only the good case.** One test signs up with the victim's address too; another sends one code from four threads.
- **The permission table is a test.** Five kinds of people times seven actions, in a few lines.
- **Do not fake the database.** Locks and unique constraints are part of the security.
- **A fake device with real cryptography.** `tests/authenticator.py` is a passkey in software, so wrong keys and wrong sites can be tried.

> **Added:** The tests found a real bug. When a stolen token was used, the session closed but the warning mail was never sent: FastAPI forgets background tasks when a route raises an error. The error handler now takes them over.

> **Added:** Two reviews of the finished code found more than twenty further problems that no test had asked about, such as the unfinished linking in 11.3 and a shared exception object that kept data of failed requests in memory. Almost all backend fixes came with a test of the failure. Tests check what you thought of; a review finds what you did not.

## 19. Going to production

1. Set `APP_ENV=production`. The API then refuses to start with the development secrets, without HTTPS, or with the demo provider.
2. Create new values for `JWT_SECRET` and `ENCRYPTION_KEY`, and keep them in the secret store of your platform.
3. Put HTTPS in front. `Secure` cookies and passkeys need it.
4. Check that the API sees the real client address. If every request seems to come from the proxy, all people share one rate limit. If it trusts a header from anyone, there is no limit at all. Set `TRUSTED_PROXY` to the address range of your load balancer.
5. Use a real mail service, with SPF, DKIM and DMARC records.
6. Back up PostgreSQL. Redis can be empty after a restart: people only repeat the step they were in.
7. Run `python -m scripts.cleanup` once a day.
8. Watch `login.failed`, `login.mfa_failed` and `session.token_reuse`.

**What if Redis is down?** Signing in answers `503`. Without counters, passwords and codes could be guessed freely, so it is better to be closed. People who are signed in can keep working, but API keys, password changes and other counted actions wait for Redis too.

**Changing `JWT_SECRET`** makes all access tokens invalid. The apps refresh and nobody notices. **Changing `ENCRYPTION_KEY`** makes saved authenticator secrets and backup codes useless, so it needs a migration.

## 20. What is not included

| Missing | When you need it |
|---|---|
| SAML and SCIM | Large companies sign in with their own system and manage users from there |
| Signing with a key pair and a JWKS address | Other services must check your tokens without knowing your secret |
| CAPTCHA or bot detection | Mass signups |
| Acting as a user for support | Support teams; needs strict logging |
| Data export | Privacy laws such as the GDPR |
| Metrics and alerts | Any real operation |

After a password reset, two-step verification stays as it is. If an intruder turned it on with their own app, the owner needs an administrator to reset it. The person got a mail when it was turned on.

## 21. Sources

| Topic | Source |
|---|---|
| Passwords, sessions | [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html) |
| Practical advice | [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/) |
| JWT | [RFC 7519](https://www.rfc-editor.org/rfc/rfc7519), [RFC 8725](https://www.rfc-editor.org/rfc/rfc8725) |
| OAuth 2.0, PKCE | [RFC 6749](https://www.rfc-editor.org/rfc/rfc6749), [RFC 7636](https://www.rfc-editor.org/rfc/rfc7636) |
| OAuth security, refresh rotation | [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700) |
| OpenID Connect | [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html) |
| TOTP | [RFC 6238](https://www.rfc-editor.org/rfc/rfc6238) |
| Passkeys | [W3C Web Authentication](https://www.w3.org/TR/webauthn-3/) |
| Breach check | [Have I Been Pwned API](https://haveibeenpwned.com/API/v3#PwnedPasswords) |
| FastAPI | [FastAPI documentation](https://fastapi.tiangolo.com/) |
