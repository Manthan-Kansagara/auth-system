# Auth System Visual Learning Guide

Every flow of the system as a picture, in the same order as the Auth System Learning Handbook. Study the picture, then read "How to read it".

**Contents**

---

<!--pagebreak-->

## Roadmap

```mermaid
flowchart TB
    subgraph S1["Who are you?"]
        direction LR
        A["4-6. Signup, password, login"] --> B["7. Sessions"] --> C["8. Email links"]
    end
    subgraph S2["Stronger proof"]
        direction LR
        D["9. Two steps"] --> E["10. Passkeys"] --> F["11-12. Social login, step-up"]
    end
    subgraph S3["What may you do?"]
        direction LR
        G["13. Roles"] --> H["14. Organizations, API keys"] --> I["15. Admin, audit"]
    end
    S1 --> S2 --> S3
```

<!--pagebreak-->

## 1. The whole system

```mermaid
flowchart LR
    B["Browser"] --> N["nginx"]
    S["Script with API key"] --> N
    N --> A["FastAPI"]
    A --> P[("PostgreSQL")]
    A --> R[("Redis")]
    A --> M["Mail"]
    A --> G["Google, GitHub"]
```

**How to read it:** Everything enters through one address. What must last is in PostgreSQL; what lives for minutes is in Redis.

## 2. Which tool does what

```mermaid
mindmap
  root((Auth system))
    Proof
      pwdlib: passwords
      pyotp: app codes
      webauthn: passkeys
      httpx: Google, GitHub
    Memory
      SQLAlchemy: tables
      Alembic: changes
      redis: counters
    Tokens
      PyJWT: access token
      cryptography: secrets
    Browser
      React: pages
      TanStack Query: data
      nginx: headers
    Checks
      pytest
      Vitest
      Playwright
```

**How to read it:** Each branch is one job. If you replace a tool, only its branch changes.

## 3. How secrets are stored

```mermaid
flowchart TB
    Q{"Must the server read it back?"} -->|"yes"| E["Encrypt: authenticator secret"]
    Q -->|"no"| G{"Can people guess it?"}
    G -->|"yes, a password"| A["Slow hash: Argon2id"]
    G -->|"a little, a backup code"| H["HMAC with a server key"]
    G -->|"no, 256 random bits"| S["Fast hash: SHA-256"]
```

**How to read it:** Two questions choose the method for any secret in any project.

## 4. Signup

```mermaid
sequenceDiagram
    participant U as Person
    participant A as API
    participant M as Mailbox
    U->>A: email, name, password
    A->>M: confirm link
    A-->>U: 202, same answer for everyone
    M->>U: link
    U->>A: token and password
    A->>A: create the account now
    A-->>U: signed in
```

**How to read it:** The account appears near the end. The link proves the mailbox, the password proves who filled in the form.

## 5. Password check

```mermaid
flowchart TB
    P["New password"] --> L["10 to 128 characters?"]
    L -->|"yes"| E["Without the email name in it?"]
    E -->|"yes"| B["Not in a known breach?"]
    B -->|"yes"| H["Argon2id with random salt"] --> D["Column password_hash"]
```

**How to read it:** For the breach check, only 5 characters of a SHA-1 hash leave the server.

## 6. Login

```mermaid
flowchart TB
    PW["Password"] --> F["finish_login"]
    ML["Email link"] --> F
    OA["Google, GitHub"] --> F
    PK["Passkey"] --> F
    F --> A["Active?"]
    A -->|"no"| X["403"]
    A -->|"yes"| M["Two-step on, no passkey used?"]
    M -->|"yes"| C["Ask for a code"] --> S["Session"]
    M -->|"no"| S
```

**How to read it:** Four doors, one hallway. The second step cannot be forgotten for one of them.

## 7. Tokens

### Two tokens

```mermaid
flowchart TB
    ME["Memory: access token"] -->|"every request"| API["/api/..."]
    CO["Cookie: refresh token"] -->|"rarely"| AU["/api/auth/refresh"]
    AU -->|"new access token"| ME
```

**How to read it:** The token that travels often is short-lived. The long-lived one travels rarely.

### Theft

```mermaid
sequenceDiagram
    participant O as Owner
    participant A as API
    participant T as Thief
    O->>A: token 1
    A-->>O: token 2
    T->>A: token 1 again
    A-->>T: 401, session closed
    O->>A: token 2
    A-->>O: 401, sign in again
```

**How to read it:** A used token is an alarm. Both lose the session, but only the owner can sign in again.

### Life of a session

```mermaid
flowchart LR
    I["Sign in"] --> A["Active"]
    A -->|"sign out, reset, suspend"| E["Ended"]
    A -->|"old token used again"| E
    A -->|"time is over"| E
```

**How to read it:** Time is over after 14 days without use, or after 30 days (12 hours without "remember me"). There is no way back: a new session needs a new sign-in.

## 8. Links in emails

```mermaid
flowchart TB
    I["Random token"] --> H["Database: only the hash"]
    I --> M["Mail: page#token=..."]
    M --> P["Page opens, person presses the button"]
    P --> U["UPDATE where unused and not expired"]
    U -->|"1 row"| OK["Works"]
    U -->|"0 rows"| NO["400"]
```

**How to read it:** The button protects against mail scanners. The single UPDATE protects against double clicks.

## 9. Two-step verification

```mermaid
flowchart TB
    S["Shared secret"] --> P["Phone: HMAC of the 30-second step"]
    S --> V["Server: HMAC of the 30-second step"]
    P --> C["Same 6 digits?"]
    V --> C
    C -->|"yes"| N["Newer than the last used step?"]
    N -->|"yes"| OK["Signed in"]
    N -->|"no"| R["Refused: used before"]
    C -->|"no"| W["Wrong code, 8 tries in 15 minutes"]
```

**How to read it:** Both sides compute the same number without talking. The second question makes each code work once.

## 10. Passkeys

```mermaid
sequenceDiagram
    participant D as Device: private key
    participant B as Browser
    participant A as API: public key
    A->>B: random challenge
    B->>D: sign for app.example
    D->>D: finger, face or PIN
    D-->>B: signature
    B->>A: signature and the real address
    A->>A: address, challenge, signature fine?
```

**How to read it:** The browser writes the address, not the person. So a fake site cannot get a usable signature.

## 11. Social login

```mermaid
sequenceDiagram
    participant B as Browser
    participant A as Our API
    participant G as Google
    B->>A: Continue with Google
    A-->>B: go to Google, with state and code_challenge
    B->>G: sign in, allow
    G-->>B: back with a code
    B->>A: code, state, cookie
    A->>G: code and code_verifier
    G-->>A: id_token
    A-->>B: session
```

**How to read it:** The browser carries only a code. The tokens go directly from Google to our server.

## 12. Proving it again

```mermaid
flowchart TB
    R["Sensitive action"] -->|"proof younger than 10 minutes"| D["Done"]
    R -->|"older"| E["403 reauth_required"] --> P["Dialog: code or password"]
    P -->|"repeat"| R
```

**How to read it:** The arrow back is automatic: the app repeats the request after the dialog.

## 13. Roles and permissions

```mermaid
flowchart LR
    U["User"] --> R1["Role: support"]
    R1 --> P1["users:read"]
    R1 --> P2["audit:read"]
    P1 --> E1["GET /admin/users"]
    P2 --> E2["GET /admin/audit"]
```

**How to read it:** The route knows only the permission on its left. It never sees the role.

## 14. Organizations and API keys

### One request

```mermaid
flowchart TB
    A["Request for organization X"] --> M["Member of X?"]
    M -->|"no"| N["404"]
    M -->|"yes"| T["X needs two steps, session has none?"]
    T -->|"yes"| F1["403 mfa_required"]
    T -->|"no"| P["Role has the permission?"]
    P -->|"no"| F2["403"]
    P -->|"yes"| O["Project belongs to X?"]
    O -->|"no"| N2["404"]
    O -->|"yes"| OK["Done"]
```

**How to read it:** The last question is the one that is most often forgotten in real APIs.

### Rights of a key

```mermaid
flowchart LR
    S["Scopes of the key"] --> I["Only what is in both"]
    R["Current role of its owner"] --> I
    I --> D["Allowed"]
```

**How to read it:** If the owner becomes a viewer, the key loses its write access at the same moment.

## 15. Audit log

```mermaid
flowchart LR
    C["Change, such as suspending a user"] --> T["One transaction"]
    L["Row: who, what, whom, when, from where"] --> T
    T -->|"commit"| B["Both saved"]
    T -->|"error"| N["Neither saved"]
```

**How to read it:** The log cannot disagree with the data, because they are saved together.

## 16. The app after a reload

```mermaid
flowchart TB
    O["Page opens without token"] --> R["Refresh with the cookie"]
    R -->|"200"| A["Show the app"]
    R -->|"401"| L["Show sign-in"]
    R -->|"network or server error"| E["Show an error, keep the session"]
```

**How to read it:** Only a clear "no" signs a person out. A bad connection does not.

## 17. Layers of defence

```mermaid
flowchart TB
    A["Rate limit"] --> B["Slow hash, breach check"] --> C["Second step or passkey"] --> D["Short tokens, rotation"] --> E["Permission on each request"] --> F["Recent proof for sensitive actions"] --> G["Audit log and warning mails"]
```

**How to read it:** An attacker must pass all of them. If one layer fails, the next limits the damage.

## 18. Tests

```mermaid
flowchart LR
    U["Vitest: API client"] --> A["pytest: every rule, every attack"] --> E["Playwright: the product in a browser"]
```

**How to read it:** From fast and narrow to slow and complete.

## 19. Production

```mermaid
flowchart LR
    I["Internet"] -->|"HTTPS"| L["Load balancer"]
    L --> N["nginx, trusts only the load balancer"]
    N --> A["API, APP_ENV=production"]
    A --> P[("PostgreSQL with backups")]
    A --> R[("Redis")]
    A --> S["Real mail service"]
```

**How to read it:** If nginx does not know the load balancer, all people seem to have one address and share one rate limit.
