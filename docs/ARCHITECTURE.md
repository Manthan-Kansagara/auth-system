# Architecture

## Parts

```mermaid
flowchart LR
    B["Browser: React"] --> N["nginx"]
    S["Script with API key"] --> N
    N --> A["FastAPI"]
    A --> P[("PostgreSQL")]
    A --> R[("Redis")]
    A --> M["Mail server"]
    A --> G["Google, GitHub, demo provider"]
```

## Folders

```text
backend/app/
  api/        HTTP: routes, and deps.py with the checks that routes share
  services/   the rules; no HTTP in here
  models/     tables
  schemas/    input and output
  core/       settings, hashing, tokens, rate limits, permissions, errors
backend/scripts/
  seed.py       built-in roles and the first administrator
  cleanup.py    deletes expired rows
  demo_idp.py   a small OpenID Connect provider for local use
frontend/src/
  api/client.ts   one function for all calls: refresh, repeat, step-up
  components/     sign-in state, dialogs, form fields
  pages/          one file per area
```

## Sign-in

```mermaid
flowchart TB
    PW["Password"] --> F["auth_service.finish_login"]
    ML["Email link"] --> F
    OA["Google, GitHub"] --> F
    PK["Passkey"] --> F
    F --> A{"Active?"}
    A -->|"yes"| M{"Second step needed?"}
    M -->|"yes"| C["Challenge in Redis, then code"] --> S["session_service.create"]
    M -->|"no"| S
```

## Permission check

| Dependency in `api/deps.py` | Meaning |
|---|---|
| `Me` | A person with a live session. API keys are refused |
| `RecentLogin` | Proven within the last 10 minutes |
| `require("users:manage")` | Global permission, for the admin area |
| `org_access("projects:write")` | Membership, required two-step verification, role, and key scopes |

## API

| Path | Content |
|---|---|
| `/api/auth/...` | Sign-up, sign-in, refresh, links, passkeys, social login |
| `/api/me/...` | Profile, password, devices, two-step verification, activity |
| `/api/orgs/...` | Organizations, members, invitations, projects, API keys |
| `/api/invitations/...` | Looking at and accepting an invitation |
| `/api/admin/...` | Users, roles, audit log |
| `/api/whoami` | What an API key may do |

Expected errors have the form `{"code": "...", "message": "..."}`. The code stays the same, so programs can react to it. Unknown addresses and crashes give the standard answers of FastAPI.
