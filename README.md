# Auth System

[![CI](https://github.com/Manthan-Kansagara/auth-system/actions/workflows/ci.yml/badge.svg)](https://github.com/Manthan-Kansagara/auth-system/actions/workflows/ci.yml)

Complete authentication and authorization, as you know it from real products: sign-up to passkeys, organizations with roles, API keys, an admin area and an audit log. Built with FastAPI, React, PostgreSQL and Redis, with study notes that explain every flow.

| Sign in | Security settings |
|---|---|
| ![Sign-in page](docs/images/login.png) | ![Security settings](docs/images/security.png) |

## Features

**Signing in**
- Sign-up with email verification. No account exists before the address is proven
- Password (Argon2id, breach check), email link, Google, GitHub, passkeys
- Two-step verification with an authenticator app and backup codes
- Password reset, change of email address, account deletion

**Sessions**
- 10-minute access token in memory, rotating refresh token in an `HttpOnly` cookie
- A copied refresh token is detected, and the session is closed
- List of devices; end one or all others, with immediate effect
- Sensitive actions ask for a fresh proof

**Permissions**
- Organizations with owner, admin, member and viewer, invitations by email, required two-step verification
- API keys with scopes and expiry, bound to one organization
- Global roles made of permissions, managed in the admin area
- Protection against raising your own rights

**Operation**
- Audit log for people, organizations and administrators
- Rate limits per account and address, warning mails for security events

## Run it

You need Docker.

```bash
docker compose --profile app up -d --build
```

| Address | What |
|---|---|
| http://localhost:8080 | The app |
| http://localhost:8025 | All emails that the app sends (Mailpit) |

"Continue with Demo provider" is a small identity provider in this repository, so social login works without a Google account. To get an administrator, copy `.env.example` to `.env`, set `ADMIN_EMAIL` and `ADMIN_PASSWORD`, and start again. The admin area asks for two-step verification first.

## Develop

You need Python 3.12 with [uv](https://docs.astral.sh/uv/), and Node.js 22.

```bash
docker compose up -d db redis mail

cd backend
uv sync
uv run alembic upgrade head
uv run python -m scripts.seed
uv run uvicorn app.main:app --reload

cd frontend        # in a second terminal
npm ci
npm run dev        # http://localhost:5173
```

The API documentation is at http://localhost:8000/api/docs. It works only here: in the Docker version, the Content Security Policy blocks its scripts.

## Tests

| Part | Command | Needs |
|---|---|---|
| API, 102 tests | `cd backend && uv run pytest` | `db` and `redis` containers |
| API client, 11 tests | `cd frontend && npm test` | nothing |
| Whole product, 13 browser tests | `sh scripts/e2e.sh` | the full stack, Chrome |

`e2e.sh` empties the local Redis, so that the rate limits start from zero, and creates a new administrator.

## Google and GitHub

Create an OAuth app at the provider, use this callback address, and put the id and the secret into `.env`:

```text
http://localhost:8080/api/auth/oauth/google/callback
http://localhost:8080/api/auth/oauth/github/callback
```

The buttons appear as soon as the values are set.

## Production

`docker-compose.yml` is for local use. For a real server, set these values:

| Variable | Value |
|---|---|
| `APP_ENV` | `production`. The API then refuses to start with unsafe settings |
| `JWT_SECRET`, `ENCRYPTION_KEY` | New random values, see `.env.example` |
| `FRONTEND_URL` | Your `https://` address |
| `DATABASE_URL`, `REDIS_URL` | Your servers |
| `SMTP_*`, `MAIL_FROM` | Your mail service |
| `TRUSTED_PROXY` | Address range of the load balancer in front of nginx |

Run `python -m scripts.cleanup` once a day to delete expired rows.

## Limits

- Google and GitHub login are tested with the demo provider and simulated answers of the GitHub API, not with real accounts of these providers.
- It has not been checked by an outside security firm, and it has not run with real users.
- Not included: SAML, SCIM, CAPTCHA, data export. The last chapters of the handbook explain when they are needed.

## Read more

- [Study notes](notes): handbook, interview answers, visual guide and cheat sheet, as Markdown, Word and PDF
- [Examples](examples): nine small programs, one idea each
- [Architecture](docs/ARCHITECTURE.md): parts, folders, API
- [Decisions](DECISIONS.md): what was chosen, and what it costs
