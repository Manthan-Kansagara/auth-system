# Practical examples

Small programs, one idea each. They match the chapters of the [handbook](../notes/handbook.md).

```bash
cd backend
uv sync
uv run python ../examples/01_password_hashing.py
```

| File | Shows | Chapter |
|---|---|---|
| `01_password_hashing.py` | Argon2id, salt, why SHA-256 is too fast | 5 |
| `02_jwt.py` | Reading a token, and three ways in which a bad one is refused | 7 |
| `03_refresh_rotation.py` | How a stolen refresh token is noticed | 7 |
| `04_totp.py` | Authenticator codes in a few lines, compared with the RFC | 9 |
| `05_pkce.py` | Why a stolen OAuth code is useless | 11 |
| `06_rate_limit.py` | Counting attempts, and how long guessing would take | 6, 9 |
| `07_permissions.py` | Roles, ownership and API key scopes in one check | 13, 14 |
| `08_passkey.py` | Why a fake site cannot use a passkey | 10 |
| `09_api_tour.py` | The real API from signup to API key | all |

The first eight need no server. They are simplified on purpose; the real code is in `backend/app`. The API tour needs the running product: `docker compose --profile app up -d --build`.
