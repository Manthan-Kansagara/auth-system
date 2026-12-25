#!/bin/sh
# Run the browser tests against the Docker stack with a clean rate limiter and a new admin.
set -e
cd "$(dirname "$0")/.."
export ADMIN_EMAIL="admin-$(date +%s)@example.com" ADMIN_PASSWORD="local-test-only-pass"
docker compose exec -T redis redis-cli FLUSHDB
docker compose exec -T -e ADMIN_EMAIL -e ADMIN_PASSWORD api .venv/bin/python -m scripts.seed
cd frontend && BASE_URL=http://localhost:8080 npx playwright test "$@"
