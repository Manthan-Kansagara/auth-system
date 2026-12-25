import logging
from collections.abc import Awaitable, Callable

import redis
from fastapi import APIRouter, BackgroundTasks, FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy import text

from app.api import admin, auth, me, organizations
from app.api.deps import Db
from app.core import store
from app.core.config import settings
from app.core.errors import AppError

logger = logging.getLogger("app")

HEADERS = {
    "Cache-Control": "no-store",  # answers contain tokens and personal data
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}


def _error(
    status: int,
    code: str,
    message: str,
    headers: dict[str, str] | None = None,
    tasks: BackgroundTasks | None = None,
) -> Response:
    body = {"code": code, "message": message}
    return JSONResponse(body, status, headers=headers, background=tasks)


def create_app() -> FastAPI:
    docs = not settings.is_production
    app = FastAPI(
        title=f"{settings.app_name} API",
        version="1.0.0",
        docs_url="/api/docs" if docs else None,
        redoc_url=None,
        openapi_url="/api/openapi.json" if docs else None,
    )

    @app.middleware("http")
    async def protect(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        # Browsers always add Origin to a POST from another site, and a page cannot fake it.
        origin = request.headers.get("origin")
        if request.method not in ("GET", "HEAD") and origin not in (None, settings.frontend_url):
            return _error(403, "bad_origin", "Request from another site refused")
        response = await call_next(request)
        response.headers.update(HEADERS)
        return response

    @app.exception_handler(AppError)
    async def expected(request: Request, error: AppError) -> Response:
        tasks = getattr(request.state, "tasks", None)
        return _error(error.status, error.code, error.message, error.headers, tasks)

    @app.exception_handler(RequestValidationError)
    async def invalid(_: Request, error: RequestValidationError) -> Response:
        # The default answer repeats the input, which here can be a password.
        first = error.errors()[0]
        field = ".".join(str(part) for part in first["loc"][1:]) or "request"
        message = first["msg"].removeprefix("Value error, ")
        return _error(422, "invalid_input", f"{field}: {message}")

    @app.exception_handler(redis.RedisError)
    async def redis_down(_: Request, error: redis.RedisError) -> Response:
        # Without rate limits, passwords and codes could be guessed. Better to be closed.
        logger.error("redis is unavailable: %s", type(error).__name__)
        return _error(503, "unavailable", "Temporarily unavailable. Try again soon")

    api = APIRouter(prefix="/api")
    for module in (auth, me, organizations, admin):
        api.include_router(module.router)

    @api.get("/health", tags=["health"])
    def health(db: Db) -> dict[str, str]:
        db.execute(text("SELECT 1"))
        store.client.ping()
        return {"status": "ok"}

    app.include_router(api)
    return app


app = create_app()
