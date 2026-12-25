from typing import Annotated, Any

from fastapi import APIRouter, Cookie, Response
from fastapi.responses import RedirectResponse

from app.api.deps import Ctx, Db, Me, RecentLogin
from app.core.config import settings
from app.core.context import REFRESH_COOKIE
from app.core.errors import AppError
from app.schemas.auth import (
    EmailIn,
    LoginIn,
    LoginOut,
    MfaIn,
    PasskeyLoginIn,
    PasskeyOptionsOut,
    ProviderOut,
    SignupIn,
    TokenIn,
    TokenPasswordIn,
    UrlOut,
)
from app.services import (
    account_service,
    auth_service,
    oauth_service,
    passkey_service,
    session_service,
)
from app.services.auth_service import LoginResult, MfaNeeded
from app.services.session_service import Tokens

router = APIRouter(prefix="/auth", tags=["auth"])

OAUTH_COOKIE = "oauth_browser"
COOKIE_PATH = "/api/auth"  # the browser sends the cookies nowhere else


def set_session_cookie(response: Response, tokens: Tokens) -> None:
    response.set_cookie(
        REFRESH_COOKIE,
        tokens.refresh_token,
        # Without max_age the cookie disappears when the browser closes.
        max_age=settings.session_days * 86400 if tokens.remember else None,
        path=COOKIE_PATH,
        httponly=True,  # JavaScript cannot read it
        secure=settings.is_production,
        samesite="strict",  # other sites cannot make the browser send it
    )


def _reply(response: Response, result: LoginResult) -> LoginOut:
    if isinstance(result, MfaNeeded):
        return LoginOut(status="mfa_required", mfa_token=result.mfa_token)
    set_session_cookie(response, result)
    return LoginOut(status="ok", access_token=result.access_token)


@router.post("/signup", status_code=202)
def signup(body: SignupIn, db: Db, ctx: Ctx) -> None:
    auth_service.signup(db, ctx, body.email, body.name, body.password)


@router.post("/verify-email")
def verify_email(body: TokenPasswordIn, response: Response, db: Db, ctx: Ctx) -> LoginOut:
    return _reply(response, auth_service.confirm_signup(db, ctx, body.token, body.password))


@router.post("/login")
def login(body: LoginIn, response: Response, db: Db, ctx: Ctx) -> LoginOut:
    result = auth_service.login(db, ctx, body.email, body.password, body.remember)
    return _reply(response, result)


@router.post("/mfa")
def mfa(body: MfaIn, response: Response, db: Db, ctx: Ctx) -> LoginOut:
    return _reply(response, auth_service.complete_mfa(db, ctx, body.mfa_token, body.code))


@router.post("/refresh")
def refresh(
    response: Response, db: Db, ctx: Ctx, refresh_token: Annotated[str | None, Cookie()] = None
) -> LoginOut:
    if not refresh_token:
        raise AppError(401, "not_signed_in", "Sign in first")
    return _reply(response, session_service.refresh(db, ctx, refresh_token))


@router.post("/logout", status_code=204)
def logout(
    response: Response, db: Db, ctx: Ctx, refresh_token: Annotated[str | None, Cookie()] = None
) -> None:
    if refresh_token:
        session_service.logout(db, ctx, refresh_token)
    response.delete_cookie(REFRESH_COOKIE, path=COOKIE_PATH)


@router.post("/magic-link", status_code=202)
def request_magic_link(body: EmailIn, db: Db, ctx: Ctx) -> None:
    auth_service.request_magic_link(db, ctx, body.email)


@router.post("/magic-link/verify")
def use_magic_link(body: TokenIn, response: Response, db: Db, ctx: Ctx) -> LoginOut:
    return _reply(response, auth_service.use_magic_link(db, ctx, body.token))


@router.post("/forgot-password", status_code=202)
def forgot_password(body: EmailIn, db: Db, ctx: Ctx) -> None:
    auth_service.request_password_reset(db, ctx, body.email)


@router.post("/reset-password", status_code=204)
def reset_password(body: TokenPasswordIn, db: Db, ctx: Ctx) -> None:
    auth_service.reset_password(db, ctx, body.token, body.password)


@router.post("/confirm-email-change", status_code=204)
def confirm_email_change(body: TokenIn, db: Db, ctx: Ctx) -> None:
    account_service.confirm_email_change(db, ctx, body.token)


# --- passkeys ----------------------------------------------------------------


@router.post("/passkey/options", response_model=PasskeyOptionsOut)
def passkey_options(ctx: Ctx) -> Any:
    return passkey_service.login_options(ctx)


@router.post("/passkey/verify")
def passkey_login(body: PasskeyLoginIn, response: Response, db: Db, ctx: Ctx) -> LoginOut:
    result = passkey_service.login(db, ctx, body.challenge_id, body.credential, body.remember)
    return _reply(response, result)


# --- social login ------------------------------------------------------------


def _set_oauth_cookie(response: Response, value: str) -> None:
    response.set_cookie(
        OAUTH_COOKIE,
        value,
        max_age=600,
        path=COOKIE_PATH,
        httponly=True,
        secure=settings.is_production,
        samesite="lax",  # "strict" would drop it on the way back from the provider
    )


@router.get("/oauth/providers", response_model=list[ProviderOut])
def list_providers() -> Any:
    return list(oauth_service.providers().values())


@router.get("/oauth/{provider}/start")
def oauth_start(provider: str, ctx: Ctx) -> RedirectResponse:
    url, browser = oauth_service.start(ctx, provider)
    response = RedirectResponse(url, status_code=302)
    _set_oauth_cookie(response, browser)
    return response


@router.post("/oauth/{provider}/link", dependencies=[RecentLogin])
def oauth_link(provider: str, me: Me, response: Response, ctx: Ctx) -> UrlOut:
    url, browser = oauth_service.start(ctx, provider, link_to=me.session)
    _set_oauth_cookie(response, browser)
    return UrlOut(url=url)


@router.get("/oauth/{provider}/callback")
def oauth_callback(
    provider: str,
    db: Db,
    ctx: Ctx,
    code: str = "",
    state: str = "",
    oauth_browser: Annotated[str, Cookie()] = "",
) -> RedirectResponse:
    """The browser arrives here from the provider, so every answer is a redirect."""
    page = "/login"
    try:
        flow = oauth_service.take_flow(provider, state, oauth_browser)
        if flow["link_session"]:
            page = "/settings/security"
        result = oauth_service.finish(db, ctx, provider, code, flow)
    except AppError as error:
        if error.code == "session_ended":
            page = "/login"
        response = RedirectResponse(f"{settings.frontend_url}{page}?error={error.code}", 303)
    else:
        if result is None:
            response = RedirectResponse(f"{settings.frontend_url}/settings/security", 303)
        elif isinstance(result, Tokens):
            response = RedirectResponse(settings.frontend_url, 303)
            set_session_cookie(response, result)
        else:
            url = f"{settings.frontend_url}/login/verify#token={result.mfa_token}"
            response = RedirectResponse(url, 303)
    response.delete_cookie(OAUTH_COOKIE, path=COOKIE_PATH)
    return response
