"""A tiny OpenID Connect provider for local use: it plays the part of Google.

It lets you sign in as anyone, so it must never run in production. The API refuses to
start in production when it is configured.
"""

import base64
import hashlib
import html
import json
import secrets
import time
from typing import Annotated, Any
from urllib.parse import urlencode

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI, Form, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse

app = FastAPI(title="Demo identity provider")
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
CODES: dict[str, dict[str, str]] = {}
CLIENT_ID, CLIENT_SECRET = "auth-system", "demo-secret"  # noqa: S105
ISSUER = "http://localhost:8090"
ALLOWED_REDIRECTS = {
    f"http://localhost:{port}/api/auth/oauth/demo/callback" for port in (5173, 8080)
}


@app.get("/authorize", response_class=HTMLResponse)
def authorize(
    client_id: str, redirect_uri: str, state: str, code_challenge: str, nonce: str
) -> str:
    # An open redirect here would hand codes to attackers.
    if client_id != CLIENT_ID or redirect_uri not in ALLOWED_REDIRECTS:
        raise HTTPException(400, "unknown client or redirect address")
    hidden = "".join(
        f'<input type="hidden" name="{name}" value="{html.escape(value)}">'
        for name, value in {
            "redirect_uri": redirect_uri,
            "state": state,
            "code_challenge": code_challenge,
            "nonce": nonce,
        }.items()
    )
    return f"""<!doctype html><title>Demo provider</title>
<body style="font:16px system-ui;max-width:22rem;margin:4rem auto">
<h1>Demo provider</h1><p>Stands in for Google. Sign in as anyone.</p>
<form method="post" action="/approve">{hidden}
<p><label>Email<br><input name="email" type="email" required value="demo@example.com"></label></p>
<p><label>Name<br><input name="name" required value="Demo Person"></label></p>
<button>Allow</button></form></body>"""


@app.post("/approve")
def approve(
    redirect_uri: Annotated[str, Form()],
    state: Annotated[str, Form()],
    code_challenge: Annotated[str, Form()],
    nonce: Annotated[str, Form()],
    email: Annotated[str, Form()],
    name: Annotated[str, Form()],
) -> RedirectResponse:
    if redirect_uri not in ALLOWED_REDIRECTS:
        raise HTTPException(400, "unknown redirect address")
    code = secrets.token_urlsafe(24)
    CODES[code] = {
        "redirect_uri": redirect_uri,
        "code_challenge": code_challenge,
        "nonce": nonce,
        "email": email.lower(),
        "name": name,
    }
    return RedirectResponse(f"{redirect_uri}?{urlencode({'code': code, 'state': state})}", 303)


@app.post("/token")
def token(
    code: Annotated[str, Form()],
    redirect_uri: Annotated[str, Form()],
    client_id: Annotated[str, Form()],
    client_secret: Annotated[str, Form()],
    code_verifier: Annotated[str, Form()],
) -> dict[str, str]:
    grant = CODES.pop(code, None)  # a code works once
    digest = hashlib.sha256(code_verifier.encode()).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
    if (
        grant is None
        or (client_id, client_secret) != (CLIENT_ID, CLIENT_SECRET)
        or redirect_uri != grant["redirect_uri"]
        or challenge != grant["code_challenge"]
    ):
        raise HTTPException(400, "invalid_grant")
    claims = {
        "iss": ISSUER,
        "aud": CLIENT_ID,
        "sub": hashlib.sha256(grant["email"].encode()).hexdigest()[:20],
        "email": grant["email"],
        "email_verified": True,
        "name": grant["name"],
        "nonce": grant["nonce"],
        "iat": int(time.time()),
        "exp": int(time.time()) + 300,
    }
    id_token = jwt.encode(claims, KEY, algorithm="RS256", headers={"kid": "demo"})
    return {"token_type": "Bearer", "access_token": secrets.token_urlsafe(24), "id_token": id_token}


@app.get("/jwks")
def jwks() -> dict[str, list[dict[str, Any]]]:
    key = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(KEY.public_key()))
    return {"keys": [{**key, "kid": "demo", "alg": "RS256", "use": "sig"}]}
