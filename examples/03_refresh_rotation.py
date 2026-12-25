"""Refresh token rotation, and how reuse reveals a thief."""

import hashlib
import secrets

used: dict[str, bool] = {}  # hash of token -> was it used?
session_active = True


def digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def issue() -> str:
    token = secrets.token_urlsafe(32)
    used[digest(token)] = False  # the token itself is never stored
    return token


def refresh(token: str) -> str | None:
    global session_active
    key = digest(token)
    if not session_active or key not in used:
        return None
    if used[key]:
        session_active = False  # two people hold this token: end the session for both
        print("   reuse found, session closed")
        return None
    used[key] = True
    return issue()


cookie = issue()
stolen = cookie  # malware copies the cookie
print("1. owner refreshes:      ", "ok" if (cookie := refresh(cookie)) else "refused")
print("2. thief uses the old one:", end="\n")
print("  ", "ok" if refresh(stolen) else "refused")
print("3. owner refreshes again:", "ok" if refresh(cookie) else "refused, must sign in")
