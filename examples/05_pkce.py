"""PKCE: a stolen authorization code is useless without the verifier."""

import base64
import hashlib
import secrets


def challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode()).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


# Test values from RFC 7636, appendix B
known = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
print("matches the RFC:", challenge(known) == "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")

verifier = secrets.token_urlsafe(32)  # stays in our server
codes = {"code-123": challenge(verifier)}  # the provider remembers only the challenge


def exchange(code: str, sent_verifier: str) -> str:
    expected = codes.get(code)
    if expected is None or challenge(sent_verifier) != expected:
        return "invalid_grant"
    del codes[code]  # a code works once
    return "tokens"


print("thief with the code:  ", exchange("code-123", "a guess"))
print("our server:           ", exchange("code-123", verifier))
print("our server, again:    ", exchange("code-123", verifier))
