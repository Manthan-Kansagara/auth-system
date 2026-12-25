"""What is inside an access token, and three attacks that must fail."""

import base64
import json
import time

import jwt

KEY = "a-long-random-secret-of-at-least-32-bytes"


def check(token: str) -> str:
    try:
        claims = jwt.decode(token, KEY, algorithms=["HS256"], audience="api")
        return f"accepted, user {claims['sub']}"
    except jwt.InvalidTokenError as error:
        return f"refused: {type(error).__name__}"


token = jwt.encode({"sub": "42", "aud": "api", "exp": time.time() + 600}, KEY, algorithm="HS256")
header, payload, signature = token.split(".")


def decode(part: str) -> dict:
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


print("header: ", decode(header))
print("anyone can read the payload:", sorted(decode(payload)))
print("good token:       ", check(token))

changed = base64.urlsafe_b64encode(json.dumps({**decode(payload), "sub": "1"}).encode())
print("changed user id:  ", check(f"{header}.{changed.rstrip(b'=').decode()}.{signature}"))
print("alg none:         ", check(jwt.encode(decode(payload), None, algorithm="none")))
old = jwt.encode({"sub": "42", "aud": "api", "exp": time.time() - 1}, KEY, algorithm="HS256")
print("expired:          ", check(old))
