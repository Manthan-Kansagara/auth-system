"""Authenticator app codes by hand (RFC 6238), compared with the pyotp library."""

import base64
import hashlib
import hmac
import struct

import pyotp


def totp(secret: str, seconds: int) -> str:
    step = seconds // 30  # both sides count 30-second steps since 1970
    mac = hmac.new(base64.b32decode(secret), struct.pack(">Q", step), hashlib.sha1).digest()
    start = mac[-1] & 0x0F  # the last 4 bits choose where to read
    number = struct.unpack(">I", mac[start : start + 4])[0] & 0x7FFFFFFF
    return f"{number % 1_000_000:06d}"


secret = base64.b32encode(b"12345678901234567890").decode()  # test secret of the RFC
for moment in (59, 1111111109, 2000000000):
    ours, library = totp(secret, moment), pyotp.TOTP(secret).at(moment)
    print(moment, ours, "same as pyotp:", ours == library)
print("same step, same code:", totp(secret, 60) == totp(secret, 89))
print("next step, new code: ", totp(secret, 89) != totp(secret, 90))
print(pyotp.TOTP(secret).provisioning_uri("ann@example.com", issuer_name="Demo"))
