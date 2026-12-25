"""The idea of a passkey: sign a challenge together with the site's address."""

import json
import secrets

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

SITE = "https://app.example"
private_key = ec.generate_private_key(ec.SECP256R1())  # never leaves the device
public_key = private_key.public_key()  # all that the server stores


def device_signs(challenge: str, origin: str) -> tuple[bytes, bytes]:
    data = json.dumps({"challenge": challenge, "origin": origin}).encode()  # browser fills origin
    return data, private_key.sign(data, ec.ECDSA(hashes.SHA256()))


def server_accepts(challenge: str, data: bytes, signature: bytes) -> str:
    try:
        public_key.verify(signature, data, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return "refused: bad signature"
    seen = json.loads(data)
    if seen["origin"] != SITE:
        return f"refused: signed for {seen['origin']}"
    return "signed in" if seen["challenge"] == challenge else "refused: old challenge"


challenge = secrets.token_urlsafe(16)
print("real site:    ", server_accepts(challenge, *device_signs(challenge, SITE)))
fake = device_signs(challenge, "https://app-example.evil")
print("phishing site:", server_accepts(challenge, *fake))
print("replay:       ", server_accepts("a new challenge", *device_signs(challenge, SITE)))
data, signature = device_signs(challenge, SITE)
print("changed data: ", server_accepts(challenge, data + b" ", signature))
