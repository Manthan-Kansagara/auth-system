"""Why passwords need a slow, salted hash."""

import hashlib
import time

from pwdlib import PasswordHash
from pwdlib.hashers.argon2 import Argon2Hasher

password = "correct horse battery"  # noqa: S105 - only an example
hasher = PasswordHash((Argon2Hasher(),))

first, second = hasher.hash(password), hasher.hash(password)
print("format:        ", first[:30] + "...")
print("same password, same hash?", first == second)  # False: each hash has its own random salt
print("verify right:  ", hasher.verify(password, first))
print("verify wrong:  ", hasher.verify("Correct horse battery", first))

start = time.perf_counter()
for _ in range(100_000):
    hashlib.sha256(password.encode()).hexdigest()
sha = (time.perf_counter() - start) / 100_000

start = time.perf_counter()
for _ in range(5):
    hasher.verify(password, first)
argon = (time.perf_counter() - start) / 5
print(f"Argon2 is more than 1000 times slower than SHA-256: {argon / sha > 1000}")
