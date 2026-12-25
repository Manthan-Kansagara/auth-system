"""A fixed-window rate limit. The real one keeps its counters in Redis."""

import math

counters: dict[tuple[str, int], int] = {}


def allowed(key: str, now: float, limit: int = 5, window: int = 900) -> bool:
    slot = (key, int(now // window))
    counters[slot] = counters.get(slot, 0) + 1
    return counters[slot] <= limit


print("6 guesses at once:", [allowed("ann|1.2.3.4", now=0) for _ in range(6)])
print("another address:  ", allowed("ann|5.6.7.8", now=0))
print("15 minutes later: ", allowed("ann|1.2.3.4", now=900))

per_day = 8 * (24 * 3600 // 900)  # 8 tries in 15 minutes
chance = 3 / 1_000_000  # 3 time steps are accepted
days = math.log(0.5) / (per_day * math.log(1 - chance))
print(f"6-digit code: {per_day} tries a day, 50% chance to guess it after {days:.0f} days")
