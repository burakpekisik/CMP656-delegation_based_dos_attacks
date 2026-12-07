"""Optional native cache-size settings for the CacheFlush extension arm (ADR 0044).

A setting is a dict of native knob -> integer in the resolver's own unit; an empty or missing setting
leaves every knob unset (the native default). Nothing here normalizes units across resolvers.
"""

from dns_mitigation_lab.config import CACHE_KNOBS, ConfigError


def checked_cache(resolver_id: str, cache: dict | None) -> dict | None:
    """None means the arm does not use cache settings at all (older arms keep their exact outputs)."""
    if cache is None:
        return None
    cache = dict(cache)
    allowed = CACHE_KNOBS.get(resolver_id, ())
    if set(cache) - set(allowed) or any(type(v) is not int or v < 1 for v in cache.values()):
        raise ConfigError(f"Unsupported native cache setting for {resolver_id}: {sorted(cache)}")
    return cache


def size_to_bytes(text: str) -> int:
    """Parse a BIND/Unbound style size (plain, K, M, G; case-insensitive) into bytes."""
    text = text.strip().rstrip(";")
    units = {"k": 1024, "m": 1024**2, "g": 1024**3}
    if text[-1:].lower() in units:
        return int(text[:-1]) * units[text[-1].lower()]
    return int(text)
