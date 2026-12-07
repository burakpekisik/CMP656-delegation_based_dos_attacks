"""Select a concrete adapter without changing native setting or cache semantics."""

from dns_mitigation_lab.config import HISTORICAL_RESOLVERS, ConfigError, ResolverConfig
from dns_mitigation_lab.resolvers.base import ResolverAdapter
from dns_mitigation_lab.resolvers.bind import BindAdapter, HistoricalBindAdapter
from dns_mitigation_lab.resolvers.hickory import HickoryAdapter
from dns_mitigation_lab.resolvers.knot import KnotAdapter
from dns_mitigation_lab.resolvers.powerdns import PowerDNSAdapter
from dns_mitigation_lab.resolvers.unbound import UnboundAdapter


def create_adapter(config: ResolverConfig, profile: str, cache: dict | None = None) -> ResolverAdapter:
    """`cache` is the CacheFlush arm's native cache setting; None keeps every other arm unchanged."""
    if config.family == "bind" and config.id in HISTORICAL_RESOLVERS:
        if cache is not None:
            raise ConfigError("Historical BIND controls have no cache-size setting")
        return HistoricalBindAdapter(config, profile)
    if config.family == "bind":
        return BindAdapter(config, profile, cache)
    if config.family == "unbound":
        return UnboundAdapter(config, profile, cache)
    if config.family == "knot":
        return KnotAdapter(config, profile, cache)
    if config.family == "hickory":
        return HickoryAdapter(config, profile, cache)
    if config.family == "powerdns":
        return PowerDNSAdapter(config, profile, cache)
    raise ConfigError(f"Unsupported resolver adapter: {config.family}")
