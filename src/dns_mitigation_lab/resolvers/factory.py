"""Select a concrete adapter without changing native setting or cache semantics."""

from dns_mitigation_lab.config import HISTORICAL_RESOLVERS, ConfigError, ResolverConfig
from dns_mitigation_lab.resolvers.base import ResolverAdapter
from dns_mitigation_lab.resolvers.bind import BindAdapter, HistoricalBindAdapter
from dns_mitigation_lab.resolvers.hickory import HickoryAdapter
from dns_mitigation_lab.resolvers.knot import KnotAdapter
from dns_mitigation_lab.resolvers.powerdns import PowerDNSAdapter
from dns_mitigation_lab.resolvers.unbound import UnboundAdapter


def create_adapter(config: ResolverConfig, profile: str) -> ResolverAdapter:
    if config.family == "bind" and config.id in HISTORICAL_RESOLVERS:
        return HistoricalBindAdapter(config, profile)
    if config.family == "bind":
        return BindAdapter(config, profile)
    if config.family == "unbound":
        return UnboundAdapter(config, profile)
    if config.family == "knot":
        return KnotAdapter(config, profile)
    if config.family == "hickory":
        return HickoryAdapter(config, profile)
    if config.family == "powerdns":
        return PowerDNSAdapter(config, profile)
    raise ConfigError(f"Unsupported resolver adapter: {config.family}")
