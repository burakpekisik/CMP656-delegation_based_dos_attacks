"""Raw Linux queue fields are not message counts, and missing listeners are not idle."""

import pytest

from dns_mitigation_lab.measurements.sockets import socket_queues

HEADER = "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n"


def row(local=53, remote=0, state=7, tx=0, rx=0, timer=0, *, v6=False):
    address = "0" * (32 if v6 else 8)
    return (
        f"0: {address}:{local:04X} {address}:{remote:04X} {state:02X} "
        f"{tx:08X}:{rx:08X} {timer:02X}:00000000 00000000 0 0 123 1\n"
    )


def tables():
    return {"udp": HEADER + row(), "tcp": HEADER + row(state=10), "udp6": HEADER, "tcp6": HEADER}


def test_live_listener_and_idle_pool_are_observed_without_losing_raw_states():
    raw = tables()
    raw["tcp"] += row(local=40000, remote=53, state=1, timer=2)
    raw["tcp"] += row(local=40001, remote=53, state=6, timer=3)
    result = socket_queues(raw)
    assert result["observed_queues_idle"] and len(result["sockets"]) == 4
    assert result["sockets"][-1]["state"] == 6


@pytest.mark.parametrize(
    "change", ["udp-rx", "udp-tx", "tcp-rx", "tcp-tx", "retransmit", "syn", "probe", "ipv6"]
)
def test_queued_data_and_pending_transport_block_idle(change):
    raw = tables()
    if change.startswith("udp"):
        raw["udp"] += row(local=40000, rx=int(change.endswith("rx")), tx=int(change.endswith("tx")))
    elif change == "ipv6":
        raw["udp6"] += row(local=40000, rx=1, v6=True)
    else:
        raw["tcp"] += row(
            local=40000,
            remote=53,
            state=2 if change == "syn" else 1,
            tx=int(change == "tcp-tx"),
            rx=int(change == "tcp-rx"),
            timer=1 if change == "retransmit" else 4 if change == "probe" else 0,
        )
    assert socket_queues(raw)["busy"] and not socket_queues(raw)["observed_queues_idle"]


@pytest.mark.parametrize("change", ["missing", "empty", "truncated", "no-udp", "no-tcp"])
def test_missing_tables_rows_or_listeners_are_never_idle(change):
    raw = tables()
    if change == "missing":
        del raw["udp6"]
    elif change == "empty":
        raw["udp6"] = ""
    elif change == "truncated":
        raw["udp"] += "0: incomplete\n"
    else:
        raw["udp" if change == "no-udp" else "tcp"] = HEADER
    with pytest.raises(ValueError):
        socket_queues(raw)
