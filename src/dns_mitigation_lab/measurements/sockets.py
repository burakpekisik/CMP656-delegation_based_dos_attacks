"""Strict Linux namespace socket queue observations, with native fields rather than peak/byte claims."""

from __future__ import annotations

import re

SOCKET_PROBE = r"""
import json, os, time
tables = {}
for name in ['udp', 'udp6', 'tcp', 'tcp6']:
    with open('/proc/net/'+name) as f: tables[name] = f.read()
print(json.dumps({'tables': tables, 'wall': time.time(), 'monotonic': time.monotonic(),
                  'net_namespace': os.readlink('/proc/self/ns/net'),
                  'cpus': sorted(os.sched_getaffinity(0))}))
"""


def socket_queues(tables: dict[str, str]) -> dict:
    if set(tables) != {"udp", "udp6", "tcp", "tcp6"}:
        raise ValueError("Incomplete kernel socket table coverage")
    sockets, busy = [], []
    udp_listener = tcp_listener = False
    for name, text in tables.items():
        lines = text.splitlines()
        if not lines or not all(word in lines[0] for word in ("local_address", "tx_queue", "rx_queue")):
            raise ValueError("Missing kernel socket table header")
        for line in lines[1:]:
            fields = line.split()
            width = 32 if name.endswith("6") else 8
            endpoint = rf"[0-9A-Fa-f]{{{width}}}:([0-9A-Fa-f]{{4}})"
            if (
                len(fields) < 10
                or not re.fullmatch(r"\d+:", fields[0])
                or not re.fullmatch(endpoint, fields[1])
                or not re.fullmatch(endpoint, fields[2])
                or not re.fullmatch(r"[0-9A-Fa-f]{2}", fields[3])
                or not re.fullmatch(r"[0-9A-Fa-f]{8}:[0-9A-Fa-f]{8}", fields[4])
                or not re.fullmatch(r"[0-9A-Fa-f]{2}:[0-9A-Fa-f]{1,16}", fields[5])
                or not fields[9].isascii()
                or not fields[9].isdigit()
            ):
                raise ValueError("Unsupported/truncated kernel socket row")
            local, remote = (int(fields[i].rsplit(":", 1)[1], 16) for i in (1, 2))
            state = int(fields[3], 16)
            if name.startswith("tcp") and 53 not in (local, remote):
                continue
            tx, rx = (int(value, 16) for value in fields[4].split(":"))
            timer = int(fields[5].split(":")[0], 16)
            row = {
                "table": name,
                "local": fields[1],
                "remote": fields[2],
                "state": state,
                "tx_queue_raw": tx,
                "rx_queue_raw": rx,
                "timer_active": timer,
                "inode": int(fields[9]),
            }
            sockets.append(row)
            udp_listener |= name.startswith("udp") and local == 53
            tcp_listener |= name.startswith("tcp") and local == 53 and state == 10
            # TIME_WAIT is retained, not mistaken for pending DNS. Idle ESTABLISHED sockets can
            # remain pooled. Delayed-ACK/keepalive timers stay visible; retransmit/probe timers block.
            if name.startswith("udp"):
                pending = tx != 0 or rx != 0
            else:
                pending = state != 6 and (tx != 0 or rx != 0 or timer in (1, 4) or state not in (1, 7, 10))
            if pending:
                busy.append(row)
    if not udp_listener or not tcp_listener:
        raise ValueError("Socket snapshot lacks live DNS UDP/TCP listeners")
    return {
        "sockets": sockets,
        "busy": busy,
        "observed_queues_idle": not busy,
        "scope": "all namespace UDP; TCP endpoints with port53; IPv4 and IPv6",
        "semantics": "raw kernel queue/state/timer fields; not application messages or physical packets",
    }
