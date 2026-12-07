"""Native activity snapshots outside measurement windows; zero gauges never certify full drain."""

from __future__ import annotations

import hashlib
import json
import re
import time
from pathlib import Path

from dns_mitigation_lab.resolvers.base import Execute, ResolverAdapter

# Read only two native worker expressions through the pinned single-worker control socket.
# Binary control framing is a four-byte network-order length followed by the native reply.
KNOT_ACTIVITY = r"""
import glob, json, os, socket, stat, struct, sys
def exact(s, n):
    data = b''
    while len(data) < n:
        part = s.recv(n-len(data))
        if not part: raise RuntimeError('Truncated native control reply')
        data += part
    return data
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
    s.settimeout(2)
    paths = [p for p in glob.glob(sys.argv[1]+'/*') if stat.S_ISSOCK(os.stat(p).st_mode)]
    if (len(paths) != 1 or not os.path.basename(paths[0]).isascii()
            or not os.path.basename(paths[0]).isdigit()):
        raise RuntimeError('Expected exactly one native worker control socket')
    s.connect(paths[0])
    peer_pid = struct.unpack('3i', s.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[0]
    if exact(s, 2) != b'> ': raise RuntimeError('Unexpected native control prompt')
    s.sendall(b'__binary\n')
    replies = {}
    for expression in ['worker.pid', 'worker.stats().concurrent']:
        s.sendall((expression+'\n').encode('ascii'))
        n = struct.unpack('!I', exact(s, 4))[0]
        if not 0 < n <= 65536: raise RuntimeError('Invalid native control reply length')
        replies[expression] = exact(s, n).decode('ascii')
    print(json.dumps({'socket': paths[0], 'peer_pid': peer_pid, 'replies': replies}))
"""


def unsigned(text: str) -> int:
    if not isinstance(text, str) or not re.fullmatch(r"\d+\s*", text):
        raise ValueError("Native activity gauge is missing, negative or ambiguous")
    return int(text)


def bind_activity(status: str, dump: str, version: str) -> dict:
    current = re.findall(r"(?m)^recursive clients: (\d+)/\d+/\d+\s*$", status)
    markers = list(re.finditer(r"(?m)^; Active fetch domains \[view: ([^\]]+)\]$", dump))
    views = [m[1] for m in markers]
    if (
        len(current) != 1
        or dump.count("; Recursing Queries") != 1
        or "_default" not in views
        or len(views) != len(set(views))
        or not set(views) <= {"_default", "_bind"}
        or dump.count("; Active fetch domains") != len(views)
        or not dump.rstrip().endswith("; Dump complete")
    ):
        raise ValueError("Incomplete/unsupported native BIND recursion snapshot")
    clients = dump[: markers[0].start()]
    gauges = {"recursive clients": int(current[0])}
    by_view = {}
    for i, marker in enumerate(markers):
        end = markers[i + 1].start() if i + 1 < len(markers) else len(dump)
        rows = [line for line in dump[marker.end() : end].splitlines() if line and not line.startswith(";")]
        native = bind_fetch_rows(rows, version)
        by_view[marker[1]] = native
        for name, value in native.items():
            gauges[name] = gauges.get(name, 0) + value
    return {
        "gauges": gauges,
        "views": by_view,
        "recursing_client_rows": sum(bool(s) and not s.startswith(";") for s in clients.splitlines()),
    }


def bind_fetch_rows(rows: list[str], version: str) -> dict:
    if version.startswith(("9.16.", "9.18.")):
        total = 0
        for line in rows:
            match = re.fullmatch(r"\S+: (\d+) active \(\d+ spilled, \d+ allowed\)", line)
            if match is None:
                raise ValueError("Unsupported BIND 9.16/9.18 fetch-domain row")
            total += int(match[1])
        return {"active fetch-domain count": total}
    elif version.startswith("9.20."):
        limits = [line for line in rows if line.startswith("clients-per-query:")]
        if len(limits) != 1 or not re.fullmatch(r"clients-per-query: \d+/\d+/\d+", limits[0]):
            raise ValueError("BIND fetch snapshot lacks its native header")
        active = queries = 0
        for line in (line for line in rows if line != limits[0]):
            match = re.fullmatch(
                r"\S+/\S+ \((done|active|cloned)\), 0x[0-9a-f]+: started .+, "
                r"fetches: \d+ active \(\d+ allowed, \d+ dropped(?:, spilled)?\), "
                r"queries: (\d+), timer .+",
                line,
            )
            if match is None:
                raise ValueError("Unsupported BIND 9.20 fetch-context row")
            active += match[1] != "done"
            queries += int(match[2])
        return {"fetch contexts not done": active, "fetch-context queries": queries}
    else:
        raise ValueError("Unsupported BIND activity version")


def unbound_activity(output: str) -> dict:
    gauges = {}
    for key in ("all", "user", "replies"):
        for prefix in ("thread0", "total"):
            name = prefix + ".requestlist.current." + key
            found = re.findall(rf"(?m)^{re.escape(name)}=(\d+)\s*$", output)
            if len(found) != 1:
                raise ValueError("Missing/ambiguous Unbound activity gauge")
            gauges[name] = int(found[0])
        if gauges["thread0.requestlist.current." + key] != gauges["total.requestlist.current." + key]:
            raise ValueError("Unbound activity requires the verified single-thread topology")
    if set(re.findall(r"(?m)^(thread\d+)\.requestlist\.current\.all=", output)) != {"thread0"}:
        raise ValueError("Unexpected Unbound worker coverage")
    if gauges["total.requestlist.current.user"] > gauges["total.requestlist.current.all"]:
        raise ValueError("Unbound user request count exceeds all request states")
    return {"gauges": gauges}


def knot_activity(output: str, control_dir: str = "/run/knot-resolver/control") -> dict:
    data = json.loads(output)
    if (
        Path(data["socket"]).parent != Path(control_dir)
        or not Path(data["socket"]).name.isascii()
        or not Path(data["socket"]).name.isdigit()
        or set(data["replies"]) != {"worker.pid", "worker.stats().concurrent"}
    ):
        raise ValueError("Unexpected Knot worker activity identity")
    pid = unsigned(data["replies"]["worker.pid"])
    if pid <= 0 or type(data["peer_pid"]) is not int or pid != data["peer_pid"]:
        raise ValueError("Missing native Knot worker PID")
    return {
        "gauges": {"worker.stats().concurrent": unsigned(data["replies"]["worker.stats().concurrent"])},
        "worker_pid": pid,
    }


# Hickory has no native pending-work gauge (ADR 0039). Its resolver-specific rule samples the
# kernel task states of the daemon: idle means every task sleeps; it is never a native zero gauge.
HICKORY_TASK_STATES = (
    "pid=$(cat /tmp/hickory.pid) && echo pid=$pid && for f in /proc/$pid/task/*/stat; do "
    "sed 's/^[0-9]* (.*) \\([A-Za-z]\\) .*/state=\\1/' $f; done"
)


def hickory_activity(output: str) -> dict:
    pids = re.findall(r"(?m)^pid=(\d+)$", output)
    states = re.findall(r"(?m)^state=([A-Za-z])$", output)
    if len(pids) != 1 or not states:
        raise ValueError("Incomplete Hickory task-state sample")
    return {
        "gauges": {},
        "native_gauges": "unavailable",
        "worker_pid": int(pids[0]),
        "task_states": "".join(sorted(states)),
        "resolver_specific_idle": all(state in "SI" for state in states),
        "observed_all_gauges_zero": None,
    }


def native_idle(activity: dict) -> bool:
    """Idle flag for quiescence; Hickory uses its explicitly labeled sampled task-state rule."""
    if activity["family"] == "hickory":
        return activity["resolver_specific_idle"] is True
    return activity["observed_all_gauges_zero"]


def snapshot_activity(
    adapter: ResolverAdapter,
    execute: Execute,
    output: Path,
    *,
    measurement_window="outside workload/capture/resource observation",
) -> dict:
    output.mkdir(exist_ok=False)
    commands = []

    def capture(args):
        name = str(len(commands)) + ".txt"
        entry = {
            "command": list(args),
            "start_wall_ns": time.time_ns(),
            "start_monotonic_ns": time.monotonic_ns(),
            "status": "running",
        }
        commands.append(entry)
        try:
            text = execute(args)
            with (output / name).open("x") as stream:
                stream.write(text)
            entry.update(status="completed", output=name, sha256=hashlib.sha256(text.encode()).hexdigest())
            return text
        except BaseException as exc:
            entry.update(status="failed", error=str(exc) or "Interrupted")
            raise
        finally:
            entry.update(end_wall_ns=time.time_ns(), end_monotonic_ns=time.monotonic_ns())

    result = {
        "status": "running",
        "resolver": adapter.config.id,
        "version": adapter.config.version,
        "family": adapter.config.family,
        "outstanding_work_drain": "not-verified",
        "measurement_window": measurement_window,
        "clock_scope": "coordinator RPC brackets; native gauge sampled within each command interval",
    }
    try:
        family = adapter.config.family
        if family == "bind":
            status = capture(adapter.control_command("status"))
            capture(adapter.control_command("recursing"))
            dump = capture(["cat", "/tmp/named.recursing"])
            result.update(bind_activity(status, dump, adapter.config.version))
        elif family == "unbound":
            result.update(
                unbound_activity(capture(["unbound-control", "-c", "/lab/unbound.conf", "stats_noreset"]))
            )
        elif family == "knot":
            live = json.loads(capture(adapter.control_command("status")))
            if type(live.get("workers")) is not int or live["workers"] != 1:
                raise ValueError("Knot activity requires exactly one configured worker")
            # The default is verified in the pinned schema, independently of converter CWD.
            control = str(Path(live.get("rundir", "/run/knot-resolver")) / "control")
            result.update(knot_activity(capture(["python3", "-c", KNOT_ACTIVITY, control]), control))
        elif family == "powerdns":
            result["gauges"] = {
                name: unsigned(capture(["rec_control", "--config-dir=/lab/powerdns", "get", name]))
                for name in ("concurrent-queries", "taskqueue-size")
            }
        elif family == "hickory":
            result.update(hickory_activity(capture(["sh", "-c", HICKORY_TASK_STATES])))
        else:
            raise ValueError("Unsupported native activity family")
        result.update(
            status="completed",
            observed_all_gauges_zero=None
            if family == "hickory"
            else all(v == 0 for v in result["gauges"].values()),
        )
        return result
    except BaseException as exc:
        result.update(status="failed", error=str(exc) or "Interrupted")
        raise
    finally:
        result["commands"] = commands
        (output / "manifest.json").write_text(json.dumps(result, indent=2) + "\n")


def read_activity(output: Path) -> dict:
    """Reparse archived native replies without executing their recorded commands."""
    result = json.loads((output / "manifest.json").read_text())
    if result["status"] != "completed":
        raise ValueError("Incomplete native activity sample")
    texts = []
    for index, command in enumerate(result["commands"]):
        if command["status"] != "completed" or command["output"] != f"{index}.txt":
            raise ValueError("Incomplete/ambiguous native activity command")
        data = (output / command["output"]).read_bytes()
        if hashlib.sha256(data).hexdigest() != command["sha256"]:
            raise ValueError("Native activity command hash mismatch")
        texts.append(data.decode())
    family = result["family"]
    expected = {"bind": 3, "unbound": 1, "knot": 2, "powerdns": 2, "hickory": 1}
    if len(texts) != expected.get(family):
        raise ValueError("Incomplete native activity command coverage")
    if family == "bind":
        parsed = bind_activity(texts[0], texts[2], result["version"])
    elif family == "unbound":
        parsed = unbound_activity(texts[0])
    elif family == "knot":
        live = json.loads(texts[0])
        if live.get("workers") != 1:
            raise ValueError("Unexpected native worker count")
        parsed = knot_activity(texts[1], str(Path(live.get("rundir", "/run/knot-resolver")) / "control"))
    elif family == "hickory":
        parsed = hickory_activity(texts[0])
    else:
        parsed = {
            "gauges": {
                name: unsigned(text)
                for name, text in zip(("concurrent-queries", "taskqueue-size"), texts, strict=True)
            }
        }
    if any(result.get(k) != v for k, v in parsed.items()):
        raise ValueError("Native activity summary differs from its actual replies")
    if family != "hickory" and result["observed_all_gauges_zero"] != all(
        v == 0 for v in parsed["gauges"].values()
    ):
        raise ValueError("Native activity idle classification mismatch")
    return result
