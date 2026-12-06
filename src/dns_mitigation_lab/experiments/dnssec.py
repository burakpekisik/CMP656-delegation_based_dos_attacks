"""Owned-root DNSSEC functional controls; no attack stream or performance measurement."""

import json
import time
from pathlib import Path

import dns.flags
import dns.message

from dns_mitigation_lab.config import ProjectConfig
from dns_mitigation_lab.experiments.plans import PlanError
from dns_mitigation_lab.experiments.preflight import prepare_pair, read_pair
from dns_mitigation_lab.lab.smoke import LabError, _checked
from dns_mitigation_lab.measurements.captures import Captures
from dns_mitigation_lab.measurements.dnssec import probe_names, verify_probes
from dns_mitigation_lab.workloads.dnssec import sign_zones

CLIENT = r"""
import json, os, socket, sys, time
resolver, local, wire = sys.argv[1:]
state = {'status':'failed', 'query':wire, 'cpus':sorted(os.sched_getaffinity(0))}
s = socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
try:
    s.bind((local,0));s.settimeout(3)
    state.update(local=list(s.getsockname()), start_wall=time.time(), start_monotonic=time.monotonic())
    s.sendto(bytes.fromhex(wire),(resolver,53))
    response, peer = s.recvfrom(65535)
    state.update(status='completed',response=response.hex(),peer=list(peer))
except BaseException as exc: state['error']=str(exc)
finally:
    state.update(end_wall=time.time(),end_monotonic=time.monotonic());s.close()
    print(json.dumps(state))
"""


def observe_dnssec(context: dict) -> dict:
    directory, summary = context["directory"], context["summary"]
    evidence = directory / "evidence"
    signing = summary["dnssec_signing"]
    captures = Captures(context)
    records, resets = {}, []
    state = {
        "status": "failed",
        "resources": {"status": "not-requested", "purpose": "DNSSEC functional controls"},
    }
    failure = None
    try:
        captures.start()
        names = probe_names(context["phase"], signing["bogus_control"]["name"])
        for label, name in names.items():
            if label == "negative-first":

                def execute(args):
                    start = time.monotonic_ns()
                    output = _checked(
                        ["docker", "exec", context["containers"]["resolver"]["Id"], *args],
                        env=context["env"],
                        timeout=15,
                    )
                    resets.append(
                        {
                            "command": list(args),
                            "stdout": output,
                            "start_monotonic_ns": start,
                            "end_monotonic_ns": time.monotonic_ns(),
                        }
                    )
                    return output

                context["adapter"].reset_cache(execute)
            query = dns.message.make_query(name, "A", want_dnssec=True, payload=1232)
            if label == "checking-disabled":
                query.flags |= dns.flags.CD
            command = [
                "docker",
                "exec",
                context["containers"]["client"]["Id"],
                "python3",
                "-c",
                CLIENT,
                context["addresses"]["resolver"],
                context["addresses"]["client"],
                query.to_wire().hex(),
            ]
            raw = _checked(command, env=context["env"], timeout=8)
            (evidence / ("dnssec-" + label + ".json")).write_text(raw)
            records[label] = json.loads(raw)
            if records[label]["status"] != "completed" or records[label]["cpus"] != [
                context["placement"]["client"]["cpu"]
            ]:
                raise ValueError("Native DNSSEC diagnostic client failed or has wrong affinity")
    except (LabError, ValueError, OSError, KeyError, KeyboardInterrupt) as exc:
        failure = exc
    finally:
        try:
            state["captures"] = captures.stop()
        except (LabError, ValueError, OSError) as exc:
            failure = failure or exc
        (evidence / "dnssec-cache-reset.json").write_text(json.dumps(resets, indent=2) + "\n")
        (evidence / "dnssec-probes.json").write_text(json.dumps(records, indent=2) + "\n")
    if not failure:
        try:
            state["validation"] = verify_probes(
                directory, context["phase"], signing, records, context["addresses"]
            )
            state["status"] = "completed"
        except (ValueError, OSError, KeyError) as exc:
            failure = exc
    if failure:
        state["error"] = str(failure) or "Interrupted"
    (evidence / "dnssec-validation.json").write_text(json.dumps(state, indent=2) + "\n")
    summary["dnssec_validation"] = state
    if failure:
        raise LabError(f"DNSSEC diagnostic failed: {failure}") from failure
    return {
        "status": "completed",
        "kind": "DNSSEC diagnostic probes only",
        "workload_executed": False,
        "campaign_valid": False,
    }


def dnssec_check_pair(project: ProjectConfig, path: Path, pair_id: str) -> Path:
    plan, unit, _ = read_pair(project, path, pair_id)
    if plan["stage"] != "pilot" or plan["target_policy"]["mode"] != "isolated-sink":
        raise PlanError("DNSSEC diagnostic requires the explicit pilot isolated-sink topology")
    if unit["profile"] != "default":
        raise PlanError("Initial DNSSEC functional validation supports native default query budgets")
    return prepare_pair(
        project, path, pair_id, activity=observe_dnssec, purpose="dnssec-check", zone_preparer=sign_zones
    )
