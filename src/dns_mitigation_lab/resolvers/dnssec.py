"""Read native DNSSEC modes and owned-root anchors outside any measurement window."""

import ast
import hashlib
import json
import re
import time
from pathlib import Path

import dns.dnssec
import dns.rdata

from dns_mitigation_lab.common.dnssec import lab_ds
from dns_mitigation_lab.resolvers.activity import KNOT_ACTIVITY

KNOT_SUMMARY = (
    "(function() local s=trust_anchors.summary(); return (s:gsub('.', "
    "function(c) return string.format('%02x', string.byte(c)) end)) end)()"
)
KNOT_ANCHORS = KNOT_ACTIVITY.replace(
    "['worker.pid', 'worker.stats().concurrent']", repr(["worker.pid", KNOT_SUMMARY])
)


def bind_configuration(text: str, anchor: str | None) -> dict:
    mode = re.findall(r"\bdnssec-validation\s+(yes|no|auto)\s*;", text)
    if mode != ["yes" if anchor else "no"]:
        raise ValueError("Canonical BIND DNSSEC mode differs from the selected lab treatment")
    anchors = re.findall(
        r'(?m)^\s*"?\."?\s+static-ds\s+([0-9]+\s+[0-9]+\s+[0-9]+\s+"?[0-9a-fA-F]+"?)\s*;', text
    )
    all_anchors = re.findall(r'(?m)^\s*(?:"[^"]+"|\S+)\s+(?:static|initial)-(?:ds|key)\b', text)
    if anchor and (len(all_anchors) != 1 or [lab_ds(a.replace('"', "")) for a in anchors] != [anchor]):
        raise ValueError("BIND canonical root anchor is missing, extra or foreign")
    if not anchor and all_anchors:
        raise ValueError("Unsigned BIND treatment unexpectedly configures trust anchors")
    return {
        "mode": mode[0],
        "anchor": anchor,
        "scope": "native canonical configuration; not a full running-state dump",
    }


def knot_anchors(text: str, control: str, anchor: str) -> dict:
    data = json.loads(text)
    if (
        Path(data["socket"]).parent != Path(control)
        or not Path(data["socket"]).name.isascii()
        or not Path(data["socket"]).name.isdigit()
    ):
        raise ValueError("Knot trust-anchor observation has a foreign worker socket")
    pid = data["replies"]["worker.pid"].strip()
    if (
        not pid.isascii()
        or not pid.isdigit()
        or type(data["peer_pid"]) is not int
        or int(pid) != data["peer_pid"]
        or int(pid) <= 1
    ):
        raise ValueError("Knot root-anchor observer peer differs from the native worker")
    summary = data["replies"][KNOT_SUMMARY].strip()
    if summary.startswith(('"', "'")):
        try:
            summary = ast.literal_eval(summary)
        except (SyntaxError, ValueError) as exc:
            raise ValueError("Malformed native Knot anchor-summary framing") from exc
    if not isinstance(summary, str):
        raise ValueError("Knot native root-anchor summary is not text")
    summary = bytes.fromhex(summary).decode("ascii")
    lines = [line for line in summary.splitlines() if line.strip()]
    match = (
        re.fullmatch(r"\.\s+\d+\s+(?:IN\s+)?(DS|DNSKEY)\s+([^;]+?)(?:\s*;.*)?", lines[0])
        if len(lines) == 1
        else None
    )
    if not match:
        raise ValueError("Knot native anchor set is missing, extra, negative or foreign")
    kind, rdata = match.groups()
    if kind == "DNSKEY":
        key = dns.rdata.from_text("IN", "DNSKEY", rdata)
        if key.flags != 257 or key.protocol != 3 or key.algorithm != 13:
            raise ValueError("Knot native root DNSKEY is not the declared owned KSK")
        observed = dns.dnssec.make_ds(".", key, "SHA256").to_text()
    else:
        observed = lab_ds(rdata)
    if observed != anchor:
        raise ValueError("Knot native anchor set is missing, extra, negative or foreign")
    return {"worker_pid": int(pid), "socket": data["socket"], "anchor": anchor, "native_summary": summary}


def powerdns_anchors(text: str, negative: str, anchor: str) -> dict:
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if len(lines) != 3 or lines[:2] != ["Configured Trust Anchors:", "."] or lab_ds(lines[2]) != anchor:
        raise ValueError("PowerDNS native anchor set is missing, extra or foreign")
    if negative.strip() != "Configured Negative Trust Anchors:":
        raise ValueError("PowerDNS validating treatment has unexpected negative trust anchors")
    return {"anchor": anchor, "negative_anchors": []}


def unbound_configuration(texts: list[str], anchor: str | None) -> dict:
    configured, running, trust, auto = (
        t.strip().removeprefix("module-config:").strip().strip('"') for t in texts
    )
    if (
        configured != ("validator iterator" if anchor else "iterator")
        or configured != running
        or auto
        or trust != ("/lab/root.ta" if anchor else "")
    ):
        raise ValueError("Unbound native module/anchor configuration differs from the declared treatment")
    return {
        "configured_modules": configured,
        "running_modules": running,
        "configured_anchor_file": trust,
        "configured_auto_anchor_file": auto,
    }


def powerdns_mode(text: str, anchor: str | None) -> dict:
    expected = "validate" if anchor else "off"
    if not re.fullmatch(r'dnssec:\s*\n[ \t]+validation:[ \t]*"?' + expected + r'"?\s*', text):
        raise ValueError("PowerDNS running validation mode differs")
    return {"running_mode": expected}


HICKORY_POLICY = 'dnssec_policy.ValidateWithStaticKey.path = "/lab/root.key"'


def hickory_configuration(texts: list[str], anchor: str | None) -> dict:
    """Configured (not running-state) mode: Hickory exposes no control channel to read it back."""
    config = texts[0]
    if (HICKORY_POLICY in config.splitlines()) is not (anchor is not None) or (
        anchor is None and "dnssec_policy" in config
    ):
        raise ValueError("Hickory configured validation mode differs")
    result = {"configured_mode": "ValidateWithStaticKey" if anchor else "SecurityUnaware"}
    if anchor:
        import dns.dnssec
        import dns.name
        import dns.rdata

        lines = texts[1].splitlines()
        if len(lines) != 1 or not lines[0].startswith(". IN DNSKEY 257 3 13 "):
            raise ValueError("Hickory trust anchor file is not one owned KSK DNSKEY")
        key = dns.rdata.from_text("IN", "DNSKEY", lines[0].split(" ", 3)[3])
        if dns.dnssec.make_ds(dns.name.root, key, "SHA256").to_text() != anchor:
            raise ValueError("Hickory trust anchor does not reproduce the owned DS")
        result["anchor_file"] = "/lab/root.key"
        result["anchor_ds"] = anchor
    return result


def snapshot_dnssec(adapter, execute, directory: Path, anchor: str | None) -> dict:
    directory.mkdir()
    result = {
        "schema_version": 1,
        "status": "failed",
        "family": adapter.config.family,
        "enabled": anchor is not None,
        "anchor": anchor,
        "commands": [],
    }

    def capture(args):
        entry = {"command": list(args), "start_monotonic_ns": time.monotonic_ns()}
        result["commands"].append(entry)
        try:
            text = execute(args)
            name = f"{len(result['commands']):02d}.stdout"
            (directory / name).write_text(text)
            entry.update(status="completed", output=name, sha256=hashlib.sha256(text.encode()).hexdigest())
            return text
        except BaseException as exc:
            entry.update(status="failed", error=str(exc))
            raise
        finally:
            entry["end_monotonic_ns"] = time.monotonic_ns()

    try:
        family = adapter.config.family
        if family == "bind":
            result["native"] = bind_configuration(capture(adapter.canonical_command), anchor)
        elif family == "unbound":
            result["native"] = unbound_configuration(
                [
                    capture(["unbound-checkconf", "-o", "module-config", "/lab/unbound.conf"]),
                    capture(["unbound-control", "-c", "/lab/unbound.conf", "get_option", "module-config"]),
                    capture(["unbound-checkconf", "-o", "trust-anchor-file", "/lab/unbound.conf"]),
                    capture(["unbound-checkconf", "-o", "auto-trust-anchor-file", "/lab/unbound.conf"]),
                ],
                anchor,
            )
        elif family == "knot":
            live = json.loads(capture(adapter.control_command("status")))
            if live["dnssec"]["enable"] is not (anchor is not None):
                raise ValueError("Knot native manager validation mode differs")
            result["native"] = {"live_dnssec": live["dnssec"]}
            if anchor:
                control = str(Path(live.get("rundir", "/run/knot-resolver")) / "control")
                result["native"].update(
                    knot_anchors(capture(["python3", "-c", KNOT_ANCHORS, control]), control, anchor)
                )
        elif family == "powerdns":
            mode = capture(
                ["rec_control", "--config-dir=/lab/powerdns", "get-parameter", "dnssec.validation"]
            )
            result["native"] = powerdns_mode(mode, anchor)
            if anchor:
                result["native"].update(
                    powerdns_anchors(
                        capture(["rec_control", "--config-dir=/lab/powerdns", "get-tas"]),
                        capture(["rec_control", "--config-dir=/lab/powerdns", "get-ntas"]),
                        anchor,
                    )
                )
        elif family == "hickory":
            texts = [capture(["cat", "/lab/hickory.toml"])]
            if anchor:
                texts.append(capture(["cat", "/lab/root.key"]))
            result["native"] = hickory_configuration(texts, anchor)
        else:
            raise ValueError("Unsupported native DNSSEC family")
        result["status"] = "completed"
        return result
    finally:
        (directory / "manifest.json").write_text(json.dumps(result, indent=2) + "\n")


def verify_snapshot(directory: Path, family: str, anchor: str | None) -> dict:
    state = json.loads((directory / "manifest.json").read_text())
    if (
        state["schema_version"] != 1
        or state["status"] != "completed"
        or state["family"] != family
        or state["enabled"] is not (anchor is not None)
        or state["anchor"] != anchor
    ):
        raise ValueError("Native DNSSEC terminal evidence differs from the treatment")
    texts, commands = [], []
    counts = {
        "bind": 1,
        "unbound": 4,
        "knot": 2 if anchor else 1,
        "powerdns": 3 if anchor else 1,
        "hickory": 2 if anchor else 1,
    }
    if family not in counts or len(state["commands"]) != counts[family]:
        raise ValueError("Native DNSSEC snapshot has incomplete command coverage")
    end = 0
    for index, item in enumerate(state["commands"], 1):
        name = f"{index:02d}.stdout"
        if (
            item["status"] != "completed"
            or item["output"] != name
            or any(type(item[k]) is not int for k in ("start_monotonic_ns", "end_monotonic_ns"))
            or not end <= item["start_monotonic_ns"] <= item["end_monotonic_ns"]
        ):
            raise ValueError("Native DNSSEC RPC evidence is failed or out of order")
        end = item["end_monotonic_ns"]
        text = (directory / name).read_text()
        if hashlib.sha256(text.encode()).hexdigest() != item["sha256"]:
            raise ValueError("Native DNSSEC output hash mismatch")
        texts.append(text)
        commands.append(item["command"])
    if family == "bind":
        # Historical 9.16 builds run named-checkconf from an explicit path; the arguments stay fixed.
        tool = commands[0][0] if commands and commands[0] else ""
        expected = [[tool, "-p", "-x", "/lab/named.conf"]]
        if tool.rsplit("/", 1)[-1] != "named-checkconf":
            raise ValueError("Archived BIND DNSSEC command is not named-checkconf")
        parsed = bind_configuration(texts[0], anchor)
    elif family == "unbound":
        expected = [
            ["unbound-checkconf", "-o", "module-config", "/lab/unbound.conf"],
            ["unbound-control", "-c", "/lab/unbound.conf", "get_option", "module-config"],
            ["unbound-checkconf", "-o", "trust-anchor-file", "/lab/unbound.conf"],
            ["unbound-checkconf", "-o", "auto-trust-anchor-file", "/lab/unbound.conf"],
        ]
        parsed = unbound_configuration(texts, anchor)
    elif family == "knot":
        expected = [["kresctl", "--config", "/lab/knot.json", "config", "get", "--json"]]
        live = json.loads(texts[0])
        if live["dnssec"]["enable"] is not (anchor is not None):
            raise ValueError("Archived Knot validation mode differs")
        parsed = {"live_dnssec": live["dnssec"]}
        if anchor:
            control = str(Path(live.get("rundir", "/run/knot-resolver")) / "control")
            expected.append(["python3", "-c", KNOT_ANCHORS, control])
            parsed.update(knot_anchors(texts[1], control, anchor))
    elif family == "powerdns":
        expected = [["rec_control", "--config-dir=/lab/powerdns", "get-parameter", "dnssec.validation"]]
        parsed = powerdns_mode(texts[0], anchor)
        if anchor:
            expected += [
                ["rec_control", "--config-dir=/lab/powerdns", name] for name in ("get-tas", "get-ntas")
            ]
            parsed.update(powerdns_anchors(texts[1], texts[2], anchor))
    elif family == "hickory":
        expected = [["cat", "/lab/hickory.toml"]] + ([["cat", "/lab/root.key"]] if anchor else [])
        parsed = hickory_configuration(texts, anchor)
    else:
        raise ValueError("Unknown archived DNSSEC family")
    if commands != expected or parsed != state["native"]:
        raise ValueError("Native DNSSEC reconstructed evidence differs from its manifest")
    return state
