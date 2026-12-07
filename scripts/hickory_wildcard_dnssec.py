"""Retained diagnostic: Hickory validation of the lab's signed benign wildcard (ADR 0039).

Reuses the clean signed zones of an archived signed pilot (validated by four other families), starts the
lab-owned root/authority and one Hickory resolver per image on a throwaway internal network, and records
full dig outputs, resolver debug logs for the DNSSEC module, hashes and a manifest. Serialized lab use only.
"""

import hashlib
import json
import re
import shutil
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

from dns_mitigation_lab.config import load_config, load_resolver_config, load_upstream_config
from dns_mitigation_lab.resolvers.factory import create_adapter

NETWORK = "cmp656-hkwild"


def run(args, check=True, timeout=120):
    result = subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False)
    if check and result.returncode:
        raise RuntimeError(f"{args[:4]}: {result.stderr[-500:]}")
    return result.stdout + result.stderr


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main(source: Path, out: Path) -> None:
    source, out = source.resolve(), out.resolve()
    project = load_config(Path.cwd())
    pins = load_upstream_config(project)
    if run(["docker", "ps", "--format", "{{.Names}}"]).strip():
        raise SystemExit("Foreign containers are running; refusing to start a lab run")
    out.mkdir(parents=True)
    zones = source / "config"
    manifest = json.loads((source / "signing-manifest.json").read_text())
    root_ds = manifest["root_ds"]
    wildcard = re.search(
        r"(?m)^\*\.(b-p\S+?\.home\.lan\.) 86400 IN A 127\.0\.0\.212$", (zones / "authority.zone").read_text()
    )
    name = "b0." + wildcard[1]
    lines = {"source_run": str(source), "wildcard_owner": "*." + wildcard[1], "query_name": name}
    subnet = project.lab.subnet
    addr = {
        role: str(subnet[off])
        for role, off in (("root", 2), ("authority", 3), ("resolver", 4), ("client", 5))
    }
    result = {
        "schema_version": 1,
        "started_at": datetime.now(UTC).isoformat(),
        **lines,
        "images": {},
        "probes": {},
    }
    (out / "signed-zones-sha256.json").write_text(
        json.dumps(
            {f: sha(zones / f) for f in ("root.zone", "authority.zone", "root.conf", "authority.conf")},
            indent=2,
        )
    )
    # NSEC chain around the wildcard, straight from the signed zone file.
    zone_lines = (zones / "authority.zone").read_text().splitlines()
    index = next(
        i for i, line in enumerate(zone_lines) if line.startswith("*." + wildcard[1]) and " NSEC " in line
    )
    (out / "zone-nsec-around-wildcard.txt").write_text("\n".join(zone_lines[index - 6 : index + 8]) + "\n")
    verify = {}
    for idx, zone in ((14, "authority"), (16, "root")):
        entry = json.loads((source / "signing-private/commands.json").read_text())[idx]
        verify[zone] = {"command": entry["command"], "returncode": entry["returncode"]}
        shutil.copyfile(
            source / "signing-private" / entry["stdout"], out / f"archived-dnssec-verify-{zone}.stdout"
        )
    result["archived_dnssec_verify"] = verify
    verify_now = run(
        [
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            "-v",
            f"{zones}:/lab:ro",
            "--entrypoint",
            "dnssec-verify",
            pins["image"],
            "-x",
            "-o",
            "home.lan.",
            "/lab/authority.zone",
        ],
        check=False,
        timeout=600,
    )
    (out / "dnssec-verify-served-authority-zone.txt").write_text(verify_now)
    for label, resolver_id in (("official", "hickory"), ("source-default", "hickory-src")):
        adapter = create_adapter(load_resolver_config(project, resolver_id), "default")
        config = out / f"config-{label}"
        shutil.copytree(zones, config)
        adapter.render(config, addr["root"], dnssec_anchor=root_ds)
        image = adapter.config.image
        result["images"][label] = image
        run(["docker", "network", "create", "--internal", "--subnet", str(subnet), NETWORK])
        names = []
        try:

            def start(role, ip, entry, args, image_ref, env=()):
                container = f"{NETWORK}-{role}"
                names.append(container)  # noqa: B023
                cmd = [
                    "docker",
                    "run",
                    "-d",
                    "--name",
                    container,
                    "--network",
                    NETWORK,
                    "--ip",
                    ip,
                    "-v",
                    f"{config}:/lab:ro",  # noqa: B023
                ]
                for item in env:
                    cmd += ["-e", item]
                run(cmd + ["--entrypoint", entry, image_ref, *args])

            start("root", addr["root"], "nsd", ["-d", "-c", "/lab/root.conf"], pins["image"])
            start("authority", addr["authority"], "nsd", ["-d", "-c", "/lab/authority.conf"], pins["image"])
            env = ["RUST_LOG=warn,hickory_net::dnssec=debug,hickory_resolver::recursor=warn"]
            start(
                "resolver",
                addr["resolver"],
                "hickory-dns",
                ["--workers", "1", "-c", "/lab/hickory.toml"],
                image,
                env,
            )
            time.sleep(30)  # authority loads the 50 x 1,500 referral zone

            def dig(where, qname, *flags):
                return run(
                    [
                        "docker",
                        "run",
                        "--rm",
                        "--network",
                        NETWORK,
                        "--ip",
                        addr["client"],
                        "--entrypoint",
                        "dig",
                        pins["image"],
                        "@" + where,
                        qname,
                        "A",
                        "+time=3",
                        "+tries=1",
                        *flags,
                    ]
                )

            probes = {
                "sentinel-dnssec": (addr["resolver"], "firewall.home.lan.", ["+dnssec"]),
                "wildcard-name": (addr["resolver"], name, []),
                "wildcard-name-dnssec": (addr["resolver"], name, ["+dnssec"]),
                "wildcard-name-cd": (addr["resolver"], name, ["+cd", "+dnssec"]),
                "wildcard-name-from-authority": (addr["authority"], name, ["+dnssec", "+norecurse"]),
            }
            for key, (where, qname, flags) in probes.items():
                text = dig(where, qname, *flags)
                path = out / f"{label}-{key}.txt"
                path.write_text(text)
                result["probes"][f"{label}/{key}"] = {
                    "status": (re.search(r"status: (\w+)", text) or [None, None])[1],
                    "ad": bool(re.search(r"flags:[^;]*\bad\b", text)),
                    "sha256": sha(path),
                }
            log = run(["docker", "logs", names[-1]], check=False)
            (out / f"{label}-resolver-dnssec.log").write_text(log)
            result["probes"][f"{label}/bogus-log-lines"] = len(re.findall(r"returning Bogus", log))
        finally:
            for container in names:
                run(["docker", "rm", "-f", container], check=False)
            run(["docker", "network", "rm", NETWORK], check=False)
    result["finished_at"] = datetime.now(UTC).isoformat()
    result["files_sha256"] = {p.name: sha(p) for p in sorted(out.iterdir()) if p.is_file()}
    (out / "manifest.json").write_text(json.dumps(result, indent=2) + "\n")
    print(out)


if __name__ == "__main__":
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    main(
        Path(sys.argv[1]),
        Path(sys.argv[2]) if len(sys.argv) > 2 else Path(f"data/pilot/raw/{stamp}-hickory-wildcard-dnssec"),
    )
