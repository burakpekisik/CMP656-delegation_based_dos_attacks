"""Derive owned signed zones without replacing the pinned original delegation workload."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
from collections import Counter
from pathlib import Path
from uuid import uuid4

import dns.dnssec
import dns.exception
import dns.rdata
import dns.rdatatype
import dns.rrset
import dns.zone

from dns_mitigation_lab.common.dnssec import lab_ds
from dns_mitigation_lab.lab.smoke import LabError, _checked, _run

# Executed only in the pinned original image's older Python, with no network and no private-key logs.
SIGNER = r"""
import json, os, subprocess, sys, time
work, control = sys.argv[1:]
os.chdir(work)
os.umask(0o077)
commands = []
def run(args):
    index = len(commands)
    start = time.time()
    r = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
    stem = '%02d' % index
    with open(stem + '.stdout', 'w') as f: f.write(r.stdout)
    with open(stem + '.stderr', 'w') as f: f.write(r.stderr)
    commands.append({'command': args, 'start_wall': start, 'end_wall': time.time(),
                     'returncode': r.returncode, 'stdout': stem+'.stdout', 'stderr': stem+'.stderr'})
    with open('commands.json', 'w') as f: json.dump(commands, f, indent=2)
    if r.returncode: raise RuntimeError('Native signing tool failed; see retained command logs')
    return (r.stdout+r.stderr if args[-1] in ['-V', '-v'] else r.stdout).strip()
state = {'status': 'failed', 'start_wall': time.time(), 'start_monotonic': time.monotonic()}
try:
    state['versions'] = {name: run([name, '-V']) for name in
        ['dnssec-keygen', 'dnssec-signzone', 'dnssec-dsfromkey', 'dnssec-verify']}
    state['nsd_version'] = run(['nsd', '-v'])
    for role, origin in [('root', '.'), ('authority', 'home.lan.')]:
        canonical = run(['nsd-checkzone', '-p', origin, role+'.original'])
        for suffix in ['canonical', 'unsigned']:
            with open(role+'.'+suffix, 'w') as f: f.write(canonical+'\n')
    if control:
        with open('authority.unsigned', 'a') as f: f.write(control+' 86400 IN A 127.0.0.213\n')
    keys = {}
    for role, origin in [('root', '.'), ('authority', 'home.lan.')]:
        for kind in ['ksk', 'zsk']:
            args = ['dnssec-keygen', '-a', 'ECDSAP256SHA256', '-n', 'ZONE', '-L', '86400']
            if kind == 'ksk': args += ['-f', 'KSK']
            keys[role+'-'+kind] = run(args+[origin])
    ds = {}
    for role in ['root', 'authority']:
        ds[role] = run(['dnssec-dsfromkey', '-2', keys[role+'-ksk']+'.key'])
    fields = ds['authority'].split()
    with open('root.unsigned', 'a') as f: f.write('\n'+fields[0]+' 86400 '+' '.join(fields[1:])+'\n')
    now = int(time.time())
    state['inception'] = now-3600
    state['expiration'] = now+7*86400
    for role, origin in [('authority', 'home.lan.'), ('root', '.')]:
        run(['dnssec-signzone', '-S', '-n', '1', '-x', '-a', '-N', 'keep', '-T', '86400',
             '-s', time.strftime('%Y%m%d%H%M%S',time.gmtime(state['inception'])),
             '-e', time.strftime('%Y%m%d%H%M%S',time.gmtime(state['expiration'])),
             '-o', origin, '-f', role+'.signed', role+'.unsigned'])
        run(['dnssec-verify', '-x', '-o', origin, role+'.signed'])
    state.update(status='completed', keys=keys, ds=ds)
except BaseException as exc:
    state['error'] = str(exc)
    raise
finally:
    state.update(end_wall=time.time(), end_monotonic=time.monotonic())
    with open('result.json', 'w') as f: json.dump(state,f,indent=2)
"""


def digest(path: Path) -> str:
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def zone_records(zone: dns.zone.Zone) -> set[tuple]:
    return {
        (name.to_text(), dataset.ttl, dataset.rdtype, item.to_text())
        for name, node in zone.nodes.items()
        for dataset in node.rdatasets
        for item in dataset
    }


def owned_ds(text: str, owner: str = ".") -> str:
    fields = text.split()
    if len(fields) != 7 or fields[:3] != [owner, "IN", "DS"]:
        raise ValueError("Signing tool returned an unsupported owned DS record")
    return lab_ds(" ".join(fields[3:]))


def preserve_original_records(original: dns.zone.Zone, signed: dns.zone.Zone, extras: set[tuple]) -> None:
    before, after = zone_records(original), zone_records(signed)
    dnssec_types = {dns.rdatatype.DNSKEY, dns.rdatatype.RRSIG, dns.rdatatype.NSEC}
    if not before <= after or any(row not in extras and row[2] not in dnssec_types for row in after - before):
        raise ValueError("Signed derivation changed original non-DNSSEC records")


def sign_zones(
    config: Path, bundle: dict, image: str, directory: Path, *, diagnostic_control: bool = True
) -> dict:
    """Sign full native original records, with corruption confined to the explicit diagnostic."""
    private = directory / "signing-private"
    private.mkdir(mode=0o700)
    name = "cmp656-dnssec-sign-" + uuid4().hex[:12]
    manifest = {"status": "failed", "image": image, "private_keys": "outside all native config mounts"}
    original = {}
    created = False
    try:
        for role, origin in (("root", "."), ("authority", "home.lan.")):
            source = config / (role + ".zone")
            if digest(source) != bundle["files_sha256"][role + ".zone"]:
                raise ValueError("Signing input differs from the immutable original bundle")
            original[role] = origin
            shutil.copyfile(source, private / (role + ".original"))
        # Each phase uses its own actual namespace, including loaded-phase bundles.
        control = "bogus.b-" + bundle["run_id"] + ".home.lan." if diagnostic_control else ""
        inspected = _checked(["docker", "image", "inspect", image])
        (directory / "signing-tool-image.json").write_text(inspected)
        _checked(
            [
                "docker",
                "create",
                "--name",
                name,
                "--network",
                "none",
                "--user",
                f"{os.getuid()}:{os.getgid()}",
                "--mount",
                f"type=bind,source={private},target=/work",
                "--entrypoint",
                "python3",
                image,
                "-c",
                SIGNER,
                "/work",
                control,
            ]
        )
        created = True
        _checked(["docker", "start", "-a", name], timeout=60)
        result = json.loads((private / "result.json").read_text())
        if result["status"] != "completed" or any("9.16.6" not in v for v in result["versions"].values()):
            raise ValueError("Native signing did not complete with the pinned 9.16.6 tools")
        if "4.5.1" not in result["nsd_version"]:
            raise ValueError("Signing canonicalization must use the pinned native NSD 4.5.1 parser")
        root_ds = owned_ds(result["ds"]["root"])
        child_ds = owned_ds(result["ds"]["authority"], "home.lan.")
        for role, origin in (("root", "."), ("authority", "home.lan.")):
            original[role] = dns.zone.from_file(
                private / (role + ".canonical"), origin=origin, relativize=False
            )
            signed = dns.zone.from_file(private / (role + ".signed"), origin=origin, relativize=False)
            extra = (
                {("home.lan.", 86400, dns.rdatatype.DS, child_ds)}
                if role == "root"
                else ({(control, 86400, dns.rdatatype.A, "127.0.0.213")} if diagnostic_control else set())
            )
            preserve_original_records(original[role], signed, extra)
            if role == "authority" and diagnostic_control:
                dataset = signed.get_rdataset(control, "A")
                dataset.clear()
                dataset.add(dns.rdata.from_text("IN", "A", "127.0.0.214"))
            (config / (role + ".zone")).write_text(signed.to_text(relativize=False))
        (config / "root.ta").write_text(". 86400 IN DS " + root_ds + "\n")
        manifest.update(
            status="completed",
            root_ds=root_ds,
            child_ds=child_ds,
            algorithm="ECDSAP256SHA256",
            digest="SHA-256",
            native=result,
            diagnostic_control=diagnostic_control,
            bogus_control=(
                {"name": control, "signed_a": "127.0.0.213", "served_a": "127.0.0.214"}
                if diagnostic_control
                else None
            ),
            original_zone_sha256={role: bundle["files_sha256"][role + ".zone"] for role in original},
            native_canonical_sha256={role: digest(private / (role + ".canonical")) for role in original},
            pristine_signed_sha256={role: digest(private / (role + ".signed")) for role in original},
            served_zone_sha256={role: digest(config / (role + ".zone")) for role in original},
            trust_anchor_sha256=digest(config / "root.ta"),
        )
        return manifest
    except (LabError, OSError, ValueError, KeyError, dns.exception.DNSException) as exc:
        manifest["error"] = str(exc)
        raise LabError(f"Owned DNSSEC signing failed: {exc}") from exc
    finally:
        try:
            cleanup = _run(["docker", "rm", "-f", name])
            cleaned = cleanup.returncode == 0
            manifest["tool_container_cleanup"] = (
                "completed" if cleaned else ("failed" if created else "not-required")
            )
        except LabError as exc:
            cleaned = False
            manifest.update(tool_container_cleanup="failed", cleanup_error=str(exc))
        if created and not cleaned:
            manifest["status"] = "failed"
        manifest["private_file_sha256"] = {
            p.name: digest(p) for p in sorted(private.iterdir()) if p.is_file()
        }
        (directory / "signing-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
        if created and not cleaned and "error" not in manifest:
            raise LabError("DNSSEC signer cleanup failed; signed evidence remains failed")


def sign_workload_zones(config: Path, bundle: dict, image: str, directory: Path) -> dict:
    return sign_zones(config, bundle, image, directory, diagnostic_control=False)


def verify_signed_zones(directory: Path, bundle: dict) -> dict:
    """Reparse archived native derivations without executing any archived command or code."""
    manifest = json.loads((directory / "signing-manifest.json").read_text())
    private = directory / "signing-private"
    if (
        manifest["status"] != "completed"
        or manifest["tool_container_cleanup"] != "completed"
        or manifest["diagnostic_control"] is not False
        or manifest["bogus_control"] is not None
        or manifest["image"] != bundle["upstream"]["image"]
    ):
        raise ValueError("Signed measured zones lack a completed, uncorrupted owned derivation")
    files = {p.name: digest(p) for p in private.iterdir() if p.is_file()}
    if files != manifest["private_file_sha256"]:
        raise ValueError("Native signing input/output inventory differs from its recorded bytes")
    image = json.loads((directory / "signing-tool-image.json").read_text())
    if (
        len(image) != 1
        or image[0]["Architecture"] != "amd64"
        or image[0]["Os"] != "linux"
        or manifest["image"] not in image[0]["RepoDigests"]
    ):
        raise ValueError("Signing tool image differs from the pinned original lab")
    native = json.loads((private / "result.json").read_text())
    if (
        native != manifest["native"]
        or native["status"] != "completed"
        or set(native["versions"])
        != {"dnssec-keygen", "dnssec-signzone", "dnssec-dsfromkey", "dnssec-verify"}
        or any("9.16.6" not in v for v in native["versions"].values())
        or "4.5.1" not in native["nsd_version"]
    ):
        raise ValueError("Native signer versions/results are missing or inconsistent")
    commands = json.loads((private / "commands.json").read_text())
    if any(type(c["returncode"]) is not int or c["returncode"] != 0 for c in commands):
        raise ValueError("Native signing command did not complete successfully")
    for command in commands:
        for stream in ("stdout", "stderr"):
            name = command[stream]
            if Path(name).name != name or name not in files:
                raise ValueError("Signing command output is outside its verified inventory")
    versions = {**native["versions"], "nsd": native["nsd_version"]}
    for tool, version in versions.items():
        selected = [c for c in commands if c["command"] == [tool, "-v" if tool == "nsd" else "-V"]]
        if len(selected) != 1:
            raise ValueError("Native signing version lacks one exact retained command")
        observed = "".join((private / selected[0][s]).read_text() for s in ("stdout", "stderr")).strip()
        if observed != version:
            raise ValueError("Native signing version differs from its actual retained output")
    canonical_commands = [c for c in commands if c["command"][0] == "nsd-checkzone"]
    verify_commands = [
        c["command"] for c in commands if c["command"][0] == "dnssec-verify" and "-o" in c["command"]
    ]
    if verify_commands != [
        ["dnssec-verify", "-x", "-o", origin, role + ".signed"]
        for role, origin in (("authority", "home.lan."), ("root", "."))
    ]:
        raise ValueError("Pristine signing evidence lacks native cryptographic verification commands")
    referrals = None
    for role, origin in (("root", "."), ("authority", "home.lan.")):
        command = ["nsd-checkzone", "-p", origin, role + ".original"]
        selected = [c for c in canonical_commands if c["command"] == command]
        if len(selected) != 1 or len(canonical_commands) != 2:
            raise ValueError("Original zone lacks one native authoritative canonicalization")
        stdout = selected[0]["stdout"]
        if (
            Path(stdout).name != stdout
            or (private / stdout).read_text().strip() + "\n" != (private / (role + ".canonical")).read_text()
        ):
            raise ValueError("Canonical source differs from original native NSD output")
        if (
            digest(private / (role + ".original")) != bundle["files_sha256"][role + ".zone"]
            or manifest["original_zone_sha256"][role] != bundle["files_sha256"][role + ".zone"]
            or digest(private / (role + ".canonical")) != manifest["native_canonical_sha256"][role]
            or digest(private / (role + ".signed")) != manifest["pristine_signed_sha256"][role]
            or digest(directory / "config" / (role + ".zone")) != manifest["served_zone_sha256"][role]
        ):
            raise ValueError("Original/canonical/pristine/served zone hashes differ")
        original = dns.zone.from_file(private / (role + ".canonical"), origin=origin, relativize=False)
        pristine = dns.zone.from_file(private / (role + ".signed"), origin=origin, relativize=False)
        served = dns.zone.from_file(directory / "config" / (role + ".zone"), origin=origin, relativize=False)
        extras = {("home.lan.", 86400, dns.rdatatype.DS, manifest["child_ds"])} if role == "root" else set()
        preserve_original_records(original, pristine, extras)
        if zone_records(pristine) != zone_records(served):
            raise ValueError("Measured served zone differs from its pristine verified signed record set")
        keys = list(pristine.get_rdataset(origin, "DNSKEY"))
        ksk = [key for key in keys if key.flags == 257]
        if len(keys) != 2 or len(ksk) != 1 or any(key.algorithm != 13 or key.protocol != 3 for key in keys):
            raise ValueError("Signed zone lacks the declared native KSK/ZSK algorithm")
        expected_ds = manifest["root_ds" if role == "root" else "child_ds"]
        if dns.dnssec.make_ds(origin, ksk[0], "SHA256").to_text() != expected_ds:
            raise ValueError("Owned DS does not authenticate the actual signed-zone KSK")
        if role == "authority":
            counts = Counter(
                row[0]
                for row in zone_records(served)
                if row[2] == dns.rdatatype.NS and row[0].startswith("attack")
            )
            expected = bundle["workload"]["referrals"]
            if (
                len(counts) != expected["owners"]
                or sum(counts.values()) != expected["records"]
                or set(counts.values()) != {expected["per_owner"]}
            ):
                raise ValueError(
                    "Signed authority did not preserve the complete original delegation structure"
                )
            referrals = {
                "owners": len(counts),
                "records": sum(counts.values()),
                "per_owner": expected["per_owner"],
            }
    anchor_file = directory / "config/root.ta"
    if (
        digest(anchor_file) != manifest["trust_anchor_sha256"]
        or anchor_file.read_text() != ". 86400 IN DS " + manifest["root_ds"] + "\n"
    ):
        raise ValueError("Measured root trust anchor differs from the signed root")
    return {
        "status": "passed",
        "root_ds": manifest["root_ds"],
        "diagnostic_control": False,
        "referrals": referrals,
        "image": manifest["image"],
        "inception": native["inception"],
        "expiration": native["expiration"],
        "pristine_served_records_match": True,
    }
