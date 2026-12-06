"""Derive owned signed zones without replacing the pinned original delegation workload."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
from pathlib import Path
from uuid import uuid4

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


def sign_zones(config: Path, bundle: dict, image: str, directory: Path) -> dict:
    """Sign original full zones, then corrupt one separate control A RRset without resigning it."""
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
        control = "bogus.b-" + bundle["run_id"] + ".home.lan."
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
                else {(control, 86400, dns.rdatatype.A, "127.0.0.213")}
            )
            preserve_original_records(original[role], signed, extra)
            if role == "authority":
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
            bogus_control={"name": control, "signed_a": "127.0.0.213", "served_a": "127.0.0.214"},
            original_zone_sha256={role: bundle["files_sha256"][role + ".zone"] for role in original},
            native_canonical_sha256={role: digest(private / (role + ".canonical")) for role in original},
            pristine_signed_sha256={role: digest(private / (role + ".signed")) for role in original},
            served_zone_sha256={role: digest(config / (role + ".zone")) for role in original},
            trust_anchor_sha256=digest(config / "root.ta"),
        )
        return manifest
    except (LabError, OSError, ValueError, KeyError) as exc:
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
