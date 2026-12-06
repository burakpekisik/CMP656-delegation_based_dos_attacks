"""Public owned-root DS anchors for the explicit validating lab treatment."""

from pathlib import Path

import dns.exception
import dns.rdata


def lab_ds(text: str) -> str:
    try:
        record = dns.rdata.from_text("IN", "DS", text)
    except dns.exception.DNSException as exc:
        raise ValueError("Malformed owned-root DS anchor") from exc
    if record.algorithm != 13 or record.digest_type != 2 or len(record.digest) != 32:
        raise ValueError("Owned trust anchor must use ECDSA P-256 and SHA-256")
    return record.to_text()


def write_anchor(directory: Path, text: str | None) -> str | None:
    if text is None:
        return None
    anchor = lab_ds(text)
    path = directory / "root.ta"
    expected = ". 86400 IN DS " + anchor + "\n"
    if path.exists():
        if path.read_text() != expected:
            raise ValueError("Rendered trust anchor differs from the signed owned root")
    else:
        with path.open("x") as file:
            file.write(expected)
    return anchor
