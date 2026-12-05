"""Interpret the known benign lookup used by functional lab checks."""

import re


def remap_zone(text: str, root_ip: str, auth_ip: str) -> str:
    """Remap exact upstream server addresses, preserving benign and wildcard answer data."""
    addresses = {"127.0.0.2": root_ip, "127.0.0.200": auth_ip}
    return re.sub(r"(?<![\d.])127\.0\.0\.(?:200|2)(?![\d.])", lambda match: addresses[match.group()], text)


def valid_answer(output: str) -> bool:
    """Require NOERROR, recursive service and the exact upstream benign A record."""
    return bool(
        "status: NOERROR" in output
        and re.search(r"flags:[^;]*\bra\b", output)
        and re.search(r"^firewall\.home\.lan\.\s+\d+\s+IN\s+A\s+127\.0\.0\.207\s*$", output, re.M)
    )
