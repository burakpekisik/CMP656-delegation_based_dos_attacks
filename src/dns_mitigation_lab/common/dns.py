"""Interpret the known benign lookup used by functional lab checks."""

import re


def valid_answer(output: str) -> bool:
    """Require NOERROR, recursive service and the exact upstream benign A record."""
    return bool(
        "status: NOERROR" in output
        and re.search(r"flags:[^;]*\bra\b", output)
        and re.search(r"^firewall\.home\.lan\.\s+\d+\s+IN\s+A\s+127\.0\.0\.207\s*$", output, re.M)
    )
