"""Explicit diagnostic bounds; calibration never silently broadens ordinary exercise commands."""

QUERY_TIMEOUT_SECONDS = 2
ORIGINAL_QUERY_ROWS = 10_000


def stream_limit(stream: str, qps: int, duration: int, *, calibration: bool = False) -> int:
    """Return the native outstanding limit for a validated stream, without changing resolver limits."""
    if stream not in ("benign", "attack"):
        raise ValueError("Unknown stream")
    maximum = 1000 if calibration and stream == "attack" else 10
    low_duration, high_duration = (10, 30) if calibration else (1, 10)
    if (
        type(qps) is not int
        or not 1 <= qps <= maximum
        or type(duration) is not int
        or not low_duration <= duration <= high_duration
        or qps * duration > ORIGINAL_QUERY_ROWS
    ):
        raise ValueError("Stream exceeds its explicit rate/duration/original-input bounds")
    # Fifty cyclic benign owners at <=10 QPS take >=5s to recur, beyond the 2s reply deadline.
    # Two timeout windows of outstanding slots avoid imposing the old 64/2s generator ceiling.
    return max(64, 2 * QUERY_TIMEOUT_SECONDS * qps) if calibration else 64
