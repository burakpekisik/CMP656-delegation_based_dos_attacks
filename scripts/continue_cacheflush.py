"""One-attempt-at-a-time continuation of the CacheFlush extension after the host crash.

See ADR 0044, Amendment 11. The original registration holds 38 valid pairs (sequences 0 to 37). A fresh
registration of the re-frozen protocol (identical except the host MemTotal) carries the same seeded order;
only sequences 38 and 39 are run here, at most three attempts each. Each invocation executes exactly one
attempt and prints its outcome, so every outcome is read before the next attempt starts.
"""

import argparse
import json
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from dns_mitigation_lab.config import load_config
from dns_mitigation_lab.experiments.cache_calibration import wait_for_memory
from dns_mitigation_lab.experiments.campaign import (
    CampaignError,
    CampaignSession,
    campaign_state,
    load_campaign,
)
from dns_mitigation_lab.experiments.study import execute_attempt

IDENTITY = ("mode", "resolver", "profile", "repetition", "scenario", "attack_qps_condition")
MISSING = (38, 39)


def key(unit):
    return tuple(unit[name] for name in IDENTITY)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--campaign", type=Path, required=True)
    parser.add_argument("--original", type=Path, required=True)
    args = parser.parse_args()
    project = load_config(args.root)
    _, schedule, _ = load_campaign(project, args.campaign)
    _, original, _ = load_campaign(project, args.original)
    if [key(u) for u in schedule["units"]] != [key(u) for u in original["units"]]:
        raise CampaignError("Continuation order differs from the original seeded schedule")
    original_state = campaign_state(project, args.original)
    valid = [i for i, row in enumerate(original_state["units"]) if row["status"] == "valid"]
    if valid != list(range(38)):
        raise CampaignError("Original registration is not the expected contiguous 38-pair prefix")
    state = campaign_state(project, args.campaign)
    if state["active_attempt"]:
        raise CampaignError("Recover the interrupted native attempt first")
    sequence = next((i for i in MISSING if state["units"][i]["status"] != "valid"), None)
    if sequence is None:
        print(json.dumps({"done": True}))
        return
    row = state["units"][sequence]
    if len(row["attempts"]) >= 3:
        print(json.dumps({"budget_exhausted": sequence}))
        return
    if any(a.get("cleanup_verified") is not True for r in state["units"] for a in r["attempts"]):
        raise CampaignError("Unverified native cleanup")
    wait_for_memory()
    with CampaignSession(project, args.campaign) as session:
        entry = session.schedule["units"][sequence]
        token = "p" + uuid4().hex
        purpose = "campaign"
        run_id = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ-") + purpose + "-" + token[1:11]
        spec = {
            "sequence": sequence,
            "pair_id": entry["pair_id"],
            "attempt_id": token,
            "run_id": run_id,
            "purpose": purpose,
            "raw": str(project.paths_for("study").raw / run_id),
            "plan": str(session.directory / entry["plan"]),
            "attempt_number": len(row["attempts"]) + 1,
        }
        if Path(spec["raw"]).exists():
            raise CampaignError("Fresh raw namespace required")
        session._event("attempt-started", attempt=spec)
        outcome = execute_attempt(session, spec)
        session.finish(spec, outcome)
    print(
        json.dumps({"sequence": sequence, "attempt": spec["attempt_number"], "outcome": outcome}, default=str)
    )


if __name__ == "__main__":
    main()
