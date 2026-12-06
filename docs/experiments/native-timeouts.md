# Native timeout and client feedback records

The pinned dnsperf2.11.2 verbose format includes `> T <question> A` for timed-out requests. These
rows contain no latency and are separate from DNS RCODE completions. The
[official2.11.2 source](https://raw.githubusercontent.com/DNS-OARC/dnsperf/v2.11.2/src/dnsperf.c)
logs them while expiring outstanding queries. The parser retains observed timeout questions,
reconciles their count with reported loss and keeps completed/lost/sent totals separate. Historical
logs without timeout rows keep that detail missing. Unknown, malformed or interrupted rows remain
rejected. No timeout duration is substituted for a successful client latency.

For benign streams, observed timeout questions must match unanswered client-capture questions.
Attack records retain question counts without inventing per-ID associations for the original
repeating names. Actual captured DNS inputs remain the amplification denominator, including inputs
whose native requests time out. Attack loss is an outcome, not automatically invalid infrastructure.

A client can send an ICMP type3/code3 packet after receiving resolver UDP traffic. Input delivery
now separates this feedback only when it quotes a complete previously captured resolver UDP packet
from port53 to that client, with matching payload/ports. The matching record is consumed once.
Unmatched, foreign, truncated or unsupported transport remains invalid. UDP content correctness is
checked separately; transport feedback does not establish a valid DNS answer. Feedback is reported
explicitly and excluded from DNS input counts. Post-candidate ICMP still blocks quiescence.

On2026-12-06 the signed Knot/default1000QPS raw pair
`20261206T100440Z-signed-rate-calibration-71b84eee33` completed natively, then the old parser rejected
its108 timeout rows and six client feedback packets. Fresh offline reconstruction now passes both
phases' delivery/headroom with10000 observed attack inputs and100 expected benign answers. All335
raw files remain unchanged; the earlier analysis rejection stays recorded. No workload rerun or
threshold change was needed.592tests pass on Python3.11/3.13 in the fixed-profile worktree with
lint/config/package checks. This is capacity evidence, not a scientific campaign repetition.
