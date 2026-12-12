# ADR 0045: Separate native query-budget binding diagnostics

Date: 2026-12-12. Status: accepted for the owner's requested PowerDNS/Unbound diagnostic.

## Decision before execution

Use the pinned dnssim NSD root/authority services and existing native adapters, isolated internal
network, serialized execution and shared lab lock. Do not modify existing workloads, protocols,
archives or publications. Add positive names whose CNAME chains cross separately served child
zones, alternating between the two NSD instances. Unlike a same-zone chain, these require actual
upstream steps. Probe 0, 4 and 8 CNAME links, five fresh-name repetitions each, with a native
cache reset before every probe. Each query has a two-second deadline. Preserve response bytes,
pcaps, native settings/version/build, resolved topology, inputs, command logs and hashes.

Predeclared PowerDNS `outgoing.max_qperq` values: 5, 25, native default 50 (unset), 200.
Predeclared Unbound `max-sent-count` values: 1, 4, 16, native default 32 (unset), 128.
The extra low values are diagnostic interventions, not proposed production settings.
Unbound resets this counter at referrals/CNAME restarts; therefore a separately labelled
`max-global-quota` series (4, native default 200 unset, 800) tests its non-resetting guard while
leaving max-sent-count unset. This is a different knob, not a retrospective redefinition of the
original profile. All other observed limits stay at their native values.

These are low-rate, unsigned functionality/binding probes, not registered attack-load study
pairs, a CPU/capacity measurement or robust tail study. Five repetitions do not promote this
diagnostic into the main study. Fresh process state between settings and fixed baseline-first
ordering are explicit limitations. Native errors, timeouts and unexpected content remain separate.
No trial is discarded for an unfavorable outcome. Fail infrastructure checks visibly.

## Gate for a later loaded experiment

First require valid expected content in a default control and a reproducible response/observed
upstream difference with the changed knob. A logged native budget-exceeded reason is stronger
mechanism evidence than a response difference alone. Identify other active guards in the log.
Only then design/register a separate concurrent attack/benign arm with unchanged original results.
Do not launch an expensive campaign merely because the configuration accepts a value.

## Setup correction before native retry

The first PowerDNS default attempt `budget-binding-20261212T151534Z-2b462717` used a host UDP
client, whose traffic did not establish a working path into the internal Docker network, and
all probes timed out. Its prefixed Compose capture log also failed the strict shutdown parser.
It has no diagnostic credit (the process failed at shutdown despite the intermediate summary
status). Retain every byte. Subsequent attempts use the existing native container UDP helper
with the declared two-second deadline and unprefixed capture shutdown logs. No limit/workload
or admission threshold is changed. Native elapsed time excludes Docker RPC latency.

The second default setup attempt (`budget-binding-20261212T151703Z-8b602c77`) exposed the original
parent zone's missing terminal newline: its last comment swallowed the first added delegation.
It returned NXDOMAIN and also had two capture drops, so is failed, not budget evidence. Add the
newline, validate child zones and their direct positive control, start an 8 MiB-buffer capture
after native setup, and keep the zero-drop gate unchanged. A third default setup control passed
all 15 positive probes with zero drops (`budget-binding-20261212T151817Z-17609269`). Its raw data
is retained as setup control; the final series additionally requires independent client tuple/ID/
question and upstream-count corroboration from the completed PCAP. No capture points are summed.

## Prospective threshold check after the first completed series

The first series observed 6/14/22 upstream UDP questions for 0/4/8 links at the default settings.
Unbound global quota 4 rejected all three, with explicit native quota-exceeded log messages;
max-sent-count 1/4/16/32/128 permitted all three. Before any additional run, declare one follow-up
global quota of **16**, with five fresh repetitions of each existing chain length. Prediction:
the 0/4-link cases will succeed and the 8-link case will fail on the global guard. This is an
adaptive, hypothesis-generating diagnostic, not an independent confirmatory study or an
unreported selection among pilots. Retain all original settings and all outcomes. No attack-load,
CPU or general safe-setting claim follows. The original pipeline knobs remain untouched.
