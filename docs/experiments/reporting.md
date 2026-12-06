# Scientific figures and readable campaign reports

```bash
uv run --locked --group report dns-lab campaign render --aggregate <aggregate-directory>
```

The optional locked `report` dependency group provides Matplotlib. Core DNS commands do not
import it. The offline renderer verifies the immutable aggregate publication and exports a new
directory under `reports/study/generated/` with a readable `report.md`, four standalone figure
groups in PDF/SVG/PNG and a completion manifest. It starts no DNS and changes no raw archive.
Rendered publication completion and scientific campaign completion are separate: incomplete
campaigns remain prominently labelled with their observed/required paired-run counts.

The four figures show:

- Tagged upstream DNS queries per attack input against validated benign success, with one point
  per paired run and separate DNSSEC/resolver panels and native profile symbols.
- Successful-client p50 and descriptive p95 differences against baseline. Missing latency remains
  absent; p95 requires at least 20 expected-answer successes in each phase.
- Resolver common-send CPU fraction, main-observation CPU seconds and sampled cgroup-memory
  maximum differences. Their windows and units remain distinct.
- Separate logical DNS-message, captured outgoing IPv4-record and IPv4-byte factors, preserving
  their respective attack-input and input-byte denominators.

Categorical figures retain run points and show cell medians without fitted trends or confidence
intervals. JSON/CSV retain sample counts, failure categories and partial attribution. The report
lists observed native settings with their sources. Equal numbers across different implementations
are not treated as equivalent budgets. Knot's unsupported interventions stay unavailable, and
native guards remain enabled. Short-window, sampled-quiescence and physical-wire limitations
remain visible. No p99, sustained-capacity or causal mitigation claim is invented.

The manifest binds the input aggregate publication, all exported files, renderer and original
aggregate source identities, lock/project input hashes when present, actual Python/Matplotlib/
NumPy/Pillow/FreeType/backend versions and the rendering font hash. Missing local lock inputs
remain explicitly missing rather than being inferred from an old aggregate.
Python 3.11 and 3.13 can select different compatible locked plotting dependencies; actual runtime
versions are retained. CI explicitly runs report publication tests with the optional group, using
clearly labelled synthetic inputs. Those previews are not native research results.

See [ADR0031](../decisions/0031-standard-scientific-exports-and-report-provenance.md).

Validation: 716 tests pass on Python 3.11/3.13 with lint/config/package checks. The optional export
tests create all12 standalone figures from clearly labelled synthetic empty/one-pair inputs, verify
every output digest and preserve input bytes. Layout previews were inspected locally; these are
publication checks, not native campaign measurements.
