# dnssim extension: cross-version, cross-implementation measurement arms

Additive material for the original nrdelegation/dnssim testbed. It leaves every original file
untouched and only adds this directory.

## Contents

- `PINNED_IMAGES.md`: source revision and image digests used for every result.
- `knot-source-variants/Dockerfile`: builds Knot Resolver v6.5.1 (commit
  `dc7030fd6bf93e22feb52f8956477f8c55626441`) with a patched compile-time
  `KR_COUNT_NO_NSADDR_LIMIT` (default 5, tightened 2, relaxed 20), asserting the define and the compiled
  comparison immediate and recording build provenance.

## Measurement arms (run by the separate harness repository)

1. Main study: five resolver families on an isolated sink, 26 supported cells, five paired
   repetitions each (130 pairs).
2. Knot source variants (default/tightened/relaxed budget).
3. Historical BIND 9.16.2, 9.16.6 and 9.16.33 controls inside the original image.
4. Original-loopback topology (unmodified `127.0.0.89` targets, no sink).
5. 60 s sensitivity: six fresh-namespace passes of the original 10,000 attack rows.

## How to reproduce

1. Clone the original repository at the pinned revision and check out this extension.
2. Pull the images listed in `PINNED_IMAGES.md` by digest (the local Knot images are built with
   `docker build --build-arg ITER_LIMIT=100 --build-arg NSADDR_LIMIT=<2|5|20> ...`).
3. Run the harness (separate repository) with its frozen protocol for the chosen arm; native pairs
   run strictly one at a time on pinned physical cores, never in parallel.

Results, failed attempts and interpretation limits are reported in the harness repository. Resolver
settings with similar names have different semantics; equal numeric values are not equal protections.
