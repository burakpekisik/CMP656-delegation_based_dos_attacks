# Pinned images and source revisions

Original testbed: `https://github.com/ShaniBenAtya/dnssim.git` at
`52f9d31aaa6d8ab968f0b2c8703d8572d88c92f0`, image
`shanist/dnssim@sha256:f8dba15a06f255ee6bc9b5eaf58f49c50962066b573267447d15356f489b7d3e`.
No original file is modified by this extension.

| Resolver id | Version | Image (digest or local image ID) |
| --- | --- | --- |
| bind-9.18 | 9.18.50 | `internetsystemsconsortium/bind9@sha256:1ffb29c718ee2540c5643c1e8166629a07bbd505f99107baae535e9f86eb7eef` |
| bind-9.20 | 9.20.31 | `internetsystemsconsortium/bind9@sha256:978201d91548ec63c3b1c1befd5e6a3c9fa127f79f9058fd82d8e3493fe90ce1` |
| unbound | 1.26.2 | `klutchell/unbound@sha256:de8e624f84337bdb2d16540c0b203d5df2a981180421cb50ab4212b67542d8b4` |
| knot-6 | 6.5.1 manager, 6.5.1.dev1+80609f worker | `cznic/knot-resolver@sha256:4dc5df4259115da4ec317de1a7435badf43520087f0fb805e0916da6df515e6d` |
| powerdns | 5.4.9 | `powerdns/pdns-recursor-54@sha256:6c79f7d1677454b68add3d12ba8d5dfe5005c474010632f2d392eb9bfaf9f34e` |
| bind-9.16.2 / 9.16.6 / 9.16.33 | historical | binaries inside the pinned dnssim image above |
| knot-6-src default | 6.5.1 source build | `cmp656/knot-ns-default@sha256:102bb62ffd32c2b1105288903c1355d2e2440478c7b47c2540ebb0c47f277b72` (local build) |
| knot-6-src tightened | KR_COUNT_NO_NSADDR_LIMIT=2 | `cmp656/knot-ns-tightened@sha256:cceb8504e4043c4fb616d9ea7f479a9577df003af9e243ad839baea3300a7662` (local build) |
| knot-6-src relaxed | KR_COUNT_NO_NSADDR_LIMIT=20 | `cmp656/knot-ns-relaxed@sha256:7dc35ba43edc2b5013935f1a3f33353dc1340bafecb9f46c716da134a5743ab6` (local build) |

The local Knot images are rebuilt from `knot-source-variants/Dockerfile`; a rebuild gives new image IDs,
so compare the recorded `kresd`/`libkres` SHA-256 values in the harness provenance instead.
