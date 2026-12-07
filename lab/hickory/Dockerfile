# Controlled Hickory DNS recursor variants built from the stable v0.26.4 tag (ADR0039).
# Lab builds, not factory binaries. Only the per-request glueless NS fan-out constant differs
# between variants (fallback: the per-request upstream-query constant, widened when above 255).
# Toolchain and crate versions are fixed by the builder digest and `cargo build --locked`.
ARG BASE=hickorydns/hickory-dns@sha256:436fa0752f2c50b59020821938dab5b4fb9f81ee4fb21b4b4f67d1edcf6c4cbf
ARG BUILDER=rust:1.91.1-alpine@sha256:45c1c35cd364b8055e9e86f8ecd3e8c874b2dcb658d8a4f94b5d111aa0d651a2

FROM ${BUILDER} AS build
ARG HICKORY_COMMIT=12fd043e6b3a7d56c5a53170ed0e7c6517cb96aa
ARG GLUELESS_FOLLOW=5
ARG QUERIES_PER_REQUEST=200
ARG FEATURES=recursor,dnssec-ring,https-ring
ARG CARGO_JOBS=2
RUN apk add --no-cache git build-base
RUN set -eu; git clone -q https://github.com/hickory-dns/hickory-dns.git /src; cd /src; \
    git checkout -q "${HICKORY_COMMIT}"
WORKDIR /src
RUN set -eu; mkdir -p /out/provenance; F=crates/resolver/src/recursor/handle.rs; \
    test "$(git rev-parse HEAD)" = "${HICKORY_COMMIT}"; \
    grep -qx 'const MAX_GLUELESS_FOLLOW: usize = 5;' "$F"; \
    grep -qx 'const MAX_QUERIES_PER_REQUEST: u8 = 200;' "$F"; \
    sed -i "s/^const MAX_GLUELESS_FOLLOW: usize = 5;\$/const MAX_GLUELESS_FOLLOW: usize = ${GLUELESS_FOLLOW};/" "$F"; \
    if [ "${QUERIES_PER_REQUEST}" -gt 255 ]; then \
      grep -q '^    req_query_count: AtomicU8,' "$F"; grep -q 'req_query_count: AtomicU8::new(0),' "$F"; \
      sed -i 's/^    req_query_count: AtomicU8,/    req_query_count: AtomicU16,/; s/req_query_count: AtomicU8::new(0),/req_query_count: AtomicU16::new(0),/' "$F"; \
      sed -i "s/^const MAX_QUERIES_PER_REQUEST: u8 = 200;\$/const MAX_QUERIES_PER_REQUEST: u16 = ${QUERIES_PER_REQUEST};/" "$F"; \
      grep -q 'atomic::{AtomicU8, Ordering},' "$F"; sed -i 's/atomic::{AtomicU8, Ordering},/atomic::{AtomicU8, AtomicU16, Ordering},/' "$F"; \
    else \
      sed -i "s/^const MAX_QUERIES_PER_REQUEST: u8 = 200;\$/const MAX_QUERIES_PER_REQUEST: u8 = ${QUERIES_PER_REQUEST};/" "$F"; \
    fi; \
    grep -x "const MAX_GLUELESS_FOLLOW: usize = ${GLUELESS_FOLLOW};" "$F" > /out/provenance/limit-defines.txt; \
    grep -x "const MAX_QUERIES_PER_REQUEST: u[0-9]* = ${QUERIES_PER_REQUEST};" "$F" >> /out/provenance/limit-defines.txt; \
    test "$(wc -l < /out/provenance/limit-defines.txt)" = 2; \
    git rev-parse HEAD > /out/provenance/source-commit.txt; \
    git diff > /out/provenance/source.patch; \
    sha256sum Cargo.lock > /out/provenance/cargo-lock.sha256; \
    echo "${FEATURES}" > /out/provenance/features.txt; echo "CARGO_BUILD_JOBS=${CARGO_JOBS}" > /out/provenance/build-jobs.txt; \
    rustc -vV > /out/provenance/rustc.txt; cargo -V >> /out/provenance/rustc.txt
# Unstripped build for symbol inspection; the shipped binary is the stripped copy of the same output.
RUN set -eu; CARGO_BUILD_JOBS="${CARGO_JOBS}" RUSTFLAGS="-C target-feature=-crt-static" CARGO_PROFILE_RELEASE_STRIP=none \
    cargo build --locked --release -p hickory-dns --features "${FEATURES}" > /out/provenance/cargo-build.log 2>&1 \
    || { tail -60 /out/provenance/cargo-build.log; exit 1; }
RUN set -eu; B=target/release/hickory-dns; mkdir -p /out/usr/bin; \
    sha256sum "$B" > /out/provenance/binary-unstripped.sha256; \
    cp "$B" /out/usr/bin/hickory-dns; strip /out/usr/bin/hickory-dns; \
    sha256sum /out/usr/bin/hickory-dns > /out/provenance/binary-sha256.txt; \
    /out/usr/bin/hickory-dns --version > /out/provenance/version.txt 2>&1 || true; \
    apk add --no-cache binutils >/dev/null; \
    objdump -d --no-show-raw-insn "$B" 2>/dev/null | awk '/^[0-9a-f]+ <.*>:/{fn=$2} fn ~ /ns_pool_for_name|append_ips_from_lookup|try_charge_query/ {print}' > /out/provenance/disassembly-excerpt.txt || true; \
    (cd /out/provenance && find . -type f ! -name MANIFEST.sha256 | sort | xargs sha256sum > MANIFEST.sha256)

FROM ${BASE}
ARG GLUELESS_FOLLOW=5
ARG QUERIES_PER_REQUEST=200
COPY --from=build /out/usr/bin/hickory-dns /usr/bin/hickory-dns
COPY --from=build /out/provenance /usr/share/hickory-lab-provenance
LABEL org.cmp656.hickory.variant.glueless-follow="${GLUELESS_FOLLOW}" org.cmp656.hickory.variant.queries-per-request="${QUERIES_PER_REQUEST}" org.cmp656.hickory.source="v0.26.4 12fd043e6b3a7d56c5a53170ed0e7c6517cb96aa"
