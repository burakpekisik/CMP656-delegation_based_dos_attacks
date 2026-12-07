# Controlled Knot Resolver worker variants built from the stable v6.5.1 tag.
# Lab builds, not factory binaries: only KR_ITER_LIMIT differs between variants (ADR0033).
ARG BASE=cznic/knot-resolver@sha256:4dc5df4259115da4ec317de1a7435badf43520087f0fb805e0916da6df515e6d

FROM ${BASE} AS build
ARG KNOT_COMMIT=dc7030fd6bf93e22feb52f8956477f8c55626441
ARG ITER_LIMIT=100
ARG NSADDR_LIMIT=5
USER root
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends \
    git ca-certificates build-essential meson ninja-build pkg-config \
    libknot-dev libuv1-dev luajit libluajit-5.1-dev libgnutls28-dev \
    liblmdb-dev libnghttp2-dev libcap-ng-dev libprotobuf-c-dev libfstrm-dev libssl-dev \
    && rm -rf /var/lib/apt/lists/*
RUN set -eu; git clone -q https://github.com/CZ-NIC/knot-resolver.git /src; cd /src; \
    git checkout -q "${KNOT_COMMIT}"; git submodule update -q --init
WORKDIR /src
RUN set -eu; mkdir -p /out/provenance; \
    test "$(git rev-parse HEAD)" = "${KNOT_COMMIT}"; \
    grep -q '^#define KR_ITER_LIMIT 100 ' lib/defines.h; \
    sed -i "s/^#define KR_ITER_LIMIT 100 /#define KR_ITER_LIMIT ${ITER_LIMIT} /" lib/defines.h; \
    grep -q '^#define KR_COUNT_NO_NSADDR_LIMIT 5$' lib/defines.h; \
    sed -i "s/^#define KR_COUNT_NO_NSADDR_LIMIT 5$/#define KR_COUNT_NO_NSADDR_LIMIT ${NSADDR_LIMIT}/" lib/defines.h; \
    grep -q "^#define KR_ITER_LIMIT ${ITER_LIMIT} " lib/defines.h; \
    grep '^#define KR_ITER_LIMIT' lib/defines.h > /out/provenance/iter-limit-define.txt; \
    grep '^#define KR_COUNT_NO_NSADDR_LIMIT' lib/defines.h > /out/provenance/nsaddr-limit-define.txt; \
    grep '^#define KR_ITER_LIMIT\|^#define KR_COUNT_NO_NSADDR_LIMIT' lib/defines.h > /out/provenance/limit-defines.txt; \
    git rev-parse HEAD > /out/provenance/source-commit.txt; \
    git diff > /out/provenance/source.patch; \
    dpkg-query -W -f='${Package} ${Version}\n' | sort > /out/provenance/build-packages.txt
RUN set -eu; meson setup build_lab --prefix=/usr --libdir=lib --buildtype=release \
        -Dunit_tests=disabled -Dconfig_tests=disabled -Dextra_tests=disabled -Ddoc=disabled \
        -Dinstall_kresd_conf=disabled -Dinstall_root_keys=disabled -Dsystemd_files=disabled \
        -Dkeyfile_default=/usr/share/dns/root.key -Dmanaged_ta=disabled -Droot_hints=/usr/share/dns/root.hints \
        -Dcapng=disabled -Dutils=disabled -Ddnstap=disabled -Dquic=disabled \
        > /out/provenance/meson-setup.log 2>&1 || { cat /out/provenance/meson-setup.log; exit 1; }
RUN set -eu; ninja -C build_lab > /out/provenance/ninja.log 2>&1 || { tail -50 /out/provenance/ninja.log; exit 1; }
RUN set -eu; DESTDIR=/out ninja -C build_lab install > /out/provenance/install.log 2>&1; \
    /out/usr/sbin/kresd --version > /out/provenance/kresd-version.txt 2>&1; \
    gcc --version | head -1 > /out/provenance/compiler.txt; \
    HEX=$(printf '0x%x' "${ITER_LIMIT}"); \
    objdump -d --no-show-raw-insn /out/usr/sbin/kresd | awk '/^[0-9a-f]+ <.*>:/{fn=$2} fn ~ /qr_task_step/ && /cmp +\$0x[0-9a-f]+,%dx/{print fn, $0}' > /out/provenance/iter-compare.txt; \
    test "$(grep -cF "cmp    \$${HEX},%dx" /out/provenance/iter-compare.txt)" = 1; \
    NHEX=$(printf '0x%x' "${NSADDR_LIMIT}"); \
    objdump -d --no-show-raw-insn /out/usr/lib/libkres.so.9 | awk '/^[0-9a-f]+ <.*>:/{fn=$2} fn ~ /iter_choose_transport/ { if (prev ~ /mov +%eax,0x20\(%r[0-9a-z]+\)/ && $0 ~ /cmp +\$0x[0-9a-f]+,%eax/) print fn, $0; prev=$0 }' > /out/provenance/nsaddr-compare.txt; \
    test "$(grep -cF "cmp    \$${NHEX},%eax" /out/provenance/nsaddr-compare.txt)" = 1; \
    sha256sum /out/usr/sbin/kresd /out/usr/lib/libkres.so.* > /out/provenance/binary-sha256.txt; \
    (cd /out/provenance && find . -type f ! -name MANIFEST.sha256 | sort | xargs sha256sum > MANIFEST.sha256)

FROM ${BASE}
ARG ITER_LIMIT=100
ARG NSADDR_LIMIT=5
COPY --from=build /out/usr/sbin/kresd /usr/sbin/kresd
COPY --from=build /out/usr/lib/libkres.so.* /usr/lib/
COPY --from=build /out/usr/lib/knot-resolver /usr/lib/knot-resolver
COPY --from=build /out/provenance /usr/share/knot-resolver-lab-provenance
LABEL org.cmp656.knot.variant.iter-limit="${ITER_LIMIT}" org.cmp656.knot.variant.nsaddr-limit="${NSADDR_LIMIT}" org.cmp656.knot.source="v6.5.1 dc7030fd6bf93e22feb52f8956477f8c55626441"
