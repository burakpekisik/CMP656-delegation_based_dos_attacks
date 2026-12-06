# Controlled Knot Resolver worker variants built from the stable v6.5.1 tag.
# Lab builds, not factory binaries: only KR_ITER_LIMIT differs between variants (ADR0033).
ARG BASE=cznic/knot-resolver@sha256:4dc5df4259115da4ec317de1a7435badf43520087f0fb805e0916da6df515e6d

FROM ${BASE} AS build
ARG KNOT_COMMIT=dc7030fd6bf93e22feb52f8956477f8c55626441
ARG ITER_LIMIT=100
USER root
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends \
    git ca-certificates build-essential meson ninja-build pkg-config \
    libknot-dev libuv1-dev luajit libluajit-5.1-dev libgnutls28-dev \
    liblmdb-dev libnghttp2-dev libcap-ng-dev libprotobuf-c-dev libfstrm-dev libssl-dev \
    && rm -rf /var/lib/apt/lists/*
RUN git clone -q https://github.com/CZ-NIC/knot-resolver.git /src && cd /src \
    && git checkout -q "${KNOT_COMMIT}" && git submodule update -q --init 2>/dev/null || true
WORKDIR /src
RUN test "$(git rev-parse HEAD)" = "${KNOT_COMMIT}" \
    && grep -q '^#define KR_ITER_LIMIT 100 ' lib/defines.h \
    && sed -i "s/^#define KR_ITER_LIMIT 100 /#define KR_ITER_LIMIT ${ITER_LIMIT} /" lib/defines.h \
    && grep -n '^#define KR_ITER_LIMIT' lib/defines.h
RUN meson setup build_lab --prefix=/usr --libdir=lib --buildtype=release \
        -Dunit_tests=disabled -Dconfig_tests=disabled -Dextra_tests=disabled -Ddoc=disabled \
        -Dinstall_kresd_conf=disabled -Dinstall_root_keys=disabled -Dsystemd_files=disabled \
        -Dkeyfile_default=/usr/share/dns/root.key -Dmanaged_ta=disabled -Droot_hints=/usr/share/dns/root.hints \
        -Dcapng=disabled -Dutils=disabled -Ddnstap=disabled -Dquic=disabled \
    > /tmp/meson-setup.log 2>&1 || { cat /tmp/meson-setup.log; exit 1; }
RUN ninja -C build_lab > /tmp/ninja.log 2>&1 || { tail -50 /tmp/ninja.log; exit 1; }
RUN DESTDIR=/out ninja -C build_lab install > /tmp/install.log 2>&1 \
    && mkdir -p /out/provenance && cp /tmp/meson-setup.log /tmp/ninja.log /out/provenance/ \
    && /out/usr/sbin/kresd --version > /out/provenance/kresd-version.txt 2>&1 || true

FROM ${BASE}
ARG ITER_LIMIT=100
COPY --from=build /out/usr/sbin/kresd /usr/sbin/kresd
COPY --from=build /out/usr/lib/libkres.so.* /usr/lib/
COPY --from=build /out/usr/lib/knot-resolver /usr/lib/knot-resolver
COPY --from=build /out/provenance /usr/share/knot-resolver-lab-provenance
LABEL org.cmp656.knot.variant.iter-limit="${ITER_LIMIT}" org.cmp656.knot.source="v6.5.1 dc7030fd6bf93e22feb52f8956477f8c55626441"
