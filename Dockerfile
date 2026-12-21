# syntax=docker/dockerfile:1
# Image of tiny-ovpn-server: OpenVPN, the tovpn daemon and dnsmasq under s6-overlay.

# image-bump.yml updates the two digests and the package versions (NAME=VERSION
# in the apk lines). Docker ignores the tag of an image that has a digest. Thus
# each stage makes sure that its versions agree with these values.
ARG ALPINE_VERSION=3.25
ARG ALPINE_DIGEST=sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
# The same Rust version as rust-toolchain.toml.
ARG RUST_VERSION=1.100.1
ARG RUST_DIGEST=sha256:68c96a48cf7f805dc474b7f73379b03b79753d9894bf35d2fbdfa5c59b06e8b0
# The upstream version of the openvpn package. The release tag and the image
# label use it.
ARG OPENVPN_VERSION=2.7.10

# --- tovpn -----------------------------------------------------------------
FROM rust:${RUST_VERSION}-alpine${ALPINE_VERSION}@${RUST_DIGEST} AS tovpn
ARG ALPINE_VERSION
ARG RUST_VERSION
RUN grep -q "^${ALPINE_VERSION}\." /etc/alpine-release \
    && rustc --version | grep -q "^rustc ${RUST_VERSION} " \
    && apk add --no-cache build-base=0.5-r4
WORKDIR /build
# Build the dependencies in their own layer. The stub sources change only
# when Cargo.toml or Cargo.lock change. rust-toolchain.toml is not copied,
# because the image already has the correct toolchain.
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo 'fn main() {}' > src/main.rs && touch src/lib.rs \
    && cargo build --release --locked \
    && rm -rf src
COPY src ./src
# The image tag, for `tovpn --version`.
ARG TOVPN_VERSION
# The image build time (UTC, YYYY-MM-DDTHH:MM:SSZ) for the start-up banner.
# Optional: without it, the banner shows "unknown". Only this step uses it, thus
# a new value does not change the dependency layer.
ARG TOVPN_BUILD_TIME
# COPY keeps the file times of the build context. Touch the sources, so that
# Cargo builds the real crate and not the stub again.
RUN test -n "${TOVPN_VERSION}" \
    && if [ -n "${TOVPN_BUILD_TIME}" ]; then \
        test "${#TOVPN_BUILD_TIME}" -eq 20 \
        && echo "${TOVPN_BUILD_TIME}" \
            | grep -Eq '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$' \
        || { echo "TOVPN_BUILD_TIME must be YYYY-MM-DDTHH:MM:SSZ" >&2; exit 1; }; \
    fi \
    && touch src/main.rs src/lib.rs \
    && TOVPN_VERSION="${TOVPN_VERSION}" TOVPN_BUILD_TIME="${TOVPN_BUILD_TIME}" \
        cargo build --release --locked \
    && ./target/release/tovpn --version

# --- Runtime ---------------------------------------------------------------
FROM alpine:${ALPINE_VERSION}@${ALPINE_DIGEST}
ARG ALPINE_VERSION
ARG OPENVPN_VERSION
ARG TOVPN_VERSION
RUN grep -q "^${ALPINE_VERSION}\." /etc/alpine-release \
    && apk add --no-cache openvpn=2.7.10-r0 iproute2=7.3.0-r0 nftables=1.1.7-r1 \
        dnsmasq=2.93-r0 s6-overlay=3.2.3.2-r0 \
    && openvpn --version | grep -q "^OpenVPN ${OPENVPN_VERSION} "
COPY --from=tovpn /build/target/release/tovpn /usr/bin/tovpn
COPY docker/rootfs/ /
ENV S6_KEEP_ENV=1 \
    S6_BEHAVIOUR_IF_STAGE2_FAILS=2 \
    S6_KILL_GRACETIME=10000 \
    S6_VERBOSITY=1
LABEL org.opencontainers.image.source="https://github.com/lqflqf/tiny-ovpn-server" \
      org.opencontainers.image.description="Small OpenVPN Community server with a CLI" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="${TOVPN_VERSION}" \
      io.openvpn.version="${OPENVPN_VERSION}"
HEALTHCHECK --interval=30s --timeout=10s --start-period=30s --retries=3 \
    CMD ["tovpn", "server", "status"]
ENTRYPOINT ["/init"]
