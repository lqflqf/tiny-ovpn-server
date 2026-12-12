# syntax=docker/dockerfile:1
# Image of tiny-ovpn-server: OpenVPN, the tovpn daemon and dnsmasq under s6-overlay.

ARG ALPINE_VERSION=3.24
# The same Rust version as rust-toolchain.toml.
ARG RUST_VERSION=1.100.1
# openvpn-bump.yml updates these two values. The SHA256 is of the tarball
# after a check of its GPG signature. The tarball comes from the GitHub
# release, because swupdate.openvpn.org rejects requests from CI runners.
ARG OPENVPN_VERSION=2.7.10
ARG OPENVPN_SHA256=0584613ade97a5ab67bf3e7b99feaaf6a70d50f8a2600a66cc32ed2458d64d63

# --- OpenVPN ---------------------------------------------------------------
FROM alpine:${ALPINE_VERSION} AS openvpn
ARG OPENVPN_VERSION
ARG OPENVPN_SHA256
RUN apk add --no-cache build-base autoconf automake libtool pkgconf linux-headers \
        openssl-dev libnl3-dev libcap-ng-dev
WORKDIR /src
RUN wget -q -O /tmp/openvpn.tar.gz \
        "https://github.com/OpenVPN/openvpn/releases/download/v${OPENVPN_VERSION}/openvpn-${OPENVPN_VERSION}.tar.gz" \
    && echo "${OPENVPN_SHA256}  /tmp/openvpn.tar.gz" | sha256sum -c - \
    && tar xzf /tmp/openvpn.tar.gz --strip-components=1 \
    && ./configure --enable-dco --disable-lzo --disable-lz4 --disable-plugin-auth-pam --prefix=/usr \
    && make -j"$(nproc)" \
    && make install DESTDIR=/out

# --- tovpn -----------------------------------------------------------------
FROM rust:${RUST_VERSION}-alpine${ALPINE_VERSION} AS tovpn
RUN apk add --no-cache build-base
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
# COPY keeps the file times of the build context. Touch the sources, so that
# Cargo builds the real crate and not the stub again.
RUN test -n "${TOVPN_VERSION}" \
    && touch src/main.rs src/lib.rs \
    && TOVPN_VERSION="${TOVPN_VERSION}" cargo build --release --locked \
    && ./target/release/tovpn --version

# --- Runtime ---------------------------------------------------------------
FROM alpine:${ALPINE_VERSION}
ARG OPENVPN_VERSION
ARG TOVPN_VERSION
RUN apk add --no-cache libssl3 libnl3 libcap-ng iproute2 nftables dnsmasq s6-overlay
COPY --from=openvpn /out/usr/sbin/openvpn /usr/sbin/openvpn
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
