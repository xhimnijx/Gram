# Radix testnet node image (PLAN O-2).
#
# Build:
#   docker build -t radix-node:0.1.0 .
#
# Run (named volume for the chain + wallet; the passphrase is generated on first run and
# the path is printed -- back it up separately):
#   docker run -d --name radix-node \
#       -p 127.0.0.1:8642:8642 \
#       -v radix-data:/var/lib/radix \
#       radix-node:0.1.0
#
# Why it is shaped this way:
#   * Multi-stage: the build stage installs ONLY the pinned runtime closure into a venv;
#     the final stage is the same pinned Python base plus the application source, the venv
#     and an unprivileged user. No compiler, no pip cache, no build toolchain in the image.
#   * The base image is pinned by tag AND manifest digest. The tag alone is mutable; the
#     digest is the exact bytes this Dockerfile was rehearsed against. To move it, change
#     both and re-run the rehearsal in docs/PACKAGING.md -- it is a deliberate act, not a
#     silent `docker build` upgrade.
#   * The container runs as a dedicated non-root user (uid 10001). The only writable path
#     is /var/lib/radix, declared as a VOLUME, and the node binds high ports (8642/8643).
#   * The HEALTHCHECK is not a TCP ping: deploy/docker-healthcheck.py asks /api/status and
#     requires a chain height, a block hash, an open encrypted wallet and a loaded node key.
#     A container that is listening but has no chain reports unhealthy.
#   * The entrypoint is `docker-entrypoint.sh`; see that file for the first-run passphrase
#     rule and the node-vs-CLI dispatch. The RPC has no authentication (testnet!), so the
#     documented run publishes on 127.0.0.1, not 0.0.0.0. The default bind inside the
#     container is 0.0.0.0 only so the published port can reach it; that deliberately
#     disables the unauthenticated /api/send route (PLAN A-2). Remote spending uses the
#     authenticated /rpc/v1 surface (docs/RPC.md).
#   * `--read-only` + `--tmpfs /tmp` works and is documented as an optional hardening: the
#     node writes only the volume. It is not the default because it surprises people who
#     exec into the container to run `wallet`/`chain_tool`.

# The tag and digest are the pinned, rehearsed input. Keep them in sync.
ARG PYTHON_IMAGE=python:3.12.10-slim-bookworm@sha256:fd95fa221297a88e1cf49c55ec1828edd7c5a428187e67b5d1805692d11588db

# --------------------------------------------------------------------------- build stage
FROM ${PYTHON_IMAGE} AS builder

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /build

# runtime.lock is the exact runtime closure (cryptography, cffi, pycparser, segno), the same
# set the release wheel embeds. --only-binary=:all: means the build fails instead of
# silently compiling a different artefact when a wheel is missing for this platform.
COPY packaging/requirements/runtime.lock packaging/requirements/runtime.lock
RUN python -m venv /opt/venv \
 && /opt/venv/bin/pip install --only-binary=:all: -r packaging/requirements/runtime.lock

# ------------------------------------------------------------------------- runtime stage
FROM ${PYTHON_IMAGE} AS runtime

ARG RADIX_UID=10001
ARG RADIX_GID=10001

LABEL org.opencontainers.image.title="Radix testnet node" \
      org.opencontainers.image.description="Research prototype: valueless post-quantum private payment testnet node. No value, no security claim." \
      org.opencontainers.image.version="0.1.0" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.source="https://github.com/xhimnijx/Radix"

# Dedicated unprivileged account. It has no home directory of its own (the data directory
# is the volume), no login shell, and no supplementary groups.
RUN groupadd --system --gid "${RADIX_GID}" radix \
 && useradd --system --uid "${RADIX_UID}" --gid "${RADIX_GID}" \
        --home-dir /var/lib/radix --no-create-home --shell /usr/sbin/nologin radix \
 && install -d -m 0750 -o root -g radix /etc/radix \
 && install -d -m 0700 -o radix -g radix /var/lib/radix

COPY --from=builder /opt/venv /opt/venv
WORKDIR /app
# Only what the node and the two operational scripts need. The repository's tests, docs,
# Rust prover, SBOM and build outputs are outside this image on purpose.
COPY radix_testnet /app/radix_testnet
COPY radix_core /app/radix_core
COPY scripts/chain_tool.py scripts/upgrade_checks.py /app/scripts/
COPY deploy/docker-entrypoint.sh deploy/docker-healthcheck.py /app/deploy/
RUN chmod 0755 /app/deploy/docker-entrypoint.sh /app/deploy/docker-healthcheck.py \
 && chmod -R a+rX /app

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONPATH=/app \
    PATH=/opt/venv/bin:$PATH \
    RADIX_DATA_DIR=/var/lib/radix

# The chain, wallet keystore and node key. Named volumes inherit ownership from the image
# directory (radix 0700); a bind mount must be chowned, and the entrypoint says so plainly.
VOLUME ["/var/lib/radix"]

# 8642 is the HTTP/RPC+G UI port; 8643 is the p2p listener. Both unprivileged.
EXPOSE 8642 8643

USER radix

# Meaningful healthcheck: see deploy/docker-healthcheck.py. Start period is generous enough
# for first-run wallet creation (~1 s measured) plus a slow disk; after that, 30 s.
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD ["/opt/venv/bin/python", "/app/deploy/docker-healthcheck.py"]

ENTRYPOINT ["/app/deploy/docker-entrypoint.sh"]
CMD ["node"]
