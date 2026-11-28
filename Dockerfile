# syntax=docker/dockerfile:1
#
# BugFound CLI image — P3 hardened runtime.
#
# SCOPE / THREAT MODEL: this image is ONE isolation layer, not an OS sandbox.
# Egress allowlisting, host firewall, approval supervision, secret rotation and
# DB encryption at rest are the OPERATOR's responsibility. See docker-compose.yml,
# docs/deployment.md and docs/RUNBOOK.md. No credential is ever baked here.
#
# ---------- builder ----------
FROM rust:1.90-slim AS builder

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential \
        pkg-config \
        libssl-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build

# Copy manifests first so Cargo can cache dependency compilation.
# Cargo.lock is committed: --locked keeps builds reproducible.
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

RUN cargo build --release --locked -p bugfound-cli

# ---------- runtime ----------
FROM debian:bookworm-slim AS runtime

# Version metadata only. Secrets are NEVER build args: they come from env/env_file
# at `docker run`/compose time (llm.api_key = "env:OPENAI_API_KEY").
ARG BUGFOUND_VERSION=dev
LABEL org.opencontainers.image.title="BugFound CLI" \
      org.opencontainers.image.description="Hardened, non-root BugFound CLI runtime" \
      org.opencontainers.image.version="${BUGFOUND_VERSION}" \
      org.opencontainers.image.source="https://github.com/BugFound/BugFound"

# ca-certificates is the ONLY added runtime package; it is required for HTTPS
# calls to the OpenAI-compatible LLM API. No compiler, build tool, curl/wget,
# package manager cache or debug utility is present in the runtime layer.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 bugfound \
    && useradd --uid 10001 --gid 10001 --home-dir /home/bugfound --create-home bugfound \
    && mkdir -p /work \
    && chown bugfound:bugfound /work

COPY --from=builder /build/target/release/bugfound /usr/local/bin/bugfound

# No credentials are baked into the image: the API key is read from the
# environment at runtime (llm.api_key = "env:OPENAI_API_KEY" in bugfound.toml).
ENV RUST_LOG=info

# /work is the only writable path in a read-only-rootfs deployment: mount a
# writable volume there for the SQLite DB, reports and engagement artifacts, and
# mount the config read-only at /work/bugfound.toml. /tmp comes from a tmpfs in
# docker-compose.yml. Everything outside those mounts stays immutable.
WORKDIR /work
VOLUME ["/work"]

# Fixed UID/GID 10001 (created above) matches the compose user/tmpfs ownership.
USER bugfound

# Liveness uses the binary itself; there is no curl/wget in the image. The
# default CMD makes a bare `docker run bugfound:TAG` print help instead of
# exiting with "no subcommand".
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["bugfound", "--version"]
ENTRYPOINT ["bugfound"]
CMD ["--help"]
