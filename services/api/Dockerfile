# syntax=docker/dockerfile:1
# Build context MUST be the repository root:
#   docker build -f services/api/Dockerfile -t phantom-snap-api .

FROM rust:1-bookworm AS builder

WORKDIR /app

# Copy the path dependency and API crate matching the relative layout in Cargo.toml.
COPY crates/shared-proto crates/shared-proto
COPY services/api services/api

WORKDIR /app/services/api
RUN cargo build --release --locked

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system appuser \
    && useradd --system --gid appuser --no-create-home --shell /usr/sbin/nologin appuser

COPY --from=builder /app/services/api/target/release/phantom-snap-api /usr/local/bin/phantom-snap-api

USER appuser

ENV PORT=8080
EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/phantom-snap-api"]
