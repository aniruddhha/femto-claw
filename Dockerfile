# Dockerfile for femto-claw
# This builds a minimal release binary and runs it in a slim runtime image.

FROM rust:1.85-slim AS builder
WORKDIR /src
COPY . .
RUN cargo build --release

FROM debian:bookworm-slim
WORKDIR /app
COPY --from=builder /src/target/release/femto-claw /app/femto-claw
CMD ["./femto-claw"]
