# syntax=docker/dockerfile:1
# ==============================================================================
# Stage 1: Build Frontend Static Assets
# ==============================================================================
FROM --platform=$BUILDPLATFORM node:24-alpine AS web-builder
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

# ==============================================================================
# Stage 2: Build Self-Contained 7x24 Go Server Binary
# ==============================================================================
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS go-builder
ARG TARGETOS
ARG TARGETARCH
ARG SNS_VERSION=dev
ARG SNS_COMMIT=""
ARG SNS_BUILD_TIME=""
ENV GOTOOLCHAIN=auto \
    CGO_ENABLED=0
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . ./
COPY --from=web-builder /src/web/dist ./web/dist
RUN GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH:-$(go env GOARCH)} \
    go build -trimpath -ldflags="-s -w -X github.com/icaruszezen/ServerNeedSafe/internal/version.Version=${SNS_VERSION} -X github.com/icaruszezen/ServerNeedSafe/internal/version.Commit=${SNS_COMMIT} -X github.com/icaruszezen/ServerNeedSafe/internal/version.BuildTime=${SNS_BUILD_TIME}" -o /out/sns-server ./cmd/server

# ==============================================================================
# Stage 3: Minimal Non-Root Production Runtime Image (Debian glibc for official agy CLI compatibility)
# ==============================================================================
FROM debian:bookworm-slim
ARG INSTALL_AGY=0
LABEL org.opencontainers.image.title="ServerNeedSafe" \
      org.opencontainers.image.description="7x24 Encrypted Multi-Server SSH/SFTP, Monitoring & AI Ops Platform" \
      org.opencontainers.image.source="https://github.com/icaruszezen/ServerNeedSafe"

RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates tzdata curl libstdc++6 && \
    rm -rf /var/lib/apt/lists/* && \
    groupadd -r -g 10001 sns && \
    useradd -r -u 10001 -g sns -m -d /home/sns -s /bin/bash sns && \
    mkdir -p /data /home/sns/.local/bin /home/sns/.gemini && \
    chown -R sns:sns /data /home/sns

COPY --from=go-builder /out/sns-server /usr/local/bin/sns-server

USER sns
WORKDIR /data

ENV HOME="/home/sns" \
    PATH="/home/sns/.local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
    SNS_ADDR="0.0.0.0:8080" \
    SNS_DATA_DIR="/data" \
    SNS_SESSION_TTL="168h" \
    SNS_IN_DOCKER="1"

# Optional: build with `--build-arg INSTALL_AGY=1` to pre-install the official Antigravity CLI (`agy`)
RUN if [ "$INSTALL_AGY" = "1" ]; then \
      curl -fsSL https://antigravity.google/cli/install.sh | bash; \
    fi

VOLUME ["/data"]
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8080/api/health >/dev/null || exit 1

ENTRYPOINT ["/usr/local/bin/sns-server"]
