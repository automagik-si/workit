# syntax=docker/dockerfile:1

# Workit MCP server (`wk mcp serve`) as a minimal multi-arch OCI image.
#
# The final image is `scratch` plus CA certificates and one static binary. It
# runs as an unprivileged user and is meant for a read-only root filesystem:
# the only writable path is the /var/lib/workit state directory, and secrets
# are read from files under /run/arca-secrets (see docs/apps-id-contract.md).
#
# Build for both platforms (the Go toolchain cross-compiles, no emulation):
#   docker buildx build --platform linux/amd64,linux/arm64 -t workit .

FROM --platform=$BUILDPLATFORM golang:1.25-alpine AS builder

WORKDIR /src

COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod \
    go mod download

COPY . .

# Declared after the module download so a new version stamp keeps that layer cached.
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
ARG COMMIT=""
ARG DATE=""

RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS="${TARGETOS}" GOARCH="${TARGETARCH}" \
    go build -trimpath -buildvcs=false -tags timetzdata \
      -ldflags "-s -w \
        -X github.com/automagik-si/workit/internal/cmd.version=${VERSION} \
        -X github.com/automagik-si/workit/internal/cmd.commit=${COMMIT} \
        -X github.com/automagik-si/workit/internal/cmd.date=${DATE}" \
      -o /out/wk ./cmd/wk

# scratch has no shell, so the state directory is prepared here and copied.
RUN install -d -m 0700 -o 10001 -g 10001 /out/state

FROM scratch

LABEL org.opencontainers.image.title="workit" \
      org.opencontainers.image.description="Workit MCP server (wk mcp serve)" \
      org.opencontainers.image.source="https://github.com/automagik-si/workit" \
      org.opencontainers.image.licenses="Apache-2.0" \
      io.modelcontextprotocol.server.name="io.github.automagik-si/workit"

COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder /src/LICENSE /LICENSE
COPY --from=builder /src/NOTICE /NOTICE
COPY --from=builder /out/wk /usr/local/bin/wk
COPY --from=builder --chown=10001:10001 --chmod=0700 /out/state /var/lib/workit

# There is no home directory in this image, so the token store path is explicit.
ENV WK_MCP_DB_PATH=/var/lib/workit/mcp_tokens.db

USER 10001:10001
WORKDIR /
EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/wk"]
# No flags here: the CLI defaults to :8080 and https://workit.automagik.si, and
# flags would override WK_MCP_ADDR, WK_MCP_RESOURCE_URL and WK_MCP_BASE_URL.
CMD ["mcp", "serve"]
