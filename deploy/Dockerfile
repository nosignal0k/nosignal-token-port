# syntax=docker/dockerfile:1

# Stage 1: Build Apple-style React 19 + TypeScript admin console
FROM node:22-alpine AS web-builder
WORKDIR /src/web

COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund

COPY web/ ./
RUN mkdir -p /src/internal/admin/webui/dist && npm run build

# Stage 2: Build pure-Go static binary with embedded Web UI & tzdata
FROM golang:1.26-alpine AS builder
WORKDIR /src

ARG VERSION=0.2.0-phase2

COPY go.mod go.sum ./
RUN go mod download

COPY . .
COPY --from=web-builder /src/internal/admin/webui/dist ./internal/admin/webui/dist

RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.Version=${VERSION}" \
    -o /out/nosignal-token-port ./cmd/nosignal-token-port

# Stage 3: Minimal runtime image (single static binary, zero Node.js runtime)
FROM alpine:3.21
RUN apk add --no-cache ca-certificates wget \
    && addgroup -S nosignal \
    && adduser -S -G nosignal nosignal \
    && mkdir -p /app/data \
    && chown -R nosignal:nosignal /app

COPY --from=builder /out/nosignal-token-port /usr/local/bin/nosignal-token-port

USER nosignal
WORKDIR /app

EXPOSE 8080 8081

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD wget -qO- http://127.0.0.1:8081/healthz >/dev/null 2>&1 || exit 1

ENTRYPOINT ["/usr/local/bin/nosignal-token-port"]
CMD ["serve", "--config", "/app/data/config.yaml"]
