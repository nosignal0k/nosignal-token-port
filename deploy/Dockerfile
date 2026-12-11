# syntax=docker/dockerfile:1

FROM golang:1.26-alpine AS builder
WORKDIR /src

ARG VERSION=0.1.0-mvp

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.Version=${VERSION}" \
    -o /out/nosignal-token-port ./cmd/nosignal-token-port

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
