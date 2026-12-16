# The build stages run natively and cross-compile, and the runtime stage has
# no RUN step, so multi-arch images build without QEMU.

# Management console: platform-independent static files.
FROM --platform=$BUILDPLATFORM node:26.15.0-alpine@sha256:6316205c61940e2821a5baabed2268a84599ab9e14b220781104dcadc62eae84 AS ui
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm ci --no-audit --no-fund
COPY web ./
RUN mkdir -p ../internal/ingress/ui/dist && npm run build

FROM --platform=$BUILDPLATFORM golang:1.27.4-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS build
ARG TARGETOS TARGETARCH
WORKDIR /src
ENV GOWORK=off CGO_ENABLED=0
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY main.go ./
COPY cmd ./cmd
COPY internal ./internal
COPY --from=ui /src/internal/ingress/ui/dist ./internal/ingress/ui/dist
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    GOOS=$TARGETOS GOARCH=$TARGETARCH go build -mod=readonly -buildvcs=false -trimpath -ldflags="-s -w" -o /out/airlock .

FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/airlock /usr/local/bin/airlock
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/airlock"]
