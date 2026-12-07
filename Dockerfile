# The build stages run natively and cross-compile, and the runtime stage has
# no RUN step, so multi-arch images build without QEMU.

# Management console: platform-independent static files.
FROM --platform=$BUILDPLATFORM node:24-alpine AS ui
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web ./
RUN mkdir -p ../internal/ingress/ui/dist && npm run build

FROM --platform=$BUILDPLATFORM golang:1.27.3-alpine AS build
ARG TARGETOS TARGETARCH
WORKDIR /src
ENV GOWORK=off CGO_ENABLED=0
COPY go.mod go.sum ./
RUN go mod download
COPY main.go ./
COPY cmd ./cmd
COPY internal ./internal
COPY --from=ui /src/internal/ingress/ui/dist ./internal/ingress/ui/dist
RUN GOOS=$TARGETOS GOARCH=$TARGETARCH go build -mod=readonly -buildvcs=false -trimpath -o /out/airlock .

FROM alpine:3.22
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/airlock /usr/local/bin/airlock
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/airlock"]
