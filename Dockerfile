FROM golang:1.27.3-alpine AS build
WORKDIR /src
ENV GOWORK=off CGO_ENABLED=0
COPY go.mod go.sum ./
RUN go mod download
COPY main.go ./
COPY cmd ./cmd
COPY internal ./internal
RUN go build -mod=readonly -buildvcs=false -trimpath -o /out/airlock .

FROM alpine:3.22
RUN apk add --no-cache ca-certificates
COPY --from=build /out/airlock /usr/local/bin/airlock
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/airlock"]
