# Gateway image for enforced mode. Build the static binary first:
#   CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o dist/landwaiter-linux-arm64 ./cmd/landwaiter
FROM alpine:3.23
RUN apk add --no-cache git ca-certificates
ARG TARGETARCH
COPY dist/landwaiter-linux-${TARGETARCH} /usr/local/bin/landwaiter
USER 65534:65534
ENTRYPOINT ["landwaiter"]
