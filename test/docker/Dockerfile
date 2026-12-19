FROM golang:1.23-bookworm AS unit-test
WORKDIR /src
COPY go.mod ./
COPY cmd/ ./cmd/
COPY internal/ ./internal/
RUN go vet ./... && go test -race -v ./...

FROM unit-test AS builder
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w -X main.Version=0.1.0-test" -o /out/unraid-agent-ssh ./cmd/unraid-agent-ssh

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    openssh-server openssh-client sudo ca-certificates procps util-linux \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /out/unraid-agent-ssh /usr/local/sbin/unraid-agent-ssh
RUN chmod 0755 /usr/local/sbin/unraid-agent-ssh

COPY test/docker/run-integration.sh /usr/local/bin/run-integration.sh
RUN chmod 0755 /usr/local/bin/run-integration.sh

ENTRYPOINT ["/usr/local/bin/run-integration.sh"]
