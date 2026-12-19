NAME := unraid-agent-ssh
VERSION ?= $(shell date -u +%Y.%m.%d)
DIST := dist
BINARY := $(DIST)/$(NAME)-linux-amd64

.PHONY: test vet build-linux txz docker-test docker-unit clean

test:
	go test -race -v ./...

vet:
	go vet ./...

build-linux:
	mkdir -p $(DIST)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build \
		-trimpath \
		-ldflags "-s -w -X main.Version=$(VERSION)" \
		-o $(BINARY) \
		./cmd/$(NAME)

txz: build-linux
	./packaging/build-txz.sh $(VERSION) $(BINARY)

# Run Go unit tests inside Docker (works on both local and remote DOCKER_HOST)
docker-unit:
	docker build --target unit-test -f test/docker/Dockerfile .

# Build and run full end-to-end SSH + sudo + allowlist integration tests in Docker
docker-test:
	docker build -f test/docker/Dockerfile -t $(NAME)-test .
	docker run --rm $(NAME)-test

clean:
	rm -rf $(DIST)
