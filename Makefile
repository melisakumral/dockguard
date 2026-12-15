BINARY  := dockguard
PKG     := ./cmd/dockguard
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: all build test race lint fmt vet selflint demo clean

all: fmt vet lint test selflint build

build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/$(BINARY) $(PKG)

test:
	go test ./...

race:
	go test -race ./...

lint:
	golangci-lint run ./...

fmt:
	gofmt -l -w .

vet:
	go vet ./...

# The project's own container files must keep a perfect score.
selflint:
	go run $(PKG) lint -fail-on info -min-score 100 Dockerfile deploy/docker-compose.yml

demo: build
	./bin/$(BINARY) serve -token demo testdata

clean:
	rm -rf bin dist
