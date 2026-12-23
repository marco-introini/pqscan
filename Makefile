.PHONY: test test-cover build release-snapshot release release-dry-run clean

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -X github.com/marco-introini/pqscan/cmd.version=$(VERSION) -X github.com/marco-introini/pqscan/cmd.commit=$(COMMIT) -X github.com/marco-introini/pqscan/cmd.date=$(DATE)

test:
	go test -parallel=4 ./... -v

test-cover:
	go test ./... -cover

build:
	go build -ldflags "$(LDFLAGS)" -o pqscan .

release-snapshot:
	goreleaser release --snapshot --skip=publish

release:
	./scripts/release.sh

release-dry-run:
	./scripts/release.sh --dry-run

clean:
	rm -rf dist/
	rm -f pqscan
