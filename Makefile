APP=localdns
VERSION?=0.7.0
LDFLAGS=-s -w -X github.com/bithubakkount/dns/internal/app.Version=$(VERSION)
PLATFORMS=darwin/arm64 darwin/amd64 linux/arm64 linux/amd64

.PHONY: build install app package try doctor test race fuzz fmt vet check clean release

# Builds for the machine you are on.
build:
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o bin/$(APP) ./cmd/localdns

# Runs on port 5300, which needs no root and changes nothing on the system.
try: build
	./bin/$(APP) --config configs/localdns.yaml --port 5300

# Installs or updates on macOS.
install:
	sh scripts/install-macos.sh

# Builds the macOS desktop app.
app:
	sh scripts/build-app.sh

# Builds bin/localdns.pkg, the installer that people download.
package:
	sh scripts/build-package.sh

doctor: build
	./bin/$(APP) doctor

test:
	go test ./...

race:
	go test -race ./...

fuzz:
	go test ./internal/app -run xxx -fuzz FuzzDNSInput -fuzztime 1m

fmt:
	gofmt -w cmd internal

vet:
	go vet ./...

check: fmt vet test

clean:
	rm -rf bin dist

release: clean
	set -e; for p in $(PLATFORMS); do \
	  CGO_ENABLED=0 GOOS=$${p%/*} GOARCH=$${p#*/} go build -trimpath -ldflags="$(LDFLAGS)" \
	    -o dist/$(APP)-$(VERSION)-$${p%/*}-$${p#*/} ./cmd/localdns; \
	done
	shasum -a 256 dist/*
