VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
GOFLAGS := -trimpath
DIST    := dist

.PHONY: all test relay android android-arm64 android-arm android-x86_64 clean

all: relay android

test:
	go vet ./...
	go test -race -count=1 ./...

# Relay server for a Linux VPS.
relay:
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build $(GOFLAGS) -ldflags '$(LDFLAGS)' -o $(DIST)/relay-linux-amd64 ./cmd/relay
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build $(GOFLAGS) -ldflags '$(LDFLAGS)' -o $(DIST)/relay-linux-arm64 ./cmd/relay

# Device ELF. Static, no libc/NDK needed; runs from /data/local/tmp as root.
android: android-arm64 android-arm android-x86_64
android-arm64:
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build $(GOFLAGS) -ldflags '$(LDFLAGS)' -o $(DIST)/mcpd-android-arm64 ./cmd/mcpd
android-arm:
	GOOS=linux GOARCH=arm GOARM=7 CGO_ENABLED=0 go build $(GOFLAGS) -ldflags '$(LDFLAGS)' -o $(DIST)/mcpd-android-arm ./cmd/mcpd
android-x86_64: # emulators / x86 devices
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build $(GOFLAGS) -ldflags '$(LDFLAGS)' -o $(DIST)/mcpd-android-x86_64 ./cmd/mcpd

clean:
	rm -rf $(DIST)
