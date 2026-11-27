VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
GOFLAGS := -trimpath
DIST    := dist

.PHONY: all test relay mcpc android android-arm64 android-arm android-x86_64 clean

all: relay android mcpc

test:
	go vet ./...
	go test -race -count=1 ./...

# Relay server for a Linux VPS.
relay:
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build $(GOFLAGS) -ldflags '$(LDFLAGS)' -o $(DIST)/relay-linux-amd64 ./cmd/relay
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build $(GOFLAGS) -ldflags '$(LDFLAGS)' -o $(DIST)/relay-linux-arm64 ./cmd/relay

# AI-side bridge (runs on the machine where Claude Code / Cursor / ... lives).
mcpc:
	GOOS=linux   GOARCH=amd64 CGO_ENABLED=0 go build $(GOFLAGS) -ldflags '$(LDFLAGS)' -o $(DIST)/mcpc-linux-amd64 ./cmd/mcpc
	GOOS=linux   GOARCH=arm64 CGO_ENABLED=0 go build $(GOFLAGS) -ldflags '$(LDFLAGS)' -o $(DIST)/mcpc-linux-arm64 ./cmd/mcpc
	GOOS=darwin  GOARCH=arm64 CGO_ENABLED=0 go build $(GOFLAGS) -ldflags '$(LDFLAGS)' -o $(DIST)/mcpc-darwin-arm64 ./cmd/mcpc
	GOOS=darwin  GOARCH=amd64 CGO_ENABLED=0 go build $(GOFLAGS) -ldflags '$(LDFLAGS)' -o $(DIST)/mcpc-darwin-amd64 ./cmd/mcpc
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build $(GOFLAGS) -ldflags '$(LDFLAGS)' -o $(DIST)/mcpc-windows-amd64.exe ./cmd/mcpc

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
