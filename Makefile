SHELL := /bin/bash
WIN := GOOS=windows GOARCH=amd64 CGO_ENABLED=0
.PHONY: all package build test test-windows test-broker test-codex ida-review
all: package

build/simcp.exe: scripts/build-simcp.sh
	./scripts/build-simcp.sh

build/pair/host.json:
	mkdir -p build
	go run -buildvcs=false ./cmd/pair build/pair

build: build/pair/host.json
	$(WIN) go build -buildvcs=false -trimpath -ldflags="-s -w" -o build/ ./cmd/vmguest ./cmd/vmbridge
	$(WIN) go build -buildvcs=false -trimpath -ldflags="-s -w -H=windowsgui" -o build/vmstart.exe ./cmd/vmstart
	cat "$$(go env GOROOT)/LICENSE" "$$(go list -m -f '{{.Dir}}' golang.org/x/sys)/LICENSE" > build/NOTICE.txt

package: build build/simcp.exe
	python3 -I scripts/package.py
	printf '%s\n' "$(CURDIR)/dist/host" > plugin/host-dir.txt

# Standalone media for the interactive guest. No bridge, keys or SI required.
ida-review:
	mkdir -p build/ida-review
	$(WIN) go build -buildvcs=false -trimpath -ldflags="-s -w" -o build/ida-review/ida-review.exe ./cmd/ida-review
	cat "$$(go env GOROOT)/LICENSE" "$$(go list -m -f '{{.Dir}}' golang.org/x/sys)/LICENSE" > build/ida-review/NOTICE.txt
	python3 -I scripts/package_ida_review.py

test:
	go test -race -timeout 30s ./...
	go vet ./...
	$(WIN) go vet -buildvcs=false ./...

test-windows:
	mkdir -p build
	$(WIN) go test -buildvcs=false -c -o build/guest.test.exe ./internal/guest
	build/guest.test.exe -test.v -test.timeout=25s
	$(WIN) go test -buildvcs=false -c -o build/idapython.test.exe ./internal/idapython
	build/idapython.test.exe -test.v -test.timeout=25s
	$(WIN) go test -buildvcs=false -c -o build/windows.test.exe ./internal/vmware
	build/windows.test.exe -test.v -test.timeout=25s

test-broker: test-windows build/simcp.exe
	build/windows.test.exe -test.v -test.timeout=25s -broker

test-codex: package
	python3 -I probes/bridge.py
