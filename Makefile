VERSION ?= v1.0.0
DIST := dist

.PHONY: test build linux-amd64 linux-arm64 clean

test:
	cd panel && go test -v ./...

build: linux-amd64 linux-arm64

linux-amd64:
	mkdir -p $(DIST)
	cd panel && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w -X main.version=$(VERSION)" -o ../$(DIST)/sb-panel-linux-amd64 ./cmd/sb-panel

linux-arm64:
	mkdir -p $(DIST)
	cd panel && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w -X main.version=$(VERSION)" -o ../$(DIST)/sb-panel-linux-arm64 ./cmd/sb-panel

clean:
	rm -rf $(DIST)
