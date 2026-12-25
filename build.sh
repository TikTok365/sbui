#!/bin/bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
DIST="${ROOT}/dist"
mkdir -p "$DIST"

cd "${ROOT}/panel"
echo "[build] Running go test ./..."
go test ./...

echo "[build] Building linux/amd64..."
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o "${DIST}/sb-panel-linux-amd64" ./cmd/sb-panel

echo "[build] Building linux/arm64..."
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o "${DIST}/sb-panel-linux-arm64" ./cmd/sb-panel

echo "[build] Done:"
ls -lh "${DIST}"
