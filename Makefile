.PHONY: build build-linux build-all test clean tidy run help

# Binary name
BINARY=mdmap

# Build for current platform
build:
	go build -o $(BINARY) -ldflags "-s -w -X main.version=1.0.0" .

# Build for Linux (amd64)
build-linux:
	GOOS=linux GOARCH=amd64 go build -o $(BINARY)-linux-amd64 -ldflags "-s -w -X main.version=1.0.0" .

# Build for Linux (arm64)
build-linux-arm64:
	GOOS=linux GOARCH=arm64 go build -o $(BINARY)-linux-arm64 -ldflags "-s -w -X main.version=1.0.0" .

# Build for all Linux platforms
build-all: build-linux build-linux-arm64
	@echo "Built all Linux binaries."

# Run tests
test:
	go test ./... -v -cover

# Run tests with race detection
test-race:
	go test ./... -v -race

# Tidy dependencies
tidy:
	go mod tidy

# Clean build artifacts
clean:
	rm -f $(BINARY) $(BINARY)-linux-amd64 $(BINARY)-linux-arm64

# Format code
fmt:
	go fmt ./...

# Vet code
vet:
	go vet ./...

# Show help
help:
	@echo "mdmap - mDNS Network Survey Scanner"
	@echo ""
	@echo "Targets:"
	@echo "  build              Build for current platform"
	@echo "  build-linux        Build for Linux amd64"
	@echo "  build-linux-arm64  Build for Linux arm64"
	@echo "  build-all          Build for all Linux platforms"
	@echo "  test               Run tests"
	@echo "  test-race          Run tests with race detection"
	@echo "  tidy               Tidy Go modules"
	@echo "  clean              Clean build artifacts"
	@echo "  fmt                Format code"
	@echo "  vet                Vet code"
	@echo ""
	@echo "Usage:"
	@echo "  ./mdmap --cidr 192.168.1.0/24"
	@echo "  ./mdmap --cidr 10.0.0.0/24 --ports 80,443,5353 --json"
	@echo ""
	@echo "Cross-compile for Linux:"
	@echo "  make build-linux"
