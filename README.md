# mdmap — mDNS Network Survey Scanner

A Golang CLI tool for network asset surveying via mDNS protocol. Input an IP range (CIDR) and port range, output mDNS protocol asset information with deep banner recognition.

## Features

- **mDNS Service Discovery**: Multicast and unicast mDNS queries for service enumeration
- **Deep Banner Recognition**: Protocol-specific banner parsers for HTTP, SSH, FTP, SMTP, SMB, AFP, Redis, MySQL, MongoDB, PostgreSQL, RDP
- **TCP Port Scanning**: Concurrent port scanning with configurable worker pool
- **mDNS TXT Record Parsing**: Extract rich metadata (model, firmware version, access configuration, etc.)
- **FOFA Validation**: Compare local scan results against FOFA.info database
- **Multiple Output Formats**: Human-readable text (matching the example format) and JSON
- **Cross-platform**: Builds and runs on Linux (amd64/arm64), Windows, macOS

## Installation

```bash
# Clone and build
go build -o mdmap .

# Or build for Linux
GOOS=linux GOARCH=amd64 go build -o mdmap-linux .

# Using Makefile
make build        # Current platform
make build-linux  # Linux amd64
make build-all    # All Linux platforms
```

### Requirements

- Go 1.22+
- For mDNS multicast on Linux: `sudo setcap cap_net_bind_service=+ep ./mdmap` (to bind port 5353 without root)
- FOFA API key (for `--validate` feature): register at https://fofa.info

## Usage

### Basic Scan

```bash
# Scan local network with default ports
./mdmap --cidr 192.168.1.0/24

# Scan specific ports
./mdmap --cidr 10.0.0.0/24 --ports 80,443,5353,5000,8080

# Scan port range
./mdmap --cidr 192.168.0.0/16 --ports 1-1024 --timeout 2s --workers 100
```

### Output Options

```bash
# JSON output
./mdmap --cidr 192.168.1.0/24 --json

# Save to file
./mdmap --cidr 192.168.1.0/24 --output scan_results.txt

# Quiet mode (only results, no progress)
./mdmap --cidr 192.168.1.0/24 --quiet --json
```

### FOFA Validation

```bash
./mdmap --cidr 192.168.1.0/24 --validate \
  --fofa-email your@email.com \
  --fofa-key YOUR_API_KEY
```

### All Options

| Flag | Default | Description |
|------|---------|-------------|
| `--cidr` | (required) | IP range in CIDR notation |
| `--ports` | `5353,80,443,22,445,548,5000,8080` | Port range (e.g., `1-1000` or `80,443`) |
| `--timeout` | `3s` | Connection/query timeout |
| `--workers` | `50` | Concurrent workers |
| `--output` | (stdout) | Output file path |
| `--json` | `false` | JSON output format |
| `--validate` | `false` | Validate against FOFA data |
| `--fofa-email` | | FOFA account email |
| `--fofa-key` | | FOFA API key |
| `--quiet` | `false` | Suppress progress output |
| `--version` | | Show version |

## Example Output

```
# mDNS Network Survey Results
# Total hosts with services: 1
# ──────────────────────────────────────────────────────────────────────

192.168.1.100:
  services:
    9/tcp workstation:
      Name=slw-nas [24:5e:be:69:a3:13]
      IPv4=192.168.1.100
      IPv6=fe80::265e:beff:fe69:a313
      Hostname=slw-nas.local
      TTL=10
    5000/tcp http:
      Name=slw-nas
      IPv4=192.168.1.100
      IPv6=fe80::265e:beff:fe69:a313
      Hostname=slw-nas.local
      TTL=10
      path=/
    445/tcp smb:
      Name=slw-nas
      IPv4=192.168.1.100
      IPv6=fe80::265e:beff:fe69:a313
      Hostname=slw-nas.local
      TTL=10
    5000/tcp qdiscover:
      Name=slw-nas
      IPv4=192.168.1.100
      IPv6=fe80::265e:beff:fe69:a313
      Hostname=slw-nas.local
      TTL=10
      accessType=https,accessPort=86,model=TS-X64,displayModel=TS-464C,fwVer=5.2.9,fwBuildNum=20260214
  device-info:
    Name=slw-nas(AFP)
    IPv4=192.168.1.100
    IPv6=fe80::265e:beff:fe69:a313
    Hostname=slw-nas.local
    TTL=10
    model=Xserve
  548/tcp afpovertcp:
    Name=slw-nas(AFP)
    IPv4=192.168.1.100
    IPv6=fe80::265e:beff:fe69:a313
    Hostname=slw-nas.local
    TTL=10
  answers:
    PTR:
      _afpovertcp._tcp.local
      _device-info._tcp.local
      _http._tcp.local
      _qdiscover._tcp.local
      _smb._tcp.local
      _workstation._tcp.local
```

## Protocol Support (Deep Banner Recognition)

| Port | Protocol | Probe | Banner Fields Extracted |
|------|----------|-------|------------------------|
| 9 | workstation | mDNS TXT | Name, MAC, Hostname |
| 21 | FTP | Welcome banner | Server, software, version |
| 22 | SSH | Version string | Version, software, OS |
| 25/587 | SMTP | Greeting | Server, hostname, domain |
| 80/8080/5000 | HTTP | GET request | Server, headers, path |
| 443/8443 | HTTPS | TLS ClientHello + HTTP | Cert CN, SANs, headers |
| 445 | SMB | Negotiate request | SMB version, hostname |
| 548 | AFP | DSI header | AFP server info |
| 3306 | MySQL | Handshake | Server version |
| 5353 | mDNS | mDNS query | Service records, TXT |
| 5432 | PostgreSQL | Startup | Server info |
| 6379 | Redis | PING | Server response |
| 3389 | RDP | Connection request | Server detection |
| 27017 | MongoDB | isMaster | Server info |

The deepest banner data comes from **mDNS TXT records**, which can include:
`model`, `displayModel`, `fwVer`, `fwBuildNum`, `accessType`, `accessPort`, and other vendor-specific fields.

## Project Structure

```
mdmap/
├── main.go                        # CLI entry point
├── go.mod / go.sum                # Go module
├── Makefile                       # Build targets
├── README.md
│
├── internal/
│   ├── model/
│   │   └── types.go               # Data structures
│   ├── scanner/
│   │   ├── scanner.go             # Scan orchestrator
│   │   ├── mdns.go                # mDNS client
│   │   ├── portscan.go            # TCP port scanner
│   │   ├── banner.go              # Banner grabber
│   │   └── fingerprint.go         # Protocol fingerprinting
│   ├── parse/
│   │   ├── cidr.go                # CIDR parser
│   │   └── portrange.go           # Port range parser
│   ├── output/
│   │   └── formatter.go           # Output formatting
│   └── fofa/
│       └── client.go              # FOFA API client
│
└── testdata/                      # Test fixtures
```

## License

MIT
