package parse

import (
	"fmt"
	"strconv"
	"strings"
)

// ParsePorts parses a port specification string into a slice of port numbers.
// Supported formats:
//   - "80" -> [80]
//   - "80,443,8080" -> [80, 443, 8080]
//   - "1-100" -> [1, 2, 3, ..., 100]
//   - "80,443,8000-8010" -> combination
func ParsePorts(portsStr string) ([]int, error) {
	if portsStr == "" {
		return nil, fmt.Errorf("port specification is empty")
	}

	var ports []int
	seen := make(map[int]bool)
	parts := strings.Split(portsStr, ",")

	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}

		if strings.Contains(part, "-") {
			// Port range
			rangeParts := strings.SplitN(part, "-", 2)
			start, err := strconv.Atoi(strings.TrimSpace(rangeParts[0]))
			if err != nil {
				return nil, fmt.Errorf("invalid port range start %q: %w", rangeParts[0], err)
			}
			end, err := strconv.Atoi(strings.TrimSpace(rangeParts[1]))
			if err != nil {
				return nil, fmt.Errorf("invalid port range end %q: %w", rangeParts[1], err)
			}

			if start < 1 || end > 65535 {
				return nil, fmt.Errorf("port range %d-%d out of valid range (1-65535)", start, end)
			}
			if start > end {
				return nil, fmt.Errorf("port range %d-%d: start must be <= end", start, end)
			}

			for p := start; p <= end; p++ {
				if !seen[p] {
					ports = append(ports, p)
					seen[p] = true
				}
			}
		} else {
			// Single port
			port, err := strconv.Atoi(part)
			if err != nil {
				return nil, fmt.Errorf("invalid port %q: %w", part, err)
			}
			if port < 1 || port > 65535 {
				return nil, fmt.Errorf("port %d out of valid range (1-65535)", port)
			}
			if !seen[port] {
				ports = append(ports, port)
				seen[port] = true
			}
		}
	}

	if len(ports) == 0 {
		return nil, fmt.Errorf("no valid ports specified")
	}

	return ports, nil
}

// CommonPorts returns a list of commonly used ports for service discovery.
func CommonPorts() []int {
	return []int{
		21,    // FTP
		22,    // SSH
		23,    // Telnet
		25,    // SMTP
		53,    // DNS
		80,    // HTTP
		110,   // POP3
		111,   // RPC
		135,   // MSRPC
		139,   // NetBIOS
		143,   // IMAP
		443,   // HTTPS
		445,   // SMB
		548,   // AFP
		993,   // IMAPS
		995,   // POP3S
		3306,  // MySQL
		3389,  // RDP
		5000,  // HTTP alt / QNAP
		5353,  // mDNS
		5432,  // PostgreSQL
		5900,  // VNC
		6379,  // Redis
		8000,  // HTTP alt
		8080,  // HTTP alt
		8443,  // HTTPS alt
		9090,  // HTTP alt
		27017, // MongoDB
	}
}
