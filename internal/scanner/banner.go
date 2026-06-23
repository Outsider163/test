package scanner

import (
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"mdmap/internal/model"
)

const (
	// defaultBannerTimeout is the timeout for reading banners.
	defaultBannerTimeout = 3 * time.Second
	// maxBannerSize is the maximum banner size to read.
	maxBannerSize = 16384
)

// BannerGrabber handles TCP banner grabbing and service identification.
type BannerGrabber struct {
	timeout       time.Duration
	fingerprinter *Fingerprinter
}

// NewBannerGrabber creates a new BannerGrabber.
func NewBannerGrabber(timeout time.Duration) *BannerGrabber {
	if timeout == 0 {
		timeout = defaultBannerTimeout
	}
	return &BannerGrabber{
		timeout:       timeout,
		fingerprinter: NewFingerprinter(),
	}
}

// Grab connects to a TCP port and attempts to grab the service banner.
func (bg *BannerGrabber) Grab(ctx context.Context, ip net.IP, port int) (*model.BannerResult, error) {
	addr := net.JoinHostPort(ip.String(), fmt.Sprintf("%d", port))

	dialer := &net.Dialer{
		Timeout: bg.timeout,
	}

	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to %s: %w", addr, err)
	}
	defer conn.Close()

	// Set deadline for read
	conn.SetDeadline(time.Now().Add(bg.timeout))

	// Try to read initial banner (passive)
	banner := make([]byte, maxBannerSize)
	n, err := conn.Read(banner)
	if err != nil {
		if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
			// Timeout with no data — send protocol probe
			n = 0
		} else if err != io.EOF {
			return nil, fmt.Errorf("failed to read from %s: %w", addr, err)
		}
	}

	// If no initial data, try sending protocol-specific probes
	var probeData []byte
	if n == 0 {
		probeData = bg.sendProbe(conn, port)
	}

	result := &model.BannerResult{
		IP:   ip,
		Port: port,
	}

	// Combine passive banner + probe response
	rawData := make([]byte, 0, n+len(probeData))
	rawData = append(rawData, banner[:n]...)
	rawData = append(rawData, probeData...)
	result.RawBanner = rawData

	// Identify the service
	if len(rawData) > 0 {
		bg.fingerprinter.Identify(result)
	} else {
		result.Protocol = "unknown"
		result.ServiceName = fmt.Sprintf("port-%d", port)
	}

	return result, nil
}

// sendProbe sends a protocol-specific probe based on the port number.
// Returns the response data.
func (bg *BannerGrabber) sendProbe(conn net.Conn, port int) []byte {
	probe := bg.fingerprinter.GetProbe(port)
	if probe == nil {
		return nil
	}

	conn.SetWriteDeadline(time.Now().Add(bg.timeout))
	if _, err := conn.Write(probe); err != nil {
		return nil
	}

	conn.SetReadDeadline(time.Now().Add(bg.timeout))
	buf := make([]byte, maxBannerSize)
	n, err := conn.Read(buf)
	if err != nil {
		return nil
	}

	return buf[:n]
}

// GrabMultiple grabs banners for multiple ports concurrently.
func (bg *BannerGrabber) GrabMultiple(ctx context.Context, ip net.IP, ports []int) []*model.BannerResult {
	type result struct {
		banner *model.BannerResult
		index  int
	}

	results := make([]*model.BannerResult, len(ports))
	sem := make(chan struct{}, 20) // Max 20 concurrent grabs
	resultCh := make(chan result, len(ports))

	for i, port := range ports {
		go func(idx, p int) {
			sem <- struct{}{}
			defer func() { <-sem }()

			banner, err := bg.Grab(ctx, ip, p)
			if err != nil {
				// Failed connection — still record the attempt
				resultCh <- result{
					banner: &model.BannerResult{
						IP:          ip,
						Port:        p,
						Protocol:    "closed",
						ServiceName: fmt.Sprintf("port-%d", p),
					},
					index: idx,
				}
				return
			}
			resultCh <- result{banner: banner, index: idx}
		}(i, port)
	}

	for range ports {
		r := <-resultCh
		results[r.index] = r.banner
	}

	return results
}

// BuildServiceEntryFromBanner creates a ServiceEntry from a BannerResult.
func BuildServiceEntryFromBanner(banner *model.BannerResult, hostname string, ipv6 string, mac string) model.ServiceEntry {
	props := make(map[string]string)

	// Basic properties
	if hostname != "" {
		props["Hostname"] = hostname
	}
	if ipv6 != "" {
		props["IPv6"] = ipv6
	}
	if mac != "" {
		props["MAC"] = mac
	}
	props["IPv4"] = banner.IP.String()

	// Copy parsed data from banner
	for k, v := range banner.ParsedData {
		// Format keys nicely
		key := formatKey(k)
		props[key] = v
	}

	// Add Name if available
	if name, ok := banner.ParsedData["hostname"]; ok && name != "" {
		props["Name"] = name
	} else if hostname != "" {
		props["Name"] = hostname
	}

	return model.ServiceEntry{
		Port:        banner.Port,
		Protocol:    "tcp",
		ServiceName: banner.Protocol,
		Properties:  props,
	}
}

// formatKey converts a lowercase key to a display-friendly format.
func formatKey(k string) string {
	switch strings.ToLower(k) {
	case "hostname":
		return "Hostname"
	case "ipv4":
		return "IPv4"
	case "ipv6":
		return "IPv6"
	case "mac":
		return "MAC"
	case "ttl":
		return "TTL"
	case "model":
		return "model"
	case "fwver", "fwversion":
		return "fwVer"
	case "server":
		return "Server"
	case "path":
		return "path"
	case "name":
		return "Name"
	default:
		return k
	}
}
