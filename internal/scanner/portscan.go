package scanner

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"

	"golang.org/x/sync/semaphore"
)

const (
	// defaultPortScanTimeout is the default timeout for port scanning.
	defaultPortScanTimeout = 2 * time.Second
)

// PortScanner performs TCP connect port scanning.
type PortScanner struct {
	timeout time.Duration
	workers int
}

// NewPortScanner creates a new PortScanner.
func NewPortScanner(timeout time.Duration, workers int) *PortScanner {
	if timeout == 0 {
		timeout = defaultPortScanTimeout
	}
	if workers <= 0 {
		workers = 50
	}
	return &PortScanner{
		timeout: timeout,
		workers: workers,
	}
}

// ScanResult represents the result of scanning a single port.
type ScanResult struct {
	IP   net.IP
	Port int
	Open bool
}

// Scan checks which ports are open on a given IP.
func (ps *PortScanner) Scan(ctx context.Context, ip net.IP, ports []int) []ScanResult {
	results := make([]ScanResult, len(ports))
	sem := semaphore.NewWeighted(int64(ps.workers))
	var wg sync.WaitGroup

	for i, port := range ports {
		wg.Add(1)
		go func(idx, p int) {
			defer wg.Done()

			if err := sem.Acquire(ctx, 1); err != nil {
				return
			}
			defer sem.Release(1)

			open := ps.scanPort(ctx, ip, p)
			results[idx] = ScanResult{
				IP:   ip,
				Port: p,
				Open: open,
			}
		}(i, port)
	}

	wg.Wait()

	// Filter to only open ports
	var openResults []ScanResult
	for _, r := range results {
		if r.Open {
			openResults = append(openResults, r)
		}
	}

	return openResults
}

// scanPort attempts a TCP connection to a single port.
func (ps *PortScanner) scanPort(ctx context.Context, ip net.IP, port int) bool {
	addr := net.JoinHostPort(ip.String(), fmt.Sprintf("%d", port))

	dialer := &net.Dialer{
		Timeout: ps.timeout,
	}

	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// ScanRange scans multiple IPs concurrently and returns all open ports.
func (ps *PortScanner) ScanRange(ctx context.Context, ips []net.IP, ports []int, resultCh chan<- ScanResult) {
	sem := semaphore.NewWeighted(int64(ps.workers))
	var wg sync.WaitGroup

	for _, ip := range ips {
		for _, port := range ports {
			select {
			case <-ctx.Done():
				wg.Wait()
				return
			default:
			}

			wg.Add(1)
			go func(ip net.IP, p int) {
				defer wg.Done()

				if err := sem.Acquire(ctx, 1); err != nil {
					return
				}
				defer sem.Release(1)

				if ps.scanPort(ctx, ip, p) {
					resultCh <- ScanResult{IP: ip, Port: p, Open: true}
				}
			}(ip, port)
		}
	}

	wg.Wait()
}
