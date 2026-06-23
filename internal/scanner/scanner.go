package scanner

import (
	"context"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/sync/semaphore"

	"mdmap/internal/model"
)

// Scanner orchestrates the complete asset discovery process.
type Scanner struct {
	config      model.ScanConfig
	mdnsClient  *MDNSClient
	bannerGrab  *BannerGrabber
	portScanner *PortScanner
}

// NewScanner creates a new Scanner with the given configuration.
func NewScanner(config model.ScanConfig) (*Scanner, error) {
	mdnsClient, err := NewMDNSClient(config.Timeout)
	if err != nil {
		return nil, fmt.Errorf("failed to create mDNS client: %w", err)
	}

	bannerGrab := NewBannerGrabber(config.Timeout)
	portScanner := NewPortScanner(config.Timeout, config.Workers)

	return &Scanner{
		config:      config,
		mdnsClient:  mdnsClient,
		bannerGrab:  bannerGrab,
		portScanner: portScanner,
	}, nil
}

// Close releases resources held by the scanner.
func (s *Scanner) Close() {
	if s.mdnsClient != nil {
		s.mdnsClient.Close()
	}
}

// Run executes a full scan: mDNS discovery + port scanning + banner grabbing.
func (s *Scanner) Run(ctx context.Context, ips []net.IP, ports []int) []model.ScanResult {
	// Set up signal handling for graceful cancellation
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		select {
		case <-sigCh:
			log.Println("\n[!] Received interrupt signal, shutting down gracefully...")
			cancel()
		case <-ctx.Done():
		}
	}()

	totalIPs := len(ips)
	log.Printf("[*] Starting scan of %d IPs across %d ports", totalIPs, len(ports))
	log.Printf("[*] mDNS discovery + port scanning + deep banner grab")
	log.Printf("[*] Workers: %d, Timeout: %v", s.config.Workers, s.config.Timeout)
	startTime := time.Now()

	// Phase 1: Multicast mDNS discovery (local network)
	log.Println("[*] Phase 1: mDNS service discovery (multicast)...")
	multicastInstances, multicastPTRs, err := s.mdnsClient.DiscoverAll(ctx)
	if err != nil {
		log.Printf("[!] Multicast mDNS discovery error (non-fatal): %v", err)
	}
	log.Printf("[+] Discovered %d service instances via multicast mDNS", len(multicastInstances))

	// Phase 2: Per-IP scanning (unicast mDNS + port scan + banner grab)
	log.Println("[*] Phase 2: Per-IP scanning...")
	results := s.scanIPs(ctx, ips, ports, multicastInstances, multicastPTRs)

	elapsed := time.Since(startTime)
	log.Printf("[+] Scan complete in %v. Found assets on %d IPs.", elapsed, len(results))

	return results
}

// scanIPs processes each IP address concurrently.
func (s *Scanner) scanIPs(ctx context.Context, ips []net.IP, ports []int, multicastInstances []model.ServiceInstance, multicastPTRs []dns.RR) []model.ScanResult {
	var results []model.ScanResult
	var mu sync.Mutex
	sem := semaphore.NewWeighted(int64(s.config.Workers))
	var wg sync.WaitGroup

	for _, ip := range ips {
		select {
		case <-ctx.Done():
			wg.Wait()
			return results
		default:
		}

		wg.Add(1)
		go func(ip net.IP) {
			defer wg.Done()

			if err := sem.Acquire(ctx, 1); err != nil {
				return
			}
			defer sem.Release(1)

			result := s.scanSingleIP(ctx, ip, ports, multicastInstances, multicastPTRs)
			if len(result.Services) > 0 {
				mu.Lock()
				results = append(results, result)
				mu.Unlock()
				log.Printf("[+] %s: %d services discovered", ip.String(), len(result.Services))
			}
		}(ip)
	}

	wg.Wait()
	return results
}

// scanSingleIP performs all checks against a single IP address.
func (s *Scanner) scanSingleIP(ctx context.Context, ip net.IP, ports []int, multicastInstances []model.ServiceInstance, multicastPTRs []dns.RR) model.ScanResult {
	result := model.ScanResult{
		IP:       ip.String(),
		ScanTime: time.Now(),
	}

	// Check if this IP appeared in multicast mDNS results
	hasMDNS := false
	for _, inst := range multicastInstances {
		for _, ipv4 := range inst.IPv4 {
			if ipv4.Equal(ip) {
				hasMDNS = true
				break
			}
		}
	}

	// If we saw mDNS results for this IP, use the multicast data
	if hasMDNS {
		result = s.buildResultFromMDNS(ip, multicastInstances, multicastPTRs)
	}

	// Also do unicast mDNS query to this IP
	instances, ptrs, err := s.mdnsClient.DiscoverTarget(ctx, ip)
	if err == nil && len(instances) > 0 {
		// Merge with multicast results
		unicastResult := s.buildResultFromMDNS(ip, instances, ptrs)
		result = mergeScanResults(result, unicastResult)
	}

	// TCP port scanning for the specified ports
	if len(ports) > 0 {
		openPorts := s.portScanner.Scan(ctx, ip, ports)
		if len(openPorts) > 0 {
			// Grab banners for open ports
			openPortNums := make([]int, len(openPorts))
			for i, sr := range openPorts {
				openPortNums[i] = sr.Port
			}

			banners := s.bannerGrab.GrabMultiple(ctx, ip, openPortNums)

			// Add banner results to the scan result
			for _, banner := range banners {
				if banner.Protocol != "closed" {
					entry := s.buildEntryFromBanner(banner, &result)
					result = s.addOrMergeService(result, entry)
				}
			}
		}
	}

	return result
}

// buildResultFromMDNS builds a ScanResult from mDNS service instances.
func (s *Scanner) buildResultFromMDNS(ip net.IP, instances []model.ServiceInstance, ptrs []dns.RR) model.ScanResult {
	result := model.ScanResult{
		IP:       ip.String(),
		ScanTime: time.Now(),
	}

	// Extract hostname and MAC from instances
	var hostname string
	var mac string
	var ipv6 string
	deviceInfo := make(map[string]string)

	for _, inst := range instances {
		// Check if this instance is relevant to this IP
		ipMatch := false
		for _, ipv4 := range inst.IPv4 {
			if ipv4.Equal(ip) {
				ipMatch = true
				break
			}
		}
		for _, ipv6Addr := range inst.IPv6 {
			if ipv6Addr.Equal(ip) {
				ipMatch = true
				break
			}
		}
		if !ipMatch && len(inst.IPv4) == 0 && len(inst.IPv6) == 0 {
			// No IP info in instance — include it anyway (might be from the target)
			// But don't mark as IP match
		}

		// Collect hostname
		if inst.Hostname != "" && hostname == "" {
			hostname = inst.Hostname
		}

		// Collect MAC
		if inst.MAC != "" && mac == "" {
			mac = inst.MAC
		}

		// Collect IPv6
		for _, v6 := range inst.IPv6 {
			if !strings.HasPrefix(v6.String(), "fe80:") || ipv6 == "" {
				ipv6 = v6.String()
			}
		}

		// Build service entry
		entry := s.buildEntryFromMDNSInstance(inst, ip)
		result.Services = append(result.Services, entry)

		// Collect device-info fields
		for k, v := range inst.TXT {
			switch strings.ToLower(k) {
			case "model", "displaymodel", "fwver", "fwbuildnum", "os", "cpu":
				deviceInfo[k] = v
			}
		}
	}

	// Set DeviceInfo
	if len(deviceInfo) > 0 {
		result.DeviceInfo = deviceInfo
	}

	_ = hostname
	_ = mac
	_ = ipv6

	// Collect PTR answers
	for _, ptr := range ptrs {
		if ptrRec, ok := ptr.(*dns.PTR); ok {
			result.PTRAnswers = append(result.PTRAnswers, ptrRec.Ptr)
		}
	}

	// Deduplicate PTRs
	result.PTRAnswers = uniqueStrings(result.PTRAnswers)
	sort.Strings(result.PTRAnswers)

	return result
}

// buildEntryFromMDNSInstance creates a ServiceEntry from an mDNS ServiceInstance.
func (s *Scanner) buildEntryFromMDNSInstance(inst model.ServiceInstance, ip net.IP) model.ServiceEntry {
	props := make(map[string]string)

	// Basic properties
	props["IPv4"] = ip.String()

	if inst.Hostname != "" {
		props["Hostname"] = inst.Hostname
	}
	if len(inst.IPv6) > 0 {
		props["IPv6"] = inst.IPv6[0].String()
	}
	if inst.MAC != "" {
		props["Name"] = fmt.Sprintf("%s [%s]", inst.Name, inst.MAC)
	} else if inst.Name != "" {
		props["Name"] = inst.Name
	}
	if inst.TTL > 0 {
		props["TTL"] = fmt.Sprintf("%d", inst.TTL)
	}

	// Service-specific fields from TXT records
	for k, v := range inst.TXT {
		// Keep original case for display
		if _, exists := props[k]; !exists {
			props[k] = v
		}
	}

	// Determine port from SRV or default
	port := inst.Port

	// Extract service short name from type
	svcShortName := extractShortServiceName(inst.ServiceType)

	return model.ServiceEntry{
		Port:        port,
		Protocol:    inst.ServiceProto,
		ServiceName: svcShortName,
		Properties:  props,
	}
}

// buildEntryFromBanner creates a ServiceEntry from a banner result, enriching with mDNS data.
func (s *Scanner) buildEntryFromBanner(banner *model.BannerResult, result *model.ScanResult) model.ServiceEntry {
	props := make(map[string]string)
	props["IPv4"] = banner.IP.String()

	// Try to enrich with mDNS data from existing result
	if result != nil {
		for _, existing := range result.Services {
			if existing.Port == banner.Port {
				// Copy hostname and other fields
				if v, ok := existing.Properties["Hostname"]; ok {
					props["Hostname"] = v
				}
				if v, ok := existing.Properties["IPv6"]; ok {
					props["IPv6"] = v
				}
				if v, ok := existing.Properties["Name"]; ok {
					props["Name"] = v
				}
				if v, ok := existing.Properties["TTL"]; ok {
					props["TTL"] = v
				}
				break
			}
		}
	}

	// Add banner-specific parsed data
	for k, v := range banner.ParsedData {
		key := formatOutputKey(k)
		if _, exists := props[key]; !exists || key == "Server" || strings.HasPrefix(key, "http_") {
			props[key] = v
		}
	}

	// Set Name from banner if not already set
	if _, ok := props["Name"]; !ok {
		if name, ok := banner.ParsedData["hostname"]; ok && name != "" {
			props["Name"] = name
		}
	}

	return model.ServiceEntry{
		Port:        banner.Port,
		Protocol:    "tcp",
		ServiceName: banner.Protocol,
		Properties:  props,
	}
}

// addOrMergeService adds a service entry to the result, merging with existing if duplicate.
func (s *Scanner) addOrMergeService(result model.ScanResult, entry model.ServiceEntry) model.ScanResult {
	for i, existing := range result.Services {
		if existing.Port == entry.Port && existing.Protocol == entry.Protocol && existing.ServiceName == entry.ServiceName {
			// Merge properties (new entry wins for conflicts)
			for k, v := range entry.Properties {
				result.Services[i].Properties[k] = v
			}
			return result
		}
	}
	result.Services = append(result.Services, entry)
	return result
}

// mergeScanResults merges two ScanResults, preferring the richer data.
func mergeScanResults(a, b model.ScanResult) model.ScanResult {
	if a.IP != b.IP {
		return a
	}

	result := a

	// Merge PTR answers
	ptrSet := make(map[string]bool)
	for _, p := range a.PTRAnswers {
		ptrSet[p] = true
	}
	for _, p := range b.PTRAnswers {
		if !ptrSet[p] {
			result.PTRAnswers = append(result.PTRAnswers, p)
			ptrSet[p] = true
		}
	}

	// Merge services
	svcMap := make(map[string]model.ServiceEntry)
	for _, svc := range a.Services {
		key := fmt.Sprintf("%d/%s/%s", svc.Port, svc.Protocol, svc.ServiceName)
		svcMap[key] = svc
	}
	for _, svc := range b.Services {
		key := fmt.Sprintf("%d/%s/%s", svc.Port, svc.Protocol, svc.ServiceName)
		if existing, ok := svcMap[key]; ok {
			// Merge properties
			for k, v := range svc.Properties {
				existing.Properties[k] = v
			}
			svcMap[key] = existing
		} else {
			svcMap[key] = svc
		}
	}
	result.Services = make([]model.ServiceEntry, 0, len(svcMap))
	for _, svc := range svcMap {
		result.Services = append(result.Services, svc)
	}

	// Merge device info
	if len(b.DeviceInfo) > 0 {
		if result.DeviceInfo == nil {
			result.DeviceInfo = make(map[string]string)
		}
		for k, v := range b.DeviceInfo {
			result.DeviceInfo[k] = v
		}
	}

	return result
}

// ---- Utility ----

// extractShortServiceName extracts the short service name from a full service type.
// e.g., "_workstation._tcp.local" -> "workstation"
func extractShortServiceName(serviceType string) string {
	parts := strings.Split(serviceType, ".")
	if len(parts) >= 2 {
		name := strings.TrimPrefix(parts[0], "_")
		return name
	}
	return strings.TrimPrefix(serviceType, "_")
}

// formatOutputKey converts a parsed data key to display format.
func formatOutputKey(k string) string {
	switch k {
	case "version":
		return "version"
	case "software":
		return "software"
	case "server":
		return "Server"
	case "hostname":
		return "Hostname"
	case "banner":
		return "banner"
	case "http_version":
		return "httpVersion"
	case "status_code":
		return "statusCode"
	case "status_text":
		return "statusText"
	case "www_authenticate":
		return "wwwAuthenticate"
	case "x_powered_by":
		return "xPoweredBy"
	case "content_type":
		return "contentType"
	default:
		return k
	}
}

// uniqueStrings returns a deduplicated slice of strings.
func uniqueStrings(input []string) []string {
	seen := make(map[string]bool)
	var result []string
	for _, s := range input {
		if !seen[s] {
			result = append(result, s)
			seen[s] = true
		}
	}
	return result
}
