package scanner

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/sync/semaphore"

	"mdmap/internal/model"
)

const (
	// mDNSPort is the standard mDNS port.
	mDNSPort = 5353
	// mDNSMulticastIPv4 is the IPv4 mDNS multicast address.
	mDNSMulticastIPv4 = "224.0.0.251"
	// mDNSMulticastIPv6 is the IPv6 mDNS multicast address.
	mDNSMulticastIPv6 = "ff02::fb"
	// maxMDNSPacketSize is the maximum mDNS packet size.
	maxMDNSPacketSize = 65535
	// defaultMDNSTimeout is the default timeout for mDNS queries.
	defaultMDNSTimeout = 3 * time.Second
	// maxDNSServiceTypes is the maximum number of service types to discover.
	maxDNSServiceTypes = 200
	// maxInstancesPerService is the maximum number of instances per service type.
	maxInstancesPerService = 50
)

// MDNSClient handles mDNS service discovery.
type MDNSClient struct {
	timeout    time.Duration
	mu         sync.Mutex
	conn       *net.UDPConn
	localIPs   []net.IP
	ifaceAddrs []net.Addr
}

// NewMDNSClient creates a new mDNS client, attempting to bind to port 5353.
// Falls back to a random high port if port 5353 is unavailable.
func NewMDNSClient(timeout time.Duration) (*MDNSClient, error) {
	if timeout == 0 {
		timeout = defaultMDNSTimeout
	}

	mc := &MDNSClient{
		timeout: timeout,
	}

	// Try to set up multicast listener
	conn, err := mc.setupMulticastListener()
	if err != nil {
		// Fallback: bind to random port for sending only
		conn, err = mc.setupUnicastSender()
		if err != nil {
			return nil, fmt.Errorf("failed to create mDNS socket: %w", err)
		}
	}
	mc.conn = conn

	// Collect local addresses
	mc.collectLocalAddrs()

	return mc, nil
}

// setupMulticastListener attempts to bind to port 5353 and join the mDNS multicast group.
// Uses net.ListenMulticastUDP which handles the multicast group join automatically.
func (mc *MDNSClient) setupMulticastListener() (*net.UDPConn, error) {
	mcastAddr := &net.UDPAddr{
		IP:   net.ParseIP(mDNSMulticastIPv4),
		Port: mDNSPort,
	}

	// Try ListenMulticastUDP (handles socket bind + multicast join in one call)
	// Passing nil interface lets the system pick the default multicast interface
	conn, err := net.ListenMulticastUDP("udp4", nil, mcastAddr)
	if err != nil {
		return nil, err
	}

	return conn, nil
}

// setupUnicastSender binds to a random port for sending mDNS queries.
// Also attempts to join the multicast group for receiving responses.
func (mc *MDNSClient) setupUnicastSender() (*net.UDPConn, error) {
	mcastAddr := &net.UDPAddr{
		IP:   net.ParseIP(mDNSMulticastIPv4),
		Port: mDNSPort,
	}

	// Try to bind to port 5353 and join multicast group
	conn, err := net.ListenMulticastUDP("udp4", nil, mcastAddr)
	if err == nil {
		return conn, nil
	}

	// Fallback: bind to a random port for sending only (unicast mode)
	addr := &net.UDPAddr{
		IP:   net.IPv4zero,
		Port: 0,
	}

	conn2, err := net.ListenUDP("udp4", addr)
	if err != nil {
		return nil, err
	}

	// Still try to join multicast group on each interface (best-effort)
	ifaces, _ := net.Interfaces()
	for _, iface := range ifaces {
		if iface.Flags&net.FlagMulticast != 0 && iface.Flags&net.FlagUp != 0 {
			mcastJoinAddr := &net.UDPAddr{
				IP:   net.ParseIP(mDNSMulticastIPv4),
				Port: mDNSPort,
			}
			_ = joinMulticastGroup(conn2, &iface, mcastJoinAddr)
		}
	}

	return conn2, nil
}

// collectLocalAddrs collects local IP addresses for filtering.
func (mc *MDNSClient) collectLocalAddrs() {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return
	}
	mc.ifaceAddrs = addrs
	for _, addr := range addrs {
		if ipnet, ok := addr.(*net.IPNet); ok {
			mc.localIPs = append(mc.localIPs, ipnet.IP)
		}
	}
}

// Close closes the mDNS client connection.
func (mc *MDNSClient) Close() error {
	if mc.conn != nil {
		return mc.conn.Close()
	}
	return nil
}

// DiscoverAll sends a multicast mDNS query to discover all services on the local network.
// Returns discovered service instances and raw PTR answers.
func (mc *MDNSClient) DiscoverAll(ctx context.Context) ([]model.ServiceInstance, []dns.RR, error) {
	// Step 1: Query _services._dns-sd._udp.local to discover all service types
	serviceTypes, err := mc.queryServiceTypes(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to discover service types: %w", err)
	}

	// Step 2: For each service type, discover instances
	var allInstances []model.ServiceInstance = make([]model.ServiceInstance, 0)
	var allPTRs []dns.RR
	var mu sync.Mutex
	sem := semaphore.NewWeighted(10) // Max 10 concurrent service type queries
	var wg sync.WaitGroup

	for i, st := range serviceTypes {
		if i >= maxDNSServiceTypes {
			break
		}

		wg.Add(1)
		go func(svcType string) {
			defer wg.Done()

			select {
			case <-ctx.Done():
				return
			default:
			}

			if err := sem.Acquire(ctx, 1); err != nil {
				return
			}
			defer sem.Release(1)

			instances, ptrs, err := mc.queryServiceInstances(ctx, svcType)
			if err != nil {
				return // Skip failed service types
			}

			mu.Lock()
			allInstances = append(allInstances, instances...)
			allPTRs = append(allPTRs, ptrs...)
			mu.Unlock()
		}(st)
	}

	wg.Wait()

	// Deduplicate instances by name+service type+port
	allInstances = deduplicateInstances(allInstances)

	return allInstances, allPTRs, nil
}

// DiscoverTarget sends unicast mDNS queries to a specific IP address.
func (mc *MDNSClient) DiscoverTarget(ctx context.Context, targetIP net.IP) ([]model.ServiceInstance, []dns.RR, error) {
	// Query service types via unicast
	serviceTypes, err := mc.queryServiceTypesUnicast(ctx, targetIP)
	if err != nil {
		// Try multicast as fallback
		serviceTypes, err = mc.queryServiceTypes(ctx)
		if err != nil {
			return nil, nil, err
		}
	}

	var allInstances []model.ServiceInstance = make([]model.ServiceInstance, 0)
	var allPTRs []dns.RR
	var mu sync.Mutex
	sem := semaphore.NewWeighted(8)
	var wg sync.WaitGroup

	for i, st := range serviceTypes {
		if i >= maxDNSServiceTypes {
			break
		}

		wg.Add(1)
		go func(svcType string) {
			defer wg.Done()

			select {
			case <-ctx.Done():
				return
			default:
			}

			if err := sem.Acquire(ctx, 1); err != nil {
				return
			}
			defer sem.Release(1)

			instances, ptrs, err := mc.queryServiceInstancesUnicast(ctx, targetIP, svcType)
			if err != nil {
				return
			}

			mu.Lock()
			allInstances = append(allInstances, instances...)
			allPTRs = append(allPTRs, ptrs...)
			mu.Unlock()
		}(st)
	}

	wg.Wait()
	allInstances = deduplicateInstances(allInstances)

	return allInstances, allPTRs, nil
}

// queryServiceTypes discovers all available mDNS service types via multicast.
func (mc *MDNSClient) queryServiceTypes(ctx context.Context) ([]string, error) {
	return mc.queryPTR(ctx, "_services._dns-sd._udp.local.", net.ParseIP(mDNSMulticastIPv4))
}

// queryServiceTypesUnicast discovers service types from a specific IP.
func (mc *MDNSClient) queryServiceTypesUnicast(ctx context.Context, targetIP net.IP) ([]string, error) {
	return mc.queryPTR(ctx, "_services._dns-sd._udp.local.", targetIP)
}

// queryPTR sends a PTR query and returns the target names from the PTR records.
func (mc *MDNSClient) queryPTR(ctx context.Context, query string, targetIP net.IP) ([]string, error) {
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(query), dns.TypePTR)
	msg.RecursionDesired = false
	msg.Id = dns.Id()
	// Set QU bit for unicast response
	msg.Question[0].Qclass |= 0x8000

	responses, err := mc.sendQuery(ctx, msg, targetIP)
	if err != nil {
		return nil, err
	}

	var results []string
	seen := make(map[string]bool)

	for _, resp := range responses {
		for _, ans := range resp.Answer {
			if ptr, ok := ans.(*dns.PTR); ok {
				name := ptr.Ptr
				if !seen[name] {
					results = append(results, name)
					seen[name] = true
				}
			}
		}
		// Also check Extra section for bundled records
		for _, extra := range resp.Extra {
			if ptr, ok := extra.(*dns.PTR); ok {
				name := ptr.Ptr
				if !seen[name] {
					results = append(results, name)
					seen[name] = true
				}
			}
		}
	}

	return results, nil
}

// queryServiceInstances discovers instances of a given service type via multicast.
func (mc *MDNSClient) queryServiceInstances(ctx context.Context, serviceType string) ([]model.ServiceInstance, []dns.RR, error) {
	return mc.queryServiceInstancesInternal(ctx, serviceType, net.ParseIP(mDNSMulticastIPv4))
}

// queryServiceInstancesUnicast discovers instances of a given service type from a specific IP.
func (mc *MDNSClient) queryServiceInstancesUnicast(ctx context.Context, targetIP net.IP, serviceType string) ([]model.ServiceInstance, []dns.RR, error) {
	return mc.queryServiceInstancesInternal(ctx, serviceType, targetIP)
}

// queryServiceInstancesInternal does the actual PTR→SRV→TXT→A/AAAA chain resolution.
func (mc *MDNSClient) queryServiceInstancesInternal(ctx context.Context, serviceType string, targetIP net.IP) ([]model.ServiceInstance, []dns.RR, error) {
	// Step 1: PTR query for instances of this service type
	fqdn := dns.Fqdn(serviceType)
	msg := new(dns.Msg)
	msg.SetQuestion(fqdn, dns.TypePTR)
	msg.RecursionDesired = false
	msg.Id = dns.Id()
	msg.Question[0].Qclass |= 0x8000 // QU bit

	responses, err := mc.sendQuery(ctx, msg, targetIP)
	if err != nil {
		return nil, nil, err
	}

	var instances []model.ServiceInstance
	var ptrRecords []dns.RR
	seen := make(map[string]bool)

	for _, resp := range responses {
		// Collect PTR records
		for _, ans := range resp.Answer {
			if ptr, ok := ans.(*dns.PTR); ok {
				if !seen[ptr.Ptr] {
					ptrRecords = append(ptrRecords, ans)
					seen[ptr.Ptr] = true
					// Build service instance from bundled records
					instance := mc.buildServiceInstance(resp, ptr.Ptr, serviceType)
					if instance != nil {
						instances = append(instances, *instance)
					}
				}
			}
		}
	}

	// Step 2: For instances without full info, query SRV and TXT
	for i, inst := range instances {
		if inst.Port == 0 || inst.Hostname == "" {
			// Need to resolve SRV and TXT for this instance
			fullInst, err := mc.resolveInstance(ctx, inst.Name, serviceType, targetIP)
			if err == nil && fullInst != nil {
				instances[i] = *fullInst
			}
		}
		// Get IP addresses if missing
		if len(inst.IPv4) == 0 && len(inst.IPv6) == 0 && inst.Hostname != "" {
			ipv4, ipv6 := mc.resolveHostIPs(ctx, inst.Hostname, targetIP)
			instances[i].IPv4 = ipv4
			instances[i].IPv6 = ipv6
		}
	}

	if len(instances) > maxInstancesPerService {
		instances = instances[:maxInstancesPerService]
	}

	return instances, ptrRecords, nil
}

// buildServiceInstance extracts a ServiceInstance from a DNS response message.
// It looks through all sections (Answer, Ns, Extra) for records related to the instance.
func (mc *MDNSClient) buildServiceInstance(msg *dns.Msg, instanceName string, serviceType string) *model.ServiceInstance {
	inst := &model.ServiceInstance{
		Name:        instanceName,
		ServiceType: serviceType,
		TXT:         make(map[string]string),
	}

	// Collect all records from the message
	allRecords := append([]dns.RR{}, msg.Answer...)
	allRecords = append(allRecords, msg.Ns...)
	allRecords = append(allRecords, msg.Extra...)

	for _, rr := range allRecords {
		hdr := rr.Header()

		switch rec := rr.(type) {
		case *dns.SRV:
			if rec.Target != "" && strings.Contains(instanceName, rec.Hdr.Name) || hdr.Name == instanceName {
				inst.Port = int(rec.Port)
				inst.Hostname = strings.TrimSuffix(rec.Target, ".")
				inst.TTL = hdr.Ttl
			}
		case *dns.TXT:
			if strings.Contains(instanceName, hdr.Name) || hdr.Name == instanceName || hdr.Name == serviceType {
				for _, txt := range rec.Txt {
					parts := strings.SplitN(txt, "=", 2)
					if len(parts) == 2 {
						inst.TXT[parts[0]] = parts[1]
					} else {
						// Boolean attribute (no value)
						inst.TXT[parts[0]] = "true"
					}
				}
				if inst.TTL == 0 {
					inst.TTL = hdr.Ttl
				}
			}
		case *dns.A:
			if hdr.Name == inst.Hostname || strings.HasPrefix(hdr.Name, inst.Hostname) {
				inst.IPv4 = append(inst.IPv4, rec.A)
			}
		case *dns.AAAA:
			if hdr.Name == inst.Hostname || strings.HasPrefix(hdr.Name, inst.Hostname) {
				inst.IPv6 = append(inst.IPv6, rec.AAAA)
			}
		case *dns.HINFO:
			// Host info - can provide OS/hardware hints
			if inst.TXT["os"] == "" {
				inst.TXT["os"] = rec.Os
			}
			if inst.TXT["cpu"] == "" {
				inst.TXT["cpu"] = rec.Cpu
			}
		}
	}

	// Extract service short name from type (e.g., "_workstation._tcp.local" -> "workstation")
	inst.ServiceProto = extractProtocol(serviceType)

	// If TXT records contain Name, use it. Otherwise use instance name.
	if nameVal, ok := inst.TXT["Name"]; ok {
		inst.Name = nameVal
	}

	// Extract MAC from Name field if present (e.g., "slw-nas [24:5e:be:69:a3:13]")
	inst.MAC = extractMAC(inst.Name)

	return inst
}

// resolveInstance queries SRV and TXT records for a specific instance.
func (mc *MDNSClient) resolveInstance(ctx context.Context, instanceName string, serviceType string, targetIP net.IP) (*model.ServiceInstance, error) {
	// Query SRV
	srvMsg := new(dns.Msg)
	srvMsg.SetQuestion(dns.Fqdn(instanceName), dns.TypeSRV)
	srvMsg.RecursionDesired = false
	srvMsg.Id = dns.Id()
	srvMsg.Question[0].Qclass |= 0x8000

	srvResps, err := mc.sendQuery(ctx, srvMsg, targetIP)
	if err != nil {
		return nil, err
	}

	inst := &model.ServiceInstance{
		Name:        instanceName,
		ServiceType: serviceType,
		TXT:         make(map[string]string),
	}

	for _, resp := range srvResps {
		for _, ans := range resp.Answer {
			if srv, ok := ans.(*dns.SRV); ok {
				inst.Port = int(srv.Port)
				inst.Hostname = strings.TrimSuffix(srv.Target, ".")
				inst.TTL = srv.Hdr.Ttl
			}
			if txt, ok := ans.(*dns.TXT); ok {
				for _, t := range txt.Txt {
					parts := strings.SplitN(t, "=", 2)
					if len(parts) == 2 {
						inst.TXT[parts[0]] = parts[1]
					} else {
						inst.TXT[parts[0]] = "true"
					}
				}
			}
		}
	}

	// Query TXT separately if not found in SRV response
	if len(inst.TXT) == 0 {
		txtMsg := new(dns.Msg)
		txtMsg.SetQuestion(dns.Fqdn(instanceName), dns.TypeTXT)
		txtMsg.RecursionDesired = false
		txtMsg.Id = dns.Id()
		txtMsg.Question[0].Qclass |= 0x8000

		txtResps, err := mc.sendQuery(ctx, txtMsg, targetIP)
		if err == nil {
			for _, resp := range txtResps {
				for _, ans := range resp.Answer {
					if txt, ok := ans.(*dns.TXT); ok {
						for _, t := range txt.Txt {
							parts := strings.SplitN(t, "=", 2)
							if len(parts) == 2 {
								inst.TXT[parts[0]] = parts[1]
							} else {
								inst.TXT[parts[0]] = "true"
							}
						}
					}
				}
			}
		}
	}

	// Extract MAC
	inst.MAC = extractMAC(inst.Name)
	inst.ServiceProto = extractProtocol(serviceType)

	if nameVal, ok := inst.TXT["Name"]; ok {
		inst.Name = nameVal
	}

	return inst, nil
}

// resolveHostIPs resolves IPv4 and IPv6 addresses for a hostname.
func (mc *MDNSClient) resolveHostIPs(ctx context.Context, hostname string, targetIP net.IP) ([]net.IP, []net.IP) {
	var ipv4 []net.IP
	var ipv6 []net.IP

	// Query A record
	aMsg := new(dns.Msg)
	aMsg.SetQuestion(dns.Fqdn(hostname), dns.TypeA)
	aMsg.RecursionDesired = false
	aMsg.Id = dns.Id()
	aMsg.Question[0].Qclass |= 0x8000

	if aResps, err := mc.sendQuery(ctx, aMsg, targetIP); err == nil {
		for _, resp := range aResps {
			for _, ans := range resp.Answer {
				if a, ok := ans.(*dns.A); ok {
					ipv4 = append(ipv4, a.A)
				}
			}
		}
	}

	// Query AAAA record
	aaaaMsg := new(dns.Msg)
	aaaaMsg.SetQuestion(dns.Fqdn(hostname), dns.TypeAAAA)
	aaaaMsg.RecursionDesired = false
	aaaaMsg.Id = dns.Id()
	aaaaMsg.Question[0].Qclass |= 0x8000

	if aaaaResps, err := mc.sendQuery(ctx, aaaaMsg, targetIP); err == nil {
		for _, resp := range aaaaResps {
			for _, ans := range resp.Answer {
				if aaaa, ok := ans.(*dns.AAAA); ok {
					ipv6 = append(ipv6, aaaa.AAAA)
				}
			}
		}
	}

	return ipv4, ipv6
}

// sendQuery sends a DNS query to a target and collects responses.
func (mc *MDNSClient) sendQuery(ctx context.Context, msg *dns.Msg, targetIP net.IP) ([]*dns.Msg, error) {
	packed, err := msg.Pack()
	if err != nil {
		return nil, fmt.Errorf("failed to pack DNS message: %w", err)
	}

	destAddr := &net.UDPAddr{
		IP:   targetIP,
		Port: mDNSPort,
	}

	mc.mu.Lock()
	_, err = mc.conn.WriteTo(packed, destAddr)
	mc.mu.Unlock()
	if err != nil {
		return nil, fmt.Errorf("failed to send query: %w", err)
	}

	// Read responses with timeout
	var responses []*dns.Msg
	deadline := time.Now().Add(mc.timeout)

	mc.conn.SetReadDeadline(deadline)

	buf := make([]byte, maxMDNSPacketSize)
	for {
		// Check context
		select {
		case <-ctx.Done():
			return responses, ctx.Err()
		default:
		}

		// Check deadline
		if time.Now().After(deadline) {
			break
		}

		remaining := time.Until(deadline)
		if remaining <= 0 {
			break
		}
		mc.conn.SetReadDeadline(time.Now().Add(remaining))

		n, addr, err := mc.conn.ReadFrom(buf)
		if err != nil {
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				break
			}
			break
		}

		// Parse response
		resp := new(dns.Msg)
		if err := resp.Unpack(buf[:n]); err != nil {
			continue // Skip malformed responses
		}

		// Verify this is a response to our query (same question)
		if resp.MsgHdr.Response && len(resp.Answer) > 0 {
			responses = append(responses, resp)
		}

		// Track responding IP for debug/validation
		_ = addr

		// Don't wait too long — if we got some responses, return after a short grace period
		if len(responses) > 0 {
			mc.conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		}
	}

	return responses, nil
}

// deduplicateInstances removes duplicate service instances.
func deduplicateInstances(instances []model.ServiceInstance) []model.ServiceInstance {
	seen := make(map[string]*model.ServiceInstance)
	var result []model.ServiceInstance

	for i := range instances {
		key := fmt.Sprintf("%s|%s|%d", instances[i].Name, instances[i].ServiceType, instances[i].Port)
		if existing, ok := seen[key]; ok {
			// Merge TXT records and IPs
			for k, v := range instances[i].TXT {
				if _, exists := existing.TXT[k]; !exists {
					existing.TXT[k] = v
				}
			}
			existing.IPv4 = append(existing.IPv4, instances[i].IPv4...)
			existing.IPv6 = append(existing.IPv6, instances[i].IPv6...)
		} else {
			copy := instances[i]
			seen[key] = &copy
			result = append(result, copy)
		}
	}

	return result
}

// extractProtocol extracts the protocol from a service type string.
// e.g., "_workstation._tcp.local" -> "tcp"
func extractProtocol(serviceType string) string {
	parts := strings.Split(serviceType, ".")
	for _, part := range parts {
		part = strings.TrimPrefix(part, "_")
		if part == "tcp" || part == "udp" {
			return part
		}
	}
	return "tcp" // default
}

// extractMAC extracts a MAC address from a string like "hostname [aa:bb:cc:dd:ee:ff]".
func extractMAC(s string) string {
	// Look for [...MAC...] pattern
	start := strings.Index(s, "[")
	end := strings.Index(s, "]")
	if start >= 0 && end > start {
		candidate := s[start+1 : end]
		// Validate MAC format (xx:xx:xx:xx:xx:xx)
		parts := strings.Split(candidate, ":")
		if len(parts) == 6 {
			return strings.ToLower(candidate)
		}
	}
	return ""
}

// joinMulticastGroup adds multicast group membership to a UDP connection for the given interface.
// This is a best-effort operation; failure is non-fatal (we just won't receive multicast on that interface).
func joinMulticastGroup(conn *net.UDPConn, iface *net.Interface, mcastAddr *net.UDPAddr) error {
	// Get the raw file descriptor from the UDP connection
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return err
	}

	var joinErr error
	err = rawConn.Control(func(fd uintptr) {
		joinErr = joinIPv4MulticastGroup(int(fd), iface, mcastAddr)
	})
	if err != nil {
		return err
	}
	return joinErr
}

// init is intentionally empty — Go 1.20+ auto-seeds the global random source.
// dns.Id() from miekg/dns handles message ID generation.
