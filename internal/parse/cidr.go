package parse

import (
	"fmt"
	"net"
	"net/netip"
)

// CIDRToIPs parses a CIDR notation string and returns all IP addresses in the range.
// Supports both IPv4 and IPv6 CIDR blocks.
// Example: "192.168.1.0/24" returns 254 usable addresses (excluding network and broadcast).
func CIDRToIPs(cidr string) ([]net.IP, error) {
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		return nil, fmt.Errorf("invalid CIDR notation %q: %w", cidr, err)
	}

	var ips []net.IP
	addr := prefix.Addr()
	prefixLen := prefix.Bits()

	// Calculate the range
	if addr.Is4() {
		// For IPv4, we can iterate efficiently
		ip4 := addr.As4()
		start := ip4
		mask := net.CIDRMask(prefixLen, 32)

		// Calculate network address
		networkStart := make(net.IP, 4)
		copy(networkStart, start[:])
		for i := range networkStart {
			networkStart[i] &= mask[i]
		}

		broadcast := make(net.IP, 4)
		copy(broadcast, networkStart)
		invMask := make([]byte, 4)
		for i := range invMask {
			invMask[i] = ^mask[i]
		}
		for i := range broadcast {
			broadcast[i] |= invMask[i]
		}

		// Iterate from network+1 to broadcast-1 (usable addresses)
		for i := uint32(0); i <= uint32(invMask[0])<<24|uint32(invMask[1])<<16|uint32(invMask[2])<<8|uint32(invMask[3]); i++ {
			cur := make(net.IP, 4)
			copy(cur, networkStart)
			cur[0] += byte(i >> 24)
			cur[1] += byte(i >> 16)
			cur[2] += byte(i >> 8)
			cur[3] += byte(i)

			// Skip network and broadcast for /31 or larger subnets
			if prefixLen <= 30 {
				if cur.Equal(networkStart) || cur.Equal(broadcast) {
					continue
				}
			}

			ips = append(ips, cur)
		}
	} else {
		// IPv6: iterate more carefully to avoid huge allocations
		// For /64 and larger: warn but proceed. For very large ranges, cap at reasonable limit.
		ip6 := addr.As16()
		totalAddrs := uint64(1) << (128 - prefixLen)

		// Cap IPv6 scans to 65536 addresses
		maxScan := uint64(65536)
		if totalAddrs > maxScan {
			// Only scan the first maxScan addresses
			current := ip6
			for i := uint64(0); i < maxScan; i++ {
				ip := make(net.IP, 16)
				copy(ip, current[:])
				ips = append(ips, ip)
				incrementIPv6(current[:])
				copy(current[:], current[:])
			}
		} else {
			current := make([]byte, 16)
			copy(current, ip6[:])
			for i := uint64(0); i < totalAddrs; i++ {
				ip := make(net.IP, 16)
				copy(ip, current)
				ips = append(ips, ip)
				incrementIPv6(current)
			}
		}
	}

	return ips, nil
}

// incrementIPv6 increments an IPv6 address by 1 (in-place).
func incrementIPv6(ip []byte) {
	for i := 15; i >= 0; i-- {
		ip[i]++
		if ip[i] != 0 {
			break
		}
	}
}

// IsPrivateIP checks if an IP address is in a private/ reserved range.
func IsPrivateIP(ip net.IP) bool {
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return true
	}
	privateRanges := []string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"fc00::/7",
	}
	for _, cidr := range privateRanges {
		_, network, _ := net.ParseCIDR(cidr)
		if network.Contains(ip) {
			return true
		}
	}
	return false
}
