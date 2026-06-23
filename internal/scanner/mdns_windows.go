//go:build windows

package scanner

import (
	"net"
	"syscall"
)

// joinIPv4MulticastGroup sets IP_ADD_MEMBERSHIP on the socket for the given interface.
func joinIPv4MulticastGroup(fd int, iface *net.Interface, mcastAddr *net.UDPAddr) error {
	ip4 := mcastAddr.IP.To4()
	if ip4 == nil {
		return nil // Not IPv4
	}

	mreq := syscall.IPMreq{
		Multiaddr: [4]byte{ip4[0], ip4[1], ip4[2], ip4[3]},
	}

	// Windows: use INADDR_ANY for the default interface
	// If a specific interface is needed, use its index via setsockopt IP_MULTICAST_IF
	if iface != nil {
		addrs, err := iface.Addrs()
		if err == nil {
			for _, addr := range addrs {
				if ipnet, ok := addr.(*net.IPNet); ok {
					if ip4 := ipnet.IP.To4(); ip4 != nil {
						copy(mreq.Interface[:], ip4)
						break
					}
				}
			}
		}
	}

	return syscall.SetsockoptIPMreq(fd, syscall.IPPROTO_IP, syscall.IP_ADD_MEMBERSHIP, &mreq)
}
