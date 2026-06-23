package model

import (
	"net"
	"time"
)

// ScanConfig holds all configuration for a scan.
type ScanConfig struct {
	CIDR       string
	Ports      []int
	Timeout    time.Duration
	Workers    int
	OutputJSON bool
	Validate   bool
	FOFAKey    string
	FOFAEmail  string
}

// ServiceInstance represents a single discovered mDNS service instance.
type ServiceInstance struct {
	Name         string            // Instance name (e.g., "slw-nas")
	ServiceType  string            // Full service type (e.g., "_workstation._tcp.local")
	ServiceProto string            // Protocol: "tcp" or "udp"
	Port         int               // Port number from SRV record
	Hostname     string            // Target hostname from SRV
	IPv4         []net.IP          // IPv4 addresses
	IPv6         []net.IP          // IPv6 addresses
	MAC          string            // MAC address if available
	TTL          uint32            // Record TTL
	TXT          map[string]string // Parsed TXT record key=value pairs
}

// BannerResult holds the result of a TCP banner grab.
type BannerResult struct {
	IP          net.IP
	Port        int
	Protocol    string            // Identified protocol (e.g., "http", "ssh", "smb")
	RawBanner   []byte            // Raw banner data
	ParsedData  map[string]string // Parsed protocol-specific fields
	ServiceName string            // Service discovery name (e.g., "workstation")
}

// ScanResult holds the complete scan result for a single IP.
type ScanResult struct {
	IP         string
	Services   []ServiceEntry
	DeviceInfo map[string]string
	PTRAnswers []string
	ScanTime   time.Time
}

// ServiceEntry represents a single service entry in the output.
type ServiceEntry struct {
	Port        int
	Protocol    string // "tcp" or "udp"
	ServiceName string
	Properties  map[string]string // All properties including Name, IPv4, IPv6, Hostname, TTL, etc.
}

// MDNSAnswer holds DNS answer records from mDNS queries.
type MDNSAnswer struct {
	Name  string
	Type  uint16
	Class uint16
	TTL   uint32
	Data  string // String representation of record data
}

// FOFAEntry represents a single FOFA search result.
type FOFAEntry struct {
	IP           string `json:"ip"`
	Port         int    `json:"port"`
	Protocol     string `json:"protocol"`
	Domain       string `json:"domain"`
	Host         string `json:"host"`
	Banner       string `json:"banner"`
	Base64Banner string `json:"base64_banner"`
}

// FOFASearchResponse is the FOFA API response structure.
type FOFASearchResponse struct {
	Error   bool       `json:"error"`
	ErrMsg  string     `json:"errmsg"`
	Size    int        `json:"size"`
	Page    int        `json:"page"`
	Mode    string     `json:"mode"`
	Results [][]string `json:"results"`
}

// ValidationReport holds the FOFA validation comparison results.
type ValidationReport struct {
	TotalLocal       int
	TotalFOFA        int
	Matched          int
	MissingFromLocal []string
	MissingFromFOFA  []string
	BannerMismatches []BannerMismatch
}

// BannerMismatch describes a banner discrepancy between local scan and FOFA.
type BannerMismatch struct {
	IP        string
	Port      int
	LocalData string
	FOFAData  string
}
