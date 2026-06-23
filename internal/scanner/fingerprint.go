package scanner

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"mdmap/internal/model"
)

// Fingerprinter identifies services from banner data.
type Fingerprinter struct{}

// NewFingerprinter creates a new Fingerprinter.
func NewFingerprinter() *Fingerprinter {
	return &Fingerprinter{}
}

// GetProbe returns a protocol-specific probe payload for the given port.
func (f *Fingerprinter) GetProbe(port int) []byte {
	switch port {
	case 80, 8080, 8000, 5000, 8888, 9090, 3000:
		return []byte("GET / HTTP/1.0\r\nHost: localhost\r\nUser-Agent: mdmap/1.0\r\nAccept: */*\r\n\r\n")
	case 443, 8443, 9443:
		return f.buildTLSProbe()
	case 22:
		return nil // SSH sends banner immediately, no probe needed
	case 21:
		return nil // FTP sends banner immediately
	case 25, 587:
		return nil // SMTP sends banner immediately
	case 110:
		return nil // POP3 sends banner immediately
	case 143:
		return nil // IMAP sends banner immediately
	case 445:
		// SMB negotiate — send a minimal NegProt request
		return buildSMBProbe()
	case 3389:
		// RDP — send connection request
		return buildRDPProbe()
	case 3306:
		// MySQL — read handshake (passive)
		return nil
	case 5432:
		// PostgreSQL — read startup (passive)
		return nil
	case 6379:
		// Redis — send PING
		return []byte("PING\r\n")
	case 27017:
		// MongoDB — build ismaster
		return buildMongoProbe()
	case 9200:
		// Elasticsearch
		return []byte("GET / HTTP/1.0\r\nHost: localhost\r\n\r\n")
	default:
		// Generic: send a newline to trigger response
		return []byte("\r\n")
	}
}

// Identify classifies the service based on banner data and populates the result.
func (f *Fingerprinter) Identify(result *model.BannerResult) {
	result.ParsedData = make(map[string]string)

	data := result.RawBanner

	switch {
	case isHTTP(data):
		result.Protocol = "http"
		f.parseHTTP(data, result)
	case isHTTPS(result.Port, data):
		result.Protocol = "https"
		result.ServiceName = "https"
	case isSSH(data):
		result.Protocol = "ssh"
		f.parseSSH(data, result)
	case isFTP(data):
		result.Protocol = "ftp"
		f.parseFTP(data, result)
	case isSMTP(data):
		result.Protocol = "smtp"
		f.parseSMTP(data, result)
	case isPOP3(data):
		result.Protocol = "pop3"
		result.ParsedData["banner"] = firstLine(data)
	case isIMAP(data):
		result.Protocol = "imap"
		result.ParsedData["banner"] = firstLine(data)
	case isSMB(data):
		result.Protocol = "smb"
		f.parseSMB(data, result)
	case isRedis(data):
		result.Protocol = "redis"
		f.parseRedis(data, result)
	case isMySQL(data):
		result.Protocol = "mysql"
		f.parseMySQL(data, result)
	case isPostgreSQL(data):
		result.Protocol = "postgresql"
		f.parsePostgreSQL(data, result)
	case isMongoDB(data):
		result.Protocol = "mongodb"
		result.ParsedData["banner"] = string(data)
	case isRDP(data):
		result.Protocol = "rdp"
		result.ServiceName = "rdp"
	case isDNS(data):
		result.Protocol = "dns"
		result.ServiceName = "dns"
	case isAFP(data):
		result.Protocol = "afpovertcp"
		f.parseAFP(data, result)
	default:
		result.Protocol = "unknown"
		if len(data) > 0 {
			result.ParsedData["raw_banner"] = truncate(cleanPrintable(string(data)), 500)
		}
	}

	// Set service name
	if result.ServiceName == "" {
		result.ServiceName = result.Protocol
	}
}

// ---- Protocol Detection Functions ----

func isHTTP(data []byte) bool {
	upper := strings.ToUpper(string(data))
	return strings.HasPrefix(upper, "HTTP/") ||
		strings.HasPrefix(upper, "GET ") ||
		strings.HasPrefix(upper, "POST ") ||
		strings.HasPrefix(upper, "HEAD ") ||
		strings.Contains(upper, "HTTP/1.") ||
		strings.Contains(upper, "HTTP/2")
}

func isHTTPS(port int, data []byte) bool {
	// TLS ClientHello detection
	if len(data) >= 3 && data[0] == 0x16 && data[1] == 0x03 {
		return true
	}
	return port == 443 || port == 8443
}

func isSSH(data []byte) bool {
	return strings.HasPrefix(string(data), "SSH-")
}

func isFTP(data []byte) bool {
	return len(data) >= 3 &&
		data[0] >= '0' && data[0] <= '9' &&
		data[1] >= '0' && data[1] <= '9' &&
		data[2] >= '0' && data[2] <= '9' &&
		(len(data) >= 4 && (data[3] == ' ' || data[3] == '-'))
}

func isSMTP(data []byte) bool {
	return len(data) >= 3 &&
		data[0] >= '2' && data[0] <= '5' &&
		data[1] >= '0' && data[1] <= '9' &&
		data[2] >= '0' && data[2] <= '9' &&
		(len(data) >= 4 && (data[3] == ' ' || data[3] == '-'))
}

func isPOP3(data []byte) bool {
	return strings.HasPrefix(string(data), "+OK")
}

func isIMAP(data []byte) bool {
	return strings.HasPrefix(string(data), "* OK")
}

func isSMB(data []byte) bool {
	// SMB header: 0xFF 'S' 'M' 'B'
	if len(data) >= 4 && data[0] == 0xFF && data[1] == 'S' && data[2] == 'M' && data[3] == 'B' {
		return true
	}
	// SMBv2: 0xFE 'S' 'M' 'B'
	if len(data) >= 4 && data[0] == 0xFE && data[1] == 'S' && data[2] == 'M' && data[3] == 'B' {
		return true
	}
	return false
}

func isRedis(data []byte) bool {
	upper := strings.ToUpper(string(data))
	return strings.HasPrefix(upper, "+PONG") ||
		strings.HasPrefix(upper, "-NOAUTH") ||
		strings.HasPrefix(upper, "-ERR") ||
		strings.HasPrefix(upper, "+OK")
}

func isMySQL(data []byte) bool {
	// MySQL handshake: packet length (3 bytes) + sequence (1 byte) + protocol version (1 byte = 10)
	if len(data) >= 5 {
		// The protocol version byte is at offset 4, should be 10 (0x0a) for MySQL
		protocolVer := data[4]
		if protocolVer == 10 || protocolVer == 9 {
			return true
		}
	}
	return false
}

func isPostgreSQL(data []byte) bool {
	// PostgreSQL SSLRequest or StartupMessage
	if len(data) >= 8 {
		// SSL request: length (4 bytes) + 80877103
		// Startup: length + protocol version 3.0 (196608)
		return true // Simplified; actual check needs more parsing
	}
	return false
}

func isMongoDB(data []byte) bool {
	// MongoDB wire protocol has specific header format
	return len(data) > 16 && (strings.Contains(string(data), "ismaster") ||
		strings.Contains(string(data), "maxBsonObjectSize") ||
		strings.Contains(string(data), "mongodb"))
}

func isRDP(data []byte) bool {
	// RDP: TPKT header (version 3) + X.224 (length + type + ...)
	if len(data) >= 4 {
		return data[0] == 0x03 && data[1] == 0x00 // TPKT version 3
	}
	return false
}

func isDNS(data []byte) bool {
	// DNS response header check
	if len(data) >= 12 {
		// Check for DNS flags (QR bit set, reasonable opcode)
		flags := uint16(data[2])<<8 | uint16(data[3])
		return flags&0x8000 != 0 && (flags>>11)&0x0F <= 5
	}
	return false
}

func isAFP(data []byte) bool {
	// AFP over TCP (DSI) header: flags(1) + command(1) + requestID(2) + errorCode(4) + length(4) + reserved(4)
	// DSIOpenSession has flags=0, command=4
	if len(data) >= 16 {
		// Check DSI header structure
		return data[0] == 0x00 && data[1] <= 0x08 // flags=0, reasonable command
	}
	return false
}

// ---- Protocol Parsers ----

func (f *Fingerprinter) parseHTTP(data []byte, result *model.BannerResult) {
	text := string(data)
	lines := strings.Split(text, "\r\n")

	for _, line := range lines {
		if line == "" {
			continue
		}

		// HTTP status line
		if strings.HasPrefix(strings.ToUpper(line), "HTTP/") {
			parts := strings.SplitN(line, " ", 3)
			if len(parts) >= 2 {
				result.ParsedData["http_version"] = parts[0]
				result.ParsedData["status_code"] = parts[1]
			}
			if len(parts) >= 3 {
				result.ParsedData["status_text"] = parts[2]
			}
			continue
		}

		// Headers: Key: Value
		colonIdx := strings.Index(line, ":")
		if colonIdx > 0 {
			key := strings.TrimSpace(line[:colonIdx])
			value := strings.TrimSpace(line[colonIdx+1:])

			switch strings.ToLower(key) {
			case "server":
				result.ParsedData["server"] = value
			case "www-authenticate":
				result.ParsedData["www_authenticate"] = value
			case "x-powered-by":
				result.ParsedData["x_powered_by"] = value
			case "content-type":
				result.ParsedData["content_type"] = value
			case "location":
				result.ParsedData["location"] = value
			case "host":
				result.ParsedData["hostname"] = value
			default:
				// Store other interesting headers
				if result.ParsedData["headers"] == "" {
					result.ParsedData["headers"] = line
				}
			}
		}
	}

	// Set service name
	result.ServiceName = "http"
}

func (f *Fingerprinter) parseSSH(data []byte, result *model.BannerResult) {
	// SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6
	text := strings.TrimSpace(string(data))
	result.ParsedData["version"] = text
	result.ServiceName = "ssh"

	// Parse software and OS from version string
	// Format: SSH-<protocol>-<software> [comments]
	if strings.HasPrefix(text, "SSH-") {
		parts := strings.SplitN(text, "-", 3)
		if len(parts) >= 3 {
			softAndComment := parts[2]
			spaceIdx := strings.Index(softAndComment, " ")
			if spaceIdx > 0 {
				result.ParsedData["software"] = softAndComment[:spaceIdx]
				result.ParsedData["os"] = strings.TrimSpace(softAndComment[spaceIdx+1:])
			} else {
				result.ParsedData["software"] = softAndComment
			}
		}
	}
}

func (f *Fingerprinter) parseFTP(data []byte, result *model.BannerResult) {
	text := firstLine(data)
	result.ParsedData["banner"] = text
	result.ServiceName = "ftp"

	// Parse code and message: "220 ProFTPD 1.3.5 Server"
	parts := strings.SplitN(text, " ", 2)
	if len(parts) >= 2 {
		result.ParsedData["message"] = parts[1]
		// Try to identify server software
		msg := strings.ToLower(parts[1])
		switch {
		case strings.Contains(msg, "proftpd"):
			result.ParsedData["software"] = "ProFTPD"
		case strings.Contains(msg, "vsftpd"):
			result.ParsedData["software"] = "vsFTPd"
		case strings.Contains(msg, "pure-ftpd"):
			result.ParsedData["software"] = "Pure-FTPd"
		case strings.Contains(msg, "filezilla"):
			result.ParsedData["software"] = "FileZilla Server"
		case strings.Contains(msg, "microsoft ftp"):
			result.ParsedData["software"] = "Microsoft FTP"
		}
	}
}

func (f *Fingerprinter) parseSMTP(data []byte, result *model.BannerResult) {
	text := firstLine(data)
	result.ParsedData["banner"] = text
	result.ServiceName = "smtp"

	parts := strings.SplitN(text, " ", 2)
	if len(parts) >= 2 {
		result.ParsedData["message"] = parts[1]
		// Extract hostname (often the first word)
		words := strings.Fields(parts[1])
		if len(words) > 0 {
			result.ParsedData["hostname"] = words[0]
		}
	}
}

func (f *Fingerprinter) parseSMB(data []byte, result *model.BannerResult) {
	result.ServiceName = "smb"
	if len(data) >= 4 {
		result.ParsedData["protocol"] = fmt.Sprintf("SMBv%x", data[0])
	}
	// Extract any readable strings
	printable := cleanPrintable(string(data))
	if len(printable) > 0 {
		result.ParsedData["info"] = truncate(printable, 200)
	}
}

func (f *Fingerprinter) parseRedis(data []byte, result *model.BannerResult) {
	result.ServiceName = "redis"
	text := strings.TrimSpace(string(data))
	result.ParsedData["response"] = text
}

func (f *Fingerprinter) parseMySQL(data []byte, result *model.BannerResult) {
	result.ServiceName = "mysql"
	if len(data) > 5 {
		// Parse MySQL handshake
		// After header (4 bytes) + protocol version (1 byte), we have:
		// server_version (null-terminated string)
		endOfVersion := bytes.IndexByte(data[5:], 0)
		if endOfVersion > 0 {
			result.ParsedData["version"] = string(data[5 : 5+endOfVersion])
		}
		// Connection ID follows (4 bytes)
		// Auth plugin data follows...
	}
}

func (f *Fingerprinter) parsePostgreSQL(data []byte, result *model.BannerResult) {
	result.ServiceName = "postgresql"
	if len(data) > 0 {
		result.ParsedData["banner"] = truncate(cleanPrintable(string(data)), 200)
	}
}

func (f *Fingerprinter) parseAFP(data []byte, result *model.BannerResult) {
	result.ServiceName = "afpovertcp"
	if len(data) >= 16 {
		// DSI header: flags(1) + command(1) + requestID(2) + errorCode(4) + length(4) + reserved(4)
		result.ParsedData["dsi_command"] = fmt.Sprintf("0x%02x", data[1])
		// Extract server name if present
		printable := cleanPrintable(string(data[16:]))
		if len(printable) > 0 {
			result.ParsedData["info"] = truncate(printable, 200)
		}
	}
}

// ---- Probe Builder Helpers ----

func (f *Fingerprinter) buildTLSProbe() []byte {
	// Minimal TLS ClientHello
	// This is a simplified version — a full TLS handshake is complex
	// For basic detection, we send a TLS 1.2 ClientHello with minimal extensions
	hello := []byte{
		0x16,       // ContentType: handshake
		0x03, 0x01, // Version: TLS 1.0
		0x00, 0x00, // Length (placeholder)
		0x01,             // HandshakeType: ClientHello
		0x00, 0x00, 0x00, // Length (placeholder)
		0x03, 0x03, // Client version: TLS 1.2
		// Random (32 bytes)
	}
	// Fill random
	for i := 0; i < 32; i++ {
		hello = append(hello, byte(i))
	}
	// Session ID: empty
	hello = append(hello, 0x00)
	// Cipher suites: minimal set
	hello = append(hello, 0x00, 0x02) // 1 cipher suite
	hello = append(hello, 0x00, 0x2f) // TLS_RSA_WITH_AES_128_CBC_SHA
	// Compression: null
	hello = append(hello, 0x01, 0x00)
	// Extensions: empty

	// Fix up lengths
	handshakeLen := len(hello) - 5
	hello[3] = byte(handshakeLen >> 8)
	hello[4] = byte(handshakeLen)

	return hello
}

func buildSMBProbe() []byte {
	// SMB Negotiate Protocol Request (simplified)
	return []byte{
		0x00,             // SMB message type: negotiate
		0x00, 0x00, 0x00, // Reserved
		0xff, 0x53, 0x4d, 0x42, // Protocol: \xffSMB
		0x72,                   // Command: Negotiate Protocol (0x72)
		0x00, 0x00, 0x00, 0x00, // Status
		0x18,       // Flags
		0x01, 0x28, // Flags2
		0x00, 0x00, // PID high
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Signature
		0x00, 0x00, // Reserved
		0x00, 0x00, // TID
		0x00, 0x00, // PID low
		0x00, 0x00, // UID
		0x00, 0x00, // MID
		0x00,       // Word count
		0x00, 0x00, // Byte count
	}
}

func buildRDPProbe() []byte {
	// RDP Connection Request (TPKT + X.224)
	return []byte{
		0x03, 0x00, 0x00, 0x0b, // TPKT header: version 3, length 11
		0x06,       // X.224 length
		0xe0,       // X.224 type: CR
		0x00, 0x00, // DST-REF
		0x00, 0x00, // SRC-REF
		0x00,             // Class
		0x00, 0x00, 0x00, // RDP Negotiation Request
	}
}

func buildMongoProbe() []byte {
	// MongoDB OP_QUERY with isMaster command
	// This is a simplified probe
	msg := []byte{
		0x3a, 0x00, 0x00, 0x00, // Message length
		0x00, 0x00, 0x00, 0x00, // Request ID
		0x00, 0x00, 0x00, 0x00, // Response to
		0xd4, 0x07, 0x00, 0x00, // Opcode: OP_QUERY
		0x00, 0x00, 0x00, 0x00, // Flags
	}
	// Collection name
	msg = append(msg, []byte("admin.$cmd\x00")...)
	// Number to skip + number to return
	msg = append(msg, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00)
	// isMaster document
	msg = append(msg, []byte("\x11\x00\x00\x00\x10ismaster\x00\x01\x00\x00\x00\x00")...)
	return msg
}

// ---- Utility Functions ----

func firstLine(data []byte) string {
	text := string(data)
	newline := strings.IndexAny(text, "\r\n")
	if newline > 0 {
		return text[:newline]
	}
	return strings.TrimSpace(text)
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}

func cleanPrintable(s string) string {
	var buf bytes.Buffer
	for _, r := range s {
		if r >= 32 && r < 127 || r == '\n' || r == '\r' || r == '\t' {
			buf.WriteRune(r)
		} else if r >= 0xC0 {
			// Probably UTF-8
			buf.WriteRune(r)
		}
	}
	return buf.String()
}

// ---- TLS Certificate Extraction (for HTTPS) ----

// GrabTLSCert connects to a TLS server and extracts certificate information.
func GrabTLSCert(ip net.IP, port int, timeout time.Duration) map[string]string {
	result := make(map[string]string)

	addr := net.JoinHostPort(ip.String(), strconv.Itoa(port))
	dialer := &net.Dialer{Timeout: timeout}

	conn, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
		InsecureSkipVerify: true,
	})
	if err != nil {
		return result
	}
	defer conn.Close()

	// Get peer certificates
	certs := conn.ConnectionState().PeerCertificates
	if len(certs) > 0 {
		cert := certs[0]
		result["tls_subject"] = cert.Subject.CommonName
		result["tls_issuer"] = cert.Issuer.CommonName
		result["tls_not_after"] = cert.NotAfter.Format(time.RFC3339)

		if len(cert.DNSNames) > 0 {
			result["tls_sans"] = strings.Join(cert.DNSNames, ",")
		}
	}

	return result
}
