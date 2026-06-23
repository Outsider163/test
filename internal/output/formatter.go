package output

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"mdmap/internal/model"
)

const (
	separator = "──────────────────────────────────────────────────────────────────────"
)

// FormatResults formats scan results as human-readable text output.
// Output format matches the specified example:
//
//	192.168.1.100:
//	  services:
//	    9/tcp workstation:
//	      Name=slw-nas [24:5e:be:69:a3:13]
//	      IPv4=192.168.1.100
//	      ...
//	  device-info:
//	    model=Xserve
//	  answers:
//	    PTR:
//	      _workstation._tcp.local
func FormatResults(results []model.ScanResult) string {
	var sb strings.Builder

	sb.WriteString("# mDNS Network Survey Results\n")
	sb.WriteString(fmt.Sprintf("# Total hosts with services: %d\n", len(results)))
	sb.WriteString("# " + separator + "\n\n")

	for _, result := range results {
		formatSingleResult(&sb, result)
		sb.WriteString("\n")
	}

	return sb.String()
}

// formatSingleResult formats a single ScanResult.
func formatSingleResult(sb *strings.Builder, result model.ScanResult) {
	sb.WriteString(fmt.Sprintf("%s:\n", result.IP))

	// Collect services with and without ports
	type svcWithPort struct {
		entry model.ServiceEntry
	}
	type svcWithoutPort struct {
		entry model.ServiceEntry
	}

	var portServices []model.ServiceEntry
	var noportServices []model.ServiceEntry

	// Also collect device-info entries
	deviceSvcNames := map[string]bool{"device-info": true}

	// Separate services by port presence
	seenServices := make(map[string]bool)

	for _, svc := range result.Services {
		// Determine the service key
		serviceKey := svc.ServiceName
		if svc.Port > 0 {
			key := fmt.Sprintf("%d/%s/%s", svc.Port, svc.Protocol, svc.ServiceName)
			if !seenServices[key] {
				portServices = append(portServices, svc)
				seenServices[key] = true
			}
		} else {
			// Check if it's device-info
			if deviceSvcNames[strings.ToLower(svc.ServiceName)] {
				noportServices = append(noportServices, svc)
			} else if !seenServices[serviceKey] {
				noportServices = append(noportServices, svc)
				seenServices[serviceKey] = true
			}
		}
	}

	// Sort by port
	sort.Slice(portServices, func(i, j int) bool {
		return portServices[i].Port < portServices[j].Port
	})

	// Output services section
	sb.WriteString("  services:\n")

	for _, svc := range portServices {
		formatServiceEntry(sb, svc, "    ")
	}

	// Output portless service entries (like device-info)
	for _, svc := range noportServices {
		// device-info gets special treatment (no port/proto prefix)
		if strings.EqualFold(svc.ServiceName, "device-info") {
			sb.WriteString(fmt.Sprintf("  %s:\n", svc.ServiceName))
			for _, k := range sortedKeys(svc.Properties) {
				v := svc.Properties[k]
				sb.WriteString(fmt.Sprintf("    %s=%s\n", k, v))
			}
		} else {
			formatServiceEntry(sb, svc, "    ")
		}
	}

	// Device info section
	if len(result.DeviceInfo) > 0 {
		// Check if we already have a device-info service
		hasDeviceInfo := false
		for _, svc := range result.Services {
			if strings.EqualFold(svc.ServiceName, "device-info") {
				hasDeviceInfo = true
				break
			}
		}
		if !hasDeviceInfo {
			sb.WriteString("  device-info:\n")
			for _, k := range sortedKeys(result.DeviceInfo) {
				v := result.DeviceInfo[k]
				sb.WriteString(fmt.Sprintf("    %s=%s\n", k, v))
			}
		}
	}

	// Answers section
	if len(result.PTRAnswers) > 0 {
		sb.WriteString("  answers:\n")
		sb.WriteString("    PTR:\n")
		for _, ptr := range result.PTRAnswers {
			sb.WriteString(fmt.Sprintf("      %s\n", ptr))
		}
	}
}

// formatServiceEntry formats a single service entry in the output.
func formatServiceEntry(sb *strings.Builder, svc model.ServiceEntry, indent string) {
	// Header: "  9/tcp workstation:" or "  5000/tcp http:"
	if svc.Port > 0 {
		sb.WriteString(fmt.Sprintf("%s%d/%s %s:\n", indent, svc.Port, svc.Protocol, svc.ServiceName))
	} else {
		sb.WriteString(fmt.Sprintf("%s%s:\n", indent, svc.ServiceName))
	}

	// Properties in specific order for readability
	keyOrder := []string{"Name", "IPv4", "IPv6", "Hostname", "TTL"}

	// Output ordered keys first
	printed := make(map[string]bool)
	for _, key := range keyOrder {
		if v, ok := svc.Properties[key]; ok {
			sb.WriteString(fmt.Sprintf("%s  %s=%s\n", indent, key, v))
			printed[key] = true
		}
	}

	// Output remaining properties (sorted)
	remaining := []string{}
	for k := range svc.Properties {
		if !printed[k] {
			remaining = append(remaining, k)
		}
	}
	sort.Strings(remaining)
	for _, k := range remaining {
		v := svc.Properties[k]
		// Skip empty values
		if v == "" || v == "true" && len(svc.Properties) > 5 {
			continue
		}
		sb.WriteString(fmt.Sprintf("%s  %s=%s\n", indent, k, v))
	}
}

// FormatResultsJSON formats scan results as JSON.
func FormatResultsJSON(results []model.ScanResult) (string, error) {
	data, err := json.MarshalIndent(results, "", "  ")
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// FormatValidationReport formats a FOFA validation report.
func FormatValidationReport(report model.ValidationReport) string {
	var sb strings.Builder

	sb.WriteString("# FOFA Validation Report\n")
	sb.WriteString("# " + separator + "\n\n")

	sb.WriteString(fmt.Sprintf("Total local results: %d\n", report.TotalLocal))
	sb.WriteString(fmt.Sprintf("Total FOFA results:  %d\n", report.TotalFOFA))
	sb.WriteString(fmt.Sprintf("Matched:             %d\n", report.Matched))

	if len(report.MissingFromLocal) > 0 {
		sb.WriteString(fmt.Sprintf("\n## Missing from local scan (%d):\n", len(report.MissingFromLocal)))
		for _, s := range report.MissingFromLocal {
			sb.WriteString(fmt.Sprintf("  - %s\n", s))
		}
	}

	if len(report.MissingFromFOFA) > 0 {
		sb.WriteString(fmt.Sprintf("\n## Found locally but not in FOFA (%d):\n", len(report.MissingFromFOFA)))
		for _, s := range report.MissingFromFOFA {
			sb.WriteString(fmt.Sprintf("  - %s\n", s))
		}
	}

	if len(report.BannerMismatches) > 0 {
		sb.WriteString(fmt.Sprintf("\n## Banner mismatches (%d):\n", len(report.BannerMismatches)))
		for _, m := range report.BannerMismatches {
			sb.WriteString(fmt.Sprintf("  - %s:%d\n", m.IP, m.Port))
			sb.WriteString(fmt.Sprintf("    Local: %s\n", truncateStr(m.LocalData, 120)))
			sb.WriteString(fmt.Sprintf("    FOFA:  %s\n", truncateStr(m.FOFAData, 120)))
		}
	}

	if len(report.MissingFromLocal) == 0 && len(report.MissingFromFOFA) == 0 && len(report.BannerMismatches) == 0 {
		sb.WriteString("\n✓ All results match FOFA data.\n")
	}

	return sb.String()
}

// sortedKeys returns the keys of a map in sorted order.
func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// truncateStr truncates a string to maxLen.
func truncateStr(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}
