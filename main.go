package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"runtime"
	"time"

	"mdmap/internal/fofa"
	"mdmap/internal/model"
	"mdmap/internal/output"
	"mdmap/internal/parse"
	"mdmap/internal/scanner"
)

var (
	version = "1.0.0"
)

func main() {
	// CLI flags
	cidr := flag.String("cidr", "", "IP range in CIDR notation (e.g., 192.168.1.0/24)")
	ports := flag.String("ports", "5353,80,443,22,445,548,5000,8080", "Port range (e.g., 1-1000 or 80,443,8080)")
	timeoutFlag := flag.Duration("timeout", 3*time.Second, "Timeout for connections and queries")
	workers := flag.Int("workers", 50, "Number of concurrent workers")
	outputFile := flag.String("output", "", "Output file path (default: stdout)")
	jsonOutput := flag.Bool("json", false, "Output in JSON format")
	validate := flag.Bool("validate", false, "Validate results against FOFA data")
	fofaEmail := flag.String("fofa-email", "", "FOFA account email (for validation)")
	fofaKey := flag.String("fofa-key", "", "FOFA API key (for validation)")
	showVersion := flag.Bool("version", false, "Show version information")
	quiet := flag.Bool("quiet", false, "Suppress progress output")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "mdmap - mDNS Network Survey Scanner v%s\n\n", version)
		fmt.Fprintf(os.Stderr, "Usage: mdmap [options]\n\n")
		fmt.Fprintf(os.Stderr, "Options:\n")
		flag.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\nExamples:\n")
		fmt.Fprintf(os.Stderr, "  mdmap --cidr 192.168.1.0/24\n")
		fmt.Fprintf(os.Stderr, "  mdmap --cidr 10.0.0.0/24 --ports 80,443,8080,5353\n")
		fmt.Fprintf(os.Stderr, "  mdmap --cidr 192.168.1.0/24 --ports 1-1000 --json --output results.json\n")
		fmt.Fprintf(os.Stderr, "  mdmap --cidr 192.168.1.0/24 --validate --fofa-email user@example.com --fofa-key YOUR_API_KEY\n")
		fmt.Fprintf(os.Stderr, "\nBuild for Linux:\n")
		fmt.Fprintf(os.Stderr, "  GOOS=linux GOARCH=amd64 go build -o mdmap-linux .\n")
	}

	flag.Parse()

	if *showVersion {
		fmt.Printf("mdmap v%s (%s/%s)\n", version, runtime.GOOS, runtime.GOARCH)
		return
	}

	if *cidr == "" {
		flag.Usage()
		log.Fatal("Error: --cidr is required")
	}

	// Suppress log output in quiet mode
	if *quiet {
		log.SetOutput(os.Stderr)
		log.SetFlags(0)
	}

	// Parse ports
	portList, err := parse.ParsePorts(*ports)
	if err != nil {
		log.Fatalf("Error parsing ports: %v", err)
	}

	if !*quiet {
		log.Printf("[*] mdmap v%s starting...", version)
		log.Printf("[*] Target CIDR: %s", *cidr)
		log.Printf("[*] Ports: %v", portList)
	}

	// Parse CIDR
	ips, err := parse.CIDRToIPs(*cidr)
	if err != nil {
		log.Fatalf("Error parsing CIDR: %v", err)
	}

	if !*quiet {
		log.Printf("[*] IP addresses to scan: %d", len(ips))
	}

	// Create scan config
	config := model.ScanConfig{
		CIDR:       *cidr,
		Ports:      portList,
		Timeout:    *timeoutFlag,
		Workers:    *workers,
		OutputJSON: *jsonOutput,
		Validate:   *validate,
		FOFAEmail:  *fofaEmail,
		FOFAKey:    *fofaKey,
	}

	// Create scanner
	s, err := scanner.NewScanner(config)
	if err != nil {
		log.Fatalf("Error creating scanner: %v", err)
	}
	defer s.Close()

	// Run scan
	ctx := context.Background()
	results := s.Run(ctx, ips, portList)

	// Format output
	var outputStr string
	if *jsonOutput {
		outputStr, err = output.FormatResultsJSON(results)
		if err != nil {
			log.Fatalf("Error formatting JSON: %v", err)
		}
	} else {
		outputStr = output.FormatResults(results)
	}

	// Write output
	if *outputFile != "" {
		err = os.WriteFile(*outputFile, []byte(outputStr), 0644)
		if err != nil {
			log.Fatalf("Error writing output file: %v", err)
		}
		if !*quiet {
			log.Printf("[+] Results written to: %s", *outputFile)
		}
	} else {
		fmt.Print(outputStr)
	}

	// FOFA validation
	if *validate {
		if *fofaEmail == "" || *fofaKey == "" {
			log.Println("[!] FOFA validation requires --fofa-email and --fofa-key")
		} else {
			if !*quiet {
				log.Println("[*] Running FOFA validation...")
			}

			fofaClient := fofa.NewClient(*fofaEmail, *fofaKey)
			report, err := fofaClient.Validate(results, *cidr, portList)
			if err != nil {
				log.Printf("[!] FOFA validation error: %v", err)
			} else {
				reportStr := output.FormatValidationReport(*report)
				if *outputFile != "" {
					// Append to output file
					f, err := os.OpenFile(*outputFile, os.O_APPEND|os.O_WRONLY, 0644)
					if err == nil {
						f.WriteString("\n\n")
						f.WriteString(reportStr)
						f.Close()
					}
				} else {
					fmt.Print("\n\n")
					fmt.Print(reportStr)
				}
			}
		}
	}

	if !*quiet {
		log.Printf("[+] Done. Scanned %d IPs, found assets on %d hosts.", len(ips), len(results))
	}
}
