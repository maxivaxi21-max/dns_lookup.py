// dns_lookup.go
package main

import (
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"strings"
	"time"
)

type Result struct {
	Domain    string   `json:"domain"`
	Records   []string `json:"records"`
	SPF       string   `json:"spf,omitempty"`
	DMARC     string   `json:"dmarc,omitempty"`
	DKIM      string   `json:"dkim,omitempty"`
	Timestamp string   `json:"timestamp"`
}

func lookupTXT(domain, server string, timeout int) (*Result, error) {
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{Timeout: time.Duration(timeout) * time.Second}
			if server != "" {
				return d.DialContext(ctx, "udp", server+":53")
			}
			return d.DialContext(ctx, network, address)
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeout)*time.Second)
	defer cancel()

	txts, err := resolver.LookupTXT(ctx, domain)
	if err != nil {
		return nil, err
	}
	res := &Result{
		Domain:    domain,
		Records:   txts,
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	}
	// Analyze
	for _, txt := range txts {
		lower := strings.ToLower(txt)
		if strings.HasPrefix(lower, "v=spf1") {
			res.SPF = txt
		}
		if strings.HasPrefix(lower, "v=dmarc") {
			res.DMARC = txt
		}
		if strings.Contains(lower, "dkim") || strings.Contains(lower, "p=") {
			if res.DKIM == "" {
				res.DKIM = txt
			}
		}
	}
	return res, nil
}

func main() {
	var (
		server  string
		timeout int
		jsonOut string
		csvOut  string
		check   bool
	)
	flag.StringVar(&server, "server", "", "DNS server IP")
	flag.IntVar(&timeout, "timeout", 5, "Timeout in seconds")
	flag.StringVar(&jsonOut, "json", "", "Export to JSON")
	flag.StringVar(&csvOut, "csv", "", "Export to CSV")
	flag.BoolVar(&check, "check", false, "Check SPF/DMARC/DKIM")
	flag.Parse()

	domains := flag.Args()
	if len(domains) == 0 {
		fmt.Fprintln(os.Stderr, "Usage: dns_lookup <domain1> [domain2...]")
		os.Exit(1)
	}

	var results []Result
	for _, domain := range domains {
		res, err := lookupTXT(domain, server, timeout)
		if err != nil {
			fmt.Printf("Error for %s: %v\n", domain, err)
			continue
		}
		results = append(results, *res)
		// Print
		fmt.Printf("Domain: %s\n", res.Domain)
		if len(res.Records) > 0 {
			fmt.Println("TXT records:")
			for _, r := range res.Records {
				fmt.Printf("  %s\n", r)
			}
		}
		if check {
			fmt.Printf("SPF: %s\n", boolStr(res.SPF != ""))
			fmt.Printf("DMARC: %s\n", boolStr(res.DMARC != ""))
			fmt.Printf("DKIM: %s\n", boolStr(res.DKIM != ""))
		}
		fmt.Println()
	}

	if jsonOut != "" {
		data, _ := json.MarshalIndent(results, "", "  ")
		os.WriteFile(jsonOut, data, 0644)
		fmt.Printf("Results saved to %s\n", jsonOut)
	}

	if csvOut != "" {
		file, _ := os.Create(csvOut)
		defer file.Close()
		w := csv.NewWriter(file)
		w.Write([]string{"domain", "records", "spf", "dmarc", "dkim", "timestamp"})
		for _, r := range results {
			w.Write([]string{
				r.Domain,
				strings.Join(r.Records, "; "),
				r.SPF,
				r.DMARC,
				r.DKIM,
				r.Timestamp,
			})
		}
		w.Flush()
		fmt.Printf("Results saved to %s\n", csvOut)
	}
}

func boolStr(b bool) string {
	if b {
		return "found"
	}
	return "not found"
}
