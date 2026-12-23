// Package report renders scan results as a table or as JSON.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/marco-introini/pqscan/pkg/scanner"
)

// Format is an output format supported by the report package.
type Format string

const (
	FormatTable Format = "table"
	FormatJSON  Format = "json"
)

// Write renders results in the requested format.
func Write(w io.Writer, format Format, results []scanner.Result) error {
	switch format {
	case FormatJSON:
		encoder := json.NewEncoder(w)
		encoder.SetIndent("", "  ")
		return encoder.Encode(results)
	case FormatTable:
		return writeTable(w, results)
	default:
		return fmt.Errorf("invalid format %q (supported: table, json)", format)
	}
}

func writeTable(w io.Writer, results []scanner.Result) error {
	for i, result := range results {
		if i > 0 {
			fmt.Fprintln(w)
		}

		table := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintf(table, "Target\t%s\n", result.Target)
		fmt.Fprintf(table, "Verdict\t%s\n", strings.ToUpper(string(result.Verdict)))

		if result.Error != "" {
			fmt.Fprintf(table, "Error\t%s\n", result.Error)
			if err := table.Flush(); err != nil {
				return err
			}
			continue
		}

		fmt.Fprintf(table, "TLS version\t%s\n", result.TLSVersion)
		fmt.Fprintf(table, "Minimum TLS version\t%s%s\n", result.MinTLSVersion, deprecatedMarker(result.MinTLSVersion))
		fmt.Fprintf(table, "Cipher suite\t%s\n", result.CipherSuite)
		if result.HandshakeError != "" {
			fmt.Fprintf(table, "Handshake\tfailed after negotiation: %s\n", result.HandshakeError)
		}
		fmt.Fprintf(table, "Default key exchange\t%s%s\n", result.DefaultGroup, pqMarker(result.DefaultGroupIsPQ))
		fmt.Fprintf(table, "PQ groups supported\t%s\n", listOrNone(result.SupportedPQGroups))
		fmt.Fprintf(table, "Chain trusted\t%s\n", trust(result))

		for depth, cert := range result.Chain {
			fmt.Fprintf(table, "Certificate #%d\t%s\n", depth, cert.Subject)
			fmt.Fprintf(table, "  key / signature\t%s / %s%s\n", cert.PublicKeyAlgorithm, cert.SignatureAlgorithm, pqMarker(cert.QuantumSafe))
		}

		if err := table.Flush(); err != nil {
			return err
		}
	}

	return nil
}

func pqMarker(isPostQuantum bool) string {
	if isPostQuantum {
		return "  (post-quantum)"
	}

	return "  (classical)"
}

func listOrNone(values []string) string {
	if len(values) == 0 {
		return "none"
	}

	return strings.Join(values, ", ")
}

func trust(result scanner.Result) string {
	if result.ChainTrusted {
		return "yes"
	}

	return "no: " + result.ChainError
}

// deprecatedMarker flags TLS 1.0 and 1.1, deprecated by RFC 8996.
func deprecatedMarker(version string) string {
	if version == "TLS 1.0" || version == "TLS 1.1" {
		return "  (deprecated)"
	}

	return ""
}
