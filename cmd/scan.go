package cmd

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/marco-introini/pqscan/pkg/report"
	"github.com/marco-introini/pqscan/pkg/scanner"
	"github.com/spf13/cobra"
)

// exitCodeThreshold is returned when at least one target is at or below the
// --fail-on verdict, so pqscan can gate a CI pipeline.
const exitCodeThreshold = 2

var (
	format      string
	timeout     time.Duration
	serverName  string
	targetsFile string
	failOn      string
)

// thresholdError signals that the scan worked but a target failed the check.
type thresholdError struct {
	failing []string
}

func (e thresholdError) Error() string {
	return fmt.Sprintf("%d target(s) did not meet --fail-on=%s: %s", len(e.failing), failOn, strings.Join(e.failing, ", "))
}

func exitCodeFor(err error) int {
	var threshold thresholdError
	if errors.As(err, &threshold) {
		return exitCodeThreshold
	}

	return 1
}

var scanCmd = &cobra.Command{
	Use:   "scan [host[:port]...]",
	Short: "Scan one or more TLS endpoints",
	Example: `  pqscan scan cloudflare.com
  pqscan scan api.example.com:8443 --format json
  pqscan scan --file endpoints.txt --fail-on partial`,
	RunE: runScan,
}

func runScan(cmd *cobra.Command, args []string) error {
	targets, err := collectTargets(args)
	if err != nil {
		return err
	}

	if serverName != "" && len(targets) > 1 {
		return errors.New("--sni can only be used with a single target")
	}

	threshold, err := parseFailOn(failOn)
	if err != nil {
		return err
	}

	options := scanner.Options{Timeout: timeout, ServerName: serverName}
	results := make([]scanner.Result, 0, len(targets))
	for _, target := range targets {
		results = append(results, scanner.Scan(cmd.Context(), target, options))
	}

	if err := report.Write(cmd.OutOrStdout(), report.Format(strings.ToLower(format)), results); err != nil {
		return err
	}

	return checkThreshold(results, threshold)
}

func collectTargets(args []string) ([]string, error) {
	targets := append([]string{}, args...)

	if targetsFile != "" {
		file, err := os.Open(targetsFile)
		if err != nil {
			return nil, err
		}
		defer file.Close()

		lines := bufio.NewScanner(file)
		for lines.Scan() {
			line := strings.TrimSpace(lines.Text())
			if line != "" && !strings.HasPrefix(line, "#") {
				targets = append(targets, line)
			}
		}
		if err := lines.Err(); err != nil {
			return nil, err
		}
	}

	if len(targets) == 0 {
		return nil, errors.New("no targets given: pass host[:port] arguments or --file")
	}

	return targets, nil
}

func parseFailOn(value string) (*scanner.Verdict, error) {
	switch scanner.Verdict(value) {
	case "", "none":
		return nil, nil
	case scanner.VerdictPartial, scanner.VerdictNotReady:
		verdict := scanner.Verdict(value)
		return &verdict, nil
	default:
		return nil, fmt.Errorf("invalid --fail-on %q (supported: none, partial, not-ready)", value)
	}
}

func checkThreshold(results []scanner.Result, threshold *scanner.Verdict) error {
	if threshold == nil {
		return nil
	}

	var failing []string
	for _, result := range results {
		if result.Verdict.Severity() >= threshold.Severity() {
			failing = append(failing, result.Target)
		}
	}

	if len(failing) > 0 {
		return thresholdError{failing: failing}
	}

	return nil
}

func init() {
	scanCmd.Flags().StringVarP(&format, "format", "f", "table", "Output format (table, json)")
	scanCmd.Flags().DurationVarP(&timeout, "timeout", "t", 5*time.Second, "Timeout for each TLS handshake")
	scanCmd.Flags().StringVar(&serverName, "sni", "", "Server name to send instead of the host (single target only)")
	scanCmd.Flags().StringVar(&targetsFile, "file", "", "Read targets from a file, one per line (# for comments)")
	scanCmd.Flags().StringVar(&failOn, "fail-on", "none", "Exit with status 2 if a target is at or below this verdict (none, partial, not-ready)")
	rootCmd.AddCommand(scanCmd)
}
