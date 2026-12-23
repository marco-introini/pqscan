package cmd

import (
	"os"

	"github.com/spf13/cobra"
)

var rootCmd = &cobra.Command{
	Use:   "pqscan",
	Short: "Check TLS endpoints for post-quantum readiness",
	Long: `pqscan connects to TLS endpoints and reports whether they negotiate a
post-quantum (ML-KEM) key exchange and which algorithms protect their
certificate chain.`,
	SilenceUsage: true,
}

// Execute runs the root command and exits with a non-zero status on failure.
func Execute() {
	if err := rootCmd.Execute(); err != nil {
		os.Exit(exitCodeFor(err))
	}
}

func init() {
	rootCmd.CompletionOptions.DisableDefaultCmd = true
}
