package cmd

import (
	"errors"
	"testing"

	"github.com/marco-introini/pqscan/pkg/scanner"
)

func TestCheckThresholdFailsTargetsAtOrBelowVerdict(t *testing.T) {
	threshold, err := parseFailOn("partial")
	if err != nil {
		t.Fatal(err)
	}

	results := []scanner.Result{
		{Target: "ready.example", Verdict: scanner.VerdictReady},
		{Target: "partial.example", Verdict: scanner.VerdictPartial},
		{Target: "broken.example", Verdict: scanner.VerdictError},
	}

	err = checkThreshold(results, threshold)

	var thresholdErr thresholdError
	if !errors.As(err, &thresholdErr) {
		t.Fatalf("expected a threshold error, got %v", err)
	}
	if len(thresholdErr.failing) != 2 {
		t.Errorf("failing = %v, want partial.example and broken.example", thresholdErr.failing)
	}
	if exitCodeFor(err) != exitCodeThreshold {
		t.Errorf("exit code = %d, want %d", exitCodeFor(err), exitCodeThreshold)
	}
}

func TestCheckThresholdNoneNeverFails(t *testing.T) {
	threshold, err := parseFailOn("none")
	if err != nil {
		t.Fatal(err)
	}

	if err := checkThreshold([]scanner.Result{{Verdict: scanner.VerdictNotReady}}, threshold); err != nil {
		t.Fatalf("expected no error, got %v", err)
	}
}

func TestParseFailOnRejectsUnknownValue(t *testing.T) {
	if _, err := parseFailOn("ready"); err == nil {
		t.Fatal("expected an error for --fail-on=ready")
	}
}
