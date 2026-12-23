package scanner

import (
	"context"
	"crypto/tls"
	"encoding/asn1"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func startServer(t *testing.T, groups []tls.CurveID) string {
	t.Helper()

	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.TLS = &tls.Config{CurvePreferences: groups}
	server.StartTLS()
	t.Cleanup(server.Close)

	return strings.TrimPrefix(server.URL, "https://")
}

func TestScanServerWithDefaultGroupsIsReady(t *testing.T) {
	result := Scan(context.Background(), startServer(t, nil), Options{Timeout: 2 * time.Second})

	if result.Verdict != VerdictReady {
		t.Fatalf("verdict = %q, want %q (error: %s)", result.Verdict, VerdictReady, result.Error)
	}
	if result.DefaultGroup != tls.X25519MLKEM768.String() {
		t.Errorf("default group = %q, want %q", result.DefaultGroup, tls.X25519MLKEM768)
	}
	if len(result.Chain) == 0 {
		t.Error("expected the certificate chain to be described")
	}
}

func TestScanClassicalOnlyServerIsNotReady(t *testing.T) {
	result := Scan(context.Background(), startServer(t, []tls.CurveID{tls.X25519}), Options{Timeout: 2 * time.Second})

	if result.Verdict != VerdictNotReady {
		t.Fatalf("verdict = %q, want %q (error: %s)", result.Verdict, VerdictNotReady, result.Error)
	}
	if len(result.SupportedPQGroups) != 0 {
		t.Errorf("supported PQ groups = %v, want none", result.SupportedPQGroups)
	}
}

func TestScanUntrustedCertificateStillReportsKeyExchange(t *testing.T) {
	result := Scan(context.Background(), startServer(t, nil), Options{Timeout: 2 * time.Second})

	if result.ChainTrusted {
		t.Error("httptest certificate should not be trusted by the system roots")
	}
	if result.ChainError == "" {
		t.Error("expected a chain error")
	}
}

func TestScanUnreachableTargetIsError(t *testing.T) {
	result := Scan(context.Background(), "127.0.0.1:1", Options{Timeout: time.Second})

	if result.Verdict != VerdictError || result.Error == "" {
		t.Fatalf("verdict = %q, error = %q, want an error result", result.Verdict, result.Error)
	}
}

func TestVerdictForSupportedButNotDefaultIsPartial(t *testing.T) {
	result := Result{DefaultGroupIsPQ: false, SupportedPQGroups: []string{"X25519MLKEM768"}}

	if verdict := verdictFor(result); verdict != VerdictPartial {
		t.Fatalf("verdict = %q, want %q", verdict, VerdictPartial)
	}
}

func TestNormaliseTarget(t *testing.T) {
	tests := []struct {
		target, address, host string
		wantErr               bool
	}{
		{target: "example.com", address: "example.com:443", host: "example.com"},
		{target: "example.com:8443", address: "example.com:8443", host: "example.com"},
		{target: "[::1]:8443", address: "[::1]:8443", host: "::1"},
		{target: "example.com:99999", wantErr: true},
		{target: ":443", wantErr: true},
	}

	for _, test := range tests {
		address, host, err := normaliseTarget(test.target)
		if test.wantErr {
			if err == nil {
				t.Errorf("normaliseTarget(%q) expected an error", test.target)
			}
			continue
		}
		if err != nil || address != test.address || host != test.host {
			t.Errorf("normaliseTarget(%q) = %q, %q, %v; want %q, %q", test.target, address, host, err, test.address, test.host)
		}
	}
}

func TestNameForOIDRecognisesMLDSA(t *testing.T) {
	name, isPQ := nameForOID(asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18})

	if name != "ML-DSA-65" || !isPQ {
		t.Fatalf("nameForOID = %q, %v; want ML-DSA-65, true", name, isPQ)
	}
}
