// Package scanner probes TLS endpoints and reports how ready they are for
// post-quantum cryptography.
package scanner

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strconv"
	"time"
)

// Verdict summarises the post-quantum readiness of an endpoint.
type Verdict string

const (
	// VerdictReady means a post-quantum key exchange is negotiated by default.
	VerdictReady Verdict = "ready"
	// VerdictPartial means the server supports a post-quantum group but does
	// not select it when a classical one is offered too.
	VerdictPartial Verdict = "partial"
	// VerdictNotReady means no post-quantum key exchange is available.
	VerdictNotReady Verdict = "not-ready"
	// VerdictError means the endpoint could not be scanned.
	VerdictError Verdict = "error"
)

// Severity returns a number that grows as the verdict gets worse, so verdicts
// can be compared against a --fail-on threshold.
func (v Verdict) Severity() int {
	switch v {
	case VerdictReady:
		return 0
	case VerdictPartial:
		return 1
	case VerdictNotReady:
		return 2
	default:
		return 3
	}
}

// PostQuantumGroups lists the hybrid and pure ML-KEM key exchange groups that
// are probed one by one.
var PostQuantumGroups = []tls.CurveID{
	tls.X25519MLKEM768,
	tls.SecP256r1MLKEM768,
	tls.SecP384r1MLKEM1024,
	tls.MLKEM1024,
}

// Options configures a scan.
type Options struct {
	// Timeout applies to every single handshake.
	Timeout time.Duration
	// ServerName overrides the SNI sent to the server. Defaults to the host.
	ServerName string
}

// Result holds everything learnt about one endpoint.
type Result struct {
	Target            string        `json:"target"`
	TLSVersion        string        `json:"tls_version,omitempty"`
	MinTLSVersion     string        `json:"min_tls_version,omitempty"`
	CipherSuite       string        `json:"cipher_suite,omitempty"`
	DefaultGroup      string        `json:"default_group,omitempty"`
	DefaultGroupIsPQ  bool          `json:"default_group_is_pq"`
	SupportedPQGroups []string      `json:"supported_pq_groups"`
	ChainTrusted      bool          `json:"chain_trusted"`
	ChainError        string        `json:"chain_error,omitempty"`
	HandshakeError    string        `json:"handshake_error,omitempty"`
	Chain             []Certificate `json:"chain,omitempty"`
	Verdict           Verdict       `json:"verdict"`
	Error             string        `json:"error,omitempty"`
}

// Scan probes a single "host" or "host:port" target. Port 443 is assumed when
// none is given. Connection failures are reported in the result, not returned.
func Scan(ctx context.Context, target string, opts Options) Result {
	result := Result{Target: target, SupportedPQGroups: []string{}}

	address, host, err := normaliseTarget(target)
	if err != nil {
		return failed(result, err)
	}

	serverName := opts.ServerName
	if serverName == "" {
		serverName = host
	}

	state, err := handshake(ctx, address, serverName, nil, opts.Timeout)
	if err != nil && state.Version == 0 && !isDialError(err) {
		// The Go defaults start at TLS 1.2: a server that only speaks
		// TLS 1.0 or 1.1 refuses them, so retry with those versions.
		if legacyState, legacyErr, ok := legacyHandshake(ctx, address, serverName, opts.Timeout); ok {
			state, err = legacyState, legacyErr
		}
	}
	if err != nil {
		// A server that already chose TLS 1.2 or older cannot offer a
		// post-quantum key exchange, so a later failure (typically a
		// required client certificate) does not hide the verdict.
		if state.Version == 0 || state.Version >= tls.VersionTLS13 {
			return failed(result, err)
		}
		result.HandshakeError = err.Error()
	}

	result.TLSVersion = tls.VersionName(state.Version)
	result.MinTLSVersion = tls.VersionName(minVersion(ctx, address, serverName, state.Version, opts.Timeout))
	result.CipherSuite = tls.CipherSuiteName(state.CipherSuite)
	result.DefaultGroup = state.CurveID.String()
	result.DefaultGroupIsPQ = isPostQuantumGroup(state.CurveID)
	result.Chain = describeChain(state.PeerCertificates)
	result.ChainTrusted, result.ChainError = verifyChain(state.PeerCertificates, serverName)

	for _, group := range PostQuantumGroups {
		if _, err := handshake(ctx, address, serverName, []tls.CurveID{group}, opts.Timeout); err == nil {
			result.SupportedPQGroups = append(result.SupportedPQGroups, group.String())
		}
	}

	result.Verdict = verdictFor(result)

	return result
}

func verdictFor(result Result) Verdict {
	switch {
	case result.DefaultGroupIsPQ:
		return VerdictReady
	case len(result.SupportedPQGroups) > 0:
		return VerdictPartial
	default:
		return VerdictNotReady
	}
}

func failed(result Result, err error) Result {
	result.Verdict = VerdictError
	result.Error = err.Error()

	return result
}

func normaliseTarget(target string) (address, host string, err error) {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		var addrErr *net.AddrError
		if !errors.As(err, &addrErr) || addrErr.Err != "missing port in address" {
			return "", "", fmt.Errorf("invalid target %q: %w", target, err)
		}
		host, port = target, "443"
	}

	if host == "" {
		return "", "", fmt.Errorf("invalid target %q: empty host", target)
	}

	if _, err := strconv.ParseUint(port, 10, 16); err != nil {
		return "", "", fmt.Errorf("invalid target %q: bad port %q", target, port)
	}

	return net.JoinHostPort(host, port), host, nil
}

// handshake connects and completes a TLS handshake. When groups is nil the Go
// defaults are offered, which already prefer X25519MLKEM768 over X25519.
// Certificates are not verified here: the chain is checked separately so that
// an untrusted certificate does not hide the key exchange results.
// When the handshake fails the state reached so far is returned with the
// error: Version is non-zero once the server has answered with a ServerHello.
func handshake(ctx context.Context, address, serverName string, groups []tls.CurveID, timeout time.Duration) (tls.ConnectionState, error) {
	config := &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: true, //nolint:gosec // the chain is verified in verifyChain
		CurvePreferences:   groups,
	}
	if groups != nil {
		config.MinVersion = tls.VersionTLS13
	}

	return dial(ctx, address, config, timeout)
}

// dial connects to address and runs a TLS handshake with config. The state
// reached so far is returned even when the handshake fails.
func dial(ctx context.Context, address string, config *tls.Config, timeout time.Duration) (tls.ConnectionState, error) {
	handshakeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	dialer := &net.Dialer{Timeout: timeout}
	rawConn, err := dialer.DialContext(handshakeCtx, "tcp", address)
	if err != nil {
		return tls.ConnectionState{}, err
	}

	conn := tls.Client(rawConn, config)
	defer conn.Close()

	err = conn.HandshakeContext(handshakeCtx)

	return conn.ConnectionState(), err
}

// ProbedVersions lists, from oldest to newest, the protocol versions tried when
// looking for the minimum one a server accepts. SSL 3.0 is not included: Go
// cannot speak it.
var ProbedVersions = []uint16{
	tls.VersionTLS10,
	tls.VersionTLS11,
	tls.VersionTLS12,
	tls.VersionTLS13,
}

// minVersion returns the oldest protocol version the server accepts, trying
// one version at a time below negotiated, the version of the default
// handshake.
func minVersion(ctx context.Context, address, serverName string, negotiated uint16, timeout time.Duration) uint16 {
	for _, version := range ProbedVersions {
		if version >= negotiated {
			break
		}

		// A failure after the ServerHello (for example a required client
		// certificate) still means the version was accepted.
		if state, _ := dial(ctx, address, singleVersionConfig(serverName, version), timeout); state.Version == version {
			return version
		}
	}

	return negotiated
}

// legacyHandshake looks for the newest of TLS 1.1 and TLS 1.0 that the server
// accepts. ok is false when it accepts neither.
func legacyHandshake(ctx context.Context, address, serverName string, timeout time.Duration) (tls.ConnectionState, error, bool) {
	for _, version := range []uint16{tls.VersionTLS11, tls.VersionTLS10} {
		state, err := dial(ctx, address, singleVersionConfig(serverName, version), timeout)
		if state.Version == version {
			return state, err, true
		}
	}

	return tls.ConnectionState{}, nil, false
}

// singleVersionConfig offers only version, with every cipher suite Go knows,
// insecure ones included, so that legacy servers are not missed.
func singleVersionConfig(serverName string, version uint16) *tls.Config {
	suites := make([]uint16, 0)
	for _, suite := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		suites = append(suites, suite.ID)
	}

	return &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: true, //nolint:gosec // only the protocol version matters here
		MinVersion:         version,
		MaxVersion:         version,
		CipherSuites:       suites,
	}
}

// isDialError reports whether err comes from opening the TCP connection, in
// which case retrying with other TLS versions is pointless.
func isDialError(err error) bool {
	var opErr *net.OpError

	return errors.As(err, &opErr) && opErr.Op == "dial"
}

func isPostQuantumGroup(group tls.CurveID) bool {
	for _, candidate := range PostQuantumGroups {
		if candidate == group {
			return true
		}
	}

	return false
}

func verifyChain(chain []*x509.Certificate, serverName string) (bool, string) {
	if len(chain) == 0 {
		return false, "no certificates presented"
	}

	intermediates := x509.NewCertPool()
	for _, cert := range chain[1:] {
		intermediates.AddCert(cert)
	}

	_, err := chain[0].Verify(x509.VerifyOptions{
		DNSName:       serverName,
		Intermediates: intermediates,
	})
	if err != nil {
		return false, err.Error()
	}

	return true, ""
}
