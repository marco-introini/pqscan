# pqscan

A CLI tool, written in Go, that checks whether TLS endpoints are ready for post-quantum cryptography.

It connects to a server and tells you whether the traffic is protected by a post-quantum (ML-KEM) key exchange, and which algorithms protect the certificate chain.

```text
$ pqscan scan example.com
Target                example.com
Verdict               READY
TLS version           TLS 1.3
Minimum TLS version   TLS 1.2
Cipher suite          TLS_AES_128_GCM_SHA256
Default key exchange  X25519MLKEM768  (post-quantum)
PQ groups supported   X25519MLKEM768
Chain trusted         yes
Certificate #0        CN=example.com
  key / signature     ECDSA / ECDSA-SHA256  (classical)
...
```

## Why

Traffic recorded today can be decrypted once a large enough quantum computer exists ("harvest now, decrypt later"). Protecting the **key exchange** is the urgent part of the migration, and it is already possible: browsers, CDNs and the Go standard library negotiate hybrid ML-KEM groups by default.

Certificates matter too, but forging a signature requires the quantum computer *at the time of the handshake*, so authentication can migrate later. That is why pqscan grades endpoints on the key exchange and reports the certificate algorithms for information.

pqscan answers the first practical questions of a migration plan:

- which of my endpoints already negotiate a post-quantum key exchange?
- which ones support it but do not use it by default?
- which ones are still TLS 1.2 only, or classical only?

## Features

- Detects the key exchange negotiated with default client settings
- Probes each post-quantum group on its own: `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM1024`
- Reports TLS version and cipher suite
- Finds the minimum TLS version the server accepts, flagging TLS 1.0 and 1.1 as deprecated
- Describes every certificate of the chain: public key and signature algorithm, with ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) recognised by OID
- Verifies the chain against the system roots, without letting an untrusted certificate hide the key exchange results
- Scans many endpoints from a file
- Table or JSON output
- `--fail-on` exit status to gate CI pipelines

## Verdicts

| Verdict     | Meaning                                                                           |
| ----------- | --------------------------------------------------------------------------------- |
| `ready`     | A post-quantum key exchange is negotiated by default                              |
| `partial`   | The server supports a post-quantum group, but picks a classical one when offered  |
| `not-ready` | No post-quantum key exchange is available (classical only, or TLS 1.2)            |
| `error`     | The endpoint could not be reached or the handshake failed                         |

## Installation

### Homebrew

```bash
brew install marco-introini/tap/pqscan
```

### Go

```bash
go install github.com/marco-introini/pqscan@latest
```

Requires Go 1.27 or later.

### From source

```bash
git clone https://github.com/marco-introini/pqscan.git
cd pqscan
make build
```

## Usage

```bash
# Scan one endpoint (port 443 when none is given)
pqscan scan example.com

# Custom port and JSON output
pqscan scan api.example.com:8443 --format json

# Send a different SNI, e.g. when scanning by IP address
pqscan scan 10.0.0.12:443 --sni api.internal.example

# Scan a list of endpoints
pqscan scan --file endpoints.txt
```

`endpoints.txt` holds one `host[:port]` per line; empty lines and lines starting with `#` are skipped.

### Flags

| Flag             | Default | Description                                                                   |
| ---------------- | ------- | ----------------------------------------------------------------------------- |
| `-f`, `--format` | `table` | Output format: `table` or `json`                                              |
| `-t`, `--timeout`| `5s`    | Timeout for each TLS handshake                                                |
| `--sni`          |         | Server name to send instead of the host (single target only)                 |
| `--file`         |         | Read targets from a file                                                      |
| `--fail-on`      | `none`  | Exit with status 2 if a target is at or below this verdict: `partial`, `not-ready` |

### Exit status

| Status | Meaning                                         |
| ------ | ----------------------------------------------- |
| `0`    | Scan completed and no target hit `--fail-on`    |
| `1`    | Invalid usage, e.g. a bad flag or missing file  |
| `2`    | At least one target is at or below `--fail-on`  |

### CI example

```yaml
- name: Post-quantum readiness
  run: pqscan scan --file endpoints.txt --fail-on not-ready
```

## How it works

1. A first handshake uses the Go default client settings, which offer `X25519MLKEM768` before classical groups: the group the server picks is the **default key exchange**.
2. One more TLS 1.3 handshake is made for each post-quantum group, offering only that group: a successful handshake means the server supports it.
3. To find the **minimum TLS version**, one handshake is made for each version older than the negotiated one, from TLS 1.0 up, offering only that version and every cipher suite Go supports, insecure ones included. The first version the server accepts is reported (`min_tls_version` in JSON). SSL 3.0 is not probed, because Go cannot speak it.
4. The chain is verified separately against the system roots, with the server name as hostname.

Certificate verification is skipped during the handshakes on purpose, so that internal endpoints with private CAs can still be graded.

A server that only speaks TLS 1.0 or 1.1 refuses the Go defaults, which start at TLS 1.2: the first handshake is then retried with TLS 1.1 and TLS 1.0, and the endpoint is graded `not-ready` instead of `error`.

If the first handshake fails after the server has already chosen TLS 1.2 or older, for example because it requires a client certificate, the endpoint is still graded `not-ready`: post-quantum key exchange needs TLS 1.3. The failure is shown as `Handshake` in the table and as `handshake_error` in JSON.

## Roadmap

- [ ] Concurrent scanning of large target lists
- [ ] CSV and SARIF output
- [ ] Custom CA bundle for chain verification (`--ca-file`)
- [ ] mTLS support: client certificate and key for endpoints that require them
- [ ] STARTTLS for SMTP, IMAP and LDAP
- [ ] Detection of TLS 1.2-only servers as a separate finding
- [ ] CBOM (CycloneDX) export of the findings

## Development

```bash
make test        # run the test suite
make build       # build the binary with version information
make release-snapshot
```

## Related projects

- [certinfo](https://github.com/marco-introini/certinfo): analyze X.509 certificates and private keys, including PQC ones
- [cbomscan](https://github.com/marco-introini/cbomscan): build a CycloneDX CBOM of the certificates and keys on disk

## License

MIT
