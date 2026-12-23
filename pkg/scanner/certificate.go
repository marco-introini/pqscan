package scanner

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"time"
)

// Certificate describes one certificate of the chain presented by the server.
type Certificate struct {
	Subject            string    `json:"subject"`
	Issuer             string    `json:"issuer"`
	NotAfter           time.Time `json:"not_after"`
	PublicKeyAlgorithm string    `json:"public_key_algorithm"`
	SignatureAlgorithm string    `json:"signature_algorithm"`
	QuantumSafe        bool      `json:"quantum_safe"`
}

// postQuantumSignatureOIDs maps the NIST OIDs of ML-DSA (FIPS 204) and
// SLH-DSA (FIPS 205) to readable names. The same OIDs identify both the
// public key and the signature algorithm.
var postQuantumSignatureOIDs = map[string]string{
	"2.16.840.1.101.3.4.3.17": "ML-DSA-44",
	"2.16.840.1.101.3.4.3.18": "ML-DSA-65",
	"2.16.840.1.101.3.4.3.19": "ML-DSA-87",
	"2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s",
	"2.16.840.1.101.3.4.3.21": "SLH-DSA-SHA2-128f",
	"2.16.840.1.101.3.4.3.22": "SLH-DSA-SHA2-192s",
	"2.16.840.1.101.3.4.3.23": "SLH-DSA-SHA2-192f",
	"2.16.840.1.101.3.4.3.24": "SLH-DSA-SHA2-256s",
	"2.16.840.1.101.3.4.3.25": "SLH-DSA-SHA2-256f",
	"2.16.840.1.101.3.4.3.26": "SLH-DSA-SHAKE-128s",
	"2.16.840.1.101.3.4.3.27": "SLH-DSA-SHAKE-128f",
	"2.16.840.1.101.3.4.3.28": "SLH-DSA-SHAKE-192s",
	"2.16.840.1.101.3.4.3.29": "SLH-DSA-SHAKE-192f",
	"2.16.840.1.101.3.4.3.30": "SLH-DSA-SHAKE-256s",
	"2.16.840.1.101.3.4.3.31": "SLH-DSA-SHAKE-256f",
}

func describeChain(chain []*x509.Certificate) []Certificate {
	described := make([]Certificate, 0, len(chain))
	for _, cert := range chain {
		described = append(described, describeCertificate(cert))
	}

	return described
}

func describeCertificate(cert *x509.Certificate) Certificate {
	publicKey, publicKeyIsPQ := publicKeyAlgorithm(cert)
	signature, signatureIsPQ := signatureAlgorithm(cert)

	return Certificate{
		Subject:            cert.Subject.String(),
		Issuer:             cert.Issuer.String(),
		NotAfter:           cert.NotAfter,
		PublicKeyAlgorithm: publicKey,
		SignatureAlgorithm: signature,
		QuantumSafe:        publicKeyIsPQ && signatureIsPQ,
	}
}

// publicKeyAlgorithm falls back to the raw OID because the standard library
// reports post-quantum keys as unknown.
func publicKeyAlgorithm(cert *x509.Certificate) (string, bool) {
	if cert.PublicKeyAlgorithm != x509.UnknownPublicKeyAlgorithm {
		return cert.PublicKeyAlgorithm.String(), false
	}

	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(cert.RawSubjectPublicKeyInfo, &spki); err != nil {
		return "unknown", false
	}

	return nameForOID(spki.Algorithm.Algorithm)
}

func signatureAlgorithm(cert *x509.Certificate) (string, bool) {
	if cert.SignatureAlgorithm != x509.UnknownSignatureAlgorithm {
		return cert.SignatureAlgorithm.String(), false
	}

	var outer struct {
		TBSCertificate     asn1.RawValue
		SignatureAlgorithm pkix.AlgorithmIdentifier
		Signature          asn1.BitString
	}
	if _, err := asn1.Unmarshal(cert.Raw, &outer); err != nil {
		return "unknown", false
	}

	return nameForOID(outer.SignatureAlgorithm.Algorithm)
}

func nameForOID(oid asn1.ObjectIdentifier) (string, bool) {
	if name, ok := postQuantumSignatureOIDs[oid.String()]; ok {
		return name, true
	}

	return "unknown (" + oid.String() + ")", false
}
