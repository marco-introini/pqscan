package scanner

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

func TestDescribeCertificateMLDSAIsQuantumSafe(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "mldsa.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	described := describeCertificate(cert)

	if !described.QuantumSafe {
		t.Errorf("QuantumSafe = false for key %q / signature %q, want true", described.PublicKeyAlgorithm, described.SignatureAlgorithm)
	}
	if described.SignatureAlgorithm != "ML-DSA-65" {
		t.Errorf("signature algorithm = %q, want ML-DSA-65", described.SignatureAlgorithm)
	}
}
