package x509tolerant

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"testing"
	"time"
)

func TestParseCertificate_BitStringDN(t *testing.T) {
	pemData, err := os.ReadFile("testdata/cert-bitstring-dn.pem")
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(pemData)
	if block == nil {
		t.Fatal("failed to decode PEM")
	}
	der := block.Bytes

	// Standard parser should fail
	_, stdErr := x509.ParseCertificate(der)
	if stdErr == nil {
		t.Fatal("expected standard parser to fail on BIT STRING DN, but it succeeded")
	}
	t.Logf("standard parser error (expected): %v", stdErr)

	// Tolerant parser should succeed
	cert, err := ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate failed: %v", err)
	}

	// cert.Raw must contain the original (unpatched) DER
	if !bytes.Equal(cert.Raw, der) {
		t.Error("cert.Raw does not match original DER bytes")
	}

	if cert.Subject.CommonName == "" {
		t.Error("Subject.CommonName is empty")
	}
	if len(cert.Subject.Country) == 0 {
		t.Error("Subject.Country is empty")
	}
	if cert.Issuer.CommonName == "" {
		t.Error("Issuer.CommonName is empty")
	}

	t.Logf("Subject CN: %s", cert.Subject.CommonName)
	t.Logf("Subject Country: %v", cert.Subject.Country)
	t.Logf("Issuer CN: %s", cert.Issuer.CommonName)
}

func TestParseCertificates_BitStringDN(t *testing.T) {
	pemData, err := os.ReadFile("testdata/cert-bitstring-dn.pem")
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(pemData)
	if block == nil {
		t.Fatal("failed to decode PEM")
	}

	certs, err := ParseCertificates(block.Bytes)
	if err != nil {
		t.Fatalf("ParseCertificates failed: %v", err)
	}
	if len(certs) != 1 {
		t.Fatalf("expected 1 certificate, got %d", len(certs))
	}
	if !bytes.Equal(certs[0].Raw, block.Bytes) {
		t.Error("cert.Raw does not match original DER")
	}
}

func TestParseCertificate_NormalCert(t *testing.T) {
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName: "test",
			Country:    []string{"PL"},
		},
		NotBefore: time.Now(),
		NotAfter:  time.Now().Add(time.Hour),
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}

	cert, err := ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate failed on normal cert: %v", err)
	}
	if !bytes.Equal(cert.Raw, der) {
		t.Error("cert.Raw does not match original DER for normal cert")
	}
	if cert.Subject.CommonName != "test" {
		t.Errorf("expected CommonName 'test', got %q", cert.Subject.CommonName)
	}
}

func TestParseCertificate_OtherError(t *testing.T) {
	// Garbage input should return the original error, not attempt patching
	_, err := ParseCertificate([]byte("not a certificate"))
	if err == nil {
		t.Fatal("expected error for garbage input")
	}
}
