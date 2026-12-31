package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func makeCSR(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "test-agent"},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

func TestLoadOrCreatePersistsAndSigns(t *testing.T) {
	dir := t.TempDir()
	ca, err := LoadOrCreate(dir, []string{"localhost", "127.0.0.1"})
	if err != nil {
		t.Fatalf("LoadOrCreate: %v", err)
	}
	ca2, err := LoadOrCreate(dir, []string{"localhost"})
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if string(ca.CACertPEM) != string(ca2.CACertPEM) {
		t.Fatal("CA certificate changed across reload")
	}
	certPEM, serial, fp, notAfter, err := ca.SignCSR(makeCSR(t), "h_test", 90*24*time.Hour)
	if err != nil {
		t.Fatalf("SignCSR: %v", err)
	}
	if serial == "" || fp == "" || !notAfter.After(time.Now()) {
		t.Fatalf("invalid issuance metadata: %s %s %v", serial, fp, notAfter)
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatal("issued cert is not PEM")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca.CACertPEM)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("client cert does not verify: %v", err)
	}
	if Fingerprint(leaf) != fp {
		t.Fatal("fingerprint mismatch")
	}
	if _, _, _, _, err := ca.SignCSR([]byte("not a csr"), "h_bad", time.Hour); err == nil {
		t.Fatal("invalid CSR accepted")
	}
}

func TestIncompleteCAMaterialIsNotSilentlyRotated(t *testing.T) {
	dir := t.TempDir()
	if _, err := LoadOrCreate(dir, []string{"localhost"}); err != nil {
		t.Fatal(err)
	}
	// Remove only the CA key; the next start must fail instead of generating a
	// new CA that would break every existing agent certificate.
	if err := os.Remove(filepath.Join(dir, "pki", "ca.key")); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreate(dir, []string{"localhost"}); err == nil {
		t.Fatal("expected error when CA key is missing but CA certificate exists")
	}
}
