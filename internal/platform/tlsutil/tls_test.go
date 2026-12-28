package tlsutil

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"path/filepath"
	"testing"
	"time"
)

func writeTLSKeyPair(t *testing.T, dir, name string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(100), Subject: pkix.Name{CommonName: name},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames:    []string{name},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	privateKey, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, name+".crt")
	keyPath := filepath.Join(dir, name+".key")
	writeFixture(t, certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	writeFixture(t, keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateKey}))
	return certPath, keyPath
}

func TestTLSConfigProfiles(t *testing.T) {
	dir := t.TempDir()
	ca := newCRLFixture(t, "TLS test CA")
	caPath := filepath.Join(dir, "ca.crt")
	writeFixture(t, caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.ca.Raw}))
	certPath, keyPath := writeTLSKeyPair(t, dir, "service.test")

	server, err := ServerConfig(certPath, keyPath, caPath)
	if err != nil {
		t.Fatal(err)
	}
	if server.MinVersion != tls.VersionTLS13 || server.ClientAuth != tls.RequireAndVerifyClientCert ||
		!server.SessionTicketsDisabled || len(server.Certificates) != 1 || server.ClientCAs == nil {
		t.Fatalf("unexpected workload server TLS profile: %+v", server)
	}

	public, err := PublicServerConfig(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if public.MinVersion != tls.VersionTLS13 || public.ClientAuth != tls.NoClientCert ||
		!public.SessionTicketsDisabled || len(public.Certificates) != 1 {
		t.Fatalf("unexpected public edge TLS profile: %+v", public)
	}

	client, err := ClientConfig(certPath, keyPath, caPath, "service.test")
	if err != nil {
		t.Fatal(err)
	}
	if client.MinVersion != tls.VersionTLS13 || client.ServerName != "service.test" ||
		client.RootCAs == nil || len(client.Certificates) != 1 || client.InsecureSkipVerify ||
		!client.SessionTicketsDisabled {
		t.Fatalf("unexpected mTLS client profile: %+v", client)
	}
}

func TestTLSConfigRejectsMissingOrInvalidInputs(t *testing.T) {
	dir := t.TempDir()
	ca := newCRLFixture(t, "TLS invalid-input CA")
	caPath := filepath.Join(dir, "ca.crt")
	writeFixture(t, caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.ca.Raw}))
	certPath, keyPath := writeTLSKeyPair(t, dir, "service.test")

	if _, err := ClientConfig(certPath, keyPath, caPath, ""); err == nil {
		t.Fatal("client TLS config accepted an empty server name")
	}
	if _, err := ServerConfig(filepath.Join(dir, "missing.crt"), keyPath, caPath); err == nil {
		t.Fatal("server TLS config accepted a missing certificate")
	}
	if _, err := PublicServerConfig(certPath, filepath.Join(dir, "missing.key")); err == nil {
		t.Fatal("public TLS config accepted a missing private key")
	}
	if _, err := ClientConfig(filepath.Join(dir, "missing.crt"), keyPath, caPath, "service.test"); err == nil {
		t.Fatal("client TLS config accepted a missing certificate")
	}
	if _, err := loadRoots(filepath.Join(dir, "missing-ca.crt")); err == nil {
		t.Fatal("CA loader accepted a missing file")
	}
	badCA := filepath.Join(dir, "bad-ca.crt")
	writeFixture(t, badCA, []byte("not a PEM certificate"))
	if _, err := loadRoots(badCA); err == nil {
		t.Fatal("CA loader accepted a bundle without certificates")
	}
}
