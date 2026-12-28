package tlsutil

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type crlFixture struct {
	ca  *x509.Certificate
	key *ecdsa.PrivateKey
	now time.Time
}

func newCRLFixture(t *testing.T, name string) crlFixture {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return crlFixture{parsed, key, now}
}

func (f crlFixture) peer(t *testing.T, serial int64) tls.ConnectionState {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(serial),
		NotBefore: f.now.Add(-time.Minute), NotAfter: f.now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, f.ca, &key.PublicKey, f.key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(f.ca)
	chains, err := parsed.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	if err != nil {
		t.Fatal(err)
	}
	return tls.ConnectionState{PeerCertificates: []*x509.Certificate{parsed}, VerifiedChains: chains}
}

func (f crlFixture) signed(t *testing.T, number int64, issued, expiry time.Time, serials ...int64) []byte {
	t.Helper()
	list := &x509.RevocationList{Number: big.NewInt(number), ThisUpdate: issued, NextUpdate: expiry}
	for _, serial := range serials {
		list.RevokedCertificateEntries = append(list.RevokedCertificateEntries, x509.RevocationListEntry{
			SerialNumber: big.NewInt(serial), RevocationTime: issued, ReasonCode: 1})
	}
	return f.sign(t, list)
}

func (f crlFixture) sign(t *testing.T, list *x509.RevocationList) []byte {
	t.Helper()
	der, err := x509.CreateRevocationList(rand.Reader, list, f.ca, f.key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der})
}

func writeFixture(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestClientRevocationReloadAndRollback(t *testing.T) {
	f := newCRLFixture(t, "test revocation CA")
	dir := t.TempDir()
	ca, crl := filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.crl")
	writeFixture(t, ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.ca.Raw}))
	initial := f.signed(t, 1, f.now, f.now.Add(time.Hour))
	writeFixture(t, crl, initial)
	v, err := NewClientRevocation(ca, crl)
	if err != nil {
		t.Fatal(err)
	}
	now := f.now.Add(time.Second)
	v.now = func() time.Time { return now }
	revoked, allowed := f.peer(t, 2), f.peer(t, 3)
	if err := v.Check(revoked); err != nil {
		t.Fatal(err)
	}
	if err := v.Check(tls.ConnectionState{}); err == nil {
		t.Fatal("missing peer accepted")
	}
	unverified := allowed
	unverified.VerifiedChains = nil
	if err := v.Check(unverified); err == nil {
		t.Fatal("unverified peer accepted")
	}
	advance := func() { now = now.Add(2 * time.Second) }
	advance()
	newList := f.signed(t, 2, now, now.Add(time.Minute), 2)
	writeFixture(t, crl, newList)
	if err := v.Check(revoked); err == nil {
		t.Fatal("revoked existing peer accepted")
	}
	if err := v.Check(allowed); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range [][]byte{
		initial, // rollback even though it has a valid signature and time window
		f.signed(t, 2, now, now.Add(time.Minute)), // conflicting equal number
		[]byte("corrupt"),
	} {
		advance()
		writeFixture(t, crl, invalid)
		if err := v.Check(allowed); err == nil {
			t.Fatal("invalid update did not fail closed")
		}
	}
	advance()
	if err := os.Remove(crl); err != nil {
		t.Fatal(err)
	}
	if err := v.Check(allowed); err == nil {
		t.Fatal("missing CRL accepted")
	}
	advance()
	writeFixture(t, crl, newList)
	if err := v.Check(allowed); err != nil {
		t.Fatal(err)
	}
	if err := v.Check(revoked); err == nil {
		t.Fatal("revocation lost after recovery")
	}
	now = now.Add(time.Minute)
	if err := v.Check(allowed); err == nil {
		t.Fatal("expired list accepted")
	}
}

func TestClientRevocationRejectsInvalidStartup(t *testing.T) {
	f := newCRLFixture(t, "trusted CA")
	foreign := newCRLFixture(t, "foreign CA")
	dir := t.TempDir()
	ca, crl := filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.crl")
	trusted := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.ca.Raw})
	writeFixture(t, ca, trusted)
	good := f.signed(t, 1, f.now, f.now.Add(time.Hour))
	block, _ := pem.Decode(good)
	bad := bytes.Clone(block.Bytes)
	bad[len(bad)-1] ^= 1
	unsupported := f.sign(t, &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: f.now,
		NextUpdate: f.now.Add(time.Hour), ExtraExtensions: []pkix.Extension{
			{Id: asn1.ObjectIdentifier{2, 5, 29, 27}, Critical: true, Value: []byte{2, 1, 0}},
		}})
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"wrong issuer", foreign.signed(t, 1, f.now, f.now.Add(time.Hour))},
		{"tampered signature", pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: bad})},
		{"expired", f.signed(t, 1, f.now.Add(-time.Hour), f.now.Add(-time.Minute))},
		{"future", f.signed(t, 1, f.now.Add(time.Minute), f.now.Add(time.Hour))},
		{"duplicate issuer", append(bytes.Clone(good), good...)},
		{"unsupported delta", unsupported},
		{"duplicate serial", f.signed(t, 1, f.now, f.now.Add(time.Hour), 2, 2)},
		{"empty", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writeFixture(t, crl, tc.data)
			if _, err := NewClientRevocation(ca, crl); err == nil {
				t.Fatal("invalid CRL accepted")
			}
		})
	}
	writeFixture(t, crl, good)
	writeFixture(t, ca, append(trusted, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: foreign.ca.Raw})...))
	if _, err := NewClientRevocation(ca, crl); err == nil {
		t.Fatal("CA without a CRL accepted")
	}
}

func TestClientRevocationRejectsRevokedAlternateVerifiedChain(t *testing.T) {
	first := newCRLFixture(t, "shared issuer")
	secondTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: first.ca.Subject,
		NotBefore: first.ca.NotBefore, NotAfter: first.ca.NotAfter,
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
		KeyUsage:     x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId: []byte{9, 8, 7},
	}
	secondDER, err := x509.CreateCertificate(rand.Reader, secondTemplate, secondTemplate, &first.key.PublicKey, first.key)
	if err != nil {
		t.Fatal(err)
	}
	secondCA, err := x509.ParseCertificate(secondDER)
	if err != nil {
		t.Fatal(err)
	}
	second := crlFixture{ca: secondCA, key: first.key, now: first.now}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(42), Subject: pkix.Name{CommonName: "legacy workload"},
		NotBefore: first.now.Add(-time.Minute), NotAfter: first.now.Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	// Model a valid legacy certificate without AuthorityKeyIdentifier. Both
	// same-subject/same-key CA certificates can then appear in VerifiedChains.
	issuerWithoutSKI := *first.ca
	issuerWithoutSKI.SubjectKeyId = nil
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, &issuerWithoutSKI, &leafKey.PublicKey, first.key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	if len(leaf.AuthorityKeyId) != 0 {
		t.Fatalf("fixture unexpectedly has an authority key identifier: %x", leaf.AuthorityKeyId)
	}
	roots := x509.NewCertPool()
	roots.AddCert(first.ca)
	roots.AddCert(second.ca)
	chains, err := leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	if err != nil || len(chains) != 2 {
		t.Fatalf("expected two valid alternate issuer chains, got %d: %v", len(chains), err)
	}

	dir := t.TempDir()
	caPath, crlPath := filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.crl")
	caBundle := append(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: first.ca.Raw}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: second.ca.Raw})...,
	)
	writeFixture(t, caPath, caBundle)
	clearCRLBundle := append(first.signed(t, 1, first.now, first.now.Add(time.Hour)), second.signed(t, 1, second.now, second.now.Add(time.Hour))...)
	writeFixture(t, crlPath, clearCRLBundle)
	clearVerifier, err := NewClientRevocation(caPath, crlPath)
	if err != nil {
		t.Fatal(err)
	}
	state := tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: chains}
	if err := clearVerifier.Check(state); err != nil {
		t.Fatalf("unrevoked certificate with alternate verified chains rejected: %v", err)
	}

	crlBundle := append(first.signed(t, 1, first.now, first.now.Add(time.Hour), 42), second.signed(t, 1, second.now, second.now.Add(time.Hour))...)
	writeFixture(t, crlPath, crlBundle)
	verifier, err := NewClientRevocation(caPath, crlPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifier.Check(state); err == nil {
		t.Fatal("a revoked leaf was accepted through its unrevoked alternate issuer chain")
	}
	state.VerifiedChains = [][]*x509.Certificate{chains[1], chains[0]}
	if err := verifier.Check(state); err == nil {
		t.Fatal("revocation result must not depend on alternate-chain ordering")
	}
}

func TestSupportedCRLRejectsCriticalMetadataExtensions(t *testing.T) {
	f := newCRLFixture(t, "critical metadata CA")
	block, _ := pem.Decode(f.signed(t, 1, f.now, f.now.Add(time.Hour)))
	if block == nil {
		t.Fatal("signed CRL fixture is not PEM")
	}
	list, err := x509.ParseRevocationList(block.Bytes)
	if err != nil || !supportedCRL(list) {
		t.Fatalf("valid CRL fixture rejected: %v", err)
	}
	for _, oid := range []string{"2.5.29.35", "2.5.29.20"} {
		t.Run(oid, func(t *testing.T) {
			candidate := *list
			candidate.Extensions = append([]pkix.Extension(nil), list.Extensions...)
			found := false
			for i := range candidate.Extensions {
				if candidate.Extensions[i].Id.String() == oid {
					candidate.Extensions[i].Critical = true
					found = true
				}
			}
			if !found || supportedCRL(&candidate) {
				t.Fatal("critical CRL metadata extension must be rejected")
			}
		})
	}
}

func TestValidateCompleteCRL(t *testing.T) {
	trusted := newCRLFixture(t, "complete CRL issuer")
	foreign := newCRLFixture(t, "foreign CRL issuer")
	block, _ := pem.Decode(trusted.signed(t, 1, trusted.now, trusted.now.Add(time.Hour)))
	if block == nil {
		t.Fatal("signed CRL fixture is not PEM")
	}
	valid, err := x509.ParseRevocationList(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateCompleteCRL(valid, trusted.ca); err != nil {
		t.Fatalf("valid complete CRL rejected: %v", err)
	}
	if err := ValidateCompleteCRL(nil, trusted.ca); err == nil {
		t.Fatal("nil CRL accepted")
	}
	if err := ValidateCompleteCRL(valid, nil); err == nil {
		t.Fatal("nil issuer accepted")
	}

	for _, tc := range []struct {
		name   string
		change func(*x509.RevocationList)
		issuer *x509.Certificate
	}{
		{"missing number", func(list *x509.RevocationList) { list.Number = nil }, trusted.ca},
		{"negative number", func(list *x509.RevocationList) { list.Number = big.NewInt(-1) }, trusted.ca},
		{"missing this update", func(list *x509.RevocationList) { list.ThisUpdate = time.Time{} }, trusted.ca},
		{"invalid update interval", func(list *x509.RevocationList) { list.NextUpdate = list.ThisUpdate }, trusted.ca},
		{"wrong issuer", func(*x509.RevocationList) {}, foreign.ca},
		{"unsupported extension", func(list *x509.RevocationList) {
			list.Extensions = append(list.Extensions, pkix.Extension{Id: asn1.ObjectIdentifier{1, 2, 3, 4}, Value: []byte{1}})
		}, trusted.ca},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate := *valid
			candidate.Extensions = append([]pkix.Extension(nil), valid.Extensions...)
			tc.change(&candidate)
			if err := ValidateCompleteCRL(&candidate, tc.issuer); err == nil {
				t.Fatal("invalid complete CRL accepted")
			}
		})
	}
}
