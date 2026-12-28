package main

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"time"

	"github.com/sirdont0/order-confirmation-authorization/internal/platform/tlsutil"
)

func lockPKI(dir string) (func(), error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	f, err := root.OpenFile(".pki.lock", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		_ = root.Close()
		return nil, errors.New("local PKI directory unavailable or locked by another operation")
	}
	_ = f.Close()
	return func() {
		_ = root.Remove(".pki.lock")
		_ = root.Close()
	}, nil
}

func readLocalPEM(path, kind string) ([]byte, error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	data, err := root.ReadFile(filepath.Base(path))
	if err != nil {
		return nil, err
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != kind || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("invalid local PKI PEM")
	}
	return block.Bytes, nil
}

// updateCRL is an offline signer only for the synthetic, self-signed demo CA.
// It refuses to initialize a missing list, never clears revocations, and
// atomically publishes a strictly higher CRL number.
func updateCRL(dir, certPath string) error {
	unlock, err := lockPKI(dir)
	if err != nil {
		return err
	}
	defer unlock()
	caDER, err := readLocalPEM(filepath.Join(dir, "ca.crt"), "CERTIFICATE")
	if err != nil {
		return err
	}
	ca, err := x509.ParseCertificate(caDER)
	now := time.Now().UTC().Truncate(time.Second)
	if err != nil || ca.Subject.CommonName != "Authorization Service Local Test CA" ||
		!bytes.Equal(ca.RawSubject, ca.RawIssuer) || ca.CheckSignatureFrom(ca) != nil ||
		now.Before(ca.NotBefore) || !now.Before(ca.NotAfter) {
		return errors.New("CRL signer requires the current local demo CA")
	}
	keyDER, err := readLocalPEM(filepath.Join(dir, "ca.key"), "EC PRIVATE KEY")
	if err != nil {
		return err
	}
	key, err := x509.ParseECPrivateKey(keyDER)
	if err != nil {
		return err
	}
	keyPublic, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil || !bytes.Equal(keyPublic, ca.RawSubjectPublicKeyInfo) {
		return errors.New("local demo CA key mismatch")
	}
	crlPath := filepath.Join(dir, "ca.crl")
	oldDER, err := readLocalPEM(crlPath, "X509 CRL")
	if err != nil {
		return err
	}
	old, err := x509.ParseRevocationList(oldDER)
	if err != nil || tlsutil.ValidateCompleteCRL(old, ca) != nil || old.ThisUpdate.After(now) {
		return errors.New("existing local demo CRL is invalid")
	}
	entries := append([]x509.RevocationListEntry(nil), old.RevokedCertificateEntries...)
	if certPath != "" {
		leafDER, err := readLocalPEM(certPath, "CERTIFICATE")
		if err != nil {
			return err
		}
		leaf, err := x509.ParseCertificate(leafDER)
		if err != nil || leaf.IsCA || leaf.SerialNumber == nil || leaf.SerialNumber.Sign() <= 0 ||
			!bytes.Equal(leaf.RawIssuer, ca.RawSubject) || leaf.CheckSignatureFrom(ca) != nil {
			return errors.New("certificate is not a leaf of the local demo CA")
		}
		exists := false
		for _, entry := range entries {
			if entry.SerialNumber.Cmp(leaf.SerialNumber) == 0 {
				exists = true
				break
			}
		}
		if !exists {
			entries = append(entries, x509.RevocationListEntry{SerialNumber: leaf.SerialNumber, RevocationTime: now, ReasonCode: 1})
		}
	}
	next := now.Add(7 * 24 * time.Hour)
	if ca.NotAfter.Before(next) {
		next = ca.NotAfter
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: new(big.Int).Add(old.Number, big.NewInt(1)), ThisUpdate: now, NextUpdate: next,
		RevokedCertificateEntries: entries,
	}, ca, key)
	if err != nil {
		return err
	}
	list, err := x509.ParseRevocationList(der)
	if err != nil || tlsutil.ValidateCompleteCRL(list, ca) != nil {
		return errors.New("new local demo CRL did not validate")
	}
	tmp, err := os.CreateTemp(dir, ".crl-next-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	defer func() { _ = tmp.Close() }()
	if _, err := tmp.Write(pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der})); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), crlPath)
}
