package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"time"
)

func main() {
	outDir := flag.String("out", "deploy/pki/generated", "output directory for local demo certificates")
	force := flag.Bool("force", false, "replace existing local demo PKI")
	refresh := flag.Bool("refresh-crl", false, "renew the existing local demo CRL, preserving entries")
	revoke := flag.String("revoke-cert", "", "revoke one certificate issued by the local demo CA")
	flag.Parse()

	var err error
	if *refresh || *revoke != "" {
		if *force {
			err = fmt.Errorf("CRL updates cannot be combined with -force")
		} else {
			err = updateCRL(*outDir, *revoke)
		}
	} else {
		err = generate(*outDir, *force)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "dev-pki:", err)
		os.Exit(1)
	}
	fmt.Printf("Local-only demo PKI ready in %s\n", *outDir)
}

func generate(outDir string, force bool) error {
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return err
	}
	unlock, err := lockPKI(outDir)
	if err != nil {
		return err
	}
	defer unlock()
	files := []string{"ca.crt", "ca.key", "ca.crl", "edge-server.crt", "edge-server.key", "edge-client.crt", "edge-client.key", "auth-server.crt", "auth-server.key", "orders-server.crt", "orders-server.key", "orders-client.crt", "orders-client.key"}
	if !force {
		found := 0
		for _, name := range files {
			if _, err := os.Stat(filepath.Join(outDir, name)); err == nil {
				found++
			} else if !os.IsNotExist(err) {
				return err
			}
		}
		if found == len(files) {
			return nil
		}
		if found != 0 {
			return fmt.Errorf("%s contains a partial PKI; use -force only to replace this local test PKI", outDir)
		}
	}
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(outDir, 0o700); err != nil { // #nosec G302 -- private directory needs owner traversal (execute) bit.
		return err
	}

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	caSerial, err := serialNumber()
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	caTemplate := &x509.Certificate{
		SerialNumber:          caSerial,
		Subject:               pkix.Name{CommonName: "Authorization Service Local Test CA"},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		return err
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return err
	}
	if err := writeCertificate(filepath.Join(outDir, "ca.crt"), caDER); err != nil {
		return err
	}
	if err := writeECKey(filepath.Join(outDir, "ca.key"), caKey); err != nil {
		return err
	}
	crlDER, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: now, NextUpdate: now.Add(7 * 24 * time.Hour),
	}, caCert, caKey)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(outDir, "ca.crl"), pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: crlDER}), 0o600); err != nil {
		return err
	}

	leaves := []struct {
		name     string
		dnsNames []string
		ipNames  []net.IP
		uriSAN   string
		usage    x509.ExtKeyUsage
	}{
		{name: "edge-server", dnsNames: []string{"localhost"}, ipNames: []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}, usage: x509.ExtKeyUsageServerAuth},
		{name: "auth-server", dnsNames: []string{"auth-service"}, usage: x509.ExtKeyUsageServerAuth},
		{name: "orders-server", dnsNames: []string{"orders-service"}, usage: x509.ExtKeyUsageServerAuth},
		{name: "edge-client", uriSAN: "spiffe://demo.local/workload/demo-edge", usage: x509.ExtKeyUsageClientAuth},
		{name: "orders-client", uriSAN: "spiffe://demo.local/workload/orders-pep", usage: x509.ExtKeyUsageClientAuth},
	}
	for _, leaf := range leaves {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return err
		}
		serial, err := serialNumber()
		if err != nil {
			return err
		}
		template := &x509.Certificate{
			SerialNumber:          serial,
			Subject:               pkix.Name{CommonName: leaf.name},
			NotBefore:             now.Add(-5 * time.Minute),
			NotAfter:              now.Add(90 * 24 * time.Hour),
			KeyUsage:              x509.KeyUsageDigitalSignature,
			ExtKeyUsage:           []x509.ExtKeyUsage{leaf.usage},
			BasicConstraintsValid: true,
			DNSNames:              leaf.dnsNames,
			IPAddresses:           leaf.ipNames,
		}
		if leaf.uriSAN != "" {
			uri, err := url.Parse(leaf.uriSAN)
			if err != nil {
				return err
			}
			template.URIs = []*url.URL{uri}
		}
		der, err := x509.CreateCertificate(rand.Reader, template, caCert, &key.PublicKey, caKey)
		if err != nil {
			return err
		}
		if err := writeCertificate(filepath.Join(outDir, leaf.name+".crt"), der); err != nil {
			return err
		}
		if err := writeECKey(filepath.Join(outDir, leaf.name+".key"), key); err != nil {
			return err
		}
	}
	return nil
}

func serialNumber() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	return rand.Int(rand.Reader, limit)
}

func writeCertificate(path string, der []byte) error {
	return os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
}

func writeECKey(path string, key *ecdsa.PrivateKey) error {
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	return os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600)
}
