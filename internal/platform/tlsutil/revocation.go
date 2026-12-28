package tlsutil

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/sirdont0/order-confirmation-authorization/internal/platform/timing"
)

const (
	crlRefreshInterval = time.Second
	maxPKIFileSize     = 4 << 20
)

// ClientRevocation verifies operator-distributed, signed, complete CRLs for
// directly issued workload certificates. It never fetches a network URL.
// Intermediate, indirect and delta CRLs are intentionally unsupported.
// Call Check both at the TLS handshake and on each inbound request.
type ClientRevocation struct {
	mu          sync.Mutex
	roots       []*x509.Certificate
	path        string
	now         func() time.Time
	nextRefresh time.Time
	lastErr     error
	lists       map[[32]byte]issuerCRL
	bundleHash  [32]byte
}

type issuerCRL struct {
	list    *x509.RevocationList
	revoked map[string]bool
}

func NewClientRevocation(caFile, crlFile string) (*ClientRevocation, error) {
	raw, err := readPKIFile(caFile)
	if err != nil {
		return nil, err
	}
	var roots []*x509.Certificate
	for len(bytes.TrimSpace(raw)) != 0 {
		raw = bytes.TrimSpace(raw)
		if !bytes.HasPrefix(raw, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, errors.New("invalid CA bundle for workload revocation")
		}
		block, rest := pem.Decode(raw)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, errors.New("invalid CA bundle for workload revocation")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !cert.IsCA || cert.KeyUsage&x509.KeyUsageCRLSign == 0 || len(cert.SubjectKeyId) == 0 {
			return nil, errors.New("workload CA must support CRL signing")
		}
		roots = append(roots, cert)
		raw = rest
	}
	if len(roots) == 0 || crlFile == "" {
		return nil, errors.New("workload CA and CRL bundle are required")
	}
	v := &ClientRevocation{roots: roots, path: crlFile, now: time.Now}
	if err := v.refresh(v.now()); err != nil {
		return nil, err
	}
	return v, nil
}

func (v *ClientRevocation) Check(state tls.ConnectionState) error {
	checkTiming := timing.Default.Start(timing.CRLCheck)
	defer checkTiming.End()
	lockTiming := timing.Default.Start(timing.CRLLockWait)
	v.mu.Lock()
	lockTiming.End()
	defer v.mu.Unlock()
	now := v.now()
	if !now.Before(v.nextRefresh) {
		refreshTiming := timing.Default.Start(timing.CRLRefresh)
		_ = v.refresh(now)
		refreshTiming.End()
		now = v.now()
	}
	if v.lastErr != nil {
		return v.lastErr
	}
	if len(state.PeerCertificates) == 0 || state.PeerCertificates[0] == nil {
		return errors.New("workload certificate required for revocation check")
	}
	leaf := state.PeerCertificates[0]
	if leaf.SerialNumber == nil || leaf.SerialNumber.Sign() <= 0 {
		return errors.New("workload certificate serial is missing")
	}
	// A certificate may verify through more than one direct issuer path. A
	// revocation on any currently valid path must win; do not accept it merely
	// because another path's CRL omits the same serial.
	matchedIssuer := false
	for _, chain := range state.VerifiedChains {
		if len(chain) != 2 || chain[0] == nil || chain[1] == nil || !leaf.Equal(chain[0]) {
			continue
		}
		issuer := chain[1]
		crl := v.lists[sha256.Sum256(issuer.Raw)]
		if !validCRLAt(crl.list, now) || now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) ||
			now.Before(issuer.NotBefore) || now.After(issuer.NotAfter) {
			continue
		}
		matchedIssuer = true
		if crl.revoked[leaf.SerialNumber.String()] {
			return errors.New("workload certificate is revoked")
		}
	}
	if matchedIssuer {
		return nil
	}
	return errors.New("workload certificate revoked or without a current supported CRL")
}

// Refreshes are bounded to one read per second on active ingress. On a
// missing, corrupt, stale or rolled-back list, all checks fail closed until
// a valid non-rollback bundle is restored. Previous numbers are retained
// in memory across failures, not across process restarts.
func (v *ClientRevocation) refresh(now time.Time) error {
	v.nextRefresh = now.Add(crlRefreshInterval)
	v.lastErr = v.load(now)
	return v.lastErr
}

func (v *ClientRevocation) load(now time.Time) error {
	raw, err := readPKIFile(v.path)
	if err != nil {
		return errors.New("workload CRL bundle unavailable")
	}
	hash := sha256.Sum256(raw)
	if v.lists != nil && hash == v.bundleHash {
		for _, crl := range v.lists {
			if !validCRLAt(crl.list, now) {
				return errors.New("workload CRL expired or not yet valid")
			}
		}
		return nil
	}
	lists := make(map[[32]byte]issuerCRL, len(v.roots))
	for len(bytes.TrimSpace(raw)) != 0 {
		raw = bytes.TrimSpace(raw)
		if !bytes.HasPrefix(raw, []byte("-----BEGIN X509 CRL-----")) {
			return errors.New("invalid workload CRL bundle")
		}
		block, rest := pem.Decode(raw)
		if block == nil || block.Type != "X509 CRL" || len(block.Headers) != 0 {
			return errors.New("invalid workload CRL bundle")
		}
		list, err := x509.ParseRevocationList(block.Bytes)
		if err != nil || !validCRLAt(list, now) || !supportedCRL(list) {
			return errors.New("invalid, stale or unsupported workload CRL")
		}
		var issuer *x509.Certificate
		for _, candidate := range v.roots {
			if signedBy(list, candidate) {
				if issuer != nil {
					return errors.New("ambiguous workload CRL issuer")
				}
				issuer = candidate
			}
		}
		if issuer == nil {
			return errors.New("untrusted workload CRL issuer")
		}
		key := sha256.Sum256(issuer.Raw)
		if _, exists := lists[key]; exists {
			return errors.New("duplicate workload issuer CRL")
		}
		if old := v.lists[key].list; old != nil {
			order := list.Number.Cmp(old.Number)
			if order < 0 || (order == 0 && !bytes.Equal(list.Raw, old.Raw)) || list.ThisUpdate.Before(old.ThisUpdate) {
				return errors.New("workload CRL rollback rejected")
			}
		}
		revoked := make(map[string]bool, len(list.RevokedCertificateEntries))
		for _, entry := range list.RevokedCertificateEntries {
			revoked[entry.SerialNumber.String()] = true
		}
		lists[key] = issuerCRL{list: list, revoked: revoked}
		raw = rest
	}
	if len(lists) != len(v.roots) {
		return errors.New("a complete CRL is required for every workload CA")
	}
	v.lists = lists
	v.bundleHash = hash
	return nil
}

// ValidateCompleteCRL checks scope, signature and issuance metadata without
// checking wall-clock freshness. The local offline signer uses it to renew an
// expired list without losing its revocation history.
func ValidateCompleteCRL(list *x509.RevocationList, issuer *x509.Certificate) error {
	if list == nil || issuer == nil || list.Number == nil || list.Number.Sign() < 0 ||
		list.ThisUpdate.IsZero() || !list.NextUpdate.After(list.ThisUpdate) ||
		!supportedCRL(list) || !signedBy(list, issuer) {
		return errors.New("invalid or unsupported signed CRL")
	}
	return nil
}

func signedBy(list *x509.RevocationList, issuer *x509.Certificate) bool {
	return bytes.Equal(list.RawIssuer, issuer.RawSubject) &&
		bytes.Equal(list.AuthorityKeyId, issuer.SubjectKeyId) &&
		list.CheckSignatureFrom(issuer) == nil
}

func validCRLAt(list *x509.RevocationList, now time.Time) bool {
	return list != nil && list.Number != nil && list.Number.Sign() >= 0 &&
		!list.ThisUpdate.IsZero() && !now.Before(list.ThisUpdate) && now.Before(list.NextUpdate)
}

func supportedCRL(list *x509.RevocationList) bool {
	// Only complete, direct issuer CRLs. Reject distribution-point scope,
	// delta, indirect issuer and all unrecognized extensions, even noncritical.
	seen := map[string]bool{}
	for _, ext := range list.Extensions {
		oid := ext.Id.String()
		if ext.Critical || seen[oid] || (oid != "2.5.29.35" && oid != "2.5.29.20") {
			return false
		}
		seen[oid] = true
	}
	if !seen["2.5.29.35"] || !seen["2.5.29.20"] || len(list.AuthorityKeyId) == 0 {
		return false
	}
	serials := map[string]bool{}
	for _, entry := range list.RevokedCertificateEntries {
		if entry.SerialNumber == nil || entry.SerialNumber.Sign() <= 0 || entry.RevocationTime.IsZero() ||
			entry.RevocationTime.After(list.ThisUpdate) || serials[entry.SerialNumber.String()] {
			return false
		}
		serials[entry.SerialNumber.String()] = true
		if len(entry.Extensions) > 1 {
			return false
		}
		for _, ext := range entry.Extensions {
			if ext.Id.String() != "2.5.29.21" || ext.Critical {
				return false
			}
		}
		switch entry.ReasonCode {
		case 0, 1, 2, 3, 4, 5, 6, 9, 10:
		default:
			return false
		}
	}
	return true
}

func readPKIFile(path string) ([]byte, error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	f, err := root.Open(filepath.Base(path))
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxPKIFileSize {
		return nil, errors.New("invalid PKI file")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxPKIFileSize+1))
	if err != nil || len(data) > maxPKIFileSize {
		return nil, errors.New("PKI file too large or unreadable")
	}
	return data, nil
}
