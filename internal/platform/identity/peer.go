package identity

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"time"

	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
)

type PeerVerifier func(tls.ConnectionState) error

func HTTPPeerURI(state *tls.ConnectionState, verify PeerVerifier) (string, error) {
	uri, err := verifiedPeerURI(state, time.Now())
	if err != nil {
		return "", err
	}
	if verify == nil || verify(*state) != nil {
		return "", errors.New("current workload revocation verification failed")
	}
	return uri, nil
}

// Recheck validity on every request: handshake verification alone is not
// sufficient for long-lived connections that outlive a peer certificate.
func verifiedPeerURI(state *tls.ConnectionState, now time.Time) (string, error) {
	if state == nil || len(state.PeerCertificates) == 0 || state.PeerCertificates[0] == nil {
		return "", errors.New("verified workload certificate is required")
	}
	leaf := state.PeerCertificates[0]
	if len(leaf.URIs) != 1 || leaf.URIs[0] == nil || leaf.URIs[0].String() == "" {
		return "", errors.New("verified workload certificate with one URI SAN is required")
	}
	for _, chain := range state.VerifiedChains {
		if len(chain) == 0 || chain[0] == nil || !chain[0].Equal(leaf) {
			continue
		}
		if validChainAt(chain, now) {
			return leaf.URIs[0].String(), nil
		}
	}
	return "", errors.New("verified workload certificate chain is not currently valid")
}

func validChainAt(chain []*x509.Certificate, now time.Time) bool {
	for _, cert := range chain {
		if cert == nil || now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
			return false
		}
	}
	return true
}

func GRPCPeerURI(ctx context.Context, verify PeerVerifier) (string, error) {
	remote, ok := peer.FromContext(ctx)
	if !ok || remote.AuthInfo == nil {
		return "", errors.New("gRPC peer has no authenticated transport identity")
	}
	tlsInfo, ok := remote.AuthInfo.(credentials.TLSInfo)
	if !ok {
		return "", errors.New("gRPC peer certificate was not verified")
	}
	return HTTPPeerURI(&tlsInfo.State, verify)
}
