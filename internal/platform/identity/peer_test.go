package identity

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/url"
	"testing"
	"time"

	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
)

func TestVerifiedPeerURILifetime(t *testing.T) {
	verify := func(tls.ConnectionState) error { return nil }
	now := time.Now()
	uri := &url.URL{Scheme: "spiffe", Host: "demo.local", Path: "/workload/test"}
	leaf := &x509.Certificate{Raw: []byte("leaf"), URIs: []*url.URL{uri}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	root := &x509.Certificate{Raw: []byte("root"), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(2 * time.Hour)}
	state := &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf, root}}}
	if got, err := verifiedPeerURI(state, now); err != nil || got != uri.String() {
		t.Fatalf("valid peer: %q, %v", got, err)
	}
	if _, err := verifiedPeerURI(state, now.Add(90*time.Minute)); err == nil {
		t.Fatal("an existing connection must not accept an expired leaf")
	}
	if _, err := verifiedPeerURI(state, now.Add(-2*time.Hour)); err == nil {
		t.Fatal("not-yet-valid leaf accepted")
	}
	expiredRoot := *root
	expiredRoot.NotAfter = now.Add(-time.Minute)
	state.VerifiedChains = [][]*x509.Certificate{{leaf, &expiredRoot}}
	if _, err := verifiedPeerURI(state, now); err == nil {
		t.Fatal("expired CA accepted on existing connection")
	}
	state.VerifiedChains = append(state.VerifiedChains, []*x509.Certificate{leaf, root})
	if _, err := verifiedPeerURI(state, now); err != nil {
		t.Fatal("currently valid alternate chain rejected")
	}
	state.VerifiedChains = nil
	if _, err := HTTPPeerURI(state, verify); err == nil {
		t.Fatal("unverified peer accepted")
	}
	state.VerifiedChains = [][]*x509.Certificate{{root}}
	if _, err := HTTPPeerURI(state, verify); err == nil {
		t.Fatal("chain for a different leaf accepted")
	}
	state.VerifiedChains = [][]*x509.Certificate{{leaf, root}}
	for _, invalid := range [][]*url.URL{nil, {nil}, {uri, uri}} {
		leaf.URIs = invalid
		if _, err := HTTPPeerURI(state, verify); err == nil {
			t.Fatal("missing or ambiguous peer identity accepted")
		}
	}
	leaf.URIs = []*url.URL{uri}
	ctx := peer.NewContext(context.Background(), &peer.Peer{AuthInfo: credentials.TLSInfo{State: *state}})
	if got, err := GRPCPeerURI(ctx, verify); err != nil || got != uri.String() {
		t.Fatalf("gRPC peer: %q, %v", got, err)
	}
	for _, revoked := range []PeerVerifier{nil, func(tls.ConnectionState) error { return errors.New("revoked") }} {
		if _, err := GRPCPeerURI(ctx, revoked); err == nil {
			t.Fatal("gRPC accepted missing or failed revocation verifier")
		}
		if _, err := HTTPPeerURI(state, revoked); err == nil {
			t.Fatal("HTTP accepted missing or failed revocation verifier")
		}
	}
	leaf.NotAfter = now.Add(-time.Minute)
	if _, err := GRPCPeerURI(ctx, verify); err == nil {
		t.Fatal("expired gRPC peer accepted on the same connection")
	}
	if _, err := HTTPPeerURI(nil, verify); err == nil {
		t.Fatal("missing TLS state accepted")
	}
}
