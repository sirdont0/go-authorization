package secureid

import (
	"encoding/base64"
	"testing"
)

func TestOpaqueTokenDigest(t *testing.T) {
	token, err := NewOpaqueToken()
	if err != nil {
		t.Fatalf("NewOpaqueToken() error = %v", err)
	}
	if len(token) != 43 {
		t.Fatalf("token length = %d, want 43", len(token))
	}
	digest, err := DigestOpaqueToken(token)
	if err != nil {
		t.Fatalf("DigestOpaqueToken() error = %v", err)
	}
	if len(digest) != 32 {
		t.Fatalf("digest length = %d, want 32", len(digest))
	}
	if _, err := DigestOpaqueToken(token + "x"); err == nil {
		t.Fatal("DigestOpaqueToken() accepted a malformed token")
	}
}

func FuzzOpaqueToken(f *testing.F) {
	f.Add(base64.RawURLEncoding.EncodeToString(make([]byte, 32)))
	f.Add("bad")
	f.Fuzz(func(t *testing.T, token string) {
		digest, err := DigestOpaqueToken(token)
		if err == nil {
			raw, decodeErr := base64.RawURLEncoding.Strict().DecodeString(token)
			if decodeErr != nil || len(raw) != 32 || len(digest) != 32 || base64.RawURLEncoding.EncodeToString(raw) != token {
				t.Fatal("noncanonical token accepted")
			}
		}
	})
}
