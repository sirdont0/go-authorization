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

func TestRequestAndDecisionIDsAreFresh(t *testing.T) {
	requestID, err := NewRequestID()
	if err != nil {
		t.Fatalf("NewRequestID() error = %v", err)
	}
	decisionID, err := NewDecisionID()
	if err != nil {
		t.Fatalf("NewDecisionID() error = %v", err)
	}
	if len(requestID) != 24 || len(decisionID) != 24 {
		t.Fatalf("unexpected ID lengths: request=%d decision=%d", len(requestID), len(decisionID))
	}
	if requestID == decisionID {
		t.Fatal("independently generated correlation IDs must not be reused")
	}
}

func TestDigestRejectsInvalidAlphabetAndNonCanonicalEncoding(t *testing.T) {
	valid := base64.RawURLEncoding.EncodeToString(make([]byte, SessionTokenBytes))
	invalidAlphabet := valid[:len(valid)-1] + "!"
	if _, err := DigestOpaqueToken(invalidAlphabet); err == nil {
		t.Fatal("invalid base64url alphabet was accepted")
	}
	// A 32-byte token is 43 unpadded base64url characters; changing the final
	// character's unused low bits creates a non-canonical encoding.
	last := valid[len(valid)-1]
	if last == 'A' {
		valid = valid[:len(valid)-1] + "B"
	} else {
		valid = valid[:len(valid)-1] + "A"
	}
	if _, err := DigestOpaqueToken(valid); err == nil {
		t.Fatal("non-canonical base64url encoding was accepted")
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
