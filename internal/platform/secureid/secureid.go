package secureid

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
)

const SessionTokenBytes = 32

func NewOpaqueToken() (string, error) {
	return randomURLToken(SessionTokenBytes)
}

func NewRequestID() (string, error) {
	return randomURLToken(18)
}

func NewDecisionID() (string, error) {
	return randomURLToken(18)
}

func DigestOpaqueToken(token string) ([]byte, error) {
	if len(token) != base64.RawURLEncoding.EncodedLen(SessionTokenBytes) {
		return nil, errors.New("invalid opaque token length")
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil || len(raw) != SessionTokenBytes || base64.RawURLEncoding.EncodeToString(raw) != token {
		return nil, errors.New("invalid opaque token encoding")
	}
	digest := sha256.Sum256(raw)
	return digest[:], nil
}

func randomURLToken(size int) (string, error) {
	raw := make([]byte, size)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}
