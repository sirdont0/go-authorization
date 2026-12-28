package password

import (
	"crypto/rand"
	"crypto/subtle"
	"errors"

	"golang.org/x/crypto/argon2"
)

type Parameters struct {
	MemoryKiB   uint32
	Iterations  uint32
	Parallelism uint8
	SaltLength  uint32
	KeyLength   uint32
}

func DefaultParameters() Parameters {
	return Parameters{
		MemoryKiB:   64 * 1024,
		Iterations:  3,
		Parallelism: 1,
		SaltLength:  16,
		KeyLength:   32,
	}
}

func Hash(secret []byte, params Parameters) (salt, digest []byte, err error) {
	if len(secret) == 0 || params.MemoryKiB < 8*1024 || params.MemoryKiB > 256*1024 || params.Iterations == 0 || params.Iterations > 10 || params.Parallelism == 0 || params.Parallelism > 8 || params.SaltLength < 16 || params.SaltLength > 64 || params.KeyLength < 32 || params.KeyLength > 64 {
		return nil, nil, errors.New("invalid Argon2id input or parameters")
	}
	salt = make([]byte, params.SaltLength)
	if _, err := rand.Read(salt); err != nil {
		return nil, nil, err
	}
	digest = argon2.IDKey(secret, salt, params.Iterations, params.MemoryKiB, params.Parallelism, params.KeyLength)
	return salt, digest, nil
}

func Verify(secret, salt, expected []byte, params Parameters) bool {
	if len(secret) == 0 || params.SaltLength < 16 || params.SaltLength > 64 || params.KeyLength < 32 || params.KeyLength > 64 || len(salt) != int(params.SaltLength) || len(expected) != int(params.KeyLength) || params.MemoryKiB < 8*1024 || params.MemoryKiB > 256*1024 || params.Iterations == 0 || params.Iterations > 10 || params.Parallelism == 0 || params.Parallelism > 8 {
		return false
	}
	actual := argon2.IDKey(secret, salt, params.Iterations, params.MemoryKiB, params.Parallelism, params.KeyLength)
	return subtle.ConstantTimeCompare(actual, expected) == 1
}

func NewDummy(params Parameters) (salt, digest []byte, err error) {
	return Hash([]byte("non-user-specific-dummy-secret"), params)
}
