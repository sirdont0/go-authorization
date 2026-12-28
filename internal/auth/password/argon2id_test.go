package password

import "testing"

func TestHashAndVerify(t *testing.T) {
	params := Parameters{MemoryKiB: 8 * 1024, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32}
	salt, digest, err := Hash([]byte("synthetic-password"), params)
	if err != nil {
		t.Fatalf("Hash() error = %v", err)
	}
	if !Verify([]byte("synthetic-password"), salt, digest, params) {
		t.Fatal("Verify() rejected the correct password")
	}
	if Verify([]byte("wrong-password"), salt, digest, params) {
		t.Fatal("Verify() accepted an incorrect password")
	}
}

func TestHashRejectsWeakParameters(t *testing.T) {
	_, _, err := Hash([]byte("password"), Parameters{MemoryKiB: 1024, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32})
	if err == nil {
		t.Fatal("Hash() accepted parameters below the minimum memory cost")
	}
}

func TestHashRejectsInvalidInputsAndParameters(t *testing.T) {
	valid := Parameters{MemoryKiB: 8 * 1024, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32}
	cases := []struct {
		name   string
		secret []byte
		params Parameters
	}{
		{name: "empty secret", secret: nil, params: valid},
		{name: "memory too high", secret: []byte("password"), params: Parameters{MemoryKiB: 257 * 1024, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32}},
		{name: "zero iterations", secret: []byte("password"), params: Parameters{MemoryKiB: 8 * 1024, Iterations: 0, Parallelism: 1, SaltLength: 16, KeyLength: 32}},
		{name: "too many iterations", secret: []byte("password"), params: Parameters{MemoryKiB: 8 * 1024, Iterations: 11, Parallelism: 1, SaltLength: 16, KeyLength: 32}},
		{name: "zero parallelism", secret: []byte("password"), params: Parameters{MemoryKiB: 8 * 1024, Iterations: 1, Parallelism: 0, SaltLength: 16, KeyLength: 32}},
		{name: "too much parallelism", secret: []byte("password"), params: Parameters{MemoryKiB: 8 * 1024, Iterations: 1, Parallelism: 9, SaltLength: 16, KeyLength: 32}},
		{name: "short salt", secret: []byte("password"), params: Parameters{MemoryKiB: 8 * 1024, Iterations: 1, Parallelism: 1, SaltLength: 15, KeyLength: 32}},
		{name: "long salt", secret: []byte("password"), params: Parameters{MemoryKiB: 8 * 1024, Iterations: 1, Parallelism: 1, SaltLength: 65, KeyLength: 32}},
		{name: "short key", secret: []byte("password"), params: Parameters{MemoryKiB: 8 * 1024, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 31}},
		{name: "long key", secret: []byte("password"), params: Parameters{MemoryKiB: 8 * 1024, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 65}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := Hash(tc.secret, tc.params); err == nil {
				t.Fatal("Hash() accepted invalid input")
			}
		})
	}
}

func TestVerifyRejectsMalformedInputAndParameters(t *testing.T) {
	valid := Parameters{MemoryKiB: 8 * 1024, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32}
	salt := make([]byte, valid.SaltLength)
	digest := make([]byte, valid.KeyLength)
	cases := []struct {
		name   string
		secret []byte
		salt   []byte
		digest []byte
		params Parameters
	}{
		{name: "empty secret", secret: nil, salt: salt, digest: digest, params: valid},
		{name: "wrong salt length", secret: []byte("password"), salt: salt[:15], digest: digest, params: valid},
		{name: "wrong digest length", secret: []byte("password"), salt: salt, digest: digest[:31], params: valid},
		{name: "invalid memory", secret: []byte("password"), salt: salt, digest: digest, params: Parameters{MemoryKiB: 1024, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32}},
		{name: "invalid iterations", secret: []byte("password"), salt: salt, digest: digest, params: Parameters{MemoryKiB: 8 * 1024, Iterations: 0, Parallelism: 1, SaltLength: 16, KeyLength: 32}},
		{name: "invalid parallelism", secret: []byte("password"), salt: salt, digest: digest, params: Parameters{MemoryKiB: 8 * 1024, Iterations: 1, Parallelism: 0, SaltLength: 16, KeyLength: 32}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if Verify(tc.secret, tc.salt, tc.digest, tc.params) {
				t.Fatal("Verify() accepted malformed input")
			}
		})
	}
}

func TestNewDummyProducesVerifiableDigest(t *testing.T) {
	params := Parameters{MemoryKiB: 8 * 1024, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32}
	salt, digest, err := NewDummy(params)
	if err != nil {
		t.Fatalf("NewDummy() error = %v", err)
	}
	if !Verify([]byte("non-user-specific-dummy-secret"), salt, digest, params) {
		t.Fatal("dummy digest cannot be verified with its configured secret")
	}
}
