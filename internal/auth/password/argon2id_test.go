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
