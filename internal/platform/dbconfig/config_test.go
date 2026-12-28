package dbconfig

import (
	"crypto/tls"
	"testing"
)

func TestParseTransport(t *testing.T) {
	for _, tc := range []struct {
		name, dsn string
		demo, ok  bool
	}{
		{"verified", "postgres://user:synthetic@db.example.invalid/db?sslmode=verify-full", false, true},
		{"verified failover", "host=db1.example.invalid,db2.example.invalid user=user dbname=db sslmode=verify-full", false, true},
		{"plaintext", "host=127.0.0.1 user=user dbname=db sslmode=disable", false, false},
		{"default fallback", "host=db.example.invalid user=user dbname=db sslmode=prefer", false, false},
		{"allow", "host=db.example.invalid user=user dbname=db sslmode=allow", false, false},
		{"require only", "host=db.example.invalid user=user dbname=db sslmode=require", false, false},
		{"ca only", "host=db.example.invalid user=user dbname=db sslmode=verify-ca", false, false},
		{"unix socket", "host=/tmp user=user dbname=db sslmode=verify-full", false, false},
		{"local demo", "host=127.0.0.1 user=user dbname=db sslmode=disable", true, true},
		{"remote demo", "host=192.0.2.1 user=user dbname=db sslmode=disable", true, false},
		{"remote demo fallback", "host=127.0.0.1,192.0.2.1 user=user dbname=db sslmode=disable", true, false},
		{"hostname demo", "host=localhost user=user dbname=db sslmode=disable", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Parse(tc.dsn, tc.demo)
			if (err == nil) != tc.ok {
				t.Fatalf("Parse error = %v, want success %t", err, tc.ok)
			}
			if tc.ok && !tc.demo {
				if cfg.ConnConfig.TLSConfig.MinVersion < tls.VersionTLS12 || cfg.ConnConfig.ValidateConnect == nil {
					t.Fatal("missing minimum TLS or writable-primary validation")
				}
			}
		})
	}
}
