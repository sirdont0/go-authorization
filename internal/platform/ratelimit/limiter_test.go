package ratelimit

import (
	"testing"
	"time"
)

func TestLimiterWindowAndBound(t *testing.T) {
	start := time.Unix(100, 0)
	limiter := New(2, time.Minute, 1)
	if !limiter.Allow("a", start) || !limiter.Allow("a", start.Add(time.Second)) {
		t.Fatal("first two requests should be allowed")
	}
	if limiter.Allow("a", start.Add(2*time.Second)) {
		t.Fatal("third request in the same window should be denied")
	}
	if !limiter.Allow("a", start.Add(time.Minute)) {
		t.Fatal("request after window expiry should be allowed")
	}
	if limiter.Allow("b", start.Add(time.Minute)) {
		t.Fatal("new key should be denied when the bounded map is full")
	}
}

func TestLimiterDefaultsAndEmptyKey(t *testing.T) {
	start := time.Unix(200, 0)
	limiter := New(0, 0, 0)
	if !limiter.Allow("", start) {
		t.Fatal("first request for the normalized empty key should be allowed")
	}
	if limiter.Allow("unknown", start.Add(time.Second)) {
		t.Fatal("empty key and explicit unknown key should share the default one-request bucket")
	}
	if limiter.Allow("another", start.Add(time.Second)) {
		t.Fatal("default bounded map should reject a second key")
	}
}

func TestLimiterResetsOnClockRollbackAndEvictsStaleKeys(t *testing.T) {
	start := time.Unix(300, 0)
	limiter := New(1, time.Minute, 1)
	if !limiter.Allow("a", start) {
		t.Fatal("initial request should be allowed")
	}
	if !limiter.Allow("a", start.Add(-time.Second)) {
		t.Fatal("clock rollback should start a fresh bounded window")
	}
	if limiter.Allow("a", start.Add(-time.Second)) {
		t.Fatal("second request in the reset window should be denied")
	}
	if !limiter.Allow("b", start.Add(2*time.Minute)) {
		t.Fatal("expired key should be evicted to admit a new key")
	}
}
