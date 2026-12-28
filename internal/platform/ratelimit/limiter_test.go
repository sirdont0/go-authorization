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
