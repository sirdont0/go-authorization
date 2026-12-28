package timing

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

func TestDisabledRecorderDoesNotRecord(t *testing.T) {
	r := NewRecorder(false)
	r.Start(EdgeRequest).End()
	if got := r.Snapshot(); got.Enabled || len(got.Stages) != 0 {
		t.Fatalf("unexpected disabled snapshot: %+v", got)
	}
}

func TestSnapshotBuildsApproximateHistogram(t *testing.T) {
	r := NewRecorder(true)
	for _, elapsed := range []uint64{25_000, 80_000, 900_000, 4_000_000, 70_000_000, 300_000_000} {
		r.record(PEPGRPCCheck, elapsed)
	}
	snapshot := r.Snapshot()
	if !snapshot.Enabled || len(snapshot.Stages) != 1 {
		t.Fatalf("unexpected snapshot: %+v", snapshot)
	}
	stage := snapshot.Stages[0]
	if stage.Name != "pep.grpc_check" || stage.Count != 6 || stage.TotalNS != 375_005_000 || stage.MaxNS != 300_000_000 {
		t.Fatalf("unexpected stage counters: %+v", stage)
	}
	if stage.P50UpperMS != 1 || stage.P95UpperMS != 500 || stage.P99UpperMS != 500 {
		t.Fatalf("unexpected quantiles: %+v", stage)
	}
}

func TestRecorderConcurrentUpdates(t *testing.T) {
	r := NewRecorder(true)
	const workers = 8
	const samples = 1000
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range samples {
				r.record(PGAcquire, 100_000)
			}
		}()
	}
	wg.Wait()
	got := r.Snapshot().Stages
	if len(got) != 1 || got[0].Count != workers*samples {
		t.Fatalf("concurrent observations lost: %+v", got)
	}
}

func TestDebugAddressMustBeLoopback(t *testing.T) {
	for _, address := range []string{"0.0.0.0:6060", "[::]:6060", "localhost:6060", "127.0.0.1", "127.0.0.1:0", "127.0.0.1:70000"} {
		if err := validateLoopbackAddress(address); err == nil {
			t.Errorf("validateLoopbackAddress(%q) unexpectedly succeeded", address)
		}
	}
	if err := validateLoopbackAddress("127.0.0.1:6060"); err != nil {
		t.Fatalf("loopback address rejected: %v", err)
	}
	if err := validateLoopbackAddress("[::1]:6060"); err != nil {
		t.Fatalf("IPv6 loopback address rejected: %v", err)
	}
}

func TestDebugHandlerOnlyServesAggregateGET(t *testing.T) {
	for _, tc := range []struct {
		method string
		path   string
		want   int
	}{{http.MethodGet, "/debug/timing", http.StatusOK}, {http.MethodPost, "/debug/timing", http.StatusMethodNotAllowed}, {http.MethodGet, "/debug/pprof", http.StatusNotFound}} {
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest(tc.method, tc.path, nil)
		debugHandler(func() map[string]any { return map[string]any{"safe": true} }).ServeHTTP(recorder, request)
		if recorder.Code != tc.want {
			t.Errorf("%s %s: got %d, want %d", tc.method, tc.path, recorder.Code, tc.want)
		}
		if tc.want == http.StatusOK && recorder.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("timing response is cacheable: %v", recorder.Header())
		}
	}
}
