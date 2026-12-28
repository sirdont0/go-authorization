package timing

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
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

func TestObserveAndEnable(t *testing.T) {
	r := NewRecorder(false)
	r.Observe(PEPAuditQueueWait, time.Millisecond)
	r.Enable()
	r.Observe(PEPAuditQueueWait, 2*time.Millisecond)
	r.Observe(PEPAuditQueueWait, -time.Millisecond)
	r.Observe(stageCount, time.Millisecond)
	var nilRecorder *Recorder
	nilRecorder.Observe(PEPAuditQueueWait, time.Millisecond)

	snapshot := r.Snapshot()
	if !snapshot.Enabled || len(snapshot.Stages) != 1 {
		t.Fatalf("unexpected observed snapshot: %+v", snapshot)
	}
	stage := snapshot.Stages[0]
	if stage.Name != "pep.audit_queue_wait" || stage.Count != 1 || stage.TotalNS != uint64(2*time.Millisecond) {
		t.Fatalf("unexpected queue-wait observation: %+v", stage)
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

func TestStartDebugServerLoopbackLifecycle(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	if err := StartDebugServer(context.Background(), "", nil, nil); err != nil {
		t.Fatalf("empty address should disable debug server: %v", err)
	}
	if err := StartDebugServer(context.Background(), "0.0.0.0:6060", nil, nil); err == nil {
		t.Fatal("accepted non-loopback debug address")
	}
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if err := StartDebugServer(context.Background(), busy.Addr().String(), nil, nil); err == nil {
		_ = busy.Close()
		t.Fatal("accepted an occupied debug address")
	}
	_ = busy.Close()

	ctx, cancel := context.WithCancel(context.Background())
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	if err := StartDebugServer(ctx, address, func() map[string]any { return map[string]any{"fixture": "safe"} }, logger); err != nil {
		cancel()
		t.Fatal(err)
	}
	client := &http.Client{Timeout: time.Second}
	deadline := time.Now().Add(time.Second)
	var got Snapshot
	for time.Now().Before(deadline) {
		response, requestErr := client.Get("http://" + address + "/debug/timing")
		if requestErr == nil {
			decodeErr := json.NewDecoder(response.Body).Decode(&got)
			_ = response.Body.Close()
			if decodeErr != nil {
				cancel()
				t.Fatal(decodeErr)
			}
			if response.StatusCode == http.StatusOK {
				break
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	if !got.Enabled || got.Extra["fixture"] != "safe" {
		t.Fatalf("debug server did not expose the expected aggregate snapshot: %+v", got)
	}
	if got.Stages == nil {
		t.Fatal("debug server returned a nil stages list")
	}
	shutdownDeadline := time.Now().Add(time.Second)
	for time.Now().Before(shutdownDeadline) {
		response, requestErr := client.Get("http://" + address + "/debug/timing")
		if requestErr != nil {
			return
		}
		_ = response.Body.Close()
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("debug server did not stop after context cancellation")
}
