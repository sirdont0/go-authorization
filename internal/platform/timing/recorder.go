package timing

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"net"
	"net/http"
	"strconv"
	"sync/atomic"
	"time"
)

type Stage uint8

const (
	EdgeRequest Stage = iota
	EdgeBackendRoundTrip
	PEPRequest
	PEPGRPCCheck
	PEPAuditMarshal
	PEPAuditQueueWait
	PEPAuditWrite
	PEPAuditSync
	PDPGRPCHandler
	CRLCheck
	CRLLockWait
	CRLRefresh
	TLSVerifyConnection
	PGAcquire
	PGBegin
	PGPolicyQuery
	PGSessionQuery
	PGAuditInsert
	PGCommit
	PGUserLookup
	PGSessionMutation
	PGAuthAudit
	stageCount
)

var stageNames = [...]string{
	"edge.request",
	"edge.backend_round_trip",
	"pep.request",
	"pep.grpc_check",
	"pep.audit_marshal",
	"pep.audit_queue_wait",
	"pep.audit_write",
	"pep.audit_sync",
	"pdp.grpc_handler",
	"tls.crl_check",
	"tls.crl_lock_wait",
	"tls.crl_refresh",
	"tls.verify_connection",
	"postgres.acquire",
	"postgres.begin",
	"postgres.policy_query",
	"postgres.session_query",
	"postgres.audit_insert",
	"postgres.commit",
	"postgres.user_lookup",
	"postgres.session_mutation",
	"postgres.auth_audit",
}

var bucketBoundsNS = [...]uint64{
	50_000,
	100_000,
	250_000,
	500_000,
	1_000_000,
	2_000_000,
	5_000_000,
	10_000_000,
	25_000_000,
	50_000_000,
	100_000_000,
	250_000_000,
	500_000_000,
	1_000_000_000,
	2_000_000_000,
}

type histogram struct {
	count   atomic.Uint64
	totalNS atomic.Uint64
	maxNS   atomic.Uint64
	buckets [len(bucketBoundsNS) + 1]atomic.Uint64
}

type Recorder struct {
	enabled atomic.Bool
	stages  [stageCount]histogram
}

type Span struct {
	recorder *Recorder
	stage    Stage
	started  time.Time
}

type BucketSnapshot struct {
	LEMS  *float64 `json:"le_ms"`
	Count uint64   `json:"count"`
}

type StageSnapshot struct {
	Name       string           `json:"name"`
	Count      uint64           `json:"count"`
	TotalNS    uint64           `json:"total_ns"`
	MaxNS      uint64           `json:"max_ns"`
	MeanMS     float64          `json:"mean_ms"`
	P50UpperMS float64          `json:"p50_upper_ms"`
	P95UpperMS float64          `json:"p95_upper_ms"`
	P99UpperMS float64          `json:"p99_upper_ms"`
	Buckets    []BucketSnapshot `json:"buckets"`
}

type Snapshot struct {
	Enabled bool            `json:"enabled"`
	Stages  []StageSnapshot `json:"stages"`
	Extra   map[string]any  `json:"extra,omitempty"`
}

var Default = NewRecorder(false)

func NewRecorder(enabled bool) *Recorder {
	r := &Recorder{}
	r.enabled.Store(enabled)
	return r
}

func (r *Recorder) Enable() {
	if r != nil {
		r.enabled.Store(true)
	}
}

func (r *Recorder) Start(stage Stage) Span {
	if r == nil || !r.enabled.Load() || stage >= stageCount {
		return Span{}
	}
	return Span{recorder: r, stage: stage, started: time.Now()}
}

func (r *Recorder) Observe(stage Stage, elapsed time.Duration) {
	if r == nil || !r.enabled.Load() || stage >= stageCount || elapsed < 0 {
		return
	}
	r.record(stage, uint64(elapsed))
}

func (s Span) End() {
	if s.recorder == nil || s.started.IsZero() {
		return
	}
	elapsed := time.Since(s.started).Nanoseconds()
	if elapsed < 0 {
		return
	}
	s.recorder.record(s.stage, uint64(elapsed))
}

func (r *Recorder) record(stage Stage, elapsedNS uint64) {
	if r == nil || stage >= stageCount {
		return
	}
	h := &r.stages[stage]
	h.count.Add(1)
	h.totalNS.Add(elapsedNS)
	for current := h.maxNS.Load(); elapsedNS > current; current = h.maxNS.Load() {
		if h.maxNS.CompareAndSwap(current, elapsedNS) {
			break
		}
	}
	for i, bound := range bucketBoundsNS {
		if elapsedNS <= bound {
			h.buckets[i].Add(1)
			return
		}
	}
	h.buckets[len(bucketBoundsNS)].Add(1)
}

func (r *Recorder) Snapshot() Snapshot {
	if r == nil {
		return Snapshot{}
	}
	result := Snapshot{Enabled: r.enabled.Load(), Stages: make([]StageSnapshot, 0, stageCount)}
	for stage := Stage(0); stage < stageCount; stage++ {
		h := &r.stages[stage]
		count := h.count.Load()
		if count == 0 {
			continue
		}
		total := h.totalNS.Load()
		max := h.maxNS.Load()
		buckets := make([]BucketSnapshot, 0, len(bucketBoundsNS)+1)
		counts := make([]uint64, len(bucketBoundsNS)+1)
		for i, bound := range bucketBoundsNS {
			counts[i] = h.buckets[i].Load()
			le := float64(bound) / 1e6
			buckets = append(buckets, BucketSnapshot{LEMS: &le, Count: counts[i]})
		}
		counts[len(bucketBoundsNS)] = h.buckets[len(bucketBoundsNS)].Load()
		buckets = append(buckets, BucketSnapshot{LEMS: nil, Count: counts[len(bucketBoundsNS)]})
		result.Stages = append(result.Stages, StageSnapshot{
			Name:       stageNames[stage],
			Count:      count,
			TotalNS:    total,
			MaxNS:      max,
			MeanMS:     float64(total) / float64(count) / 1e6,
			P50UpperMS: quantileUpper(counts, count, 0.50, max),
			P95UpperMS: quantileUpper(counts, count, 0.95, max),
			P99UpperMS: quantileUpper(counts, count, 0.99, max),
			Buckets:    buckets,
		})
	}
	return result
}

func quantileUpper(counts []uint64, total uint64, quantile float64, max uint64) float64 {
	target := uint64(math.Ceil(float64(total) * quantile))
	var cumulative uint64
	for i, count := range counts {
		cumulative += count
		if cumulative >= target {
			if i == len(bucketBoundsNS) {
				return float64(max) / 1e6
			}
			return float64(bucketBoundsNS[i]) / 1e6
		}
	}
	return float64(max) / 1e6
}

// StartDebugServer exposes only aggregate timing data and binds exclusively
// to an explicit loopback IP. It is disabled when addr is empty.
func StartDebugServer(ctx context.Context, addr string, extra func() map[string]any, logger *slog.Logger) error {
	if addr == "" {
		return nil
	}
	if err := validateLoopbackAddress(addr); err != nil {
		return err
	}
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	Default.Enable()
	if logger == nil {
		logger = slog.Default()
	}
	server := &http.Server{
		Handler:           debugHandler(extra),
		ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout:       2 * time.Second,
		WriteTimeout:      2 * time.Second,
		IdleTimeout:       10 * time.Second,
		MaxHeaderBytes:    4 * 1024,
	}
	go func() {
		if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("timing debug server stopped", "error", err)
		}
	}()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
	}()
	logger.Info("loopback timing endpoint ready", "listen_addr", addr, "path", "/debug/timing")
	return nil
}

func validateLoopbackAddress(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return errors.New("timing debug address must be an explicit loopback IP and port")
	}
	ip := net.ParseIP(host)
	portNumber, portErr := strconv.Atoi(port)
	if ip == nil || !ip.IsLoopback() || portErr != nil || portNumber < 1 || portNumber > 65535 {
		return errors.New("timing debug address must be an explicit loopback IP and valid port")
	}
	return nil
}

func debugHandler(extra func() map[string]any) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/debug/timing" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		snapshot := Default.Snapshot()
		if extra != nil {
			snapshot.Extra = extra()
		}
		_ = json.NewEncoder(w).Encode(snapshot)
	})
}
