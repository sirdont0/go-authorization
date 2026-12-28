package audit

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestConcurrentAuditAndRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private", "audit.jsonl")
	sink, err := NewFileSink(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := sink.Health(); err != nil {
		t.Fatalf("new audit sink is unhealthy: %v", err)
	}
	const n = 32
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs <- sink.Write(context.Background(), Event{RequestID: fmt.Sprintf("synthetic-%d", i), Outcome: "allow"})
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := sink.Close(); err != nil {
		t.Fatal(err)
	}
	if err := sink.Health(); !errors.Is(err, errSinkClosed) {
		t.Fatalf("closed sink health error=%v", err)
	}
	if err := sink.Write(context.Background(), Event{}); !errors.Is(err, errSinkClosed) {
		t.Fatalf("closed sink error=%v", err)
	}
	sink, err = NewFileSink(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := sink.Write(context.Background(), Event{RequestID: "after-restart"}); err != nil {
		t.Fatal(err)
	}
	if err := sink.Close(); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path) // #nosec G304 -- file is created inside t.TempDir by this test.
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal("audit file must be 0600")
	}
	seen := map[string]bool{}
	scan := bufio.NewScanner(f)
	for scan.Scan() {
		var event Event
		if err := json.Unmarshal(scan.Bytes(), &event); err != nil {
			t.Fatal(err)
		}
		if seen[event.RequestID] {
			t.Fatal("duplicate event")
		}
		seen[event.RequestID] = true
	}
	if err := scan.Err(); err != nil {
		t.Fatal(err)
	}
	if len(seen) != n+1 || !seen["after-restart"] {
		t.Fatalf("expected %d persisted events, got %d", n+1, len(seen))
	}
}

func TestAuditRejectsUnsafePath(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("unchanged"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if sink, err := NewFileSink(link); err == nil {
		_ = sink.Close()
		t.Fatal("accepted symlink audit path")
	}
	public := filepath.Join(dir, "public")
	if err := os.Mkdir(public, 0o755); err != nil { // #nosec G301 -- intentionally unsafe fixture must be rejected.
		t.Fatal(err)
	}
	if sink, err := NewFileSink(filepath.Join(public, "audit")); err == nil {
		_ = sink.Close()
		t.Fatal("accepted nonprivate audit directory")
	}
}

func TestAuditRejectsInvalidFileConfiguration(t *testing.T) {
	if _, err := NewFileSink(""); err == nil {
		t.Fatal("accepted an empty audit path")
	}
	dir := t.TempDir()
	parentFile := filepath.Join(dir, "not-a-directory")
	if err := os.WriteFile(parentFile, []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewFileSink(filepath.Join(parentFile, "audit.jsonl")); err == nil {
		t.Fatal("accepted a path whose parent is a regular file")
	}
	if _, err := NewFileSink(filepath.Join(dir, "bad\x00name")); err == nil {
		t.Fatal("accepted a path containing an invalid filename byte")
	}
	auditDirectory := filepath.Join(dir, "audit-directory")
	if err := os.Mkdir(auditDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := NewFileSink(auditDirectory); err == nil {
		t.Fatal("accepted a directory as the audit file")
	}
}

func TestFileSinkRejectsInvalidWriterConfiguration(t *testing.T) {
	valid := fileSinkConfig{queueCapacity: 1, maxBatchSize: 1}
	for name, config := range map[string]fileSinkConfig{
		"zero queue":     {maxBatchSize: 1},
		"zero batch":     {queueCapacity: 1},
		"negative delay": {queueCapacity: 1, maxBatchSize: 1, maxBatchDelay: -time.Millisecond},
	} {
		t.Run(name, func(t *testing.T) {
			if sink, err := newFileSinkWithFile(&failingAuditFile{}, config); err == nil {
				_ = sink.Close()
				t.Fatal("accepted invalid writer configuration")
			}
		})
	}
	if sink, err := newFileSinkWithFile(nil, valid); err == nil {
		_ = sink.Close()
		t.Fatal("accepted a nil audit file")
	}
}

type failingAuditFile struct {
	writes       int
	syncs        int
	writeBytes   int
	partialBytes int
	zeroWrite    bool
	overWrite    bool
	writeErr     error
	syncErr      error
	closeErr     error
}

func (f *failingAuditFile) Write(data []byte) (int, error) {
	f.writes++
	if f.zeroWrite {
		return 0, nil
	}
	if f.overWrite {
		return len(data) + 1, nil
	}
	if f.partialBytes > 0 {
		written := f.partialBytes
		if written > len(data) {
			written = len(data)
		}
		return written, nil
	}
	if f.writeErr != nil {
		written := f.writeBytes
		if written > len(data) {
			written = len(data)
		}
		return written, f.writeErr
	}
	return len(data), nil
}

func (f *failingAuditFile) Sync() error {
	f.syncs++
	return f.syncErr
}

func (f *failingAuditFile) Close() error { return f.closeErr }

type secondErrContext struct {
	context.Context
	calls int
}

func (c *secondErrContext) Err() error {
	c.calls++
	if c.calls == 2 {
		return context.Canceled
	}
	return nil
}

func newTestSink(t *testing.T, file auditFile, config fileSinkConfig) *FileSink {
	t.Helper()
	sink, err := newFileSinkWithFile(file, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sink.Close() })
	return sink
}

func testSinkConfig() fileSinkConfig {
	return fileSinkConfig{queueCapacity: 32, maxBatchSize: 1}
}

func TestAuditSinkHonorsCanceledContext(t *testing.T) {
	file := &failingAuditFile{}
	sink := newTestSink(t, file, testSinkConfig())
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := sink.Write(canceled, Event{RequestID: "before-enqueue"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled context error=%v", err)
	}
	ctx := &secondErrContext{Context: context.Background()}
	if err := sink.Write(ctx, Event{RequestID: "after-slot"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("context canceled before enqueue error=%v", err)
	}
	if file.writes != 0 || file.syncs != 0 {
		t.Fatalf("canceled writes reached the file: writes=%d syncs=%d", file.writes, file.syncs)
	}
}

func TestAuditSinkRejectsNilContext(t *testing.T) {
	file := &failingAuditFile{}
	sink := newTestSink(t, file, testSinkConfig())
	var nilContext context.Context
	if err := sink.Write(nilContext, Event{RequestID: "nil-context"}); err == nil {
		t.Fatal("accepted a nil context")
	}
	if file.writes != 0 || file.syncs != 0 {
		t.Fatalf("nil context reached file: writes=%d syncs=%d", file.writes, file.syncs)
	}
}

func TestAuditSinkCompletesShortWrites(t *testing.T) {
	file := &failingAuditFile{partialBytes: 7}
	sink := newTestSink(t, file, testSinkConfig())
	if err := sink.Write(context.Background(), Event{RequestID: "short-writes"}); err != nil {
		t.Fatal(err)
	}
	if file.writes < 2 || file.syncs != 1 {
		t.Fatalf("short write handling: writes=%d syncs=%d", file.writes, file.syncs)
	}
}

func TestAuditSinkDisablesAfterPartialWrite(t *testing.T) {
	file := &failingAuditFile{writeBytes: 7, writeErr: errors.New("synthetic disk failure")}
	sink := newTestSink(t, file, testSinkConfig())
	if err := sink.Write(context.Background(), Event{RequestID: "first"}); err == nil {
		t.Fatal("partial audit write returned success")
	}
	if err := sink.Health(); err == nil {
		t.Fatal("sink remained healthy after a partial write")
	}
	if err := sink.Write(context.Background(), Event{RequestID: "second"}); err == nil {
		t.Fatal("sink accepted another event after a partial write")
	}
	if file.writes != 1 || file.syncs != 0 {
		t.Fatalf("failed sink performed more I/O: writes=%d syncs=%d", file.writes, file.syncs)
	}
	if err := sink.Close(); err == nil {
		t.Fatal("close concealed the prior sink failure")
	}
}

func TestAuditSinkDisablesAfterSyncFailure(t *testing.T) {
	file := &failingAuditFile{syncErr: errors.New("synthetic fsync failure")}
	sink := newTestSink(t, file, testSinkConfig())
	if err := sink.Write(context.Background(), Event{RequestID: "first"}); err == nil {
		t.Fatal("audit sync failure returned success")
	}
	if err := sink.Write(context.Background(), Event{RequestID: "second"}); err == nil {
		t.Fatal("sink accepted another event after sync failure")
	}
	if file.writes != 1 || file.syncs != 1 {
		t.Fatalf("failed sink performed more I/O: writes=%d syncs=%d", file.writes, file.syncs)
	}
}

func TestAuditRejectsIncompleteTrailingRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	if err := os.WriteFile(path, []byte(`{"request_id":"partial"`), 0o600); err != nil {
		t.Fatal(err)
	}
	if sink, err := NewFileSink(path); err == nil {
		_ = sink.Close()
		t.Fatal("accepted audit file with an incomplete trailing record")
	}
}

func TestAuditSinkTreatsZeroWriteAsFailure(t *testing.T) {
	file := &failingAuditFile{zeroWrite: true}
	sink := newTestSink(t, file, testSinkConfig())
	if err := sink.Write(context.Background(), Event{RequestID: "first"}); err == nil {
		t.Fatal("zero-byte write returned success")
	}
	if err := sink.Health(); err == nil {
		t.Fatal("zero-byte write did not poison the sink")
	}
}

func TestAuditSinkRejectsInvalidWriterCount(t *testing.T) {
	file := &failingAuditFile{overWrite: true}
	sink := newTestSink(t, file, testSinkConfig())
	if err := sink.Write(context.Background(), Event{RequestID: "first"}); err == nil {
		t.Fatal("writer count larger than the supplied buffer was accepted")
	}
	if err := sink.Health(); err == nil {
		t.Fatal("invalid writer count did not poison the sink")
	}
}

func TestAuditSinkReturnsCloseError(t *testing.T) {
	want := errors.New("synthetic close failure")
	sink := newTestSink(t, &failingAuditFile{closeErr: want}, testSinkConfig())
	if err := sink.Close(); !errors.Is(err, want) {
		t.Fatalf("close error=%v want=%v", err, want)
	}
}

type recordingAuditFile struct {
	mu             sync.Mutex
	data           bytes.Buffer
	writeBatchSize []int
	syncCalls      int
	closeCalls     int
	syncStarted    chan struct{}
	releaseSync    chan struct{}
	syncErr        error
	closeErr       error
}

func (f *recordingAuditFile) Write(data []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.writeBatchSize = append(f.writeBatchSize, bytes.Count(data, []byte("\n")))
	return f.data.Write(data)
}

func (f *recordingAuditFile) Sync() error {
	f.mu.Lock()
	f.syncCalls++
	if f.syncCalls == 1 && f.syncStarted != nil {
		close(f.syncStarted)
	}
	release := f.releaseSync
	syncErr := f.syncErr
	f.mu.Unlock()
	if release != nil {
		<-release
	}
	return syncErr
}

func (f *recordingAuditFile) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closeCalls++
	return f.closeErr
}

func (f *recordingAuditFile) snapshot() ([]byte, int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]byte(nil), f.data.Bytes()...), f.syncCalls, f.closeCalls
}

func (f *recordingAuditFile) batchSizes() []int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]int(nil), f.writeBatchSize...)
}

func waitForQueueLength(t *testing.T, sink *FileSink, want int) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if got := len(sink.queue); got == want {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("audit queue length=%d, want %d", len(sink.queue), want)
}

func TestAuditGroupCommitAcknowledgesOnlyAfterSync(t *testing.T) {
	const n = 16
	file := &recordingAuditFile{syncStarted: make(chan struct{}), releaseSync: make(chan struct{})}
	config := fileSinkConfig{queueCapacity: n, maxBatchSize: n, maxBatchDelay: 100 * time.Millisecond}
	sink := newTestSink(t, file, config)
	start := make(chan struct{})
	results := make(chan error, n)
	for i := 0; i < n; i++ {
		go func(i int) {
			<-start
			results <- sink.Write(context.Background(), Event{RequestID: fmt.Sprintf("batch-%d", i)})
		}(i)
	}
	close(start)
	select {
	case <-file.syncStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("audit writer did not reach sync")
	}
	select {
	case err := <-results:
		t.Fatalf("Write returned before fsync completed: %v", err)
	case <-time.After(10 * time.Millisecond):
	}
	close(file.releaseSync)
	for i := 0; i < n; i++ {
		if err := <-results; err != nil {
			t.Fatalf("Write %d failed: %v", i, err)
		}
	}
	if err := sink.Close(); err != nil {
		t.Fatal(err)
	}

	data, syncCalls, _ := file.snapshot()
	if syncCalls >= n {
		t.Fatalf("group commit did not reduce sync calls: got %d for %d events", syncCalls, n)
	}
	seen := map[string]bool{}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		var event Event
		if err := json.Unmarshal(scanner.Bytes(), &event); err != nil {
			t.Fatal(err)
		}
		if seen[event.RequestID] {
			t.Fatalf("duplicate persisted event %q", event.RequestID)
		}
		seen[event.RequestID] = true
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	if len(seen) != n {
		t.Fatalf("persisted %d events, want %d", len(seen), n)
	}
}

func TestAuditQueueIsBoundedAndHonorsCancellation(t *testing.T) {
	file := &recordingAuditFile{syncStarted: make(chan struct{}), releaseSync: make(chan struct{})}
	config := fileSinkConfig{queueCapacity: 1, maxBatchSize: 1}
	sink := newTestSink(t, file, config)
	first := make(chan error, 1)
	go func() { first <- sink.Write(context.Background(), Event{RequestID: "first"}) }()
	select {
	case <-file.syncStarted:
	case <-time.After(time.Second):
		t.Fatal("first audit event did not reach sync")
	}
	second := make(chan error, 1)
	go func() { second <- sink.Write(context.Background(), Event{RequestID: "second"}) }()
	waitForQueueLength(t, sink, 1)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := sink.Write(ctx, Event{RequestID: "queue-full"}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("full audit queue error=%v, want deadline exceeded", err)
	}
	close(file.releaseSync)
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	if err := <-second; err != nil {
		t.Fatal(err)
	}
	if err := sink.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestAuditCloseDrainsAcceptedEvents(t *testing.T) {
	file := &recordingAuditFile{syncStarted: make(chan struct{}), releaseSync: make(chan struct{})}
	config := fileSinkConfig{queueCapacity: 1, maxBatchSize: 1}
	sink := newTestSink(t, file, config)
	first := make(chan error, 1)
	go func() { first <- sink.Write(context.Background(), Event{RequestID: "first"}) }()
	select {
	case <-file.syncStarted:
	case <-time.After(time.Second):
		t.Fatal("first audit event did not reach sync")
	}
	second := make(chan error, 1)
	go func() { second <- sink.Write(context.Background(), Event{RequestID: "second"}) }()
	waitForQueueLength(t, sink, 1)
	closed := make(chan error, 1)
	go func() { closed <- sink.Close() }()

	deadline := time.Now().Add(time.Second)
	closedObserved := false
	for time.Now().Before(deadline) {
		sink.mu.Lock()
		isClosed := sink.closed
		sink.mu.Unlock()
		if isClosed {
			closedObserved = true
			break
		}
		time.Sleep(time.Millisecond)
	}
	if !closedObserved {
		t.Fatal("Close did not stop admission before draining")
	}
	close(file.releaseSync)
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	if err := <-second; err != nil {
		t.Fatalf("accepted event was not drained on close: %v", err)
	}
	if err := <-closed; err != nil {
		t.Fatal(err)
	}
	data, _, closeCalls := file.snapshot()
	if closeCalls != 1 {
		t.Fatalf("file close calls=%d, want 1", closeCalls)
	}
	if got := bytes.Count(data, []byte("\n")); got != 2 {
		t.Fatalf("persisted lines=%d, want 2", got)
	}
}

func TestAuditCloseFlushesWithinMaxBatchSize(t *testing.T) {
	const (
		queuedEvents = 40
		maxBatchSize = 8
	)
	file := &recordingAuditFile{syncStarted: make(chan struct{}), releaseSync: make(chan struct{})}
	config := fileSinkConfig{queueCapacity: queuedEvents, maxBatchSize: maxBatchSize, maxBatchDelay: time.Millisecond}
	sink := newTestSink(t, file, config)

	first := make(chan error, 1)
	go func() { first <- sink.Write(context.Background(), Event{RequestID: "in-flight"}) }()
	select {
	case <-file.syncStarted:
	case <-time.After(time.Second):
		t.Fatal("first audit event did not reach sync")
	}

	results := make([]chan error, queuedEvents)
	for i := range results {
		results[i] = make(chan error, 1)
		go func(i int) {
			results[i] <- sink.Write(context.Background(), Event{RequestID: fmt.Sprintf("queued-%d", i)})
		}(i)
	}
	waitForQueueLength(t, sink, queuedEvents)

	closed := make(chan error, 1)
	go func() { closed <- sink.Close() }()
	deadline := time.Now().Add(time.Second)
	closedObserved := false
	for time.Now().Before(deadline) {
		sink.mu.Lock()
		isClosed := sink.closed
		sink.mu.Unlock()
		if isClosed {
			closedObserved = true
			break
		}
		time.Sleep(time.Millisecond)
	}
	if !closedObserved {
		t.Fatal("Close did not stop admission before flushing")
	}

	close(file.releaseSync)
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	for i, result := range results {
		if err := <-result; err != nil {
			t.Fatalf("queued write %d failed: %v", i, err)
		}
	}
	if err := <-closed; err != nil {
		t.Fatal(err)
	}

	batchSizes := file.batchSizes()
	var persisted int
	for _, size := range batchSizes {
		if size > maxBatchSize {
			t.Fatalf("shutdown wrote batch of %d events, max is %d", size, maxBatchSize)
		}
		persisted += size
	}
	if persisted != queuedEvents+1 {
		t.Fatalf("persisted events=%d, want %d (batch sizes: %v)", persisted, queuedEvents+1, batchSizes)
	}
}

func TestAuditSyncFailureFailsBatchQueuedAndFutureWrites(t *testing.T) {
	want := errors.New("synthetic fsync failure")
	file := &recordingAuditFile{syncStarted: make(chan struct{}), releaseSync: make(chan struct{}), syncErr: want}
	config := fileSinkConfig{queueCapacity: 4, maxBatchSize: 1}
	sink := newTestSink(t, file, config)
	first := make(chan error, 1)
	go func() { first <- sink.Write(context.Background(), Event{RequestID: "first"}) }()
	select {
	case <-file.syncStarted:
	case <-time.After(time.Second):
		t.Fatal("first audit event did not reach sync")
	}
	second := make(chan error, 1)
	go func() { second <- sink.Write(context.Background(), Event{RequestID: "second"}) }()
	waitForQueueLength(t, sink, 1)
	close(file.releaseSync)

	if err := <-first; !errors.Is(err, want) {
		t.Fatalf("first write error=%v, want %v", err, want)
	}
	if err := <-second; !errors.Is(err, want) {
		t.Fatalf("queued write error=%v, want %v", err, want)
	}
	if err := sink.Health(); err == nil {
		t.Fatal("sink remained healthy after fsync failure")
	}
	if err := sink.Write(context.Background(), Event{RequestID: "after-failure"}); !errors.Is(err, want) {
		t.Fatalf("future write error=%v, want %v", err, want)
	}
	if err := sink.Close(); !errors.Is(err, want) {
		t.Fatalf("close error=%v, want %v", err, want)
	}
}
