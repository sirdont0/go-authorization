package audit

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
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
	if err := sink.Write(context.Background(), Event{}); err == nil {
		t.Fatal("closed sink returned success")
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
		var e Event
		if err := json.Unmarshal(scan.Bytes(), &e); err != nil {
			t.Fatal(err)
		}
		if seen[e.RequestID] {
			t.Fatal("duplicate event")
		}
		seen[e.RequestID] = true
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

type failingAuditFile struct {
	writes     int
	syncs      int
	writeBytes int
	zeroWrite  bool
	overWrite  bool
	writeErr   error
	syncErr    error
	closeErr   error
}

func (f *failingAuditFile) Write(data []byte) (int, error) {
	f.writes++
	if f.zeroWrite {
		return 0, nil
	}
	if f.overWrite {
		return len(data) + 1, nil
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

func TestAuditSinkHonorsCanceledContext(t *testing.T) {
	file := &failingAuditFile{}
	sink := &FileSink{file: file}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := sink.Write(canceled, Event{RequestID: "before-lock"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled context error=%v", err)
	}
	ctx := &secondErrContext{Context: context.Background()}
	if err := sink.Write(ctx, Event{RequestID: "after-lock"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("context canceled while waiting for sink error=%v", err)
	}
	if file.writes != 0 || file.syncs != 0 {
		t.Fatalf("canceled writes reached the file: writes=%d syncs=%d", file.writes, file.syncs)
	}
}

func TestAuditSinkDisablesAfterPartialWrite(t *testing.T) {
	file := &failingAuditFile{writeBytes: 7, writeErr: errors.New("synthetic disk failure")}
	sink := &FileSink{file: file}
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
	sink := &FileSink{file: file}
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
	// A zero-byte nil-error result violates io.Writer's contract. Model it
	// explicitly so the sink cannot spin forever on a broken filesystem shim.
	sink := &FileSink{file: file}
	if err := sink.Write(context.Background(), Event{RequestID: "first"}); err == nil {
		t.Fatal("zero-byte write returned success")
	}
	if err := sink.Health(); err == nil {
		t.Fatal("zero-byte write did not poison the sink")
	}
}

func TestAuditSinkRejectsInvalidWriterCount(t *testing.T) {
	file := &failingAuditFile{overWrite: true}
	sink := &FileSink{file: file}
	if err := sink.Write(context.Background(), Event{RequestID: "first"}); err == nil {
		t.Fatal("writer count larger than the supplied buffer was accepted")
	}
	if err := sink.Health(); err == nil {
		t.Fatal("invalid writer count did not poison the sink")
	}
}

func TestAuditSinkReturnsCloseError(t *testing.T) {
	want := errors.New("synthetic close failure")
	sink := &FileSink{file: &failingAuditFile{closeErr: want}}
	if err := sink.Close(); !errors.Is(err, want) {
		t.Fatalf("close error=%v want=%v", err, want)
	}
}
