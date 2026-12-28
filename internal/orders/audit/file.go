package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/sirdont0/order-confirmation-authorization/internal/platform/timing"
)

type Event struct {
	RequestID          string    `json:"request_id"`
	DecisionID         string    `json:"decision_id,omitempty"`
	Service            string    `json:"service"`
	Stage              string    `json:"stage"`
	Outcome            string    `json:"outcome"`
	TechnicalCode      string    `json:"technical_code,omitempty"`
	CallerID           string    `json:"caller_id"`
	ActorSubjectID     string    `json:"actor_subject_id,omitempty"`
	Action             string    `json:"action"`
	ResourceNamespace  string    `json:"resource_namespace"`
	ResourceID         string    `json:"resource_id"`
	ResourceVersion    uint64    `json:"resource_version"`
	SourceIP           string    `json:"source_ip,omitempty"`
	SourceIPProvenance string    `json:"source_ip_provenance"`
	OccurredAt         time.Time `json:"occurred_at"`
}

type Sink interface {
	Write(context.Context, Event) error
}

type auditFile interface {
	Write([]byte) (int, error)
	Sync() error
	Close() error
}

type FileSink struct {
	mu     sync.Mutex
	file   auditFile
	failed error
}

func NewFileSink(path string) (*FileSink, error) {
	if path == "" {
		return nil, errors.New("PEP audit path is required")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	dir := filepath.Dir(path)
	info, err := os.Stat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("PEP audit directory must be private (0700)")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	name := filepath.Base(path)
	if info, err := root.Lstat(name); err == nil && !info.Mode().IsRegular() {
		return nil, errors.New("PEP audit path must be a regular file")
	} else if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	file, err := root.OpenFile(name, os.O_CREATE|os.O_APPEND|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		return nil, err
	}
	if info, err := file.Stat(); err != nil || !info.Mode().IsRegular() {
		_ = file.Close()
		return nil, errors.New("PEP audit file must be regular")
	} else if info.Size() > 0 {
		var lastByte [1]byte
		if n, err := file.ReadAt(lastByte[:], info.Size()-1); err != nil || n != 1 || lastByte[0] != '\n' {
			_ = file.Close()
			return nil, errors.New("PEP audit file has an incomplete trailing record")
		}
	}
	return &FileSink{file: file}, nil
}

func (s *FileSink) Write(ctx context.Context, event Event) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	marshalTiming := timing.Default.Start(timing.PEPAuditMarshal)
	data, err := json.Marshal(event)
	marshalTiming.End()
	if err != nil {
		return err
	}
	data = append(data, '\n')

	lockTiming := timing.Default.Start(timing.PEPAuditLockWait)
	s.mu.Lock()
	lockTiming.End()
	defer s.mu.Unlock()
	if s.failed != nil {
		return fmt.Errorf("PEP audit sink is unhealthy: %w", s.failed)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	writeTiming := timing.Default.Start(timing.PEPAuditWrite)
	for len(data) > 0 {
		written, err := s.file.Write(data)
		if err != nil {
			writeTiming.End()
			s.failed = err
			return fmt.Errorf("PEP audit write failed; sink disabled: %w", err)
		}
		if written <= 0 || written > len(data) {
			writeTiming.End()
			s.failed = io.ErrShortWrite
			return fmt.Errorf("PEP audit write was incomplete; sink disabled: %w", io.ErrShortWrite)
		}
		data = data[written:]
	}
	writeTiming.End()

	syncTiming := timing.Default.Start(timing.PEPAuditSync)
	if err := s.file.Sync(); err != nil {
		syncTiming.End()
		s.failed = err
		return fmt.Errorf("PEP audit sync failed; sink disabled: %w", err)
	}
	syncTiming.End()
	return nil
}

func (s *FileSink) Health() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed != nil {
		return fmt.Errorf("PEP audit sink is unhealthy: %w", s.failed)
	}
	return nil
}

func (s *FileSink) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	closeErr := s.file.Close()
	if s.failed != nil {
		return errors.Join(errors.New("PEP audit sink failed before close"), s.failed, closeErr)
	}
	return closeErr
}
