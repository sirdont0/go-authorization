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

const (
	defaultQueueCapacity = 512
	defaultMaxBatchSize  = 64
	defaultBatchDelay    = time.Millisecond
)

var errSinkClosed = errors.New("PEP audit sink is closed")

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

type fileSinkConfig struct {
	queueCapacity int
	maxBatchSize  int
	maxBatchDelay time.Duration
}

type writeRequest struct {
	data       []byte
	enqueuedAt time.Time
	result     chan error
}

// FileSink performs bounded group commit. A Write call returns nil only after
// the batch containing its event has been successfully synced to the file.
type FileSink struct {
	mu       sync.Mutex
	file     auditFile
	queue    chan *writeRequest
	slots    chan struct{}
	stop     chan struct{}
	done     chan struct{}
	config   fileSinkConfig
	failed   error
	closed   bool
	closeErr error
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

	sink, err := newFileSinkWithFile(file, fileSinkConfig{
		queueCapacity: defaultQueueCapacity,
		maxBatchSize:  defaultMaxBatchSize,
		maxBatchDelay: defaultBatchDelay,
	})
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	return sink, nil
}

func newFileSinkWithFile(file auditFile, config fileSinkConfig) (*FileSink, error) {
	if file == nil {
		return nil, errors.New("PEP audit file is required")
	}
	if config.queueCapacity <= 0 || config.maxBatchSize <= 0 || config.maxBatchDelay < 0 {
		return nil, errors.New("invalid PEP audit writer configuration")
	}
	queue := make(chan *writeRequest, config.queueCapacity)
	slots := make(chan struct{}, config.queueCapacity)
	for range config.queueCapacity {
		slots <- struct{}{}
	}
	sink := &FileSink{
		file:   file,
		queue:  queue,
		slots:  slots,
		stop:   make(chan struct{}),
		done:   make(chan struct{}),
		config: config,
	}
	go sink.run()
	return sink, nil
}

func (s *FileSink) Write(ctx context.Context, event Event) error {
	if ctx == nil {
		return errors.New("PEP audit write context is required")
	}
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
	request := &writeRequest{data: data, result: make(chan error, 1)}

	select {
	case <-s.slots:
	case <-ctx.Done():
		return ctx.Err()
	case <-s.done:
		return s.stateError()
	}

	s.mu.Lock()
	if err := s.stateErrorLocked(); err != nil {
		s.mu.Unlock()
		s.releaseSlot()
		return err
	}
	if err := ctx.Err(); err != nil {
		s.mu.Unlock()
		s.releaseSlot()
		return err
	}
	request.enqueuedAt = time.Now()
	s.queue <- request // A slot was reserved above, so this send cannot block.
	s.mu.Unlock()

	// Once admitted, the caller waits for the durable result even if its
	// request context is canceled. This avoids reporting cancellation while an
	// accepted audit event may still be committed in the background.
	return <-request.result
}

func (s *FileSink) run() {
	defer close(s.done)
	for {
		select {
		case first := <-s.queue:
			s.releaseSlot()
			batch, stopping := s.collect(first)
			if err := s.writeBatch(batch); err != nil {
				s.setFailure(err)
				s.respond(batch, err)
				s.failQueued(err)
				s.closeErr = s.file.Close()
				return
			}
			s.respond(batch, nil)
			if stopping {
				s.flushAndClose()
				return
			}
		case <-s.stop:
			s.flushAndClose()
			return
		}
	}
}

func (s *FileSink) collect(first *writeRequest) ([]*writeRequest, bool) {
	batch := make([]*writeRequest, 1, s.config.maxBatchSize)
	batch[0] = first
	if s.config.maxBatchSize == 1 || s.config.maxBatchDelay == 0 {
		return batch, false
	}

	timer := time.NewTimer(s.config.maxBatchDelay)
	defer timer.Stop()
	for len(batch) < s.config.maxBatchSize {
		select {
		case request := <-s.queue:
			s.releaseSlot()
			batch = append(batch, request)
		case <-timer.C:
			return batch, false
		case <-s.stop:
			return batch, true
		}
	}
	return batch, false
}

func (s *FileSink) flushAndClose() {
	for {
		batch := s.drainQueue(s.config.maxBatchSize)
		if len(batch) == 0 {
			break
		}
		if err := s.writeBatch(batch); err != nil {
			s.setFailure(err)
			s.respond(batch, err)
			s.failQueued(err)
			s.closeErr = s.file.Close()
			return
		}
		s.respond(batch, nil)
	}
	s.closeErr = s.file.Close()
}

func (s *FileSink) writeBatch(batch []*writeRequest) error {
	if len(batch) == 0 {
		return nil
	}

	total := 0
	for _, request := range batch {
		total += len(request.data)
		timing.Default.Observe(timing.PEPAuditQueueWait, time.Since(request.enqueuedAt))
	}
	data := make([]byte, 0, total)
	for _, request := range batch {
		data = append(data, request.data...)
	}

	writeTiming := timing.Default.Start(timing.PEPAuditWrite)
	for len(data) > 0 {
		written, err := s.file.Write(data)
		if err != nil {
			writeTiming.End()
			return fmt.Errorf("PEP audit write failed; sink disabled: %w", err)
		}
		if written <= 0 || written > len(data) {
			writeTiming.End()
			return fmt.Errorf("PEP audit write was incomplete; sink disabled: %w", io.ErrShortWrite)
		}
		data = data[written:]
	}
	writeTiming.End()

	syncTiming := timing.Default.Start(timing.PEPAuditSync)
	if err := s.file.Sync(); err != nil {
		syncTiming.End()
		return fmt.Errorf("PEP audit sync failed; sink disabled: %w", err)
	}
	syncTiming.End()
	return nil
}

func (s *FileSink) drainQueue(limit int) []*writeRequest {
	var batch []*writeRequest
	for limit <= 0 || len(batch) < limit {
		select {
		case request := <-s.queue:
			s.releaseSlot()
			batch = append(batch, request)
		default:
			return batch
		}
	}
	return batch
}

func (s *FileSink) failQueued(err error) {
	for _, request := range s.drainQueue(0) {
		request.result <- err
	}
}

func (s *FileSink) respond(batch []*writeRequest, err error) {
	for _, request := range batch {
		request.result <- err
	}
}

func (s *FileSink) setFailure(err error) {
	s.mu.Lock()
	if s.failed == nil {
		s.failed = err
	}
	s.mu.Unlock()
}

func (s *FileSink) releaseSlot() {
	s.slots <- struct{}{}
}

func (s *FileSink) stateErrorLocked() error {
	if s.failed != nil {
		return fmt.Errorf("PEP audit sink is unhealthy: %w", s.failed)
	}
	if s.closed {
		return errSinkClosed
	}
	return nil
}

func (s *FileSink) stateError() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.stateErrorLocked(); err != nil {
		return err
	}
	return errors.New("PEP audit writer stopped unexpectedly")
}

func (s *FileSink) Health() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stateErrorLocked()
}

func (s *FileSink) Close() error {
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		close(s.stop)
	}
	s.mu.Unlock()

	<-s.done

	s.mu.Lock()
	failed := s.failed
	closeErr := s.closeErr
	s.mu.Unlock()
	if failed != nil {
		return errors.Join(errors.New("PEP audit sink failed before close"), failed, closeErr)
	}
	return closeErr
}
