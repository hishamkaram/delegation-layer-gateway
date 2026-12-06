package transport

import (
	"context"
	"errors"
	"io"

	"github.com/coder/websocket"
	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
)

const initialReceiveCapacity = 32 << 10

// budget owns both encoded-storage counters. Queued bytes and v3 assembly
// capacity each have a separate 64MiB aggregate ceiling. Decoded DTO/cache
// allocations are separate; no idle connection reserves an 8MiB buffer.
func (b *budget) acquireReceive(n int) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if n < 0 || n > ReceiveBufferBytesV3-b.receiving {
		return false
	}
	b.receiving += n
	return true
}
func (b *budget) releaseReceive(n int) { b.mu.Lock(); b.receiving -= n; b.mu.Unlock() }

type receiveBuffer struct {
	budget  *budget
	data    []byte
	charged int
	limit   int
}

func (b *receiveBuffer) close() {
	if b.charged > 0 {
		b.budget.releaseReceive(b.charged)
	}
	b.charged = 0
	b.data = nil
}

func (b *receiveBuffer) grow() error {
	next := min(b.limit, max(initialReceiveCapacity, cap(b.data)*2))
	if next <= cap(b.data) {
		return fail(ErrProtocol, protocol.ErrTooLarge)
	}
	// The old allocation remains owned during copy. Charge the full new
	// capacity before allocation, then release the old allocation's ownership.
	if !b.budget.acquireReceive(next) {
		return capacity("transport_receive_bytes_full")
	}
	data := make([]byte, len(b.data), next)
	copy(data, b.data)
	b.budget.releaseReceive(b.charged)
	b.data = data
	b.charged = next
	return nil
}

func (b *receiveBuffer) read(reader io.Reader) error {
	for {
		if len(b.data) == b.limit {
			return b.checkEOF(reader)
		}
		if len(b.data) == cap(b.data) {
			if err := b.grow(); err != nil {
				return err
			}
		}
		used := len(b.data)
		n, err := reader.Read(b.data[used:cap(b.data)])
		b.data = b.data[:used+n]
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return fail(ErrProtocol, io.ErrNoProgress)
		}
	}
}

func (b *receiveBuffer) checkEOF(reader io.Reader) error {
	if !b.budget.acquireReceive(1) {
		return capacity("transport_receive_bytes_full")
	}
	defer b.budget.releaseReceive(1)
	extra := make([]byte, 1)
	n, err := reader.Read(extra)
	if n == 0 && errors.Is(err, io.EOF) {
		return nil
	}
	if err != nil {
		return err
	}
	return fail(ErrProtocol, protocol.ErrTooLarge)
}

// One reader goroutine owns assembly. Its deadline starts after the message
// header, so healthy idle sockets retain their existing heartbeat lifetime.
// The cancellation callback is joined before returning any owned buffer.
func (s *session) readFrameBytes(ctx context.Context, limit int) (websocket.MessageType, []byte, func(), error) {
	noop := func() {}
	if s.wireVersion != protocol.WireVersion3 {
		kind, data, err := s.conn.Read(ctx)
		return kind, data, noop, err
	}
	readCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	kind, reader, err := s.conn.Reader(readCtx)
	if err != nil {
		return kind, nil, noop, err
	}
	if kind != websocket.MessageText {
		return kind, nil, noop, fail(ErrProtocol, nil)
	}
	deadline, stop := context.WithTimeout(readCtx, protocol.MaxTTL)
	join := joinedAfterFunc(deadline, cancel)
	defer func() { join(); stop() }()
	buffer := &receiveBuffer{budget: s.budget, limit: limit}
	if err = buffer.read(reader); err != nil {
		buffer.close()
		return kind, nil, noop, err
	}
	return kind, buffer.data, buffer.close, nil
}

func frameReadError(err error) error {
	if errors.Is(err, ErrCapacity) || errors.Is(err, ErrProtocol) {
		return err
	}
	return fail(ErrOffline, err)
}
