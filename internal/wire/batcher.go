package wire

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
)

// ErrClosed is returned by Send once the Batcher has been closed.
var ErrClosed = errors.New("wire: batcher closed")

// Batcher serialises frames from many goroutines into as few WebSocket
// messages as possible. While the socket is busy writing, further frames pile
// up in the queue and are coalesced into the next message; when the link is
// idle a frame is sent immediately (no artificial linger → no added latency).
type Batcher struct {
	q        chan Frame
	closed   chan struct{}
	once     sync.Once
	maxBatch int

	FramesOut atomic.Uint64
	MsgsOut   atomic.Uint64
	BytesOut  atomic.Uint64
}

// NewBatcher creates a Batcher with a bounded queue of depth frames.
func NewBatcher(depth, maxBatch int) *Batcher {
	if depth <= 0 {
		depth = 1024
	}
	if maxBatch <= 0 {
		maxBatch = 256 << 10
	}
	return &Batcher{q: make(chan Frame, depth), closed: make(chan struct{}), maxBatch: maxBatch}
}

// Send enqueues f. It blocks while the queue is full (back-pressure) until ctx
// ends or the Batcher is closed.
func (b *Batcher) Send(ctx context.Context, f Frame) error {
	select {
	case <-b.closed:
		return ErrClosed
	default:
	}
	select {
	case b.q <- f:
		return nil
	case <-b.closed:
		return ErrClosed
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Close stops Run and makes Send fail.
func (b *Batcher) Close() { b.once.Do(func() { close(b.closed) }) }

// Run drains the queue, calling write once per coalesced batch, until ctx ends,
// the Batcher is closed or write fails. opaque tells write that every frame in
// the batch is already-encrypted end-to-end data (TypeSData), so compressing
// the batch again would be wasted CPU.
func (b *Batcher) Run(ctx context.Context, write func(ctx context.Context, batch []byte, opaque bool) error) error {
	buf := make([]byte, 0, 32<<10)
	for {
		var f Frame
		select {
		case f = <-b.q:
		case <-b.closed:
			return ErrClosed
		case <-ctx.Done():
			return ctx.Err()
		}
		buf = f.Append(buf[:0])
		n, opaque := 1, f.Type == TypeSData
	drain:
		for len(buf) < b.maxBatch {
			select {
			case f = <-b.q:
				buf = f.Append(buf)
				n++
				opaque = opaque && f.Type == TypeSData
			default:
				break drain
			}
		}
		if err := write(ctx, buf, opaque); err != nil {
			return err
		}
		b.FramesOut.Add(uint64(n))
		b.MsgsOut.Add(1)
		b.BytesOut.Add(uint64(len(buf)))
		if cap(buf) > 4<<20 { // don't pin huge buffers after a big screenshot
			buf = make([]byte, 0, 32<<10)
		}
	}
}
