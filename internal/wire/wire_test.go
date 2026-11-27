package wire

import (
	"bytes"
	"context"
	"testing"
	"time"
)

func TestRoundTrip(t *testing.T) {
	in := []Frame{
		{Type: TypeOpen, SID: 1},
		{Type: TypeReq, SID: 1, Corr: 7, Payload: []byte(`{"id":1}`)},
		{Type: TypeNotif, SID: 300, Payload: []byte(`x`)},
		{Type: TypeResp, SID: 1, Corr: 1 << 40, Payload: bytes.Repeat([]byte("a"), 70000)},
		{Type: TypeEvent, SID: 0, Payload: nil},
		{Type: TypeCancel, SID: 2, Corr: 9},
		{Type: TypeClose, SID: 2},
		{Type: TypeSOpen, SID: 5},
		{Type: TypeSData, SID: 5, Payload: []byte{1, 2, 3}},
		{Type: TypeSReject, SID: 5},
	}
	var b []byte
	for i := range in {
		b = in[i].Append(b)
	}
	var out []Frame
	if err := Decode(b, func(f Frame) error { out = append(out, f); return nil }); err != nil {
		t.Fatal(err)
	}
	if len(out) != len(in) {
		t.Fatalf("got %d frames want %d", len(out), len(in))
	}
	for i := range in {
		if in[i].Type != out[i].Type || in[i].SID != out[i].SID || in[i].Corr != out[i].Corr || !bytes.Equal(in[i].Payload, out[i].Payload) {
			t.Fatalf("frame %d mismatch: %+v vs %+v", i, in[i], out[i])
		}
	}
}

func TestDecodeMalformed(t *testing.T) {
	good := (&Frame{Type: TypeReq, SID: 1, Corr: 2, Payload: []byte("hello")}).Append(nil)
	for i := 1; i < len(good); i++ {
		if err := Decode(good[:i], func(Frame) error { return nil }); err == nil {
			t.Fatalf("truncated at %d should fail", i)
		}
	}
	if err := Decode([]byte{99}, func(Frame) error { return nil }); err == nil {
		t.Fatal("unknown type should fail")
	}
}

func TestBatcherCoalesces(t *testing.T) {
	b := NewBatcher(64, 0)
	for i := 0; i < 10; i++ {
		if err := b.Send(context.Background(), Frame{Type: TypeEvent, SID: 1, Payload: []byte("x")}); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	var msgs [][]byte
	done := make(chan struct{})
	go func() {
		defer close(done)
		b.Run(ctx, func(_ context.Context, p []byte, _ bool) error {
			msgs = append(msgs, append([]byte(nil), p...))
			cancel()
			return nil
		})
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("timeout")
	}
	if len(msgs) != 1 {
		t.Fatalf("expected 1 coalesced message, got %d", len(msgs))
	}
	n := 0
	Decode(msgs[0], func(Frame) error { n++; return nil })
	if n != 10 {
		t.Fatalf("expected 10 frames in batch, got %d", n)
	}
}
