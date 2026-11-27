package secure

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/flynn/noise"
)

const (
	// MaxMessage is the largest logical message a Session will send or accept.
	MaxMessage = 32 << 20

	tagLen   = 16
	maxChunk = noise.MaxMsgLen - tagLen - 1 // plaintext bytes per record after the flags byte

	flagLast = 1 << 0 // final record of a message
	flagZ    = 1 << 1 // message body is deflate-compressed

	// Below this size deflate's per-flush block header costs more than it saves
	// (measured: ~100-byte JSON-RPC messages grow ~10%), so they go out raw.
	minCompress = 128

	maxTrailing = 16 // see inflate
)

// rekeyEvery: both directions replace their key (one-way, per the Noise spec)
// after this many records, bounding what a later key compromise can expose.
var rekeyEvery uint64 = 1 << 16

var (
	// ErrAuth means a record failed authentication: tampering, replay,
	// reordering, truncation or a wrong key. The session must be dropped.
	ErrAuth = errors.New("secure: record authentication failed")
	// ErrMalformed means an authenticated peer sent an invalid record.
	ErrMalformed = errors.New("secure: malformed record")
	// ErrTooLarge means a message exceeded MaxMessage.
	ErrTooLarge = errors.New("secure: message too large")
)

// Session is an established encrypted channel between two peers.
//
// Wire format of one logical message:
//
//	message := uvarint(len(plain)) ‖ body        body = plain, or deflate(plain)
//	record  := AEAD( flags:u8 ‖ chunk )          ≤ 65535 bytes, nonce = implicit counter
//
// The message is split over as many records as needed; flags marks the last
// one and whether the body is compressed. Compression uses one deflate stream
// per direction with a persistent window (sync-flushed per message), which is
// what makes small, repetitive JSON/log messages shrink so well.
//
// Compress-then-encrypt leaks plaintext compressibility through message sizes
// to an on-path observer, like any such scheme (cf. CRIME/BREACH). Here the
// only party able to choose plaintext is the authenticated peer, so the
// practical exposure is the length side channel; callers can disable
// compression per message.
type Session struct {
	smu  sync.Mutex
	send *noise.CipherState
	zw   *flate.Writer
	zbuf bytes.Buffer

	rmu    sync.Mutex
	maxMsg int // largest message Open accepts (default MaxMessage)
	recv   *noise.CipherState
	zr     io.ReadCloser
	zsrc   bytes.Buffer
	acc    []byte
	accZ   bool
	accN   int
}

func newSession(send, recv *noise.CipherState) *Session {
	return &Session{send: send, recv: recv, maxMsg: MaxMessage}
}

// SetMaxMessage lowers (or restores) the largest message Open will accept.
// Use a small value until the peer has proven who it is.
func (s *Session) SetMaxMessage(n int) {
	s.rmu.Lock()
	s.maxMsg = min(n, MaxMessage)
	s.rmu.Unlock()
}

// SealTo encrypts msg into one or more records and passes each, in order, to
// emit. Concurrent SealTo calls are serialised for the whole message, so as
// long as emit delivers in order the peer sees a consistent stream.
func (s *Session) SealTo(msg []byte, compress bool, emit func(record []byte) error) error {
	if len(msg) > MaxMessage {
		return ErrTooLarge
	}
	s.smu.Lock()
	defer s.smu.Unlock()

	body, flags := msg, byte(0)
	if compress && len(msg) >= minCompress {
		z, err := s.deflate(msg)
		if err != nil {
			return err
		}
		body, flags = z, flagZ
	}
	logical := binary.AppendUvarint(make([]byte, 0, len(body)+binary.MaxVarintLen64), uint64(len(msg)))
	logical = append(logical, body...)

	for off := 0; ; {
		n := min(len(logical)-off, maxChunk)
		pt := make([]byte, 1+n)
		pt[0] = flags
		if off+n == len(logical) {
			pt[0] |= flagLast
		}
		copy(pt[1:], logical[off:off+n])
		rec, err := s.send.Encrypt(nil, nil, pt)
		if err != nil {
			return err
		}
		if s.send.Nonce()%rekeyEvery == 0 {
			s.send.Rekey()
		}
		if err := emit(rec); err != nil {
			return err
		}
		if off += n; off == len(logical) {
			return nil
		}
	}
}

// Open authenticates and decrypts one record. It returns done=false until the
// final record of a message has arrived, then the whole message.
func (s *Session) Open(record []byte) (msg []byte, done bool, err error) {
	s.rmu.Lock()
	defer s.rmu.Unlock()
	pt, err := s.recv.Decrypt(nil, nil, record)
	if err != nil {
		return nil, false, fmt.Errorf("%w: %v", ErrAuth, err)
	}
	if s.recv.Nonce()%rekeyEvery == 0 {
		s.recv.Rekey()
	}
	if len(pt) < 1 || pt[0]&^(flagLast|flagZ) != 0 {
		return nil, false, ErrMalformed
	}
	flags := pt[0]
	z := flags&flagZ != 0
	if s.accN == 0 {
		s.accZ = z
	} else if z != s.accZ {
		return nil, false, ErrMalformed
	}
	if len(s.acc)+len(pt)-1 > s.maxMsg+s.maxMsg/16+4096 {
		return nil, false, ErrTooLarge
	}
	s.accN++
	s.acc = append(s.acc, pt[1:]...)
	if flags&flagLast == 0 {
		return nil, false, nil
	}
	acc, zc := s.acc, s.accZ
	s.acc, s.accN = nil, 0

	rawLen, n := binary.Uvarint(acc)
	if n <= 0 || rawLen > uint64(s.maxMsg) {
		return nil, false, ErrMalformed
	}
	body := acc[n:]
	if !zc {
		if uint64(len(body)) != rawLen {
			return nil, false, ErrMalformed
		}
		return append([]byte{}, body...), true, nil
	}
	out, err := s.inflate(body, int(rawLen))
	return out, err == nil, err
}

func (s *Session) deflate(msg []byte) ([]byte, error) {
	if s.zw == nil {
		zw, err := flate.NewWriter(&s.zbuf, flate.BestSpeed)
		if err != nil {
			return nil, err
		}
		s.zw = zw
	}
	s.zbuf.Reset()
	if _, err := s.zw.Write(msg); err != nil {
		return nil, err
	}
	if err := s.zw.Flush(); err != nil { // sync marker: receiver can decode exactly this message
		return nil, err
	}
	return s.zbuf.Bytes(), nil
}

func (s *Session) inflate(body []byte, rawLen int) ([]byte, error) {
	if s.zr == nil {
		s.zr = flate.NewReader(&s.zsrc)
	}
	s.zsrc.Write(body)
	out := make([]byte, rawLen)
	if _, err := io.ReadFull(s.zr, out); err != nil {
		return nil, fmt.Errorf("%w: bad compressed data: %v", ErrMalformed, err)
	}
	// When the message ends exactly on a window boundary the decoder hands over
	// all bytes before it has consumed the end-of-block code and the sync
	// marker (≤ ~8 bytes); those are consumed with the next message. More than
	// that means the peer is not producing one message per flush.
	if s.zsrc.Len() > maxTrailing {
		return nil, fmt.Errorf("%w: trailing compressed data", ErrMalformed)
	}
	return out, nil
}
