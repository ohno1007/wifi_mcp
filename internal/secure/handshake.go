package secure

import (
	"errors"
	"fmt"

	"github.com/flynn/noise"
)

var suite = noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashBLAKE2s)

const maxHandshakePayload = 512

// Config describes one side of a handshake.
//
// Pattern NK: the initiator already knows the responder's static public key
// (pinned out of band, like an SSH host key), so the responder is
// authenticated and the initiator stays anonymous. With PSK set the pattern is
// NKpsk0: additionally only a holder of the PSK can complete the handshake —
// the responder rejects everyone else before spending any more work.
type Config struct {
	Static     Key    // responder only: its long-term key
	PeerStatic []byte // initiator only: the responder's public key, 32 bytes
	PSK        []byte // optional, 32 bytes
	Prologue   []byte // must match on both sides
}

// Handshake is a single-use handshake state.
type Handshake struct {
	hs        *noise.HandshakeState
	initiator bool
}

// ErrHandshake wraps every handshake failure (wrong key, wrong PSK, garbage).
var ErrHandshake = errors.New("secure: handshake failed")

// NewInitiator prepares the side that sends the first message.
func NewInitiator(cfg Config) (*Handshake, error) {
	if len(cfg.PeerStatic) != 32 {
		return nil, errors.New("secure: initiator needs the peer's 32-byte static public key")
	}
	return newHS(cfg, true)
}

// NewResponder prepares the side that answers.
func NewResponder(cfg Config) (*Handshake, error) { return newHS(cfg, false) }

func newHS(cfg Config, initiator bool) (*Handshake, error) {
	nc := noise.Config{
		CipherSuite: suite, Pattern: noise.HandshakeNK, Initiator: initiator, Prologue: cfg.Prologue,
	}
	if initiator {
		nc.PeerStatic = cfg.PeerStatic
	} else {
		nc.StaticKeypair = cfg.Static.dh()
	}
	if len(cfg.PSK) > 0 {
		if len(cfg.PSK) != 32 {
			return nil, errors.New("secure: PSK must be 32 bytes")
		}
		nc.PresharedKey, nc.PresharedKeyPlacement = cfg.PSK, 0
	}
	hs, err := noise.NewHandshakeState(nc)
	if err != nil {
		return nil, err
	}
	return &Handshake{hs: hs, initiator: initiator}, nil
}

// Initiate produces message 1 (ephemeral key + optional encrypted payload).
func (h *Handshake) Initiate(payload []byte) ([]byte, error) {
	if !h.initiator || len(payload) > maxHandshakePayload {
		return nil, ErrHandshake
	}
	msg, _, _, err := h.hs.WriteMessage(nil, payload)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrHandshake, err)
	}
	return msg, nil
}

// Complete consumes message 2 and returns the peer's payload and the session.
func (h *Handshake) Complete(msg2 []byte) ([]byte, *Session, error) {
	if !h.initiator || len(msg2) > 2*maxHandshakePayload {
		return nil, nil, ErrHandshake
	}
	payload, cs0, cs1, err := h.hs.ReadMessage(nil, msg2)
	if err != nil || cs0 == nil || cs1 == nil {
		return nil, nil, fmt.Errorf("%w (wrong server key, or tampering)", ErrHandshake)
	}
	return payload, newSession(cs0, cs1), nil // cs0: initiator→responder
}

// Respond consumes message 1 and answers with message 2. It fails — without
// revealing why — unless the initiator knew our public key and the PSK.
func (h *Handshake) Respond(msg1, reply []byte) (payload1, msg2 []byte, s *Session, err error) {
	if h.initiator || len(msg1) > 2*maxHandshakePayload || len(reply) > maxHandshakePayload {
		return nil, nil, nil, ErrHandshake
	}
	payload1, _, _, err = h.hs.ReadMessage(nil, msg1)
	if err != nil {
		return nil, nil, nil, ErrHandshake
	}
	msg2, cs0, cs1, err := h.hs.WriteMessage(nil, reply)
	if err != nil || cs0 == nil || cs1 == nil {
		return nil, nil, nil, ErrHandshake
	}
	return payload1, msg2, newSession(cs1, cs0), nil
}
