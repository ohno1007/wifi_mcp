// Package wire defines the protocol spoken between a device (mcpd) and the
// relay over ONE WebSocket connection.
//
// Control plane: JSON text messages (Hello / Welcome / ErrorMsg), exchanged
// once right after the WebSocket upgrade.
//
// Data plane: binary messages. Every binary message is a *batch* of frames:
//
//	frame := type:u8  sid:uvarint  [corr:uvarint]  [len:uvarint payload]
//
// The relay never parses JSON-RPC responses coming from the device: it routes
// them purely by (sid, corr). Many small frames are coalesced into a single
// WebSocket message (see Batcher), which — together with permessage-deflate
// context takeover — keeps packet count and bytes on the wire low.
package wire

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	// Subprotocol is the WebSocket subprotocol name.
	Subprotocol = "wifimcp.v1"
	// Version is the protocol version carried in Hello.
	Version = 1
	// MaxMessage is the largest WebSocket message either side accepts.
	MaxMessage = 32 << 20
)

// FrameType identifies a frame kind.
type FrameType byte

const (
	TypeOpen   FrameType = 1 // relay→device: a new MCP client session exists
	TypeReq    FrameType = 2 // relay→device: JSON-RPC request, expects TypeResp with same corr
	TypeNotif  FrameType = 3 // relay→device: JSON-RPC notification / response to a server request
	TypeResp   FrameType = 4 // device→relay: JSON-RPC response for corr
	TypeEvent  FrameType = 5 // device→relay: JSON-RPC notification (sid 0 = broadcast)
	TypeClose  FrameType = 6 // either way: session ended
	TypeCancel FrameType = 7 // relay→device: client gave up on corr, abort the work

	// End-to-end sessions: the relay forwards opaque bytes between an AI-side
	// bridge and the device and never sees plaintext (see package secure).
	TypeSOpen   FrameType = 8  // relay→device: new opaque session sid
	TypeSData   FrameType = 9  // both ways: one handshake message or encrypted record
	TypeSReject FrameType = 10 // device→relay: handshake refused, drop sid (counts as an auth failure)
)

func (t FrameType) hasCorr() bool {
	return t == TypeReq || t == TypeResp || t == TypeCancel
}

func (t FrameType) hasPayload() bool {
	return t == TypeReq || t == TypeNotif || t == TypeResp || t == TypeEvent || t == TypeSData
}

// Frame is one multiplexed unit.
type Frame struct {
	Type    FrameType
	SID     uint32
	Corr    uint64
	Payload []byte
}

// Append encodes f onto b.
func (f *Frame) Append(b []byte) []byte {
	b = append(b, byte(f.Type))
	b = binary.AppendUvarint(b, uint64(f.SID))
	if f.Type.hasCorr() {
		b = binary.AppendUvarint(b, f.Corr)
	}
	if f.Type.hasPayload() {
		b = binary.AppendUvarint(b, uint64(len(f.Payload)))
		b = append(b, f.Payload...)
	}
	return b
}

// ErrMalformed is returned by Decode for truncated or invalid batches.
var ErrMalformed = errors.New("wire: malformed frame batch")

// Decode walks a batch calling fn for each frame. Payloads alias msg; copy
// them if msg is reused (the WebSocket Read path allocates per message, so
// aliasing is safe there).
func Decode(msg []byte, fn func(Frame) error) error {
	for len(msg) > 0 {
		var f Frame
		f.Type = FrameType(msg[0])
		if f.Type < TypeOpen || f.Type > TypeSReject {
			return fmt.Errorf("%w: unknown type %d", ErrMalformed, msg[0])
		}
		msg = msg[1:]
		sid, n := binary.Uvarint(msg)
		if n <= 0 || sid > 0xFFFFFFFF {
			return ErrMalformed
		}
		f.SID = uint32(sid)
		msg = msg[n:]
		if f.Type.hasCorr() {
			c, n := binary.Uvarint(msg)
			if n <= 0 {
				return ErrMalformed
			}
			f.Corr = c
			msg = msg[n:]
		}
		if f.Type.hasPayload() {
			l, n := binary.Uvarint(msg)
			if n <= 0 || l > uint64(len(msg)-n) {
				return ErrMalformed
			}
			f.Payload = msg[n : n+int(l) : n+int(l)]
			msg = msg[n+int(l):]
		}
		if err := fn(f); err != nil {
			return err
		}
	}
	return nil
}

// ---- control plane (JSON text messages) ----

// Hello is the first message a device sends.
type Hello struct {
	T         string            `json:"t"` // "hello"
	V         int               `json:"v"`
	EnrollKey string            `json:"enroll_key,omitempty"` // required when Secret is empty
	Secret    string            `json:"secret,omitempty"`     // device secret from a previous enrollment
	Name      string            `json:"name,omitempty"`
	Meta      map[string]string `json:"meta,omitempty"`
	Rotate    bool              `json:"rotate,omitempty"` // ask for a fresh MCP token
	Route     string            `json:"route,omitempty"`  // E2E route id (hex) bridges use to find this device
	TTL       int64             `json:"ttl,omitempty"`    // requested token lifetime, seconds (0 = server default)
}

// Welcome answers a successful Hello.
type Welcome struct {
	T        string `json:"t"` // "welcome"
	DeviceID string `json:"device_id"`
	Secret   string `json:"secret,omitempty"`  // only on enrollment
	Token    string `json:"token,omitempty"`   // only when a token was (re)issued
	Base     string `json:"base,omitempty"`    // the relay's configured public URL, if any; MCP URL = Base + "/mcp/" + token
	Expires  int64  `json:"expires,omitempty"` // unix seconds, 0 = never
	Resumed  bool   `json:"resumed,omitempty"`
	Plain    bool   `json:"plain,omitempty"` // relay also serves unencrypted HTTP MCP endpoints (/mcp, /sse)
}

// ErrorMsg is sent instead of Welcome when the handshake fails.
type ErrorMsg struct {
	T       string `json:"t"` // "error"
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Error codes carried by ErrorMsg.
const (
	CodeBadEnrollKey = "bad_enroll_key"
	CodeUnknownDev   = "unknown_device" // secret not known → re-enroll
	CodeRateLimited  = "rate_limited"
	CodeBadHello     = "bad_hello"
	CodeRouteTaken   = "route_taken"
)
