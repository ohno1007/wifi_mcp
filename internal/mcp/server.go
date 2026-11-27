package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"runtime/debug"
	"sync"
)

// Protocol versions we can speak (newest first).
var supported = []string{"2025-06-18", "2025-03-26", "2024-11-05"}

// JSON-RPC error codes.
const (
	CodeParse          = -32700
	CodeInvalidRequest = -32600
	CodeMethodNotFound = -32601
	CodeInvalidParams  = -32602
	CodeInternal       = -32603
	CodeBusy           = -32000
)

// Server dispatches MCP messages for any number of sessions.
type Server struct {
	Name         string
	Version      string
	Instructions func() string // optional, evaluated on initialize
	Tools        *Registry
}

// Session is per-client protocol state. It only exists so notifications/cancelled
// can find in-flight calls.
type Session struct {
	mu    sync.Mutex
	calls map[string]context.CancelFunc
}

// NewSession returns an empty session.
func NewSession() *Session { return &Session{calls: map[string]context.CancelFunc{}} }

// CancelAll aborts every in-flight call of the session.
func (s *Session) CancelAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.calls {
		c()
	}
}

func (s *Session) track(id string, cancel context.CancelFunc) func() {
	s.mu.Lock()
	s.calls[id] = cancel
	s.mu.Unlock()
	return func() {
		s.mu.Lock()
		delete(s.calls, id)
		s.mu.Unlock()
	}
}

func (s *Session) cancel(id string) {
	s.mu.Lock()
	c := s.calls[id]
	s.mu.Unlock()
	if c != nil {
		c()
	}
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

// ErrorResponse renders a JSON-RPC error for id (nil id → null).
func ErrorResponse(id json.RawMessage, code int, msg string) []byte {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	b, _ := json.Marshal(rpcResponse{JSONRPC: "2.0", ID: id, Error: &rpcError{Code: code, Message: msg}})
	return b
}

func resultResponse(id json.RawMessage, v any) []byte {
	raw, err := json.Marshal(v)
	if err != nil {
		return ErrorResponse(id, CodeInternal, err.Error())
	}
	b, _ := json.Marshal(rpcResponse{JSONRPC: "2.0", ID: id, Result: raw})
	return b
}

// Handle processes one JSON-RPC message. It returns the response bytes, or nil
// when the message was a notification (or a response to us) needing no reply.
// Handle never panics.
func (s *Server) Handle(ctx context.Context, sess *Session, raw []byte) (resp []byte) {
	var req rpcRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return ErrorResponse(nil, CodeParse, "parse error")
	}
	isNotification := len(req.ID) == 0
	if req.Method == "" { // a response to a server-initiated request: we never send any
		return nil
	}
	defer func() {
		if r := recover(); r != nil {
			if isNotification {
				resp = nil
				return
			}
			resp = ErrorResponse(req.ID, CodeInternal, fmt.Sprintf("panic: %v\n%s", r, debug.Stack()))
		}
	}()

	if isNotification {
		if req.Method == "notifications/cancelled" {
			var p struct {
				RequestID json.RawMessage `json:"requestId"`
			}
			if json.Unmarshal(req.Params, &p) == nil && len(p.RequestID) > 0 {
				sess.cancel(string(p.RequestID))
			}
		}
		return nil
	}

	switch req.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &p)
		ver := supported[0]
		for _, v := range supported {
			if v == p.ProtocolVersion {
				ver = v
			}
		}
		res := map[string]any{
			"protocolVersion": ver,
			"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
			"serverInfo":      map[string]any{"name": s.Name, "version": s.Version},
		}
		if s.Instructions != nil {
			res["instructions"] = s.Instructions()
		}
		return resultResponse(req.ID, res)
	case "ping":
		return resultResponse(req.ID, struct{}{})
	case "tools/list":
		return resultResponse(req.ID, map[string]any{"tools": s.Tools.list()})
	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil || p.Name == "" {
			return ErrorResponse(req.ID, CodeInvalidParams, "tools/call needs {name, arguments}")
		}
		tool, ok := s.Tools.Get(p.Name)
		if !ok {
			return ErrorResponse(req.ID, CodeInvalidParams, "unknown tool: "+p.Name)
		}
		cctx, cancel := context.WithCancel(ctx)
		defer cancel()
		defer sess.track(string(req.ID), cancel)()
		res, err := tool.Handler(cctx, p.Arguments)
		if err != nil {
			res = ErrText(err.Error())
		}
		if res == nil {
			res = Text("")
		}
		if cctx.Err() != nil && ctx.Err() == nil {
			res = ErrText("cancelled by client")
		}
		return resultResponse(req.ID, res)
	default:
		return ErrorResponse(req.ID, CodeMethodNotFound, "method not found: "+req.Method)
	}
}

// ServeStdio runs the server over newline-delimited JSON on r/w (the standard
// MCP stdio transport). Requests are handled concurrently.
func (s *Server) ServeStdio(ctx context.Context, r io.Reader, w io.Writer) error {
	sess := NewSession()
	var wmu sync.Mutex
	var wg sync.WaitGroup
	br := bufio.NewReaderSize(r, 1<<20)
	for {
		line, err := br.ReadBytes('\n')
		if line = bytes.TrimSpace(line); len(line) > 0 {
			wg.Add(1)
			go func(line []byte) {
				defer wg.Done()
				if resp := s.Handle(ctx, sess, line); resp != nil {
					wmu.Lock()
					w.Write(append(resp, '\n'))
					wmu.Unlock()
				}
			}(line)
		}
		if err != nil {
			wg.Wait()
			if err == io.EOF {
				return nil
			}
			return err
		}
	}
}
