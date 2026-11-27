package relay

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// ---- parsing ----

type inMsg struct {
	raw    []byte
	id     json.RawMessage
	method string
}

func (m inMsg) isRequest() bool { return len(m.id) > 0 && m.method != "" }

func parseOne(raw []byte) (inMsg, error) {
	var h struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
	}
	if err := json.Unmarshal(raw, &h); err != nil {
		return inMsg{}, err
	}
	if string(h.ID) == "null" {
		h.ID = nil
	}
	return inMsg{raw: raw, id: h.ID, method: h.Method}, nil
}

// parseMessages accepts a single JSON-RPC object or a batch array.
func parseMessages(body []byte) (msgs []inMsg, batch bool, err error) {
	body = bytes.TrimSpace(body)
	if len(body) == 0 {
		return nil, false, errors.New("empty body")
	}
	if body[0] == '[' {
		var arr []json.RawMessage
		if err := json.Unmarshal(body, &arr); err != nil {
			return nil, true, err
		}
		if len(arr) == 0 {
			return nil, true, errors.New("empty batch")
		}
		for _, r := range arr {
			m, err := parseOne(r)
			if err != nil {
				return nil, true, err
			}
			msgs = append(msgs, m)
		}
		return msgs, true, nil
	}
	m, err := parseOne(body)
	if err != nil {
		return nil, false, err
	}
	return []inMsg{m}, false, nil
}

// ---- response helpers ----

var gzPool = sync.Pool{New: func() any { w, _ := gzip.NewWriterLevel(io.Discard, gzip.BestSpeed); return w }}

func acceptsGzip(r *http.Request) bool {
	return strings.Contains(r.Header.Get("Accept-Encoding"), "gzip")
}

func acceptsSSE(r *http.Request) bool {
	return strings.Contains(r.Header.Get("Accept"), "text/event-stream")
}

// writeBody sends a JSON body, gzip-compressed when worthwhile.
func writeBody(w http.ResponseWriter, r *http.Request, status int, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if len(body) > 1024 && acceptsGzip(r) {
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Add("Vary", "Accept-Encoding")
		w.WriteHeader(status)
		gz := gzPool.Get().(*gzip.Writer)
		gz.Reset(w)
		_, _ = gz.Write(body)
		_ = gz.Close()
		gzPool.Put(gz)
		return
	}
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func httpErr(w http.ResponseWriter, r *http.Request, status int, id json.RawMessage, code int, msg string) {
	if status == http.StatusServiceUnavailable || status == http.StatusTooManyRequests {
		w.Header().Set("Retry-After", "5")
	}
	writeBody(w, r, status, rpcError(id, code, msg))
}

func startSSE(w http.ResponseWriter) (http.Flusher, bool) {
	fl, ok := w.(http.Flusher)
	if !ok {
		return nil, false
	}
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-cache, no-transform")
	h.Set("Connection", "keep-alive")
	h.Set("X-Accel-Buffering", "no") // nginx: don't buffer the stream
	return fl, true
}

func sseEvent(w io.Writer, fl http.Flusher, event string, data []byte) error {
	var b bytes.Buffer
	if event != "" {
		b.WriteString("event: " + event + "\n")
	}
	for _, line := range bytes.Split(data, []byte("\n")) {
		b.WriteString("data: ")
		b.Write(bytes.TrimRight(line, "\r"))
		b.WriteByte('\n')
	}
	b.WriteByte('\n')
	_, err := w.Write(b.Bytes())
	fl.Flush()
	return err
}

func sseComment(w io.Writer, fl http.Flusher, text string) error {
	_, err := io.WriteString(w, ": "+text+"\n\n")
	fl.Flush()
	return err
}

// ---- auth ----

func (s *Server) tokenOf(r *http.Request) string {
	if t := r.PathValue("token"); t != "" {
		return t
	}
	if a := r.Header.Get("Authorization"); strings.HasPrefix(a, "Bearer ") {
		return strings.TrimSpace(a[7:])
	}
	return ""
}

// auth resolves the token to a device, writing the HTTP error itself on failure.
func (s *Server) auth(w http.ResponseWriter, r *http.Request) (*Device, bool) {
	ip := s.clientIP(r)
	if s.lim.blocked(ip) {
		httpErr(w, r, http.StatusTooManyRequests, nil, -32000, "too many failed attempts")
		return nil, false
	}
	rec, ok := s.store.LookupToken(s.tokenOf(r))
	if !ok || rec.Expired(time.Now()) {
		s.lim.fail(ip)
		httpErr(w, r, http.StatusUnauthorized, nil, -32000, "invalid or expired MCP token")
		return nil, false
	}
	return s.device(rec.ID), true
}

func deviceErrStatus(err error) (int, int) {
	switch {
	case errors.Is(err, errOffline):
		return http.StatusServiceUnavailable, codeDeviceGone
	case errors.Is(err, errTooMany), errors.Is(err, errBusy):
		return http.StatusTooManyRequests, -32000
	default:
		return http.StatusBadGateway, -32000
	}
}

// ---- Streamable HTTP ----

type waiter struct {
	corr uint64
	ch   chan []byte
	id   json.RawMessage
}

func (s *Server) handleMCPPost(w http.ResponseWriter, r *http.Request) {
	dev, ok := s.auth(w, r)
	if !ok {
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, s.cfg.MaxBody))
	if err != nil {
		httpErr(w, r, http.StatusRequestEntityTooLarge, nil, -32600, "request body too large")
		return
	}
	msgs, batch, err := parseMessages(body)
	if err != nil {
		httpErr(w, r, http.StatusBadRequest, nil, -32700, "parse error: "+err.Error())
		return
	}

	var sess *Session
	isInit := len(msgs) == 1 && msgs[0].method == "initialize"
	if isInit {
		if sess, err = dev.newSession(r.Context(), false); err != nil {
			st, code := deviceErrStatus(err)
			httpErr(w, r, st, msgs[0].id, code, err.Error())
			return
		}
		w.Header().Set("Mcp-Session-Id", sess.pub)
	} else {
		pub := r.Header.Get("Mcp-Session-Id")
		if pub == "" {
			httpErr(w, r, http.StatusBadRequest, nil, -32600, "Mcp-Session-Id header required (send initialize first)")
			return
		}
		if sess = dev.sessionByPub(pub); sess == nil || sess.legacy {
			httpErr(w, r, http.StatusNotFound, nil, -32600, "unknown session; send initialize again")
			return
		}
	}
	sess.touch()

	ctx, cancel := context.WithTimeout(r.Context(), s.cfg.RequestTimeout)
	defer cancel()

	var waits []waiter
	abort := func() {
		for _, wt := range waits {
			dev.cancel(wt.corr, sess.sid)
		}
	}
	for _, m := range msgs {
		if !m.isRequest() {
			if err := dev.send(ctx, frameNotif(sess.sid, m.raw)); err != nil {
				abort()
				st, code := deviceErrStatus(err)
				httpErr(w, r, st, nil, code, err.Error())
				return
			}
			continue
		}
		corr, ch, err := dev.request(ctx, sess, m.id, m.raw)
		if err != nil {
			abort()
			if isInit {
				dev.removeSession(sess, false)
			}
			st, code := deviceErrStatus(err)
			httpErr(w, r, st, m.id, code, err.Error())
			return
		}
		waits = append(waits, waiter{corr, ch, m.id})
	}
	if len(waits) == 0 {
		w.WriteHeader(http.StatusAccepted)
		return
	}

	// Long tool calls: answer as an SSE stream so keep-alives stop proxies
	// from timing the request out, and progress notifications can flow.
	if len(waits) == 1 && !batch && msgs[0].method == "tools/call" && acceptsSSE(r) {
		s.streamOne(ctx, w, r, dev, sess, waits[0])
		return
	}

	resps := make([][]byte, len(waits))
	for i, wt := range waits {
		select {
		case resps[i] = <-wt.ch:
		case <-ctx.Done():
			for _, rest := range waits[i:] {
				dev.cancel(rest.corr, sess.sid)
			}
			if r.Context().Err() == nil { // our own timeout, client still there
				httpErr(w, r, http.StatusGatewayTimeout, wt.id, codeTimeout, "request timed out on the relay")
			}
			return
		}
	}
	if isInit && initFailed(resps[0]) {
		dev.removeSession(sess, false)
		w.Header().Del("Mcp-Session-Id")
	}
	if !batch {
		writeBody(w, r, http.StatusOK, resps[0])
		return
	}
	writeBody(w, r, http.StatusOK, append(append([]byte{'['}, bytes.Join(resps, []byte{','})...), ']'))
}

func initFailed(resp []byte) bool {
	var x struct {
		Error json.RawMessage `json:"error"`
	}
	return json.Unmarshal(resp, &x) == nil && len(x.Error) > 0
}

func (s *Server) streamOne(ctx context.Context, w http.ResponseWriter, r *http.Request, dev *Device, sess *Session, wt waiter) {
	fl, ok := startSSE(w)
	if !ok {
		httpErr(w, r, http.StatusInternalServerError, wt.id, -32603, "streaming unsupported")
		dev.cancel(wt.corr, sess.sid)
		return
	}
	sub := sess.subscribe()
	var events <-chan []byte
	if sub != nil {
		defer sess.unsubscribe(sub)
		events = sub.ch
	}
	w.WriteHeader(http.StatusOK)
	fl.Flush()
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	for {
		select {
		case resp := <-wt.ch:
			_ = sseEvent(w, fl, "message", resp)
			return
		case ev := <-events:
			if sseEvent(w, fl, "message", ev) != nil {
				dev.cancel(wt.corr, sess.sid)
				return
			}
		case <-tick.C:
			if sseComment(w, fl, "keepalive") != nil {
				dev.cancel(wt.corr, sess.sid)
				return
			}
		case <-ctx.Done():
			dev.cancel(wt.corr, sess.sid)
			if r.Context().Err() == nil {
				_ = sseEvent(w, fl, "message", rpcError(wt.id, codeTimeout, "request timed out on the relay"))
			}
			return
		case <-sub.doneOrNil():
			dev.cancel(wt.corr, sess.sid)
			return
		}
	}
}

func (sub *subscriber) doneOrNil() <-chan struct{} {
	if sub == nil {
		return nil
	}
	return sub.done
}

// handleMCPGet opens the optional server→client SSE stream of a session.
func (s *Server) handleMCPGet(w http.ResponseWriter, r *http.Request) {
	dev, ok := s.auth(w, r)
	if !ok {
		return
	}
	if !acceptsSSE(r) {
		httpErr(w, r, http.StatusNotAcceptable, nil, -32600, "Accept: text/event-stream required")
		return
	}
	sess := dev.sessionByPub(r.Header.Get("Mcp-Session-Id"))
	if sess == nil || sess.legacy {
		httpErr(w, r, http.StatusNotFound, nil, -32600, "unknown session")
		return
	}
	s.pump(w, r, sess, "")
}

// pump streams session events until the client or session goes away.
func (s *Server) pump(w http.ResponseWriter, r *http.Request, sess *Session, first string) {
	fl, ok := startSSE(w)
	if !ok {
		httpErr(w, r, http.StatusInternalServerError, nil, -32603, "streaming unsupported")
		return
	}
	sub := sess.subscribe()
	if sub == nil {
		httpErr(w, r, http.StatusNotFound, nil, -32600, "session closed")
		return
	}
	defer sess.unsubscribe(sub)
	w.WriteHeader(http.StatusOK)
	fl.Flush()
	if first != "" {
		if sseEvent(w, fl, "endpoint", []byte(first)) != nil {
			return
		}
	}
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	for {
		select {
		case ev := <-sub.ch:
			if sseEvent(w, fl, "message", ev) != nil {
				return
			}
		case <-tick.C:
			if sseComment(w, fl, "keepalive") != nil {
				return
			}
		case <-sub.done:
			return
		case <-r.Context().Done():
			return
		}
	}
}

func (s *Server) handleMCPDelete(w http.ResponseWriter, r *http.Request) {
	dev, ok := s.auth(w, r)
	if !ok {
		return
	}
	sess := dev.sessionByPub(r.Header.Get("Mcp-Session-Id"))
	if sess == nil || sess.legacy {
		httpErr(w, r, http.StatusNotFound, nil, -32600, "unknown session")
		return
	}
	dev.removeSession(sess, true)
	w.WriteHeader(http.StatusNoContent)
}

// ---- legacy HTTP+SSE transport (2024-11-05) ----

func (s *Server) handleSSE(w http.ResponseWriter, r *http.Request) {
	dev, ok := s.auth(w, r)
	if !ok {
		return
	}
	sess, err := dev.newSession(r.Context(), true)
	if err != nil {
		st, code := deviceErrStatus(err)
		httpErr(w, r, st, nil, code, err.Error())
		return
	}
	defer dev.removeSession(sess, true)
	s.pump(w, r, sess, fmt.Sprintf("/messages/%s?sessionId=%s", s.tokenOf(r), sess.pub))
}

func (s *Server) handleMessages(w http.ResponseWriter, r *http.Request) {
	dev, ok := s.auth(w, r)
	if !ok {
		return
	}
	sess := dev.sessionByPub(r.URL.Query().Get("sessionId"))
	if sess == nil || !sess.legacy {
		httpErr(w, r, http.StatusNotFound, nil, -32600, "unknown sessionId")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, s.cfg.MaxBody))
	if err != nil {
		httpErr(w, r, http.StatusRequestEntityTooLarge, nil, -32600, "request body too large")
		return
	}
	msgs, _, err := parseMessages(body)
	if err != nil {
		httpErr(w, r, http.StatusBadRequest, nil, -32700, "parse error: "+err.Error())
		return
	}
	sess.touch()
	for _, m := range msgs {
		if m.isRequest() {
			_, _, err = dev.request(r.Context(), sess, m.id, m.raw)
		} else {
			err = dev.send(r.Context(), frameNotif(sess.sid, m.raw))
		}
		if err != nil {
			st, code := deviceErrStatus(err)
			httpErr(w, r, st, m.id, code, err.Error())
			return
		}
	}
	w.WriteHeader(http.StatusAccepted)
	_, _ = io.WriteString(w, "Accepted")
}
