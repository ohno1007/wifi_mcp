package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func testServer() *Server {
	reg := NewRegistry()
	reg.Add(
		New("echo", "echo", Obj(map[string]any{"s": Str("")}, "s"), func(ctx context.Context, a struct{ S string }) (*Result, error) {
			return Text(a.S), nil
		}).RO(),
		New("boom", "panics", Obj(nil), func(ctx context.Context, a struct{}) (*Result, error) { panic("kaboom") }),
		New("fail", "errors", Obj(nil), func(ctx context.Context, a struct{}) (*Result, error) { return nil, errors.New("nope") }),
		New("wait", "blocks until cancelled", Obj(nil), func(ctx context.Context, a struct{}) (*Result, error) {
			<-ctx.Done()
			return Text("late"), nil
		}),
	)
	return &Server{Name: "t", Version: "1", Tools: reg}
}

func do(t *testing.T, s *Server, sess *Session, msg string) map[string]any {
	t.Helper()
	resp := s.Handle(context.Background(), sess, []byte(msg))
	if resp == nil {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal(resp, &m); err != nil {
		t.Fatalf("response not JSON: %q", resp)
	}
	return m
}

func TestInitializeNegotiatesVersion(t *testing.T) {
	s := testServer()
	for _, c := range []struct{ ask, want string }{
		{"2024-11-05", "2024-11-05"}, {"2025-03-26", "2025-03-26"}, {"2025-06-18", "2025-06-18"}, {"1999-01-01", "2025-06-18"}, {"", "2025-06-18"},
	} {
		m := do(t, s, NewSession(), `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"`+c.ask+`"}}`)
		if got := m["result"].(map[string]any)["protocolVersion"]; got != c.want {
			t.Errorf("ask %q: got %v want %s", c.ask, got, c.want)
		}
	}
}

func TestErrorsAndRecovery(t *testing.T) {
	s, sess := testServer(), NewSession()
	if m := do(t, s, sess, `{garbage`); m["error"].(map[string]any)["code"].(float64) != CodeParse {
		t.Errorf("parse error: %v", m)
	}
	if m := do(t, s, sess, `{"jsonrpc":"2.0","id":1,"method":"nope"}`); m["error"].(map[string]any)["code"].(float64) != CodeMethodNotFound {
		t.Errorf("unknown method: %v", m)
	}
	if m := do(t, s, sess, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"zzz"}}`); m["error"] == nil {
		t.Errorf("unknown tool should be a protocol error: %v", m)
	}
	if m := do(t, s, sess, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{}}`); m["error"] == nil {
		t.Errorf("missing name: %v", m)
	}
	m := do(t, s, sess, `{"jsonrpc":"2.0","id":"x","method":"tools/call","params":{"name":"boom"}}`)
	if m["error"] == nil || m["id"] != "x" { // a panicking tool must not take the server down
		t.Errorf("panic not contained: %v", m)
	}
	m = do(t, s, sess, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fail"}}`)
	if res := m["result"].(map[string]any); res["isError"] != true || !strings.Contains(res["content"].([]any)[0].(map[string]any)["text"].(string), "nope") {
		t.Errorf("tool error should be isError result: %v", m)
	}
	m = do(t, s, sess, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{"s":123}}}`)
	if res := m["result"].(map[string]any); res["isError"] != true {
		t.Errorf("bad argument type should be isError: %v", m)
	}
	// responses and notifications never get a reply
	if do(t, s, sess, `{"jsonrpc":"2.0","method":"notifications/initialized"}`) != nil || do(t, s, sess, `{"jsonrpc":"2.0","id":9,"result":{}}`) != nil {
		t.Error("notification/response produced a reply")
	}
	if m := do(t, s, sess, `{"jsonrpc":"2.0","id":0,"method":"ping"}`); m["id"] != float64(0) {
		t.Errorf("id 0 must be echoed: %v", m)
	}
}

func TestCancelledNotificationAbortsCall(t *testing.T) {
	s, sess := testServer(), NewSession()
	done := make(chan map[string]any, 1)
	go func() {
		done <- do(t, s, sess, `{"jsonrpc":"2.0","id":77,"method":"tools/call","params":{"name":"wait"}}`)
	}()
	time.Sleep(100 * time.Millisecond)
	do(t, s, sess, `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":77}}`)
	select {
	case m := <-done:
		if txt := m["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"]; txt != "cancelled by client" {
			t.Errorf("got %v", txt)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("call not cancelled")
	}
}

func TestReadOnlyHidesTools(t *testing.T) {
	s := testServer()
	s.Tools.ReadOnly = true
	m := do(t, s, NewSession(), `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	tools := m["result"].(map[string]any)["tools"].([]any)
	if len(tools) != 1 || tools[0].(map[string]any)["name"] != "echo" {
		t.Fatalf("readonly listing: %v", tools)
	}
	if m := do(t, s, NewSession(), `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"boom"}}`); m["error"] == nil {
		t.Error("hidden tool still callable")
	}
}

func TestStdioServesConcurrentlyAndSurvivesGarbage(t *testing.T) {
	s := testServer()
	in := strings.NewReader("\n{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\nnot json\n{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n")
	var out bytes.Buffer
	if err := s.ServeStdio(context.Background(), in, &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 { // ping, parse error, tools/list
		t.Fatalf("got %d lines: %q", len(lines), out.String())
	}
}
