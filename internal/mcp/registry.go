// Package mcp is a small, dependency-free MCP (Model Context Protocol) server
// core: JSON-RPC 2.0 dispatch, a tool registry and helpers. It is
// transport-agnostic — the relay link and stdio both feed it raw messages.
package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

// Content is one MCP content block.
type Content struct {
	Type     string `json:"type"`
	Text     string `json:"text,omitempty"`
	Data     string `json:"data,omitempty"`
	MimeType string `json:"mimeType,omitempty"`
}

// Result is the payload of a tools/call response.
type Result struct {
	Content []Content `json:"content"`
	IsError bool      `json:"isError,omitempty"`
}

// Text builds a plain text result.
func Text(s string) *Result { return &Result{Content: []Content{{Type: "text", Text: s}}} }

// Textf is Text with formatting.
func Textf(format string, a ...any) *Result { return Text(fmt.Sprintf(format, a...)) }

// ErrText builds an error result (reported to the model, not a protocol error).
func ErrText(s string) *Result {
	r := Text(s)
	r.IsError = true
	return r
}

// Tool is one callable tool.
type Tool struct {
	Name        string
	Description string
	Schema      map[string]any
	ReadOnly    bool // safe in --readonly mode
	Destructive bool
	Handler     func(ctx context.Context, args json.RawMessage) (*Result, error)
}

// New builds a Tool whose handler receives decoded, typed arguments.
func New[A any](name, desc string, schema map[string]any, fn func(ctx context.Context, a A) (*Result, error)) *Tool {
	return &Tool{
		Name: name, Description: desc, Schema: schema,
		Handler: func(ctx context.Context, raw json.RawMessage) (*Result, error) {
			var a A
			if len(raw) > 0 && string(raw) != "null" {
				if err := json.Unmarshal(raw, &a); err != nil {
					return nil, fmt.Errorf("invalid arguments: %w", err)
				}
			}
			return fn(ctx, a)
		},
	}
}

// RO marks the tool read-only and returns it.
func (t *Tool) RO() *Tool { t.ReadOnly = true; return t }

// Danger marks the tool destructive and returns it.
func (t *Tool) Danger() *Tool { t.Destructive = true; return t }

// Registry holds tools in registration order.
type Registry struct {
	tools    []*Tool
	byName   map[string]*Tool
	ReadOnly bool // hide and refuse everything that is not ReadOnly
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry { return &Registry{byName: map[string]*Tool{}} }

// Add registers tools; later duplicates replace earlier ones.
func (r *Registry) Add(ts ...*Tool) {
	for _, t := range ts {
		if _, dup := r.byName[t.Name]; dup {
			for i := range r.tools {
				if r.tools[i].Name == t.Name {
					r.tools[i] = t
				}
			}
		} else {
			r.tools = append(r.tools, t)
		}
		r.byName[t.Name] = t
	}
}

// Get looks up a tool honouring read-only mode.
func (r *Registry) Get(name string) (*Tool, bool) {
	t, ok := r.byName[name]
	if !ok || (r.ReadOnly && !t.ReadOnly) {
		return nil, false
	}
	return t, true
}

func (r *Registry) list() []map[string]any {
	out := make([]map[string]any, 0, len(r.tools))
	for _, t := range r.tools {
		if r.ReadOnly && !t.ReadOnly {
			continue
		}
		ann := map[string]any{"readOnlyHint": t.ReadOnly, "openWorldHint": false}
		if !t.ReadOnly {
			ann["destructiveHint"] = t.Destructive
		}
		out = append(out, map[string]any{
			"name":        t.Name,
			"description": t.Description,
			"inputSchema": t.Schema,
			"annotations": ann,
		})
	}
	return out
}

// ---- JSON-schema helpers ----

// Obj builds an object schema.
func Obj(props map[string]any, required ...string) map[string]any {
	s := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

func prop(typ, desc string) map[string]any { return map[string]any{"type": typ, "description": desc} }

// Str, Int, Num, Bool describe scalar properties.
func Str(desc string) map[string]any  { return prop("string", desc) }
func Int(desc string) map[string]any  { return prop("integer", desc) }
func Num(desc string) map[string]any  { return prop("number", desc) }
func Bool(desc string) map[string]any { return prop("boolean", desc) }

// Enum describes a string property restricted to vals.
func Enum(desc string, vals ...string) map[string]any {
	p := prop("string", desc+" ("+strings.Join(vals, "|")+")")
	p["enum"] = vals
	return p
}

// StrMap describes a string→string object.
func StrMap(desc string) map[string]any {
	p := prop("object", desc)
	p["additionalProperties"] = map[string]any{"type": "string"}
	return p
}
