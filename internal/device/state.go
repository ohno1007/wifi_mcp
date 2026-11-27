package device

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"
)

// State is what a device remembers between runs so its MCP URL stays stable.
type State struct {
	Server   string `json:"server"`
	DeviceID string `json:"device_id"`
	Secret   string `json:"secret"` // proves identity to the relay; never printed
	Token    string `json:"token"`  // the secret part of the MCP URL
	Base     string `json:"base"`   // URL prefix the token is served under
	Expires  int64  `json:"expires,omitempty"`
}

// DefaultStatePath picks a writable location (Android: /data/local/tmp).
func DefaultStatePath() string {
	if st, err := os.Stat("/data/local/tmp"); err == nil && st.IsDir() {
		return "/data/local/tmp/mcpd-state.json"
	}
	if dir, err := os.UserConfigDir(); err == nil {
		return filepath.Join(dir, "wifi_mcp", "state.json")
	}
	return "mcpd-state.json"
}

// LoadInfo returns the endpoints saved by a previous run, if any.
func LoadInfo(path string) (Info, bool) {
	s := loadState(path)
	if s.Token == "" || s.Base == "" {
		return Info{}, false
	}
	info := Info{DeviceID: s.DeviceID, MCPURL: s.Base + "/mcp/" + s.Token, SSEURL: s.Base + "/sse/" + s.Token}
	if s.Expires != 0 {
		info.Expires = time.Unix(s.Expires, 0)
	}
	return info, true
}

func loadState(path string) State {
	var s State
	if b, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(b, &s)
	}
	return s
}

func saveState(path string, s State) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(s, "", " ")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
