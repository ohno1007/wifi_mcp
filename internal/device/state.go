package device

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/ohno1007/wifi_mcp/internal/secure"
)

// State is what a device remembers between runs so its addresses stay stable.
type State struct {
	Server   string `json:"server"`
	DeviceID string `json:"device_id"`
	Secret   string `json:"secret"` // proves identity to the relay; never printed
	Token    string `json:"token"`  // secret part of the plain-HTTP MCP URL (only used when the relay allows it)
	Base     string `json:"base"`   // URL prefix the token is served under
	Expires  int64  `json:"expires,omitempty"`

	// End-to-end identity. These belong to the device, not to a relay: they
	// survive a change of server (only the printed address changes).
	StaticKey string `json:"static_key,omitempty"` // X25519 private key, base64url
	E2ESecret string `json:"e2e_secret,omitempty"` // pairing secret, base64url; rotating it invalidates every address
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

// LoadInfo returns the addresses saved by a previous run, if any.
func LoadInfo(path string) (Info, bool) {
	s := loadState(path)
	if s.Base == "" {
		return Info{}, false
	}
	info := Info{DeviceID: s.DeviceID}
	if s.StaticKey != "" && s.E2ESecret != "" {
		priv, e1 := secure.DecodeKey(s.StaticKey)
		sec, e2 := secure.DecodeKey(s.E2ESecret)
		if k, e3 := secure.KeyFromPrivate(priv); e1 == nil && e2 == nil && e3 == nil {
			p := secure.Pairing{DevicePub: k.Public}
			copy(p.Secret[:], sec)
			info.E2EAddress = e2eAddress(s.Base, p.Token())
		}
	}
	if s.Token != "" {
		info.MCPURL, info.SSEURL = s.Base+"/mcp/"+s.Token, s.Base+"/sse/"+s.Token
	}
	if s.Expires != 0 {
		info.Expires = time.Unix(s.Expires, 0)
	}
	return info, info.E2EAddress != "" || info.MCPURL != ""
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
