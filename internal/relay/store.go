package relay

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/ohno1007/wifi_mcp/internal/secure"
)

// Record is a registered device. Only SHA-256 hashes of its credentials are
// stored, so a leaked data file cannot be turned into working MCP URLs.
type Record struct {
	ID         string            `json:"id"`
	Name       string            `json:"name"`
	Meta       map[string]string `json:"meta,omitempty"`
	SecretHash string            `json:"secret_hash"`
	TokenHash  string            `json:"token_hash"`
	Created    int64             `json:"created"`
	Expires    int64             `json:"expires,omitempty"` // unix seconds, 0 = never
	Route      string            `json:"route,omitempty"`   // E2E route id bridges connect to
	LastSeen   int64             `json:"last_seen"`
}

// Expired reports whether the MCP token is past its lifetime.
func (r Record) Expired(now time.Time) bool { return r.Expires != 0 && now.Unix() >= r.Expires }

type storeFile struct {
	EnrollKey string   `json:"enroll_key,omitempty"`
	StaticKey string   `json:"static_key,omitempty"` // relay's X25519 private key (base64url)
	Devices   []Record `json:"devices"`
}

// Store keeps device records in memory and (optionally) in a JSON file.
type Store struct {
	path      string
	mu        sync.RWMutex
	enrollKey string
	static    secure.Key
	hasStatic bool
	byRoute   map[string]*Record
	byID      map[string]*Record
	bySecret  map[string]*Record
	byToken   map[string]*Record
	dirty     bool
}

func hashStr(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func randString(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// OpenStore loads path (created on first write). An empty path means memory only.
func OpenStore(path string) (*Store, error) {
	s := &Store{path: path, byID: map[string]*Record{}, bySecret: map[string]*Record{}, byToken: map[string]*Record{}, byRoute: map[string]*Record{}}
	if path == "" {
		return s, nil
	}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	var f storeFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, err
	}
	s.enrollKey = f.EnrollKey
	if f.StaticKey != "" {
		raw, err := secure.DecodeKey(f.StaticKey)
		if err != nil {
			return nil, fmt.Errorf("%s: bad static_key: %w", path, err)
		}
		if s.static, err = secure.KeyFromPrivate(raw); err != nil {
			return nil, err
		}
		s.hasStatic = true
	}
	for i := range f.Devices {
		s.index(&f.Devices[i])
	}
	return s, nil
}

func (s *Store) index(r *Record) {
	s.byID[r.ID] = r
	s.bySecret[r.SecretHash] = r
	s.byToken[r.TokenHash] = r
	if r.Route != "" {
		s.byRoute[r.Route] = r
	}
}

func (s *Store) persistLocked() error {
	s.dirty = false
	if s.path == "" {
		return nil
	}
	f := storeFile{EnrollKey: s.enrollKey}
	if s.hasStatic {
		f.StaticKey = secure.EncodeKey(s.static.Private[:])
	}
	for _, r := range s.byID {
		f.Devices = append(f.Devices, *r)
	}
	sort.Slice(f.Devices, func(i, j int) bool { return f.Devices[i].Created < f.Devices[j].Created })
	data, err := json.MarshalIndent(f, "", " ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

// StaticKey returns the relay's long-term X25519 key, creating and saving it
// on first use. Devices pin its public half.
func (s *Store) StaticKey() (secure.Key, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.hasStatic {
		k, err := secure.GenerateKey()
		if err != nil {
			return secure.Key{}, err
		}
		s.static, s.hasStatic = k, true
		if err := s.persistLocked(); err != nil {
			return secure.Key{}, err
		}
	}
	return s.static, nil
}

// SetRoute registers the E2E route of device id. A route already owned by a
// different device is refused, so nobody can squat on someone else's address.
func (s *Store) SetRoute(id, route string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.byID[id]
	if r == nil {
		return errors.New("unknown device")
	}
	if o := s.byRoute[route]; o != nil && o.ID != id {
		return errors.New("route already registered by another device")
	}
	if r.Route == route {
		return nil
	}
	if r.Route != "" {
		delete(s.byRoute, r.Route)
	}
	r.Route = route
	s.byRoute[route] = r
	return s.persistLocked()
}

// LookupRoute finds the device behind an E2E route.
func (s *Store) LookupRoute(route string) (Record, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if r := s.byRoute[route]; r != nil {
		return *r, true
	}
	return Record{}, false
}

// EnrollKey returns the shared secret devices need to register.
func (s *Store) EnrollKey() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.enrollKey
}

// SetEnrollKey changes and persists the enroll key.
func (s *Store) SetEnrollKey(k string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.enrollKey = k
	return s.persistLocked()
}

// LookupToken finds the device owning an MCP token.
func (s *Store) LookupToken(tok string) (Record, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if r := s.byToken[hashStr(tok)]; r != nil {
		return *r, true
	}
	return Record{}, false
}

// LookupSecret finds the device owning a device secret.
func (s *Store) LookupSecret(sec string) (Record, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if r := s.bySecret[hashStr(sec)]; r != nil {
		return *r, true
	}
	return Record{}, false
}

func expiry(ttl time.Duration) int64 {
	if ttl <= 0 {
		return 0
	}
	return time.Now().Add(ttl).Unix()
}

// Create registers a new device and returns its secret and first MCP token.
func (s *Store) Create(name string, meta map[string]string, ttl time.Duration) (rec Record, secret, token string) {
	secret, token = "dsk_"+randString(32), "mcp_"+randString(32)
	rec = Record{
		ID: randHex(6), Name: name, Meta: meta,
		SecretHash: hashStr(secret), TokenHash: hashStr(token),
		Created: time.Now().Unix(), LastSeen: time.Now().Unix(), Expires: expiry(ttl),
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.index(&rec)
	_ = s.persistLocked()
	return rec, secret, token
}

// Rotate issues a new MCP token for id, invalidating the old URL.
func (s *Store) Rotate(id string, ttl time.Duration) (Record, string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.byID[id]
	if r == nil {
		return Record{}, "", false
	}
	delete(s.byToken, r.TokenHash)
	token := "mcp_" + randString(32)
	r.TokenHash, r.Expires = hashStr(token), expiry(ttl)
	s.byToken[r.TokenHash] = r
	_ = s.persistLocked()
	return *r, token, true
}

// Touch records a successful connection.
func (s *Store) Touch(id, name string, meta map[string]string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r := s.byID[id]; r != nil {
		r.LastSeen = time.Now().Unix()
		if name != "" {
			r.Name = name
		}
		if meta != nil {
			r.Meta = meta
		}
		s.dirty = true
	}
}

// Get returns a copy of the record.
func (s *Store) Get(id string) (Record, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if r := s.byID[id]; r != nil {
		return *r, true
	}
	return Record{}, false
}

// List returns all records, oldest first.
func (s *Store) List() []Record {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Record, 0, len(s.byID))
	for _, r := range s.byID {
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created < out[j].Created })
	return out
}

// Prune forgets devices not seen for olderThan whose id is not protected by keep.
func (s *Store) Prune(olderThan time.Duration, keep func(id string) bool) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	cut, n := time.Now().Add(-olderThan).Unix(), 0
	for id, r := range s.byID {
		if r.LastSeen < cut && !keep(id) {
			delete(s.byID, id)
			delete(s.bySecret, r.SecretHash)
			delete(s.byToken, r.TokenHash)
			delete(s.byRoute, r.Route)
			n++
		}
	}
	if n > 0 {
		_ = s.persistLocked()
	}
	return n
}

// Flush writes pending LastSeen updates.
func (s *Store) Flush() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.dirty {
		return nil
	}
	return s.persistLocked()
}
