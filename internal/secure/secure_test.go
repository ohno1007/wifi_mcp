package secure

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

// pipeConn is an in-memory MsgConn pair with optional tampering.
type pipeConn struct {
	in, out chan []byte
	tamper  func(i int, b []byte) []byte // applied to messages this side writes
	n       int
}

func pipePair() (*pipeConn, *pipeConn) {
	a, b := make(chan []byte, 4096), make(chan []byte, 4096)
	return &pipeConn{in: a, out: b}, &pipeConn{in: b, out: a}
}

func (p *pipeConn) WriteMsg(ctx context.Context, b []byte) error {
	b = append([]byte(nil), b...)
	if p.tamper != nil {
		b = p.tamper(p.n, b)
	}
	p.n++
	if b == nil {
		return nil // dropped
	}
	select {
	case p.out <- b:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (p *pipeConn) ReadMsg(ctx context.Context) ([]byte, error) {
	select {
	case b := <-p.in:
		return b, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func mustKey(t testing.TB) Key {
	t.Helper()
	k, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func ctx5(t testing.TB) context.Context {
	c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return c
}

// connect runs a full handshake; psk may be nil.
func connect(t testing.TB, psk []byte) (cli, srv *Conn) {
	t.Helper()
	sk := mustKey(t)
	a, b := pipePair()
	type res struct {
		c   *Conn
		p   []byte
		err error
	}
	ch := make(chan res, 1)
	go func() {
		c, p, err := Accept(ctx5(t), b, Config{Static: sk, PSK: psk, Prologue: []byte("test")}, []byte("hello-from-server"))
		ch <- res{c, p, err}
	}()
	cli, reply, err := Dial(ctx5(t), a, Config{PeerStatic: sk.Public[:], PSK: psk, Prologue: []byte("test")}, []byte("hello-from-client"))
	if err != nil {
		t.Fatal(err)
	}
	r := <-ch
	if r.err != nil {
		t.Fatal(r.err)
	}
	if string(reply) != "hello-from-server" || string(r.p) != "hello-from-client" {
		t.Fatalf("handshake payloads: %q / %q", reply, r.p)
	}
	return cli, r.c
}

func TestRoundTripBothDirections(t *testing.T) {
	for _, psk := range [][]byte{nil, bytes.Repeat([]byte{7}, 32)} {
		cli, srv := connect(t, psk)
		for _, msg := range []string{"", "x", strings.Repeat("hello ", 5000), `{"jsonrpc":"2.0","id":1,"method":"ping"}`} {
			for _, z := range []bool{false, true} {
				if err := cli.Send(ctx5(t), []byte(msg), z); err != nil {
					t.Fatal(err)
				}
				got, err := srv.Recv(ctx5(t))
				if err != nil || string(got) != msg {
					t.Fatalf("c→s psk=%v z=%v: %q err=%v", psk != nil, z, got, err)
				}
				if err := srv.Send(ctx5(t), []byte(msg), z); err != nil {
					t.Fatal(err)
				}
				if got, err = cli.Recv(ctx5(t)); err != nil || string(got) != msg {
					t.Fatalf("s→c: %q err=%v", got, err)
				}
			}
		}
	}
}

func TestLargeMessagesAreChunkedAndIntact(t *testing.T) {
	cli, srv := connect(t, nil)
	for _, size := range []int{maxChunk - 1, maxChunk, maxChunk + 1, 3*maxChunk + 17, 5 << 20} {
		for _, z := range []bool{false, true} {
			data := make([]byte, size)
			rand.Read(data)
			go cli.Send(ctx5(t), data, z)
			got, err := srv.Recv(ctx5(t))
			if err != nil || !bytes.Equal(got, data) {
				t.Fatalf("size %d z=%v: err=%v equal=%v", size, z, err, bytes.Equal(got, data))
			}
		}
	}
	if err := cli.Send(ctx5(t), make([]byte, MaxMessage+1), false); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversize send: %v", err)
	}
}

func TestWrongPeerKeyFails(t *testing.T) {
	real, imposter := mustKey(t), mustKey(t)
	a, b := pipePair()
	go func() { // a MITM that does not hold the real private key answers with whatever it can
		b.ReadMsg(ctx5(t))
		junk := make([]byte, 80)
		rand.Read(junk)
		b.WriteMsg(ctx5(t), junk)
	}()
	if _, _, err := Dial(ctx5(t), a, Config{PeerStatic: real.Public[:]}, nil); !errors.Is(err, ErrHandshake) {
		t.Fatalf("client must reject a server that does not hold the pinned key, got %v", err)
	}
	// and a responder with a different key cannot even read message 1
	a, b = pipePair()
	go Dial(ctx5(t), a, Config{PeerStatic: real.Public[:]}, nil)
	if _, _, err := Accept(ctx5(t), b, Config{Static: imposter}, nil); !errors.Is(err, ErrHandshake) {
		t.Fatalf("responder with the wrong key accepted message 1: %v", err)
	}
}

func TestWrongOrMissingPSKIsRejectedByResponder(t *testing.T) {
	sk := mustKey(t)
	good := bytes.Repeat([]byte{1}, 32)
	for name, psk := range map[string][]byte{"wrong": bytes.Repeat([]byte{2}, 32), "none": nil} {
		a, b := pipePair()
		errc := make(chan error, 1)
		go func() {
			_, _, err := Accept(ctx5(t), b, Config{Static: sk, PSK: good}, nil)
			errc <- err
		}()
		go Dial(ctx5(t), a, Config{PeerStatic: sk.Public[:], PSK: psk}, nil)
		if err := <-errc; !errors.Is(err, ErrHandshake) {
			t.Fatalf("%s PSK accepted: %v", name, err)
		}
	}
}

func TestPrologueMismatchFails(t *testing.T) {
	sk := mustKey(t)
	a, b := pipePair()
	errc := make(chan error, 1)
	go func() {
		_, _, err := Accept(ctx5(t), b, Config{Static: sk, Prologue: []byte("route-A")}, nil)
		errc <- err
	}()
	go Dial(ctx5(t), a, Config{PeerStatic: sk.Public[:], Prologue: []byte("route-B")}, nil)
	if err := <-errc; err == nil {
		t.Fatal("handshake bound to a different route must fail")
	}
}

func TestEveryTamperingIsDetected(t *testing.T) {
	cli, srv := connect(t, nil)
	var records [][]byte
	cli.Session().SealTo([]byte(strings.Repeat("secret-command ", 100)), false, func(r []byte) error { records = append(records, r); return nil })
	cli.Session().SealTo([]byte("second"), false, func(r []byte) error { records = append(records, r); return nil })
	if len(records) != 2 {
		t.Fatalf("records = %d", len(records))
	}
	// flip every single bit of the first record: none may be accepted
	for i := 0; i < len(records[0])*8; i++ {
		bad := append([]byte(nil), records[0]...)
		bad[i/8] ^= 1 << (i % 8)
		if _, _, err := srv.Session().Open(bad); !errors.Is(err, ErrAuth) {
			t.Fatalf("bit flip %d not detected: %v", i, err)
		}
	}
	// a failed record must not desynchronise: the genuine one still works…
	if m, done, err := srv.Session().Open(records[0]); err != nil || !done || !strings.HasPrefix(string(m), "secret-command") {
		t.Fatalf("genuine record rejected after forgeries: %v", err)
	}
	// …but a replay, or skipping ahead, is refused
	if _, _, err := srv.Session().Open(records[0]); !errors.Is(err, ErrAuth) {
		t.Fatalf("replay accepted: %v", err)
	}
	if _, _, err := srv.Session().Open(records[1][:len(records[1])-1]); !errors.Is(err, ErrAuth) {
		t.Fatalf("truncated record accepted: %v", err)
	}
}

func TestReorderAndDropAreDetected(t *testing.T) {
	cli, srv := connect(t, nil)
	var recs [][]byte
	for i := 0; i < 3; i++ {
		cli.Session().SealTo([]byte(fmt.Sprint("m", i)), false, func(r []byte) error { recs = append(recs, r); return nil })
	}
	if _, _, err := srv.Session().Open(recs[1]); !errors.Is(err, ErrAuth) { // dropped recs[0]
		t.Fatalf("gap not detected: %v", err)
	}
}

func TestCiphertextHidesPlaintext(t *testing.T) {
	cli, _ := connect(t, nil)
	marker := "TOP-SECRET-MARKER-0123456789"
	var wire []byte
	cli.Session().SealTo([]byte(`{"command":"echo `+marker+`"}`), true, func(r []byte) error { wire = append(wire, r...); return nil })
	cli.Session().SealTo([]byte(`{"command":"echo `+marker+`"}`), false, func(r []byte) error { wire = append(wire, r...); return nil })
	if bytes.Contains(wire, []byte(marker)) || bytes.Contains(wire, []byte("command")) {
		t.Fatal("plaintext visible on the wire")
	}
}

func TestCompressionContextTakeoverShrinksRepetitiveTraffic(t *testing.T) {
	cli, srv := connect(t, nil)
	logline := func(i int) string {
		return fmt.Sprintf("11-27 12:00:%02d.123  1234  1250 I ActivityManager: Start proc com.example.app%d for service pid=%d\n", i%60, i%7, 4000+i)
	}
	measure := func(name string, build func(i int) string, minRatio float64) {
		var plain, z, raw int
		for i := 0; i < 200; i++ {
			m := build(i)
			plain += len(m)
			cli.Session().SealTo([]byte(m), true, func(r []byte) error { z += len(r); return nil })
			srv.Session().SealTo([]byte(m), false, func(r []byte) error { raw += len(r); return nil })
		}
		ratio := float64(plain) / float64(z)
		t.Logf("%-28s plaintext=%7d  encrypted+deflate=%6d (%.1f%%, %.1f×)  encrypted only=%7d (+%.1f B/msg)",
			name, plain, z, 100*float64(z)/float64(plain), ratio, raw, float64(raw-plain)/200)
		if ratio < minRatio {
			t.Errorf("%s: compression ratio %.1f× < %.1f×", name, ratio, minRatio)
		}
		if over := float64(raw-plain) / 200; over > 40 {
			t.Errorf("%s: per-message overhead %.1f bytes", name, over)
		}
	}
	measure("small JSON-RPC (~190 B)", func(i int) string {
		return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"result":{"content":[{"type":"text","text":"exit_code: 0\\nduration_ms: %d\\n--- stdout ---\\nuid=0(root) gid=0(root) groups=0(root)\\n"}]}}`, i, i%9)
	}, 2)
	// below the threshold nothing is deflated, so such messages never grow
	var tiny int
	cli.Session().SealTo([]byte(strings.Repeat("a", minCompress-1)), true, func(r []byte) error { tiny += len(r); return nil })
	if want := 1 + binaryLen(minCompress-1) + (minCompress - 1) + tagLen; tiny != want {
		t.Errorf("sub-threshold message was not sent raw: %d bytes, want %d", tiny, want)
	}
	measure("logcat-style result (~4 KB)", func(i int) string {
		var b strings.Builder
		for j := 0; j < 40; j++ {
			b.WriteString(logline(i*40 + j))
		}
		return b.String()
	}, 10)
}

func binaryLen(n int) int { return len(binary.AppendUvarint(nil, uint64(n))) }

func TestMixedCompressedAndRawStayInSync(t *testing.T) {
	cli, srv := connect(t, nil)
	for i := 0; i < 300; i++ {
		msg := []byte(strings.Repeat(fmt.Sprintf("line %d ", i%13), 1+i%40))
		z := i%3 != 0 // interleave raw and deflated messages: decoder state must stay aligned
		var recs [][]byte
		cli.Session().SealTo(msg, z, func(r []byte) error { recs = append(recs, r); return nil })
		var got []byte
		for _, r := range recs {
			m, done, err := srv.Session().Open(r)
			if err != nil {
				t.Fatalf("msg %d: %v", i, err)
			}
			if done {
				got = m
			}
		}
		if !bytes.Equal(got, msg) {
			t.Fatalf("msg %d mismatch", i)
		}
	}
}

func TestRekeyKeepsBothSidesInSync(t *testing.T) {
	old := rekeyEvery
	rekeyEvery = 5
	defer func() { rekeyEvery = old }()
	cli, srv := connect(t, nil)
	for i := 0; i < 53; i++ { // crosses ten rekey boundaries in each direction
		msg := fmt.Sprintf("ping %d", i)
		if err := cli.Send(ctx5(t), []byte(msg), i%2 == 0); err != nil {
			t.Fatal(err)
		}
		if got, err := srv.Recv(ctx5(t)); err != nil || string(got) != msg {
			t.Fatalf("c→s %d: %q %v", i, got, err)
		}
		if err := srv.Send(ctx5(t), []byte(msg), true); err != nil {
			t.Fatal(err)
		}
		if got, err := cli.Recv(ctx5(t)); err != nil || string(got) != msg {
			t.Fatalf("s→c %d: %q %v", i, got, err)
		}
	}
}

func TestConcurrentSealKeepsMessagesContiguous(t *testing.T) {
	cli, srv := connect(t, nil)
	const writers, each = 8, 60
	var wg sync.WaitGroup
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < each; i++ {
				// big enough to need 3 records so interleaving would corrupt the stream
				m := bytes.Repeat([]byte(fmt.Sprintf("w%d-%d;", w, i)), 40000)
				if err := cli.Send(ctx5(t), m, i%2 == 0); err != nil {
					t.Error(err)
					return
				}
			}
		}(w)
	}
	seen := map[string]bool{}
	for n := 0; n < writers*each; n++ {
		m, err := srv.Recv(ctx5(t))
		if err != nil {
			t.Fatal(err)
		}
		tag, _, _ := strings.Cut(string(m), ";")
		if !bytes.Equal(m, bytes.Repeat([]byte(tag+";"), 40000)) {
			t.Fatalf("message %d corrupted/interleaved", n)
		}
		seen[tag] = true
	}
	wg.Wait()
	if len(seen) != writers*each {
		t.Fatalf("got %d distinct messages", len(seen))
	}
}

func TestMalformedAuthenticatedRecords(t *testing.T) {
	cli, srv := connect(t, nil)
	seal := func(pt []byte) []byte { // an authenticated peer misbehaving: bypass SealTo
		rec, err := cli.Session().send.Encrypt(nil, nil, pt)
		if err != nil {
			t.Fatal(err)
		}
		return rec
	}
	if _, _, err := srv.Session().Open(seal([]byte{0xF0, 1, 2})); !errors.Is(err, ErrMalformed) {
		t.Errorf("reserved flag bits: %v", err)
	}
	cli, srv = connect(t, nil)
	seal = func(pt []byte) []byte { rec, _ := cli.Session().send.Encrypt(nil, nil, pt); return rec }
	if _, _, err := srv.Session().Open(seal([]byte{flagLast, 5, 'a', 'b'})); !errors.Is(err, ErrMalformed) { // claims 5 bytes, has 2
		t.Errorf("length mismatch: %v", err)
	}
	cli, srv = connect(t, nil)
	seal = func(pt []byte) []byte { rec, _ := cli.Session().send.Encrypt(nil, nil, pt); return rec }
	if _, _, err := srv.Session().Open(seal([]byte{flagLast | flagZ, 20, 0xde, 0xad, 0xbe, 0xef})); !errors.Is(err, ErrMalformed) { // garbage deflate
		t.Errorf("garbage deflate: %v", err)
	}
	cli, srv = connect(t, nil)
	seal = func(pt []byte) []byte { rec, _ := cli.Session().send.Encrypt(nil, nil, pt); return rec }
	if _, _, err := srv.Session().Open(seal([]byte{flagLast, 0xff, 0xff, 0xff, 0xff, 0x7f})); !errors.Is(err, ErrMalformed) { // absurd length
		t.Errorf("huge length: %v", err)
	}
}

func TestPairingToken(t *testing.T) {
	dev := mustKey(t)
	secret, _ := NewSecret()
	p := Pairing{Secret: secret, DevicePub: dev.Public}
	q, err := ParseToken(p.Token())
	if err != nil || q != p || q.Route() != p.Route() || !bytes.Equal(q.PSK(), p.PSK()) {
		t.Fatalf("token round trip failed: %v", err)
	}
	if len(p.Route()) != 32 || bytes.Contains([]byte(p.Route()), secret[:]) {
		t.Fatalf("route %q", p.Route())
	}
	other := Pairing{Secret: func() [32]byte { s, _ := NewSecret(); return s }(), DevicePub: dev.Public}
	if other.Route() == p.Route() || bytes.Equal(other.PSK(), p.PSK()) {
		t.Fatal("different secrets must give different routes and PSKs")
	}
	if bytes.Equal(p.PSK(), []byte(p.Route())) {
		t.Fatal("route and psk must be independent")
	}
	for _, bad := range []string{"", "wms1_", "wms1_AAAA", "xyz_" + p.Token()[5:], p.Token() + "A"} {
		if _, err := ParseToken(bad); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
}

func TestKeyHelpers(t *testing.T) {
	k := mustKey(t)
	k2, err := KeyFromPrivate(k.Private[:])
	if err != nil || k2 != k {
		t.Fatal("KeyFromPrivate")
	}
	b, err := DecodeKey(EncodeKey(k.Public[:]))
	if err != nil || !bytes.Equal(b, k.Public[:]) {
		t.Fatal("encode/decode")
	}
	if _, err := DecodeKey("short"); err == nil {
		t.Fatal("short key accepted")
	}
	if !strings.HasPrefix(Fingerprint(k.Public[:]), "SHA256:") {
		t.Fatal("fingerprint")
	}
}

func BenchmarkSealOpen1KB(b *testing.B) {
	cli, srv := connect(b, nil)
	msg := bytes.Repeat([]byte(`{"jsonrpc":"2.0","id":1}`), 42)
	b.SetBytes(int64(len(msg)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		cli.Session().SealTo(msg, false, func(r []byte) error { _, _, err := srv.Session().Open(r); return err })
	}
}

func BenchmarkSealOpen1MBCompressible(b *testing.B) {
	cli, srv := connect(b, nil)
	msg := bytes.Repeat([]byte("11-27 12:00:01.123  1234  1250 I ActivityManager: Start proc\n"), 17000)
	b.SetBytes(int64(len(msg)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		cli.Session().SealTo(msg, true, func(r []byte) error { _, _, err := srv.Session().Open(r); return err })
	}
}
