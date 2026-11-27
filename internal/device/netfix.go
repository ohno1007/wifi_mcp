package device

import (
	"context"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"time"
)

// FixNetwork makes a static Go binary behave on Android, where there is no
// /etc/resolv.conf (Go would then ask 127.0.0.1:53 and every lookup fails) and
// the CA bundle lives in /system/etc/security/cacerts.
// extraDNS (from --dns) is tried first. Returns the DNS servers in use, if the
// resolver was replaced.
func FixNetwork(extraDNS []string) []string {
	if os.Getenv("SSL_CERT_DIR") == "" && os.Getenv("SSL_CERT_FILE") == "" {
		if _, err := os.Stat("/etc/ssl/certs"); err != nil {
			if _, err := os.Stat("/system/etc/security/cacerts"); err == nil {
				_ = os.Setenv("SSL_CERT_DIR", "/system/etc/security/cacerts:/data/misc/user/0/cacerts-added")
			}
		}
	}

	_, resolvErr := os.Stat("/etc/resolv.conf")
	if resolvErr == nil && len(extraDNS) == 0 {
		return nil
	}
	servers := append([]string(nil), extraDNS...)
	servers = append(servers, androidDNS()...)
	servers = append(servers, "223.5.5.5", "119.29.29.29", "8.8.8.8", "1.1.1.1") // last resort
	servers = dedupe(servers)

	var next atomic.Uint32
	d := &net.Dialer{Timeout: 3 * time.Second}
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		// Go thinks it is talking to its (bogus) default nameserver; we rotate
		// through the real ones so each retry hits a different server.
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			s := servers[int(next.Add(1)-1)%len(servers)]
			return d.DialContext(ctx, network, net.JoinHostPort(s, "53"))
		},
	}
	return servers
}

func androidDNS() []string {
	var out []string
	for _, k := range []string{"net.dns1", "net.dns2", "net.dns3", "net.dns4",
		"dhcp.wlan0.dns1", "dhcp.wlan0.dns2", "dhcp.eth0.dns1", "dhcp.rmnet0.dns1"} {
		b, err := exec.Command("getprop", k).Output()
		if err != nil {
			if _, lerr := exec.LookPath("getprop"); lerr != nil {
				break // not Android
			}
			continue
		}
		if ip := net.ParseIP(strings.TrimSpace(string(b))); ip != nil {
			out = append(out, ip.String())
		}
	}
	return out
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	out := in[:0]
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
