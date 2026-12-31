package app

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadConfig(t *testing.T) {
	p := filepath.Join(t.TempDir(), "localdns.yaml")
	if err := os.WriteFile(p, []byte(`
listen:
  address: 127.0.0.1
  port: 5353
cache:
  max_ttl: 1h
upstreams:
  servers: ["1.1.1.1:53"]
  timeout: 2s
`), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := LoadConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen.Port != 5353 || c.Cache.MaxTTL.Std() != time.Hour || c.Upstreams.Timeout.Std() != 2*time.Second {
		t.Fatalf("got %+v", c)
	}
	if _, err := LoadConfig(p + ".missing"); err == nil {
		t.Error("a missing file was accepted")
	}
}

func TestBuiltInDefaults(t *testing.T) {
	c, err := LoadConfig("")
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen.Address != "127.0.0.1" || c.Listen.Port != 53 || c.Upstreams.Transport != "doh" || c.Redis.Address != "" || c.Upstreams.SOCKS5Proxy != "" {
		t.Errorf("got %+v", c)
	}
	if acl := mustCIDRs(c.ACL.Allow...); allowedIP(net.ParseIP("192.168.1.5"), acl) || !allowedIP(net.ParseIP("127.0.0.1"), acl) || !allowedIP(net.ParseIP("::1"), acl) || allowedIP(net.ParseIP("127.0.0.1"), nil) {
		t.Error("by default only this machine may ask")
	}
}

func TestShippedConfigsAreValid(t *testing.T) {
	files, _ := filepath.Glob("../../configs/*.yaml")
	if len(files) == 0 {
		t.Fatalf("found %v", files)
	}
	for _, f := range files {
		c, err := LoadConfig(f)
		if err != nil {
			t.Errorf("%s: %v", f, err)
		}
		if c.Tor || c.Upstreams.SOCKS5Proxy != "" || c.User != "nobody" {
			t.Errorf("%s: tor=%v user=%q", f, c.Tor, c.User)
		}
	}
}

func TestInvalidConfigs(t *testing.T) {
	for name, tc := range map[string]struct{ yaml, want string }{
		"typo":                  {"upstreams: {sevrers: [1.1.1.1]}", "sevrers"},
		"listen address":        {"listen: {address: my-host}", "listen.address"},
		"port":                  {"listen: {port: 70000}", "listen.port"},
		"duration":              {"cache: {max_ttl: 5 bananas}", "invalid duration"},
		"negative":              {"rate_limit: {burst: -1}", "rate_limit.burst"},
		"TTL order":             {"cache: {min_ttl: 2h, max_ttl: 1h}", "min_ttl"},
		"transport":             {"upstreams: {transport: carrier-pigeon}", "carrier-pigeon"},
		"scheme":                {"upstreams: {servers: [\"http://1.1.1.1/dns-query\"]}", "unsupported scheme"},
		"DoH without URL":       {"upstreams: {transport: doh, servers: [1.1.1.1]}", "DoH needs a URL"},
		"loop":                  {"upstreams: {servers: [\"127.0.0.1:53\"]}", "loop"},
		"loop, any address":     {"listen: {address: 0.0.0.0}\nupstreams: {servers: [\"127.0.0.1:53\"]}", "loop"},
		"bootstrap by name":     {"upstreams: {bootstrap: [dns.google]}", "bootstrap"},
		"proxy without DoH":     {"upstreams: {transport: udp, socks5_proxy: \"127.0.0.1:9050\"}", "bypass the proxy"},
		"proxy, one leak":       {"upstreams: {socks5_proxy: \"127.0.0.1:9050\", servers: [\"https://1.1.1.1/\", \"tls://1.1.1.1\"]}", "tls://1.1.1.1"},
		"proxy without port":    {"upstreams: {transport: doh, socks5_proxy: tor}", "host:port"},
		"remote Redis, plain":   {"redis: {address: \"192.168.1.9:6379\", password: x}", "tls: true"},
		"remote Redis, no pass": {"redis: {address: \"cache.lan:6379\", tls: true}", "password"},
		"relative cache file":   {"cache: {file: cache}", "full path"},
		"plain http list":       {"blocking: {lists: [\"http://x.example/list\"]}", "https://"},
		"forward to self":       {"forward: {corp.example: [127.0.0.1]}", "loop"},
		"forward to nobody":     {"forward: {corp.example: []}", "at least one server"},
		"forward past Tor":      {"tor: true\nupstreams: {transport: doh}\nforward: {corp.example: [9.9.9.9]}", "bypass the proxy"},
		"rebind domain":         {"rebind: {allow: [\"\"]}", "rebind.allow"},
		"Tor without DoH":       {"tor: true\nupstreams: {servers: [1.1.1.1]}", "bypass the proxy"},
		"ACL":                   {"acl: {allow: [everyone]}", "everyone"},
		"record address":        {"records: {a.home.arpa: {A: [\"fd00::1\"]}}", "invalid A value"},
		"record IPv4 as AAAA":   {"records: {a.home.arpa: {AAAA: [192.0.2.1]}}", "invalid AAAA value"},
		"record type":           {"records: {a.home.arpa: {MX: [x]}}", "unsupported type"},
		"CNAME and A":           {"records: {a.home.arpa: {CNAME: [b.test], A: [192.0.2.1]}}", "only record"},
		"duplicate name":        {"records: {a.home.arpa: {A: [192.0.2.1]}, A.home.arpa: {A: [192.0.2.2]}}", "twice"},
	} {
		_, err := parseConfig([]byte(tc.yaml))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want an error about %q", name, err, tc.want)
		}
	}
}

func TestParseUpstreams(t *testing.T) {
	for server, want := range map[string][3]string{
		"1.1.1.1":                          {"udp", "1.1.1.1:53", ""},
		"1.1.1.1:5353":                     {"udp", "1.1.1.1:5353", ""},
		"2606:4700:4700::1111":             {"udp", "[2606:4700:4700::1111]:53", ""},
		"[2606:4700:4700::1111]:53":        {"udp", "[2606:4700:4700::1111]:53", ""},
		"tcp://9.9.9.9":                    {"tcp", "9.9.9.9:53", ""},
		"tls://1.1.1.1":                    {"dot", "1.1.1.1:853", "1.1.1.1"},
		"tls://1.1.1.1#cloudflare-dns.com": {"dot", "1.1.1.1:853", "cloudflare-dns.com"},
		"https://dns.google/dns-query":     {"doh", "https://dns.google/dns-query", ""},
	} {
		c, err := parseConfig([]byte("upstreams: {servers: [\"" + server + "\"]}"))
		if err != nil {
			t.Errorf("%s: %v", server, err)
			continue
		}
		ups, _ := parseUpstreams(c)
		if got := [3]string{ups[0].transport, ups[0].addr, ups[0].serverName}; got != want {
			t.Errorf("%s: got %v, want %v", server, got, want)
		}
	}
}
