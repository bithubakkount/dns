package app

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTorOption(t *testing.T) {
	const doh = "upstreams: {transport: doh}"
	on := func(c *Config) { c.Tor = true }
	for name, tc := range map[string]struct {
		yaml      string
		overrides []func(*Config)
		proxy     string
	}{
		"off by default":    {doh, nil, ""},
		"in the file":       {"tor: true\n" + doh, nil, DefaultTorProxy},
		"on the command":    {doh, []func(*Config){on}, DefaultTorProxy},
		"own proxy is kept": {"tor: true\nupstreams: {transport: doh, socks5_proxy: \"127.0.0.1:9150\"}", nil, "127.0.0.1:9150"},
		"turned off again":  {"tor: true\n" + doh, []func(*Config){func(c *Config) { c.Tor = false }}, ""},
	} {
		c, err := parseConfig([]byte(tc.yaml), tc.overrides...)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if c.Upstreams.SOCKS5Proxy != tc.proxy {
			t.Errorf("%s: proxy %q, want %q", name, c.Upstreams.SOCKS5Proxy, tc.proxy)
		}
		if tc.proxy != "" && c.Upstreams.Timeout.Std() < 5*time.Second {
			t.Errorf("%s: timeout %s is too short for Tor", name, c.Upstreams.Timeout.Std())
		}
	}
}

func TestSetTorKeepsTheRestOfTheFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "new", "localdns.yaml")
	if err := SetSwitch(p, "tor", true); err != nil {
		t.Fatal(err)
	}
	if c, err := LoadConfig(p); err != nil || !c.Tor {
		t.Fatalf("new file: %v %v", c.Tor, err)
	}

	original := "# my notes\nupstreams:\n  transport: doh # keep\nrecords:\n  nas.home.arpa: {A: [192.168.1.10]}\n"
	if err := os.WriteFile(p, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, on := range []bool{true, false, true} {
		if err := SetSwitch(p, "tor", on); err != nil {
			t.Fatal(err)
		}
		b, _ := os.ReadFile(p)
		if !strings.HasSuffix(string(b), original) || strings.Count(string(b), "tor:") != 1 {
			t.Fatalf("file is now:\n%s", b)
		}
		if c, err := LoadConfig(p); err != nil || c.Tor != on {
			t.Fatalf("tor=%v, want %v (%v)", c.Tor, on, err)
		}
	}
	if st, _ := os.Stat(p); st.Mode().Perm() != 0o600 {
		t.Errorf("permissions became %v", st.Mode())
	}

	// Plain UDP cannot go through Tor, so the file must stay as it was.
	udp := "upstreams: {transport: udp, servers: [1.1.1.1]}\n"
	_ = os.WriteFile(p, []byte(udp), 0o600)
	if err := SetSwitch(p, "tor", true); err == nil {
		t.Error("saved a configuration that cannot work")
	}
	if b, _ := os.ReadFile(p); string(b) != udp {
		t.Errorf("file is now:\n%s", b)
	}
}

func TestSetupQuestion(t *testing.T) {
	p := filepath.Join(t.TempDir(), "localdns.yaml")
	for _, tc := range []struct {
		input      string
		tor, block bool
	}{{"2\ny\n", true, true}, {"\n\n", true, true}, {"maybe\n1\nN\n", false, false}, {"\n\n", false, false}, {"1\nperhaps\ny\n", false, true}} {
		var out bytes.Buffer
		if err := Setup(strings.NewReader(tc.input), &out, p, true); err != nil {
			t.Fatal(err)
		}
		if c, err := LoadConfig(p); err != nil || c.Tor != tc.tor || c.BlockAds != tc.block {
			t.Errorf("after %q: tor=%v block=%v (%v)", tc.input, c.Tor, c.BlockAds, err)
		}
	}
	before, _ := os.ReadFile(p)
	if err := Setup(strings.NewReader("2\n"), &bytes.Buffer{}, p, true); err == nil {
		t.Error("stopped halfway, but it was accepted")
	}
	if after, _ := os.ReadFile(p); !bytes.Equal(before, after) {
		t.Error("stopped halfway, but something was saved")
	}
	var out bytes.Buffer
	if err := Setup(strings.NewReader("2\nn\n"), &out, p, false); err != nil || strings.Contains(out.String(), "brew") {
		t.Errorf("the installer starts Tor itself, but the user is told to: %v\n%s", err, out.String())
	}
	if err := Setup(strings.NewReader(""), &bytes.Buffer{}, p, true); err == nil {
		t.Error("no answer was taken as an answer")
	}
}
