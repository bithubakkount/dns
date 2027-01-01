package app

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// fakeMac imitates the macOS commands and records those that change something.
type fakeMac struct {
	dns     map[string]string // network service to DNS servers
	loaded  bool
	log     []string
	fail    string // command to fail
	lsof    string
	resolve map[string]bool

	tor, ownTor bool // the included one, the user's own one
	torLoads    int
}

func newFakeMac(t *testing.T) (*fakeMac, *Mac, *bytes.Buffer) {
	f := &fakeMac{
		dns:     map[string]string{"Wi-Fi": "There aren't any DNS Servers set on Wi-Fi.", "USB 10/100 LAN": "9.9.9.9\n2620:fe::fe"},
		resolve: map[string]bool{CheckName: true, "example.com": true},
	}
	out := &bytes.Buffer{}
	return f, &Mac{Out: out, previous: filepath.Join(t.TempDir(), "etc", "previous-dns"), plist: "/p", run: f.run, probe: f.probe}, out
}

func (f *fakeMac) probe(_ Config, name string) error {
	if f.loaded && f.resolve[name] {
		return nil
	}
	return errors.New("no answer")
}

func (f *fakeMac) run(name string, args ...string) (string, error) {
	cmd := name + " " + strings.Join(args, " ")
	if systemTools[name] == "" {
		panic(name + " has no full path")
	}
	if f.fail != "" && strings.HasPrefix(cmd, f.fail) {
		return "it broke", errors.New("exit 1")
	}
	if strings.Contains(cmd, ".tor") {
		switch args[0] {
		case "print":
			if !f.tor {
				return "", errors.New("not found")
			}
		case "bootstrap":
			f.tor = true
			f.torLoads++
		case "bootout":
			f.tor = false
		}
		return "", nil
	}
	switch args[0] {
	case "-nP":
		return f.lsof, nil
	case "print":
		if !f.loaded {
			return "", errors.New("not found")
		}
	case "-listallnetworkservices":
		return "An asterisk (*) denotes that a network service is disabled.\nUSB 10/100 LAN\nWi-Fi\n*Old Modem", nil
	case "-n":
		return "   route to: default\n  interface: en7\n      flags: <UP>", nil
	case "-listnetworkserviceorder":
		return "An asterisk (*) denotes that a network service is disabled.\n(1) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n\n(2) USB 10/100 LAN\n(Hardware Port: USB, Device: en7)", nil
	case "-getdnsservers":
		return f.dns[args[1]], nil
	case "-setdnsservers":
		f.dns[args[1]] = strings.Join(args[2:], "\n")
		f.log = append(f.log, "dns "+strings.Join(args[1:], " "))
	case "bootstrap":
		f.loaded = true
		f.log = append(f.log, "load")
	case "bootout":
		f.loaded = false
		f.log = append(f.log, "unload")
	case "enable", "disable", "kickstart", "kill":
		f.log = append(f.log, args[0])
	}
	return "", nil
}

func (f *fakeMac) want(t *testing.T, log ...string) {
	t.Helper()
	if !slices.Equal(f.log, log) {
		t.Fatalf("did %q, want %q", f.log, log)
	}
	f.log = nil
}

func macConfig(t *testing.T) Config {
	t.Helper()
	c, err := LoadConfig("")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestMacStartAndStop(t *testing.T) {
	f, m, _ := newFakeMac(t)
	cfg := macConfig(t)
	if err := m.Start(cfg, ""); err != nil {
		t.Fatal(err)
	}
	f.want(t, "enable", "load", "dns USB 10/100 LAN 127.0.0.1")
	if err := m.Start(cfg, ""); err != nil { // again: must not forget 9.9.9.9
		t.Fatal(err)
	}
	f.want(t, "enable")
	if err := m.Start(cfg, "Wi-Fi"); err != nil {
		t.Fatal(err)
	}
	f.want(t, "enable", "dns Wi-Fi 127.0.0.1")

	if err := m.Stop(cfg); err != nil {
		t.Fatal(err)
	}
	// The order is the point: working DNS first, then stop.
	f.want(t, "dns USB 10/100 LAN 9.9.9.9 2620:fe::fe", "dns Wi-Fi Empty", "unload", "disable")
	if _, err := os.Stat(m.previous); err == nil {
		t.Error("old settings are still remembered")
	}
	if err := m.Stop(cfg); err != nil {
		t.Fatal(err)
	}
	f.want(t, "disable")
}

func TestMacStartLeavesDNSAloneWhenItDoesNotWork(t *testing.T) {
	for _, broken := range []string{CheckName, "example.com"} {
		f, m, _ := newFakeMac(t)
		f.resolve[broken] = false
		if err := m.Start(macConfig(t), ""); err == nil || !strings.Contains(err.Error(), "left alone") {
			t.Errorf("%s: %v", broken, err)
		}
		f.want(t, "enable", "load")
	}
}

func TestMacStartNamesTheProgramInTheWay(t *testing.T) {
	const head = "COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\n"
	for lsof, want := range map[string]string{
		head + "Chrome 7 me 1u IPv4 0x1 0t0 UDP 10.0.0.2:5000->1.1.1.1:53\ndnsmasq 42 nobody 4u IPv4 0x1 0t0 UDP 127.0.0.1:53": "dnsmasq (process 42) already uses port 53",
		head + "named 9 root 4u IPv4 0x1 0t0 TCP *:53 (LISTEN)":                                                                "named (process 9)",
		head + "localdns 5 nobody 4u IPv4 0x1 0t0 UDP 127.0.0.1:53":                                                            "does not answer",
	} {
		f, m, _ := newFakeMac(t)
		f.resolve[CheckName], f.lsof = false, lsof
		if err := m.Start(macConfig(t), ""); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("got %v, want %q", err, want)
		}
	}
}

func TestMacStopKeepsRunningIfDNSCannotBeRestored(t *testing.T) {
	f, m, _ := newFakeMac(t)
	if err := m.Start(macConfig(t), ""); err != nil {
		t.Fatal(err)
	}
	f.log, f.fail = nil, "networksetup -setdnsservers"
	if err := m.Stop(macConfig(t)); err == nil {
		t.Error("no error")
	}
	f.want(t)
	if !f.loaded {
		t.Error("stopped although this Mac still needs it")
	}
}

// Without a record of what was there, automatic is what a new Mac has.
func TestMacStopWithoutRecord(t *testing.T) {
	f, m, _ := newFakeMac(t)
	f.loaded = true
	f.dns["Wi-Fi"] = "127.0.0.1"
	if err := m.Stop(macConfig(t)); err != nil {
		t.Fatal(err)
	}
	f.want(t, "dns Wi-Fi Empty", "unload", "disable")
}

func TestMacUninstall(t *testing.T) {
	f, m, _ := newFakeMac(t)
	dir := t.TempDir()
	tool, app := filepath.Join(dir, "localdns"), filepath.Join(dir, "localdns.app")
	put := func() {
		if err := errors.Join(os.WriteFile(tool, nil, 0o755), os.MkdirAll(filepath.Join(app, "Contents"), 0o755)); err != nil {
			t.Fatal(err)
		}
	}
	m.installed = []string{tool, app, filepath.Join(dir, "never-existed")}
	cfg := macConfig(t)
	put()
	if err := m.Start(cfg, "Wi-Fi"); err != nil {
		t.Fatal(err)
	}

	// The Mac still depends on localdns, so nothing may go.
	f.fail = "networksetup -setdnsservers"
	if m.Uninstall(cfg) == nil {
		t.Error("no error")
	}
	if _, err := os.Stat(tool); err != nil || !f.loaded {
		t.Errorf("removed although the DNS servers could not be restored: %v", err)
	}

	f.fail = ""
	if err := m.Uninstall(cfg); err != nil {
		t.Fatal(err)
	}
	left, _ := os.ReadDir(dir)
	if len(left) != 0 || f.loaded || f.dns["Wi-Fi"] == "127.0.0.1" {
		t.Errorf("left %v, running %v, DNS %q", left, f.loaded, f.dns["Wi-Fi"])
	}
}

func TestMacRestart(t *testing.T) {
	f, m, _ := newFakeMac(t)
	if err := m.Restart(macConfig(t)); err != nil {
		t.Fatal(err)
	}
	f.want(t) // a stopped localdns stays stopped
	f.loaded = true
	if err := m.Restart(macConfig(t)); err != nil {
		t.Fatal(err)
	}
	f.want(t, "kickstart")
}

func TestChangeBlockLists(t *testing.T) {
	p := filepath.Join(t.TempDir(), "localdns.yaml")
	original := "# notes\nupstreams: {transport: doh}\n"
	if err := os.WriteFile(p, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	lists := func() string {
		c, err := LoadConfig(p)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(c.BlockLists, " ")
	}
	const odd = "https://example.com/a?b=$1&c=\"d\"#e"
	for _, step := range []struct {
		change func(string, string) error
		source string
		want   string
		ok     bool
	}{
		{AddBlockList, odd, DefaultBlockList + " " + odd, true},
		{AddBlockList, odd, DefaultBlockList + " " + odd, false},
		{AddBlockList, "http://example.com/list", DefaultBlockList + " " + odd, false},
		{RemoveBlockList, DefaultBlockList, odd, true},
		{RemoveBlockList, DefaultBlockList, odd, false},
		{RemoveBlockList, odd, "", true},
		{AddBlockList, "/etc/my list", "/etc/my list", true},
	} {
		if err := step.change(p, step.source); (err == nil) != step.ok {
			t.Errorf("%s: %v", step.source, err)
		}
		if got := lists(); got != step.want {
			t.Errorf("after %s: %q, want %q", step.source, got, step.want)
		}
	}
	if b, _ := os.ReadFile(p); !strings.HasSuffix(string(b), original) {
		t.Errorf("the rest of the file changed:\n%s", b)
	}
}

func TestStatus(t *testing.T) {
	list := filepath.Join(t.TempDir(), "list")
	_ = os.WriteFile(list, []byte("ads.test\nads2.test\n"), 0o644)
	up := newUpstream(t, answerA("10.0.0.1"))
	s := startServer(t, fmt.Sprintf("block_ads: true\nblock_lists: [%q]", list), up.addr)
	if err := s.loadBlockLists(t.Context()); err != nil {
		t.Fatal(err)
	}
	st := GetStatus(s.cfg)
	if !st.Running || st.InUse || st.Tor || !st.BlockAds || st.Stats == nil ||
		len(st.Stats.BlockLists) != 1 || st.Stats.BlockLists[0].Domains != 2 {
		t.Errorf("got %+v", st)
	}
	var text, js bytes.Buffer
	PrintStatus(&text, st, false)
	PrintStatus(&js, st, true)
	if !strings.Contains(text.String(), "running:                yes") || !strings.Contains(js.String(), `"block_lists"`) {
		t.Errorf("%s\n%s", &text, &js)
	}
	if st := GetStatus(testConfig(t, "", up.addr)); st.Running || st.Stats != nil {
		t.Errorf("not running, but got %+v", st)
	}
}
