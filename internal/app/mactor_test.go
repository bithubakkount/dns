package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func withTor(t *testing.T, f *fakeMac, m *Mac) {
	t.Helper()
	dir := t.TempDir()
	m.torDir, m.torData, m.torPlist = filepath.Join(dir, "bin"), filepath.Join(dir, "data"), filepath.Join(dir, "x.tor.plist")
	m.chown = func(string) error { return nil }
	m.listening = func(string) bool { return f.tor || f.ownTor }
	if err := os.MkdirAll(m.torDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(m.torDir, "tor"), nil, 0o755); err != nil {
		t.Fatal(err)
	}
}

func torConfig(t *testing.T, on bool) Config {
	c, err := LoadConfig("", func(c *Config) { c.Tor = on })
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// Included, but it must not run before someone installs it and turns it on.
func TestIncludedTorOnlyRunsWhenChosen(t *testing.T) {
	f, m, _ := newFakeMac(t)
	withTor(t, f, m)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(m.Start(torConfig(t, false), "Wi-Fi"))
	if f.torLoads != 0 || exists(m.torPlist) {
		t.Fatal("Tor was set up without asking")
	}
	must(m.InstallTor())
	must(m.Restart(torConfig(t, false)))
	if f.torLoads != 0 {
		t.Fatal("installing Tor or restarting started it")
	}
	b, _ := os.ReadFile(m.torPlist)
	for _, want := range []string{"<string>127.0.0.1:9050</string>", "<key>UserName</key><string>nobody</string>", "ClientOnly", m.torDir + "/tor"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("%q is missing in\n%s", want, b)
		}
	}

	must(m.Restart(torConfig(t, true)))
	if !f.tor {
		t.Fatal("Tor does not run although it was chosen")
	}
	must(m.Restart(torConfig(t, true)))
	if f.torLoads != 1 {
		t.Errorf("started %d times", f.torLoads)
	}
	if m.RemoveTor(torConfig(t, true)) == nil || !f.tor {
		t.Error("Tor was removed while in use")
	}
	must(m.Stop(torConfig(t, true)))
	if f.tor {
		t.Error("Tor still runs after localdns stopped")
	}
	must(m.Start(torConfig(t, true), "Wi-Fi"))
	must(m.Restart(torConfig(t, false)))
	if f.tor {
		t.Error("Tor still runs after it was switched off")
	}
	must(m.RemoveTor(torConfig(t, false)))
	if exists(m.torPlist) || exists(m.torData) {
		t.Error("something is left")
	}
}

func TestTorThatDoesNotStartIsStoppedAndExplained(t *testing.T) {
	f, m, _ := newFakeMac(t)
	withTor(t, f, m)
	m.listening = func(string) bool { return false }
	if err := m.InstallTor(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(m.torData, "log"), []byte("a\nb\nc\nthe reason\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := m.Start(torConfig(t, true), "Wi-Fi")
	if err == nil || !strings.Contains(err.Error(), "the reason") || f.tor {
		t.Errorf("got %v, still running: %v", err, f.tor)
	}
	if f.dns["Wi-Fi"] == "127.0.0.1" {
		t.Error("the DNS settings changed")
	}
}

func TestOwnTorIsLeftAlone(t *testing.T) {
	f, m, _ := newFakeMac(t)
	withTor(t, f, m)
	f.ownTor = true // such as Homebrew's
	if err := m.InstallTor(); err != nil {
		t.Fatal(err)
	}
	if err := m.Start(torConfig(t, true), "Wi-Fi"); err != nil || f.torLoads != 0 {
		t.Errorf("%v, started %d times", err, f.torLoads)
	}
	if err := m.Uninstall(torConfig(t, true)); err != nil || !f.ownTor {
		t.Error(err)
	}
}

func TestInstallTorNeedsItsFiles(t *testing.T) {
	f, m, _ := newFakeMac(t)
	withTor(t, f, m)
	_ = os.RemoveAll(m.torDir)
	if err := m.InstallTor(); err == nil || !strings.Contains(err.Error(), "does not include Tor") {
		t.Errorf("got %v", err)
	}
}
