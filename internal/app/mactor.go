package app

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// The downloaded installer includes Tor's network program (not Tor Browser). It
// does nothing until someone installs it, and then runs only while localdns is
// on and set to use Tor. A Tor that is already there, such as Homebrew's, is
// used instead and never touched.
const (
	macTorService = "system/io.github.bithubakkount.localdns.tor"
	macTorPlist   = "/Library/LaunchDaemons/io.github.bithubakkount.localdns.tor.plist"
	macTorDir     = "/Library/PrivilegedHelperTools/localdns-tor"
	macTorData    = "/var/db/localdns-tor"
)

// torPlist runs Tor as nobody, as a client only, on this computer only.
const torPlist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>io.github.bithubakkount.localdns.tor</string>
  <key>ProgramArguments</key>
  <array>
    <string>%[1]s/tor</string>
    <string>--defaults-torrc</string><string>%[1]s/torrc</string>
    <string>-f</string><string>%[1]s/torrc</string>
    <string>--SocksPort</string><string>%[3]s</string>
    <string>--ClientOnly</string><string>1</string>
    <string>--DataDirectory</string><string>%[2]s</string>
    <string>--Log</string><string>notice file %[2]s/log</string>
  </array>
  <key>UserName</key><string>nobody</string>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>Umask</key><integer>63</integer>
</dict>
</plist>
`

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func listening(addr string) bool {
	conn, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// giveToNobody makes the folder private to the user that Tor runs as.
func giveToNobody(path string) error {
	u, err := user.Lookup("nobody")
	if err != nil {
		return err
	}
	uid, err1 := strconv.Atoi(u.Uid)
	gid, err2 := strconv.Atoi(u.Gid)
	if err := errors.Join(err1, err2); err != nil {
		return err
	}
	return os.Chown(path, uid, gid)
}

func (m *Mac) torLoaded() bool {
	_, err := m.run("launchctl", "print", macTorService)
	return err == nil
}

// InstallTor sets up the included Tor, switched off.
func (m *Mac) InstallTor() error {
	if !exists(filepath.Join(m.torDir, "tor")) {
		return errors.New("this copy of localdns does not include Tor. Get the installer from https://github.com/bithubakkount/dns/releases, or run: brew install tor")
	}
	if err := os.MkdirAll(m.torData, 0o700); err != nil {
		return err
	}
	if err := m.chown(m.torData); err != nil {
		return err
	}
	// Disabled first, or macOS would start it at the next boot.
	if out, err := m.run("launchctl", "disable", macTorService); err != nil {
		return fmt.Errorf("launchctl disable: %s", out)
	}
	if err := os.WriteFile(m.torPlist, fmt.Appendf(nil, torPlist, m.torDir, m.torData, DefaultTorProxy), 0o644); err != nil {
		return err
	}
	m.say("Tor is installed. It is off until you choose it: sudo localdns tor on && sudo localdns restart")
	return nil
}

// RemoveTor undoes InstallTor.
func (m *Mac) RemoveTor(cfg Config) error {
	if cfg.Tor {
		return errors.New("lookups go through Tor now. Switch that off first: sudo localdns tor off && sudo localdns restart")
	}
	if err := m.stopTor(); err != nil {
		return err
	}
	if err := errors.Join(os.RemoveAll(m.torPlist), os.RemoveAll(m.torData)); err != nil {
		return err
	}
	m.say("Tor is removed")
	return nil
}

// syncTor starts or stops the included Tor, as the settings need. Without it
// installed there is nothing to do.
func (m *Mac) syncTor(cfg Config) error {
	if !exists(m.torPlist) {
		return nil
	}
	if !cfg.Tor || cfg.Upstreams.SOCKS5Proxy != DefaultTorProxy {
		return m.stopTor()
	}
	if m.torLoaded() || m.listening(DefaultTorProxy) {
		return nil // the second is someone's own Tor
	}
	if out, err := m.run("launchctl", "enable", macTorService); err != nil {
		return fmt.Errorf("launchctl enable: %s", out)
	}
	if err := m.load(m.torPlist, m.torLoaded); err != nil {
		return err
	}
	for range 30 {
		if m.listening(DefaultTorProxy) {
			return nil
		}
		time.Sleep(m.pause)
	}
	reason := "it wrote no log"
	if b, err := os.ReadFile(filepath.Join(m.torData, "log")); err == nil {
		lines := strings.Split(strings.TrimSpace(string(b)), "\n")
		reason = strings.Join(lines[max(0, len(lines)-3):], "\n")
	}
	_ = m.stopTor() // or macOS would try forever
	return fmt.Errorf("Tor does not start:\n%s", reason)
}

func (m *Mac) stopTor() error {
	if !exists(m.torPlist) {
		return nil
	}
	if m.torLoaded() {
		if out, err := m.run("launchctl", "bootout", macTorService); err != nil {
			return fmt.Errorf("launchctl bootout: %s", out)
		}
	}
	if out, err := m.run("launchctl", "disable", macTorService); err != nil {
		return fmt.Errorf("launchctl disable: %s", out)
	}
	return nil
}
