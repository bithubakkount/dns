package app

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// DefaultTorProxy is where a standard Tor installation listens.
const DefaultTorProxy = "127.0.0.1:9050"

var torLine = regexp.MustCompile(`(?m)^tor:.*$`)

// SetTor saves the Tor choice in the config file at path, creating the file if
// needed. Everything else in it, comments included, stays as it is.
func SetTor(path string, on bool) error {
	mode := os.FileMode(0o644)
	old, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if st, statErr := os.Stat(path); statErr == nil {
		mode = st.Mode().Perm()
	}
	if len(strings.TrimSpace(string(old))) == 0 {
		old = []byte("upstreams:\n  transport: doh\n")
	}
	line := fmt.Sprintf("tor: %t", on)
	var text string
	if torLine.Match(old) {
		text = torLine.ReplaceAllString(string(old), line)
	} else {
		text = line + "\n" + string(old)
	}
	if _, err := parseConfig([]byte(text)); err != nil {
		return fmt.Errorf("not saved, because the result would be invalid: %w", err)
	}

	// Replace the file in one step, so a crash cannot leave half of it.
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".localdns-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.WriteString(text)
	if err = errors.Join(err, tmp.Chmod(mode), tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Setup asks how lookups should be sent and saves the answer.
func Setup(in io.Reader, out io.Writer, path string, hints bool) error {
	cfg := Config{}
	if _, err := os.Stat(path); err == nil {
		if cfg, err = LoadConfig(path); err != nil {
			return err
		}
	}
	fmt.Fprint(out, "How should localdns send your lookups?\n\n"+
		"  1) Directly, encrypted. Fast. The DNS provider sees your address.\n"+
		"  2) Through Tor. Hides your address from the provider. New lookups are much\n"+
		"     slower, and nothing resolves while Tor is not running.\n\n")
	current := "1"
	if cfg.Tor {
		current = "2"
	}
	lines := bufio.NewScanner(in)
	for {
		fmt.Fprintf(out, "Choose 1 or 2 [%s]: ", current)
		if !lines.Scan() {
			fmt.Fprintln(out)
			return errors.New("no answer, nothing changed")
		}
		choice := strings.TrimSpace(lines.Text())
		if choice == "" {
			choice = current
		}
		if choice != "1" && choice != "2" {
			continue
		}
		return ChooseTor(out, path, choice == "2", hints)
	}
}

// ChooseTor saves the choice and, with hints, says what is left to do.
func ChooseTor(out io.Writer, path string, on, hints bool) error {
	if err := SetTor(path, on); err != nil {
		return err
	}
	if !on {
		fmt.Fprintf(out, "Saved in %s: direct, encrypted lookups.\n", path)
		return nil
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Saved in %s: lookups go through Tor.\n", path)
	if !hints {
		return nil
	}
	if conn, err := net.DialTimeout("tcp", cfg.Upstreams.SOCKS5Proxy, time.Second); err == nil {
		_ = conn.Close()
	} else {
		fmt.Fprintf(out, "Tor is NOT running at %s, and nothing will resolve until it is.\n"+
			"On macOS: brew install tor && brew services start tor\n", cfg.Upstreams.SOCKS5Proxy)
	}
	return nil
}
