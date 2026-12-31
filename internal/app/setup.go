package app

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// DefaultTorProxy is where a standard Tor installation listens.
const DefaultTorProxy = "127.0.0.1:9050"

// SetSwitch turns a top-level setting ("tor" or "block_ads") on or off in the
// config file at path, creating the file if needed. Everything else in it,
// comments included, stays as it is.
func SetSwitch(path, key string, on bool) error {
	return setLine(path, key, fmt.Sprint(on))
}

// SetRemember saves the shortest time to keep answers, such as "1h".
func SetRemember(path, value string) error {
	d, err := time.ParseDuration(value)
	if err != nil || d < time.Second {
		return fmt.Errorf("%q is not a time such as 1h or 30m (at least 1s)", value)
	}
	return setLine(path, "remember", value)
}

// AddBlockList and RemoveBlockList change which lists are used.
func AddBlockList(path, source string) error {
	return changeBlockLists(path, func(lists []string) ([]string, error) {
		if slices.Contains(lists, source) {
			return nil, errors.New("this list is already in use")
		}
		return append(lists, source), nil
	})
}

func RemoveBlockList(path, source string) error {
	return changeBlockLists(path, func(lists []string) ([]string, error) {
		i := slices.Index(lists, source)
		if i < 0 {
			return nil, fmt.Errorf("%q is not in use; see: localdns lists", source)
		}
		return slices.Delete(lists, i, i+1), nil
	})
}

func changeBlockLists(path string, change func([]string) ([]string, error)) error {
	cfg := Config{BlockLists: []string{DefaultBlockList}}
	if _, err := os.Stat(path); err == nil {
		if cfg, err = LoadConfig(path); err != nil {
			return err
		}
	}
	lists, err := change(slices.Clone(cfg.BlockLists))
	if err != nil {
		return err
	}
	value, err := json.Marshal(lists) // a JSON list is also a YAML list
	if err != nil {
		return err
	}
	return setLine(path, "block_lists", string(value))
}

func setLine(path, key, value string) error {
	keyLine := regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(key) + `:.*$`)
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
	line := key + ": " + value
	var text string
	if keyLine.Match(old) {
		text = keyLine.ReplaceAllLiteralString(string(old), line)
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

// Setup asks how lookups should be sent and whether to block ads, and saves the
// answers. Nothing is saved unless both questions are answered.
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
	route, err := choose(lines, out, "Choose 1 or 2", current, "1", "2")
	if err != nil {
		return err
	}
	fmt.Fprint(out, "\nBlock ads and trackers on this computer? If a site breaks, add its domain to\n"+
		"blocking.allow, or run: sudo localdns block off\n\n")
	current = "n"
	if cfg.BlockAds {
		current = "y"
	}
	block, err := choose(lines, out, "Block them, y or n", current, "y", "n")
	if err != nil {
		return err
	}
	fmt.Fprintln(out)
	if err := ChooseBlocking(out, path, block == "y"); err != nil {
		return err
	}
	return ChooseTor(out, path, route == "2", hints)
}

// choose repeats a question until one of the options, or nothing, is entered.
func choose(lines *bufio.Scanner, out io.Writer, question, current string, options ...string) (string, error) {
	for {
		fmt.Fprintf(out, "%s [%s]: ", question, current)
		if !lines.Scan() {
			fmt.Fprintln(out)
			return "", errors.New("no answer, nothing changed")
		}
		answer := strings.ToLower(strings.TrimSpace(lines.Text()))
		if answer == "" {
			return current, nil
		}
		if slices.Contains(options, answer) {
			return answer, nil
		}
	}
}

// ChooseBlocking saves whether ads and trackers are blocked.
func ChooseBlocking(out io.Writer, path string, on bool) error {
	if err := SetSwitch(path, "block_ads", on); err != nil {
		return err
	}
	state := "off"
	if on {
		state = "on"
	}
	fmt.Fprintf(out, "Saved in %s: ad blocking is %s.\n", path, state)
	return nil
}

// ChooseTor saves the choice and, with hints, says what is left to do.
func ChooseTor(out io.Writer, path string, on, hints bool) error {
	if err := SetSwitch(path, "tor", on); err != nil {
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
			"On macOS, sudo localdns restart starts it after sudo localdns tor install, if you used the\n"+
			"downloaded installer. Otherwise: brew install tor && brew services start tor\n", cfg.Upstreams.SOCKS5Proxy)
	}
	return nil
}
