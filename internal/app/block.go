package app

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"runtime/debug"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

// DefaultBlockList is a widely used, MIT-licensed list of ad and tracker hosts.
const DefaultBlockList = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"

const maxBlockListBytes = 64 << 20

type nameSet map[string]struct{}

func newNameSet(names []string) nameSet {
	set := make(nameSet, len(names))
	for _, n := range names {
		set[normalizeName(strings.TrimPrefix(n, "*."))] = struct{}{}
	}
	return set
}

// hashSet holds the downloaded names as sorted 64-bit hashes. A million names
// take 8 MB this way, and about 90 MB as text. Two names share a hash with
// a chance of about one in 10^13 per lookup.
type hashSet []uint64

func nameHash(name string) uint64 {
	sum := sha256.Sum256([]byte(name))
	return binary.BigEndian.Uint64(sum[:])
}

func (h hashSet) has(name string) bool {
	_, ok := slices.BinarySearch(h, nameHash(name))
	return ok
}

// sorted also removes duplicates and spare room.
func (h hashSet) sorted() hashSet {
	slices.Sort(h)
	return slices.Clone(slices.Compact(h))
}

// blocker decides which names are refused. A listed name covers its subdomains.
type blocker struct {
	allow, block nameSet
	listed       atomic.Pointer[hashSet] // downloaded, replaced as a whole
	lists        atomic.Pointer[[]ListStats]
}

// ListStats is the outcome of the last time a block list was loaded.
type ListStats struct {
	Source  string `json:"source"`
	Domains int    `json:"domains"`
	Error   string `json:"error,omitempty"`
}

func newBlocker(c Config) *blocker {
	b := &blocker{allow: newNameSet(c.Blocking.Allow), block: newNameSet(c.Blocking.Block)}
	b.listed.Store(&hashSet{})
	b.lists.Store(&[]ListStats{})
	return b
}

func (b *blocker) size() int { return len(*b.listed.Load()) + len(b.block) }

// verdict looks for the most specific rule about name. An allow rule wins over
// a block rule for the same name.
func (b *blocker) verdict(name string) (blocked, allowed bool) {
	listed := *b.listed.Load()
	for name = normalizeName(name); name != ""; {
		if _, ok := b.allow[name]; ok {
			return false, true
		}
		if _, ok := b.block[name]; ok {
			return true, false
		}
		if listed.has(name) {
			return true, false
		}
		_, name, _ = strings.Cut(name, ".")
	}
	return false, false
}

// parseBlockList reads hosts files, plain lists of domains and the simple
// "||domain^" rules of ad blocker lists. It skips whatever it does not know.
func parseBlockList(r io.Reader, add func(name string)) error {
	lines := bufio.NewScanner(r)
	lines.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for lines.Scan() {
		line, _, _ := strings.Cut(lines.Text(), "#")
		fields := strings.Fields(line)
		if len(fields) == 0 || strings.HasPrefix(fields[0], "!") {
			continue
		}
		if net.ParseIP(fields[0]) != nil {
			fields = fields[1:]
		} else if len(fields) > 1 {
			continue
		}
		for _, name := range fields {
			if rule, ok := strings.CutPrefix(name, "||"); ok {
				if name, ok = strings.CutSuffix(rule, "^"); !ok {
					continue // has options, so it does not cover the whole domain
				}
			}
			name = normalizeName(strings.TrimPrefix(name, "*."))
			// A name without a dot would block a whole top-level domain.
			if !strings.Contains(name, ".") || strings.ContainsAny(name, "/*|^$@:") || net.ParseIP(name) != nil {
				continue
			}
			if _, ok := dns.IsDomainName(name); ok {
				add(name)
			}
		}
	}
	return lines.Err()
}

func (s *Server) readBlockList(ctx context.Context, source string) ([]byte, error) {
	if !strings.HasPrefix(source, "https://") {
		return os.ReadFile(source)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if err != nil {
		return nil, err
	}
	// The same client as for DoH: it follows the Tor setting and does not
	// depend on this resolver to find the server.
	resp, err := s.listClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBlockListBytes+1))
	if err == nil && len(b) > maxBlockListBytes {
		err = errors.New("list is too big")
	}
	return b, err
}

// loadBlockLists replaces the downloaded names. If a list fails, names already
// in use stay in use; if there are none yet, the lists that did load are used.
func (s *Server) loadBlockLists(ctx context.Context) error {
	var all hashSet
	var errs []error
	stats := []ListStats{}
	for _, source := range s.cfg.BlockLists {
		var one hashSet
		b, err := s.readBlockList(ctx, source)
		if err == nil {
			err = parseBlockList(bytes.NewReader(b), func(name string) { one = append(one, nameHash(name)) })
			one = one.sorted()
		}
		if err == nil && len(one) == 0 {
			err = errors.New("no domains found in it")
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", source, err))
			stats = append(stats, ListStats{Source: source, Error: err.Error()})
			continue
		}
		stats = append(stats, ListStats{Source: source, Domains: len(one)})
		all = append(all, one...)
	}
	s.blocker.lists.Store(&stats)
	if len(errs) == 0 || len(*s.blocker.listed.Load()) == 0 {
		all = all.sorted()
		s.blocker.listed.Store(&all)
	}
	debug.FreeOSMemory() // the text of the lists is no longer needed
	return errors.Join(errs...)
}

// savedLists is the copy of the block lists kept across restarts. Without it
// every restart, so every changed setting, would download them again and leave
// ads unblocked meanwhile.
type savedLists struct {
	Sources []string
	Loaded  time.Time
	Stats   []ListStats
	Hashes  hashSet
}

func (s *Server) restoreBlockLists() {
	var saved savedLists
	if err := s.listFile.load(&saved); err != nil {
		s.logger.Warn("block lists will be downloaded again", "error", err)
		return
	}
	if !slices.Equal(saved.Sources, s.cfg.BlockLists) || len(saved.Hashes) == 0 {
		return
	}
	set := saved.Hashes.sorted()
	s.blocker.listed.Store(&set)
	s.blocker.lists.Store(&saved.Stats)
	s.listsLoaded = saved.Loaded
}

func (s *Server) saveBlockLists() {
	if s.listFile == nil {
		return
	}
	saved := savedLists{Sources: s.cfg.BlockLists, Loaded: time.Now(), Stats: *s.blocker.lists.Load(), Hashes: *s.blocker.listed.Load()}
	if err := s.listFile.save(saved); err != nil {
		s.logger.Warn("could not save the block lists", "error", err)
	}
}

// keepBlockLists loads the lists and refreshes them until ctx ends.
func (s *Server) keepBlockLists(ctx context.Context) {
	retry := 10 * time.Second
	if fresh := s.cfg.Blocking.Refresh.Std() - time.Since(s.listsLoaded); fresh > 0 && s.blocker.size() > 0 {
		select {
		case <-ctx.Done():
			return
		case <-time.After(min(fresh, s.cfg.Blocking.Refresh.Std())):
		}
	}
	for {
		loadCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		err := s.loadBlockLists(loadCtx)
		cancel()
		wait := s.cfg.Blocking.Refresh.Std()
		if err == nil {
			s.logger.Info("block lists loaded", "domains", s.blocker.size())
			s.saveBlockLists()
			retry = 10 * time.Second
		} else if ctx.Err() == nil {
			s.logger.Warn("block list not loaded", "error", err, "retry_in", retry.String(), "domains_in_use", s.blocker.size())
			wait = min(retry, wait)
			retry = min(2*retry, time.Hour)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// blockedReply gives an address that leads nowhere. Browsers give up on it at
// once, where some keep retrying after an error.
func blockedReply(r *dns.Msg) *dns.Msg {
	q := r.Question[0]
	m := new(dns.Msg)
	m.SetReply(r)
	switch q.Qtype {
	case dns.TypeA:
		m.Answer = []dns.RR{localRR(q.Name, dns.TypeA, "0.0.0.0")}
	case dns.TypeAAAA:
		m.Answer = []dns.RR{localRR(q.Name, dns.TypeAAAA, "::")}
	}
	return m
}

// hidesBlocked reports whether an answer leads to a blocked name through an
// alias, which is how some trackers pose as part of the site itself.
func (s *Server) hidesBlocked(msg *dns.Msg) bool {
	for _, rr := range msg.Answer {
		if c, ok := rr.(*dns.CNAME); ok {
			if blocked, _ := s.blocker.verdict(c.Target); blocked {
				return true
			}
		}
	}
	return false
}
