package app

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"slices"
	"time"

	"github.com/miekg/dns"
)

// DonationNote is shown to people who run localdns in a terminal.
const DonationNote = `
localdns is a personal project. All rights reserved. If it is useful to you, please consider
donating Bitcoin: bc1qe4cqw40y9uyaa666kk2ntga4a4hj32628ttgj5
Use at your own risk.

`

// Doctor tests each link between a program on this machine and the upstreams,
// writes what it finds to w, and reports whether everything works.
func Doctor(w io.Writer, cfg Config, configPath string) bool {
	healthy := true
	ok := func(format string, a ...any) { fmt.Fprintf(w, "  ok    "+format+"\n", a...) }
	note := func(format string, a ...any) { fmt.Fprintf(w, "  note  "+format+"\n", a...) }
	fail := func(fix, format string, a ...any) {
		healthy = false
		fmt.Fprintf(w, "  FAIL  "+format+"\n", a...)
		fmt.Fprintf(w, "        -> %s\n", fix)
	}
	if configPath == "" {
		configPath = "built-in defaults"
	}
	fmt.Fprintf(w, "localdns %s, config: %s\n", Version, configPath)

	fmt.Fprintln(w, "\n1. Can the upstream servers be reached?")
	cfg.Logging.Level = "error" // the findings are printed here instead
	s, err := NewServer(cfg)
	if err != nil {
		fail("fix the config file", "%v", err)
		return false
	}
	defer s.cache.Close()
	reachable := 0
	var failures []func()
	for _, u := range s.upstreams {
		start := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), 2*s.upstreamTimeout())
		resp, err := s.tryUpstream(ctx, u, probeQuery())
		cancel()
		if err == nil && resp.Rcode != dns.RcodeSuccess {
			err = fmt.Errorf("answered %s", dns.RcodeToString[resp.Rcode])
		}
		if err != nil {
			fix := "check the network, or that this address and transport are right"
			if cfg.Upstreams.SOCKS5Proxy != "" {
				fix = "check that Tor (or your proxy) is running at " + cfg.Upstreams.SOCKS5Proxy
			}
			failures = append(failures, func() {
				if reachable > 0 {
					note("%s (%s) did not answer this time, so the others are used: %v", u.label, u.transport, err)
					return
				}
				fail(fix, "%s (%s): %v", u.label, u.transport, err)
			})
			continue
		}
		reachable++
		ok("%s (%s) answered in %s", u.label, u.transport, ms(time.Since(start)))
		if validates, known := s.validatesDNSSEC(u); known && !validates {
			note("%s does not check DNSSEC signatures; 1.1.1.1, 8.8.8.8 and 9.9.9.9 do", u.label)
		} else if known {
			ok("%s rejects forged DNSSEC signatures", u.label)
		}
	}

	if cfg.DNSSEC && reachable > 0 {
		// Ask for the forged answer itself, so that only the check here can catch it.
		ctx, cancel := context.WithTimeout(context.Background(), s.lookupBudget())
		v := newValidator(s.askSigned(true))
		msg, err := v.ask(ctx, badSignature, dns.TypeA)
		if err == nil {
			_, err = v.check(ctx, dns.Question{Name: badSignature, Qtype: dns.TypeA, Qclass: dns.ClassINET}, msg)
		}
		cancel()
		switch {
		case isBogus(err):
			ok("localdns itself rejects forged DNSSEC signatures")
		case err == nil:
			fail("report this as a bug", "localdns accepted a forged DNSSEC signature")
		default:
			note("the DNSSEC check could not be tested: %v", err)
		}
	}
	// One slow server is what the others are for. Only none at all is a failure.
	for _, report := range failures {
		report()
	}
	if cfg.Tor {
		note("the config says to use Tor, at %s", cfg.Upstreams.SOCKS5Proxy)
	}

	addr := net.JoinHostPort(cfg.Listen.Address, fmt.Sprint(cfg.Listen.Port))
	fmt.Fprintf(w, "\n2. Is localdns running on %s?\n", addr)
	resp, _, err := ask(addr, CheckName, dns.TypeTXT)
	switch {
	case err != nil:
		fail("start it: sudo localdns, or install it: sh scripts/install-macos.sh", "no answer: %v", err)
		return false
	case len(resp.Answer) == 0:
		fail("stop the other DNS server on this port, then start localdns", "something answered, but it is not this version of localdns")
		return false
	}
	ok("localdns answered")

	fmt.Fprintln(w, "\n3. Does it resolve and cache?")
	// A fresh name cannot be cached yet. It does not exist, and that answer is
	// cached like any other.
	name := fmt.Sprintf("localdns-doctor-%08x.example.com", rand.Uint32())
	before, statsErr := fetchStats(cfg)
	first, cold, err := ask(addr, name, dns.TypeA)
	if err == nil && first.Rcode != dns.RcodeSuccess && first.Rcode != dns.RcodeNameError {
		err = fmt.Errorf("answered %s", dns.RcodeToString[first.Rcode])
	}
	if err != nil {
		fix := "see the log; the running localdns may use a different config, so restart it"
		if reachable == 0 {
			fix = "fix the upstream servers above first"
		}
		fail(fix, "lookup of a new name: %v", err)
	} else {
		ok("a new name took %s", ms(cold))
		_, warm, err := ask(addr, name, dns.TypeA)
		after, afterErr := fetchStats(cfg)
		switch {
		case err != nil:
			fail("see the log", "asking again: %v", err)
		case statsErr != nil || afterErr != nil:
			fail("check the http section of the config", "asking again took %s, but /stats cannot be read to confirm the cache was used", ms(warm))
		case after.CacheHits <= before.CacheHits:
			fail("see the log", "asking again took %s and did not use the cache", ms(warm))
		default:
			ok("asking again took %s, from the cache", ms(warm))
			if after.Restored > 0 {
				ok("%d answers were remembered from before the last restart", after.Restored)
			}
			if after.RunningAsRoot {
				note("it is running as root; remove \"user: root\" from the config")
			}
			if after.Tor {
				ok("lookups go through Tor")
			}
			switch {
			case cfg.BlockAds && after.BlockedDomains == 0:
				note("ad blocking is on, but no block list is loaded yet; see the log")
			case after.BlockedDomains > 0:
				ok("%d ad and tracker domains are blocked, %d queries so far", after.BlockedDomains, after.Blocked)
			}
			if after.Tor != cfg.Tor {
				note("the config file and the running localdns disagree about Tor; restart it")
			}
			ok("since it started: %d queries, %.1f%% answered from cache", after.Queries, after.HitRatePercent)
		}
	}

	fmt.Fprintln(w, "\n4. Is this computer using it?")
	if cfg.Listen.Port != 53 {
		fail("use port 53 for everyday use; other ports are only for trying it out", "operating systems only ask port 53, and localdns is on %d", cfg.Listen.Port)
		return healthy
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupHost(ctx, CheckName)
	if err != nil || !slices.Contains(ips, "127.0.0.1") {
		fail("on macOS run: sudo localdns start (elsewhere, set the DNS server to "+cfg.Listen.Address+")", "programs here still use another DNS server")
		return healthy
	}
	ok("programs here get their answers from localdns")
	return healthy
}

// badSignature is a public test domain whose DNSSEC signatures are wrong on
// purpose, so a server that checks them must refuse to answer.
const badSignature = "dnssec-failed.org."

func (s *Server) validatesDNSSEC(u *upstream) (validates, known bool) {
	ctx, cancel := context.WithTimeout(context.Background(), s.upstreamTimeout())
	defer cancel()
	m := new(dns.Msg)
	m.SetQuestion(badSignature, dns.TypeA)
	m.SetEdns0(upstreamUDPSize, true)
	resp, err := s.exchangeUpstream(ctx, u, m)
	if err != nil {
		return false, false
	}
	return resp.Rcode == dns.RcodeServerFailure, resp.Rcode == dns.RcodeServerFailure || len(resp.Answer) > 0
}

func ms(d time.Duration) string {
	return fmt.Sprintf("%.1f ms", float64(d.Microseconds())/1000)
}

func ask(addr, name string, qtype uint16) (*dns.Msg, time.Duration, error) {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	start := time.Now()
	resp, _, err := (&dns.Client{Timeout: 10 * time.Second}).Exchange(m, addr)
	return resp, time.Since(start), err
}

func fetchStats(cfg Config) (Stats, error) {
	var st Stats
	err := fetchJSON(cfg, "/stats", &st)
	return st, err
}

func fetchJSON(cfg Config, path string, v any) error {
	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	resp, err := client.Get("http://" + net.JoinHostPort(cfg.HTTP.Address, fmt.Sprint(cfg.HTTP.Port)) + path)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(v)
}
