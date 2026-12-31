package app

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

const (
	// maxUDPSize is the largest UDP message exchanged with clients.
	maxUDPSize = 4096
	// upstreamUDPSize avoids IP fragmentation on the way to an upstream.
	upstreamUDPSize = 1232
	// upstreamCooldown is how long a failing upstream is tried last, so that
	// a dead server costs one timeout instead of one per lookup.
	upstreamCooldown = 30 * time.Second
)

// upstream is one configured server and its recent health.
type upstream struct {
	label      string // as shown in logs and /stats
	transport  string // udp, tcp, dot or doh
	addr       string // host:port, or the URL for doh
	serverName string // TLS name to verify, dot only

	mu        sync.Mutex
	downUntil time.Time
	lastErr   string
}

// UpstreamStats is the health of one upstream as reported by /stats.
type UpstreamStats struct {
	Server    string `json:"server"`
	Transport string `json:"transport"`
	Healthy   bool   `json:"healthy"`
	LastError string `json:"last_error,omitempty"`
}

func (u *upstream) stats() UpstreamStats {
	u.mu.Lock()
	defer u.mu.Unlock()
	return UpstreamStats{Server: u.label, Transport: u.transport, Healthy: u.lastErr == "", LastError: u.lastErr}
}

func (u *upstream) coolingDown(now time.Time) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	return now.Before(u.downUntil)
}

// note records the outcome of an exchange and reports whether it is news.
func (u *upstream) note(err error) (changed bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	was := u.lastErr
	if err == nil {
		u.lastErr, u.downUntil = "", time.Time{}
		return was != ""
	}
	u.lastErr, u.downUntil = err.Error(), time.Now().Add(upstreamCooldown)
	return was == ""
}

func withPort(addr, port string) string {
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return addr
	}
	return net.JoinHostPort(strings.Trim(addr, "[]"), port)
}

// parseUpstreams reads the configured servers. Each uses the configured
// transport unless it starts with https://, tls://, tcp:// or udp://. A DoT
// server may name its certificate: tls://1.1.1.1#cloudflare-dns.com
func parseUpstreams(cfg Config) ([]*upstream, error) {
	var out []*upstream
	for _, raw := range cfg.Upstreams.Servers {
		s := strings.TrimSpace(raw)
		u := &upstream{label: s, transport: cfg.Upstreams.Transport}
		if scheme, rest, ok := strings.Cut(s, "://"); ok {
			switch scheme {
			case "https":
				u.transport = "doh"
			case "tls":
				u.transport, s = "dot", rest
			case "tcp", "udp":
				u.transport, s = scheme, rest
			default:
				return nil, fmt.Errorf("upstream %q: unsupported scheme %q", raw, scheme)
			}
		}
		if u.transport == "doh" {
			p, err := url.Parse(s)
			if err != nil || p.Scheme != "https" || p.Hostname() == "" {
				return nil, fmt.Errorf("upstream %q: DoH needs a URL such as https://1.1.1.1/dns-query", raw)
			}
			u.addr = s
			out = append(out, u)
			continue
		}
		port := "53"
		if u.transport == "dot" {
			port = "853"
			s, u.serverName, _ = strings.Cut(s, "#")
		}
		u.addr = withPort(s, port)
		host, _, err := net.SplitHostPort(u.addr)
		if err != nil || host == "" || strings.ContainsAny(host, "/# ") {
			return nil, fmt.Errorf("upstream %q: want an address such as 1.1.1.1 or 1.1.1.1:%s", raw, port)
		}
		if u.transport == "dot" && u.serverName == "" {
			u.serverName = cfg.Upstreams.DoTServerName
			setDefault(&u.serverName, host)
		}
		out = append(out, u)
	}
	return out, nil
}

// bootstrapDialer resolves host names through the bootstrap servers only.
func bootstrapDialer(servers []string) *net.Dialer {
	d := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	if len(servers) == 0 {
		return d
	}
	var mu sync.Mutex
	next := 0
	d.Resolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			mu.Lock()
			addr := servers[next%len(servers)]
			next++
			mu.Unlock()
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, addr)
		},
	}
	return d
}

func (s *Server) upstreamTimeout() time.Duration {
	if t := s.cfg.Upstreams.Timeout.Std(); t > 0 {
		return t
	}
	return 2 * time.Second
}

// lookupBudget leaves room to try every upstream at least once.
func (s *Server) lookupBudget() time.Duration {
	budget := s.upstreamTimeout() * time.Duration(max(1, s.cfg.Upstreams.Attempts, len(s.upstreams)))
	if s.validator != nil {
		budget *= 2 // the keys have to be fetched too
	}
	return budget
}

// byHealth lists the upstreams in configured order, recently failed ones last.
func byHealth(upstreams []*upstream) []*upstream {
	now := time.Now()
	var up, down []*upstream
	for _, u := range upstreams {
		if u.coolingDown(now) {
			down = append(down, u)
		} else {
			up = append(up, u)
		}
	}
	return append(up, down...)
}

// allDown reports whether every server for name has just failed.
func (s *Server) allDown(name string) bool {
	now := time.Now()
	for _, u := range s.upstreamsFor(name) {
		if !u.coolingDown(now) {
			return false
		}
	}
	return true
}

// failedLookup is a failure that every server agrees on, so that asking again
// right away would not help.
type failedLookup struct{ error }

// exchange asks the upstreams in turn until one gives a usable answer.
func (s *Server) exchange(ctx context.Context, msg *dns.Msg) (*dns.Msg, error) {
	var errs []error
	answered := true
	for attempt := 0; attempt < max(1, s.cfg.Upstreams.Attempts); attempt++ {
		unreachable := false
		for _, u := range byHealth(s.upstreamsFor(msg.Question[0].Name)) {
			if ctx.Err() != nil {
				return nil, errors.Join(append(errs, ctx.Err())...)
			}
			resp, err := s.tryUpstream(ctx, u, msg)
			if err != nil {
				unreachable, answered = true, false
				errs = append(errs, fmt.Errorf("%s: %w", u.label, err))
				continue
			}
			if resp.Rcode == dns.RcodeSuccess || resp.Rcode == dns.RcodeNameError {
				return resp, nil
			}
			// The server works but cannot answer this one; another might.
			errs = append(errs, fmt.Errorf("%s: answered %s", u.label, dns.RcodeToString[resp.Rcode]))
		}
		if !unreachable {
			break // every server answered; asking again changes nothing
		}
	}
	err := fmt.Errorf("no upstream could answer: %w", errors.Join(errs...))
	if answered {
		return nil, failedLookup{err}
	}
	return nil, err
}

// tryUpstream performs one exchange with its own timeout, so one hanging server
// cannot use up the time meant for the others, and records the outcome.
func (s *Server) tryUpstream(ctx context.Context, u *upstream, msg *dns.Msg) (*dns.Msg, error) {
	uctx, cancel := context.WithTimeout(ctx, s.upstreamTimeout())
	defer cancel()
	resp, err := s.exchangeUpstream(uctx, u, msg)
	if err == nil && resp.Rcode == dns.RcodeFormatError && msg.IsEdns0() != nil {
		// Some old servers, home routers above all, do not know EDNS.
		plain := msg.Copy()
		stripEDNS(plain)
		resp, err = s.exchangeUpstream(uctx, u, plain)
	}
	if err != nil && ctx.Err() != nil {
		return nil, err // out of time overall, which is not this server's fault
	}
	if u.note(err) {
		if err != nil {
			s.logger.Warn("upstream is failing", "upstream", u.label, "error", err, "hint", s.failureHint(err))
		} else {
			s.logger.Info("upstream recovered", "upstream", u.label)
		}
	}
	return resp, err
}

func (s *Server) failureHint(err error) string {
	if p := s.cfg.Upstreams.SOCKS5Proxy; p != "" && (strings.Contains(err.Error(), "proxyconnect") || strings.Contains(err.Error(), "socks")) {
		return "nothing usable at socks5_proxy " + p + "; start Tor, or run: sudo localdns tor off"
	}
	return "run 'localdns doctor' to test every step"
}

func (s *Server) exchangeUpstream(ctx context.Context, u *upstream, msg *dns.Msg) (*dns.Msg, error) {
	s.sent.Add(1)
	s.activity.count(msg.Question[0].Name, Counts{Sent: 1})
	var resp *dns.Msg
	var err error
	switch u.transport {
	case "doh":
		resp, err = s.exchangeDoH(ctx, u.addr, private(msg))
	case "dot":
		resp, err = s.exchangeDNS(ctx, "tcp-tls", u, private(msg))
	case "tcp":
		resp, err = s.exchangeDNS(ctx, "tcp", u, msg)
	default:
		resp, err = s.exchangeUDP(ctx, u, msg)
	}
	if err != nil {
		return nil, err
	}
	if resp == nil || !resp.Response {
		return nil, errors.New("reply is not a DNS response")
	}
	// Some servers leave the question out of an error response.
	if len(resp.Question) == 0 && resp.Rcode != dns.RcodeSuccess {
		return resp, nil
	}
	if len(resp.Question) != 1 || resp.Question[0].Qtype != msg.Question[0].Qtype ||
		normalizeName(resp.Question[0].Name) != normalizeName(msg.Question[0].Name) {
		return nil, errors.New("reply answers a different question")
	}
	return resp, nil
}

// private prepares a question for an encrypted connection. It is padded to a
// common size, so that its length does not give the name away (RFC 8467), and
// asks the provider not to pass on part of this computer's address (RFC 7871).
func private(msg *dns.Msg) *dns.Msg {
	opt := msg.IsEdns0()
	if opt == nil {
		return msg
	}
	msg = msg.Copy()
	opt = msg.IsEdns0()
	padding := &dns.EDNS0_PADDING{}
	opt.Option = append(opt.Option, &dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, Address: net.IPv4zero}, padding)
	const block = 128
	padding.Padding = make([]byte, (block-msg.Len()%block)%block)
	return msg
}

// exchangeUDP makes plain UDP harder to fake: the letters of the name get a
// random case, which a real answer repeats and a blind forger must guess. TCP
// settles it when the case differs, as with some old servers.
func (s *Server) exchangeUDP(ctx context.Context, u *upstream, msg *dns.Msg) (*dns.Msg, error) {
	name := msg.Question[0].Name
	msg = msg.Copy()
	msg.Question[0].Name = randomCase(name)
	resp, err := s.exchangeDNS(ctx, "udp", u, msg)
	if err != nil {
		return nil, err
	}
	sameCase := len(resp.Question) == 1 && resp.Question[0].Name == msg.Question[0].Name
	if resp.Truncated || !sameCase && len(resp.Question) > 0 {
		s.sent.Add(1)
		full, tcpErr := s.exchangeDNS(ctx, "tcp", u, msg)
		if tcpErr != nil && !sameCase {
			return nil, fmt.Errorf("the UDP reply looks forged, and TCP failed: %w", tcpErr)
		}
		if tcpErr == nil {
			resp = full
		}
	}
	for _, rr := range resp.Answer {
		if rr != nil && strings.EqualFold(rr.Header().Name, name) {
			rr.Header().Name = name
		}
	}
	return resp, nil
}

func randomCase(name string) string {
	b := []byte(name)
	var bits [256]byte
	_, _ = rand.Read(bits[:])
	for i, c := range b {
		if ('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z') && bits[i%len(bits)]&1 == 1 {
			b[i] = c ^ 0x20
		}
	}
	return string(b)
}

// scrub keeps only records that belong to the question: the name itself, the
// aliases it leads to, and the proof that something does not exist. A server
// could otherwise slip in records about other names.
func scrub(msg *dns.Msg, name string) {
	wanted := map[string]bool{normalizeName(name): true}
	kept := map[dns.RR]bool{}
	for changed := true; changed; {
		changed = false
		for _, rr := range msg.Answer {
			if rr == nil || kept[rr] {
				continue
			}
			owner := normalizeName(rr.Header().Name)
			_, isDNAME := rr.(*dns.DNAME)
			sig, isSig := rr.(*dns.RRSIG)
			if !wanted[owner] {
				above := (isDNAME || isSig && sig.TypeCovered == dns.TypeDNAME) &&
					slices.ContainsFunc(slices.Collect(maps.Keys(wanted)), func(w string) bool { return isWithin(w, owner) })
				if !above {
					continue
				}
			}
			kept[rr], changed = true, true
			if c, ok := rr.(*dns.CNAME); ok {
				wanted[normalizeName(c.Target)] = true
			}
		}
	}
	msg.Answer = slices.DeleteFunc(msg.Answer, func(rr dns.RR) bool { return !kept[rr] })
	msg.Ns = slices.DeleteFunc(msg.Ns, func(rr dns.RR) bool {
		if rr == nil {
			return true
		}
		switch rr.(type) {
		case *dns.SOA, *dns.NSEC, *dns.NSEC3, *dns.RRSIG, *dns.DS:
			return false
		}
		return true
	})
	msg.Extra = nil
}

// isWithin reports whether name is zone or below it. Both are normalized.
func isWithin(name, zone string) bool {
	return zone == "" || name == zone || strings.HasSuffix(name, "."+zone)
}

func (s *Server) exchangeDNS(ctx context.Context, network string, u *upstream, msg *dns.Msg) (*dns.Msg, error) {
	client := &dns.Client{Net: network, Dialer: s.dialer, Timeout: s.upstreamTimeout()}
	if network == "tcp-tls" {
		client.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: u.serverName, RootCAs: s.tlsRoots}
	}
	s.traffic.sent.Add(int64(msg.Len()))
	in, _, err := client.ExchangeContext(ctx, msg, u.addr)
	if err != nil {
		return nil, err
	}
	s.traffic.received.Add(int64(in.Len()))
	return in, nil
}

func (s *Server) exchangeDoH(ctx context.Context, endpoint string, msg *dns.Msg) (*dns.Msg, error) {
	wire, err := msg.Pack()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(wire))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	req.Header.Set("User-Agent", "") // say nothing about who is asking

	client := s.dohClient()
	resp, err := client.Do(req)
	if err != nil {
		// After sleep or a network change the pooled connection is dead but
		// looks open. Drop it, or the next lookups wait on it as well.
		client.CloseIdleConnections()
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DoH upstream returned HTTP %d", resp.StatusCode)
	}
	if ct := strings.ToLower(resp.Header.Get("Content-Type")); ct != "" &&
		!strings.Contains(ct, "application/dns-message") {
		return nil, fmt.Errorf("DoH upstream returned content-type %q", ct)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, dns.MaxMsgSize))
	if err != nil {
		return nil, err
	}
	out := new(dns.Msg)
	if err := out.Unpack(body); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Server) dohClient() *http.Client {
	s.dohOnce.Do(func() {
		transport := &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           s.traffic.counted(s.dialer.DialContext),
			TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: s.tlsRoots},
			ForceAttemptHTTP2:     true,
			HTTP2:                 &http.HTTP2Config{SendPingTimeout: 15 * time.Second, PingTimeout: 5 * time.Second},
			MaxIdleConns:          32,
			MaxIdleConnsPerHost:   8,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   5 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
		}
		if p := s.cfg.Upstreams.SOCKS5Proxy; p != "" {
			// socks5h: the proxy resolves the name, so it does not leak.
			transport.Proxy = http.ProxyURL(&url.URL{Scheme: "socks5h", Host: p})
		}
		// A redirect would send the question somewhere that was not configured,
		// perhaps without encryption.
		s.dohHTTP = &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}}
	})
	return s.dohHTTP
}

// listClient downloads block lists the same way as DoH works, so through Tor if
// that is on. Lists may move, but only to another encrypted address.
func (s *Server) listClient() *http.Client {
	return &http.Client{Transport: s.dohClient().Transport, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if r.URL.Scheme != "https" || len(via) >= 5 {
			return fmt.Errorf("refusing the redirect to %s", r.URL.Redacted())
		}
		return nil
	}}
}

// warmUp contacts every upstream once at startup. That opens connections
// before the first lookup needs them, and logs broken upstreams right away.
func (s *Server) warmUp(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, 2*s.upstreamTimeout())
	defer cancel()
	var wg sync.WaitGroup
	for _, u := range s.upstreams {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = s.tryUpstream(ctx, u, probeQuery())
		}()
	}
	wg.Wait()
}

// probeQuery asks for the root servers, which every resolver can answer.
func probeQuery() *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(".", dns.TypeNS)
	m.SetEdns0(upstreamUDPSize, false)
	return m
}
