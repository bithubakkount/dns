package app

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/miekg/dns"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"golang.org/x/sync/singleflight"
	"golang.org/x/time/rate"
)

var Version = "0.7.0"

type Server struct {
	cfg                             Config
	cache                           *Cache
	logger                          *slog.Logger
	udp, tcp                        *dns.Server
	http                            *http.Server
	group                           singleflight.Group
	limiter                         *rate.Limiter
	clientLimiter                   *clientLimiter
	rebinds, blocked, rescued       atomic.Uint64
	blocker                         *blocker
	forwards                        []forwardZone
	cacheFile                       *cacheFile // nil when the cache is not kept
	listFile                        *cacheFile
	timesFile                       *cacheFile
	validator                       *validator // nil unless signatures are checked here
	bogus                           atomic.Uint64
	traffic                         traffic
	memoryTime, directTime, torTime average
	listsLoaded                     time.Time
	acl                             []*net.IPNet
	lookups                         chan struct{} // limits how many run at the same time
	failMu                          sync.Mutex
	failed                          map[string]time.Time // lookups not to repeat before that time
	rebindsLogged                   atomic.Uint64
	restored                        atomic.Int64
	tally                           tally
	sent                            atomic.Uint64
	since                           atomic.Int64 // when counting began
	activity                        *activityLog // nil unless names are recorded
	asksHome                        bool         // an upstream is in the private network
	total, hits, misses, refused    atomic.Uint64
	upstreamFails                   atomic.Uint64
	upstreams                       []*upstream
	dialer                          *net.Dialer
	tlsRoots                        *x509.CertPool // nil means the system roots
	started                         time.Time
	wg                              sync.WaitGroup
	shutdownOnce                    sync.Once
	shutdownErr                     error
	ready                           atomic.Bool
	dohOnce                         sync.Once
	dohHTTP                         *http.Client
}

const (
	maxLookups = 500
	// failureTTL is how long a failed lookup is not repeated (RFC 9520).
	failureTTL = 5 * time.Second
	// maxRebindLogs keeps a web page from filling the log.
	maxRebindLogs = 200 // and the same for rejected answers
)

func NewServer(cfg Config) (*Server, error) {
	var h slog.Handler
	opts := &slog.HandlerOptions{Level: slogLevel(cfg.Logging.Level)}
	if cfg.Logging.Format == "text" {
		h = slog.NewTextHandler(os.Stderr, opts)
	} else {
		h = slog.NewJSONHandler(os.Stderr, opts)
	}
	ups, err := parseUpstreams(cfg)
	if err != nil {
		return nil, err
	}
	forwards, err := parseForwards(cfg)
	if err != nil {
		return nil, err
	}
	asksHome := false
	for _, u := range ups {
		asksHome = asksHome || u.private()
	}
	if f := cfg.Redis.PasswordFile; f != "" {
		b, err := os.ReadFile(f)
		if err != nil && !errors.Is(err, os.ErrPermission) { // without root, only "doctor" gets here
			return nil, fmt.Errorf("redis.password_file: %w", err)
		}
		cfg.Redis.Password = strings.TrimSpace(string(b))
	}
	s := &Server{cfg: cfg, acl: mustCIDRs(cfg.ACL.Allow...), lookups: make(chan struct{}, maxLookups), failed: map[string]time.Time{}, blocker: newBlocker(cfg), forwards: forwards, asksHome: asksHome, upstreams: ups, dialer: bootstrapDialer(cfg.Upstreams.Bootstrap), started: time.Now(), cache: NewCache(cfg), logger: slog.New(h), limiter: rate.NewLimiter(rate.Limit(cfg.RateLimit.RequestsPerSecond), cfg.RateLimit.Burst), clientLimiter: newClientLimiter(cfg)}
	s.since.Store(s.started.Unix())
	if cfg.DNSSEC {
		s.validator = newValidator(s.askSigned(false))
	}
	if cfg.RecordNames {
		s.activity = &activityLog{names: map[string]*Counts{}}
	}
	return s, nil
}

func (s *Server) Start(ctx context.Context) error {
	addr := net.JoinHostPort(s.cfg.Listen.Address, fmt.Sprint(s.cfg.Listen.Port))
	httpAddr := net.JoinHostPort(s.cfg.HTTP.Address, fmt.Sprint(s.cfg.HTTP.Port))

	// Bind every listener before declaring the server ready. This prevents a
	// partially-started daemon from advertising readiness when one endpoint
	// failed to bind (for example, because another process owns :8080).
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return fmt.Errorf("resolve DNS UDP address %s: %w", addr, err)
	}
	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return fmt.Errorf("bind DNS UDP %s: %w%s", addr, err, bindHint(err))
	}

	tcpAddr, err := net.ResolveTCPAddr("tcp", addr)
	if err != nil {
		_ = udpConn.Close()
		return fmt.Errorf("resolve DNS TCP address %s: %w", addr, err)
	}
	tcpConn, err := net.ListenTCP("tcp", tcpAddr)
	if err != nil {
		_ = udpConn.Close()
		return fmt.Errorf("bind DNS TCP %s: %w%s", addr, err, bindHint(err))
	}

	// The statistics are not worth being without DNS for.
	httpListener, err := net.Listen("tcp", httpAddr)
	if err != nil {
		s.logger.Error("no statistics or health checks", "error", fmt.Errorf("bind HTTP %s: %w%s", httpAddr, err, bindHint(err)))
	}
	closeAll := func() {
		if httpListener != nil {
			_ = httpListener.Close()
		}
		_ = tcpConn.Close()
		_ = udpConn.Close()
	}

	s.openCacheFile() // needs root, like the ports
	dropped, err := dropPrivileges(s.cfg.User)
	if err != nil {
		closeAll()
		return fmt.Errorf("give up root and become %q: %w", s.cfg.User, err)
	}
	if dropped {
		s.logger.Info("gave up root", "user", s.cfg.User)
	} else if syscall.Geteuid() == 0 {
		s.logger.Warn("running as root, because the configuration says user: root")
	}
	if s.cache.RedisEnabled() && s.cfg.Redis.Password == "" {
		s.logger.Warn("redis has no password, so any program on this computer can change cached answers")
	}

	s.udp = &dns.Server{
		PacketConn: udpConn,
		UDPSize:    maxUDPSize,
		Handler:    dns.HandlerFunc(s.handleDNS),
	}
	s.tcp = &dns.Server{
		Listener: tcpConn,
		Handler:  dns.HandlerFunc(s.handleDNS),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/live", s.live)
	mux.HandleFunc("/health", s.health)
	mux.HandleFunc("/ready", s.readyz)
	mux.HandleFunc("/stats", s.stats)
	mux.HandleFunc("/activity", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(s.activity.report())
	})
	mux.Handle("/metrics", promhttp.Handler())
	s.http = &http.Server{
		Handler:           localOnly(mux),
		ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      5 * time.Second,
		IdleTimeout:       30 * time.Second,
	}

	errCh := make(chan error, 3)
	startCh := make(chan struct{}, 3)
	s.udp.NotifyStartedFunc = func() { startCh <- struct{}{} }
	s.tcp.NotifyStartedFunc = func() { startCh <- struct{}{} }

	serve := func(f func() error) {
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			errCh <- f()
		}()
	}
	serve(s.udp.ActivateAndServe)
	serve(s.tcp.ActivateAndServe)

	// Only report readiness once both DNS listeners are in their serving loop.
	for range 2 {
		var err error
		select {
		case <-startCh:
			continue
		case err = <-errCh:
			err = fmt.Errorf("start server: %w", err)
		case <-ctx.Done():
			err = ctx.Err()
		}
		closeAll()
		s.wg.Wait()
		_ = s.cache.Close()
		return err
	}
	if httpListener != nil {
		serve(func() error {
			if err := s.http.Serve(httpListener); !errors.Is(err, http.ErrServerClosed) {
				s.logger.Error("statistics stopped", "error", err)
			}
			<-ctx.Done() // DNS goes on
			return nil
		})
	}

	s.ready.Store(true)
	s.logger.Info("localdns started", "dns", addr, "http", httpAddr, "version", Version)
	go s.warmUp(ctx)
	go s.forgetOnSignal(ctx)
	if s.cacheFile != nil {
		go s.keepCacheFile(ctx)
	}
	if s.cfg.BlockAds {
		go s.keepBlockLists(ctx)
	}

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), s.cfg.ShutdownTimeout.Std())
		defer cancel()
		if err := s.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("graceful shutdown: %w", err)
		}
		s.logger.Info("localdns stopped", "reason", ctx.Err())
		return nil
	case err := <-errCh:
		// Nobody asked it to stop, so even a clean end is an error. The service
		// manager then starts localdns again.
		if err == nil {
			err = errors.New("a DNS listener ended")
		}
		s.ready.Store(false)
		s.logger.Error("server stopped unexpectedly", "error", err)
		shutdownCtx, cancel := context.WithTimeout(context.Background(), s.cfg.ShutdownTimeout.Std())
		defer cancel()
		_ = s.Shutdown(shutdownCtx)
		return err
	}
}

// forgetOnSignal clears the cache when asked with SIGHUP, without a restart.
func (s *Server) forgetOnSignal(ctx context.Context) {
	hangup := make(chan os.Signal, 1)
	signal.Notify(hangup, syscall.SIGHUP)
	defer signal.Stop(hangup)
	for {
		select {
		case <-ctx.Done():
			return
		case <-hangup:
			s.forget()
		}
	}
}

func (s *Server) Shutdown(ctx context.Context) error {
	s.shutdownOnce.Do(func() {
		s.ready.Store(false)
		var errs []error
		if s.udp != nil {
			if err := s.udp.ShutdownContext(ctx); err != nil {
				errs = append(errs, err)
			}
		}
		if s.tcp != nil {
			if err := s.tcp.ShutdownContext(ctx); err != nil {
				errs = append(errs, err)
			}
		}
		if s.http != nil {
			if err := s.http.Shutdown(ctx); err != nil {
				errs = append(errs, err)
			}
		}
		s.wg.Wait()
		if s.cacheFile != nil {
			s.saveCache()
			if err := s.cacheFile.close(); err != nil {
				errs = append(errs, err)
			}
		}
		if s.timesFile != nil {
			s.saveTimes()
			_ = s.timesFile.close()
		}
		if s.listFile != nil {
			_ = s.listFile.close()
		}
		if err := s.cache.Close(); err != nil {
			errs = append(errs, err)
		}
		s.shutdownErr = errors.Join(errs...)
	})
	return s.shutdownErr
}

func (s *Server) handleDNS(w dns.ResponseWriter, r *dns.Msg) {
	defer func() {
		// One strange packet must not take DNS away from the whole computer.
		if p := recover(); p != nil {
			s.logger.Error("bug: a question could not be handled", "panic", p, "stack", string(debug.Stack()))
		}
	}()
	host, _, _ := net.SplitHostPort(w.RemoteAddr().String())
	allowed := allowedIP(net.ParseIP(host), s.acl)
	// The app and "localdns status" ask for this name every few seconds. They
	// are not this computer's questions, so they are not counted as such.
	if allowed && len(r.Question) == 1 && normalizeName(r.Question[0].Name) == CheckName {
		if local, ok := s.localRecord(context.Background(), r); ok {
			s.reply(w, r, local)
			return
		}
	}
	s.total.Add(1)
	queries.Inc()
	done := func(o outcome) {
		s.tally[o].Add(1)
		if o != wasRefused {
			c := Counts{Questions: 1}
			switch o {
			case fromMemory:
				c.FromMemory = 1
			case wasBlocked:
				c.Blocked = 1
			}
			s.activity.count(r.Question[0].Name, c)
		}
	}
	fail := func(rcode int) {
		if rcode == dns.RcodeServerFailure {
			done(hasFailed)
		} else {
			done(wasRefused)
		}
		if rcode == dns.RcodeRefused {
			s.refused.Add(1)
		}
		s.reply(w, r, new(dns.Msg).SetRcode(r, rcode))
	}
	if !allowed {
		fail(dns.RcodeRefused)
		return
	}
	if !s.limiter.Allow() || !s.clientLimiter.Allow(w.RemoteAddr()) {
		s.logger.Debug("rate limited", "client", host)
		fail(dns.RcodeRefused)
		return
	}
	if len(r.Question) != 1 {
		fail(dns.RcodeFormatError)
		return
	}
	if r.Opcode != dns.OpcodeQuery || r.Question[0].Qclass != dns.ClassINET {
		fail(dns.RcodeNotImplemented)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), s.lookupBudget())
	defer cancel()
	if local, ok := s.localRecord(ctx, r); ok {
		done(answeredHere)
		s.reply(w, r, local)
		return
	}
	if special, ok := s.specialName(r); ok {
		done(answeredHere)
		s.reply(w, r, special)
		return
	}
	blocked, exempt := s.blocker.verdict(r.Question[0].Name)
	if blocked {
		done(wasBlocked)
		s.block(w, r)
		return
	}
	asked := time.Now()
	msg, memory, err := s.lookupFrom(ctx, r.Question[0], wantsDNSSEC(r), r.CheckingDisabled)
	if err != nil {
		s.logger.Debug("lookup failed", "name", r.Question[0].Name, "error", err)
		fail(dns.RcodeServerFailure)
		return
	}
	if !exempt && s.hidesBlocked(msg) {
		done(wasBlocked)
		s.block(w, r)
		return
	}
	if memory {
		done(fromMemory)
		s.memoryTime.add(time.Since(asked))
	} else {
		done(askedUpstream)
		s.timeLookup(r.Question[0].Name, time.Since(asked))
	}
	s.reply(w, r, msg)
}

func (s *Server) block(w dns.ResponseWriter, r *dns.Msg) {
	s.blocked.Add(1)
	blockedQueries.Inc()
	s.reply(w, r, blockedReply(r))
}

func wantsDNSSEC(r *dns.Msg) bool {
	opt := r.IsEdns0()
	return opt != nil && opt.Do()
}

// reply adapts msg, which it may modify, to the client that sent r.
func (s *Server) reply(w dns.ResponseWriter, r, msg *dns.Msg) {
	msg.Id = r.Id
	msg.Response = true
	msg.Opcode = r.Opcode
	msg.RecursionDesired = r.RecursionDesired
	msg.RecursionAvailable = true
	msg.CheckingDisabled = r.CheckingDisabled
	// Echo the client's own question. Clients that randomize letter case
	// reject an answer whose case differs from what they sent.
	msg.Question = r.Question

	stripEDNS(msg)
	size := dns.MinMsgSize
	if opt := r.IsEdns0(); opt != nil {
		size = min(max(size, int(opt.UDPSize())), maxUDPSize)
		msg.SetEdns0(maxUDPSize, opt.Do())
	}
	if w.RemoteAddr().Network() != "udp" {
		size = dns.MaxMsgSize
	}
	// Answers that do not fit are cut and marked, so the client retries on TCP.
	msg.Truncate(size)
	if err := w.WriteMsg(msg); err != nil {
		s.logger.Debug("write reply", "error", err)
	}
}

// stripEDNS removes the OPT record, which belongs to one hop only.
func stripEDNS(msg *dns.Msg) {
	extra := make([]dns.RR, 0, len(msg.Extra))
	for _, rr := range msg.Extra {
		if rr != nil && rr.Header().Rrtype != dns.TypeOPT {
			extra = append(extra, rr)
		}
	}
	msg.Extra = extra
}

// lookup answers q without private addresses. The caller owns the result.
func (s *Server) lookup(ctx context.Context, q dns.Question, do, cd bool) (*dns.Msg, error) {
	msg, _, err := s.lookupFrom(ctx, q, do, cd)
	return msg, err
}

// lookupFrom also says whether the answer was in memory.
func (s *Server) lookupFrom(ctx context.Context, q dns.Question, do, cd bool) (*dns.Msg, bool, error) {
	msg, memory, err := s.lookupRaw(ctx, q, do, cd)
	// Checked on every answer and not only on new ones, so that a changed
	// rebind.allow takes effect at once and Redis is not trusted either.
	if err == nil && s.stripPrivate(q.Name, msg) {
		s.rebinds.Add(1)
		if s.rebindsLogged.Add(1) <= maxRebindLogs {
			s.logger.Warn("removed a private address from a public name", "name", q.Name,
				"hint", "if you trust this domain, add it to rebind.allow")
		}
	}
	return msg, memory, err
}

func (s *Server) lookupRaw(ctx context.Context, q dns.Question, do, cd bool) (msg *dns.Msg, memory bool, err error) {
	key := cacheKey(q, do, cd)
	if s.checksSignatures(q, cd) {
		key += ":checked" // never mix with answers from before it was turned on
	}
	if msg, stale, source := s.cache.Get(ctx, key); msg != nil {
		s.hits.Add(1)
		cacheHits.WithLabelValues(source, fmt.Sprint(stale)).Inc()
		if stale {
			go s.refresh(key, q, do, cd)
		}
		return msg, true, nil
	}
	s.misses.Add(1)
	cacheMisses.Inc()

	// With every server down, trying again takes longer than clients wait. Use
	// an old answer right away and look for a better one in the background.
	if s.allDown(q.Name) {
		if msg := s.cache.GetExpired(ctx, key); msg != nil {
			s.rescued.Add(1)
			go s.refresh(key, q, do, cd)
			return msg, true, nil
		}
	}

	v, err, _ := s.group.Do(key, func() (interface{}, error) { return s.resolve(ctx, key, q, do, cd) })
	if err != nil {
		// The lookup may have used up ctx, but the cache is still there.
		if msg := s.cache.GetExpired(context.WithoutCancel(ctx), key); msg != nil {
			s.rescued.Add(1)
			return msg, true, nil
		}
		return nil, false, err
	}
	return v.(*dns.Msg).Copy(), false, nil
}

func (s *Server) refresh(key string, q dns.Question, do, cd bool) {
	ctx, cancel := context.WithTimeout(context.Background(), s.lookupBudget())
	defer cancel()
	_, _, _ = s.group.Do(key, func() (interface{}, error) { return s.resolve(ctx, key, q, do, cd) })
}

func (s *Server) resolve(ctx context.Context, key string, q dns.Question, do, cd bool) (msg *dns.Msg, err error) {
	defer func() { // also runs in the background, where nothing else would catch it
		if p := recover(); p != nil {
			s.logger.Error("bug: a lookup could not be handled", "panic", p, "stack", string(debug.Stack()))
			msg, err = nil, errors.New("internal error")
		}
	}()
	if s.failedRecently(key) {
		return nil, errors.New("this lookup failed a moment ago")
	}
	select {
	case s.lookups <- struct{}{}:
		defer func() { <-s.lookups }()
	default:
		return nil, errors.New("too many lookups at the same time")
	}
	req := new(dns.Msg)
	req.SetQuestion(dns.Fqdn(q.Name), q.Qtype)
	req.CheckingDisabled = cd
	check := s.checksSignatures(q, cd)
	req.SetEdns0(upstreamUDPSize, do || check)

	resp, err := s.exchange(ctx, req)
	if err != nil {
		s.upstreamFails.Add(1)
		upstreamFailures.Inc()
		if errors.As(err, &failedLookup{}) {
			s.noteFailed(key)
		}
		return nil, err
	}
	scrub(resp, q.Name)
	if check {
		secure, err := s.validator.check(ctx, q, resp)
		if err != nil {
			s.noteFailed(key)
			if isBogus(err) {
				s.bogus.Add(1)
				if s.rebindsLogged.Add(1) <= maxRebindLogs {
					s.logger.Warn("rejected an answer", "name", q.Name, "error", err)
				}
			}
			return nil, err
		}
		resp.AuthenticatedData = secure
		if !do {
			stripDNSSEC(resp, q.Qtype)
		}
	}
	s.cache.Set(key, resp)
	return resp, nil
}

// checksSignatures reports whether answers to q are validated here. Domains with
// their own servers are private, and the public chain of trust ends before them.
func (s *Server) checksSignatures(q dns.Question, cd bool) bool {
	name := normalizeName(q.Name)
	return s.validator != nil && !cd && s.forwardFor(name) == nil && !homeOnly.covers(name)
}

// askSigned returns the function that the validator gets keys and proofs with.
// With uncheckedToo the provider also hands out what it would reject itself.
func (s *Server) askSigned(uncheckedToo bool) func(context.Context, string, uint16) (*dns.Msg, error) {
	return func(ctx context.Context, name string, qtype uint16) (*dns.Msg, error) {
		req := new(dns.Msg)
		req.SetQuestion(dns.Fqdn(name), qtype)
		req.CheckingDisabled = uncheckedToo
		req.SetEdns0(upstreamUDPSize, true)
		return s.exchange(ctx, req)
	}
}

func (s *Server) failedRecently(key string) bool {
	s.failMu.Lock()
	defer s.failMu.Unlock()
	return time.Now().Before(s.failed[key])
}

func (s *Server) noteFailed(key string) {
	s.failMu.Lock()
	defer s.failMu.Unlock()
	now := time.Now()
	if len(s.failed) >= maxLookups {
		maps.DeleteFunc(s.failed, func(_ string, until time.Time) bool { return now.After(until) })
	}
	if len(s.failed) < 10*maxLookups {
		s.failed[key] = now.Add(failureTTL)
	}
}

// CheckName is answered by localdns itself and exists nowhere else, so an
// answer proves that a query really came through this resolver.
const CheckName = "check.localdns.test"

// localRecord answers from the configured records, following CNAMEs.
func (s *Server) localRecord(ctx context.Context, r *dns.Msg) (*dns.Msg, bool) {
	q := r.Question[0]
	if _, ok := s.localTypes(normalizeName(q.Name)); !ok {
		return nil, false
	}
	out := new(dns.Msg)
	out.SetReply(r)
	out.Authoritative = true
	owner := q.Name
	for depth := 0; depth < 8; depth++ {
		recs, ok := s.localTypes(normalizeName(owner))
		if !ok {
			next := dns.Question{Name: dns.Fqdn(owner), Qtype: q.Qtype, Qclass: q.Qclass}
			msg, err := s.lookup(ctx, next, wantsDNSSEC(r), r.CheckingDisabled)
			if err != nil {
				out.Rcode = dns.RcodeServerFailure
				return out, true
			}
			out.Rcode = msg.Rcode
			out.Answer = append(out.Answer, msg.Answer...)
			out.Ns = msg.Ns
			return out, true
		}
		if target := recs["CNAME"]; len(target) > 0 && q.Qtype != dns.TypeCNAME {
			out.Answer = append(out.Answer, localRR(owner, dns.TypeCNAME, target[0]))
			owner = dns.Fqdn(target[0])
			continue
		}
		for _, v := range recs[dns.TypeToString[q.Qtype]] {
			out.Answer = append(out.Answer, localRR(owner, q.Qtype, v))
		}
		return out, true
	}
	out.Answer = nil
	out.Rcode = dns.RcodeServerFailure // CNAME loop
	return out, true
}

func (s *Server) localTypes(name string) (map[string][]string, bool) {
	if name == CheckName {
		return map[string][]string{"A": {"127.0.0.1"}, "TXT": {"localdns " + Version}}, true
	}
	recs, ok := s.cfg.Records[name]
	return recs, ok
}

// localRR builds a record from a value that config validation has accepted.
func localRR(owner string, qtype uint16, v string) dns.RR {
	h := dns.RR_Header{Name: owner, Rrtype: qtype, Class: dns.ClassINET, Ttl: 60}
	switch qtype {
	case dns.TypeA:
		return &dns.A{Hdr: h, A: net.ParseIP(v).To4()}
	case dns.TypeAAAA:
		return &dns.AAAA{Hdr: h, AAAA: net.ParseIP(v).To16()}
	case dns.TypeCNAME:
		return &dns.CNAME{Hdr: h, Target: dns.Fqdn(v)}
	default: // TXT, in strings of at most 255 bytes each
		txt := []string{}
		for len(v) > 255 {
			txt, v = append(txt, v[:255]), v[255:]
		}
		return &dns.TXT{Hdr: h, Txt: append(txt, v)}
	}
}

// bindHint explains the two bind errors people actually hit.
func bindHint(err error) string {
	switch {
	case errors.Is(err, syscall.EACCES):
		return " (ports below 1024 need sudo; or try --port 5300)"
	case errors.Is(err, syscall.EADDRINUSE):
		return " (another program, or another localdns, already uses this port)"
	}
	return ""
}

func (s *Server) live(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"status":"alive","version":"` + Version + `"}` + "\n"))
}

func (s *Server) readyz(w http.ResponseWriter, r *http.Request) {
	if !s.ready.Load() {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"status":"not_ready","version":"` + Version + `"}` + "\n"))
		return
	}
	s.health(w, r)
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 500*time.Millisecond)
	defer cancel()
	redisOK := s.cache.Ping(ctx) == nil
	redisState := "ok"
	if !s.cache.RedisEnabled() {
		redisState = "disabled"
	}
	status := map[string]interface{}{"status": "ok", "redis": redisState, "ready": s.ready.Load(), "version": Version}
	if !redisOK {
		status["status"] = "degraded"
		status["redis"] = "degraded"
		// DNS continues to operate with Redis degraded; health is diagnostic.
	}
	w.Header().Set("Content-Type", "application/json")
	if !s.ready.Load() {
		w.WriteHeader(http.StatusServiceUnavailable)
	} else if !redisOK {
		w.WriteHeader(http.StatusOK)
	}
	_ = json.NewEncoder(w).Encode(status)
}

// Stats is what /stats reports.
type Stats struct {
	Version          string          `json:"version"`
	UptimeSeconds    int64           `json:"uptime_seconds"`
	Since            int64           `json:"since"` // Unix time
	Queries          uint64          `json:"queries"`
	Answers          Tally           `json:"answers"`
	Sent             uint64          `json:"sent"` // requests to DNS providers, with refreshes and retries
	CacheHits        uint64          `json:"cache_hits"`
	CacheMisses      uint64          `json:"cache_misses"`
	HitRatePercent   float64         `json:"hit_rate_percent"`
	Refused          uint64          `json:"refused"`
	UpstreamFailures uint64          `json:"upstream_failures"`
	RebindsBlocked   uint64          `json:"rebinds_blocked"`
	Bogus            uint64          `json:"bogus"` // answers with a wrong signature
	DNSSEC           bool            `json:"dnssec"`
	Blocked          uint64          `json:"blocked"`
	BlockedDomains   int             `json:"blocked_domains"`
	BlockLists       []ListStats     `json:"block_lists"`
	OldAnswersUsed   uint64          `json:"old_answers_used"`
	Restored         int             `json:"restored"` // answers remembered from before the restart
	RunningAsRoot    bool            `json:"running_as_root"`
	Usage            Usage           `json:"usage"`
	Tor              bool            `json:"tor"`
	Upstreams        []UpstreamStats `json:"upstreams"`
}

func (s *Server) stats(w http.ResponseWriter, r *http.Request) {
	st := Stats{
		Version: Version, UptimeSeconds: int64(time.Since(s.started).Seconds()),
		Queries: s.total.Load(), CacheHits: s.hits.Load(), CacheMisses: s.misses.Load(),
		Refused: s.refused.Load(), UpstreamFailures: s.upstreamFails.Load(),
		Blocked: s.blocked.Load(), BlockedDomains: s.blocker.size(), BlockLists: *s.blocker.lists.Load(), OldAnswersUsed: s.rescued.Load(), Restored: int(s.restored.Load()), Since: s.since.Load(), Answers: s.tally.report(), Sent: s.sent.Load(),
		RebindsBlocked: s.rebinds.Load(), Bogus: s.bogus.Load(), DNSSEC: s.validator != nil, RunningAsRoot: syscall.Geteuid() == 0, Tor: s.cfg.Tor, Usage: s.usage(),
	}
	if n := st.CacheHits + st.CacheMisses; n > 0 {
		st.HitRatePercent = math.Round(1000*float64(st.CacheHits)/float64(n)) / 10
	}
	for _, u := range s.upstreams {
		st.Upstreams = append(st.Upstreams, u.stats())
	}
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(st)
}

func slogLevel(v string) slog.Level {
	switch strings.ToLower(v) {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}
