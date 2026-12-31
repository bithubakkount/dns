package app

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// Proxy settings of the machine running the tests must not affect them.
func TestMain(m *testing.M) {
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
		_ = os.Unsetenv(k)
	}
	os.Exit(m.Run())
}

// fakeUpstream is a DNS server on loopback, over UDP and TCP, that counts what
// it is asked. No test needs the internet.
type fakeUpstream struct {
	addr string
	mu   sync.Mutex
	seen []*dns.Msg
	net  []string

	changesCase atomic.Bool
}

func (f *fakeUpstream) count(name string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, m := range f.seen {
		if normalizeName(m.Question[0].Name) == normalizeName(name) {
			n++
		}
	}
	return n
}

func (f *fakeUpstream) last() (*dns.Msg, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.seen[len(f.seen)-1], f.net[len(f.net)-1]
}

// newUpstream starts a fake. The handler fills in m, or returns false to stay
// silent like a server that hangs.
func newUpstream(t *testing.T, handler func(r, m *dns.Msg) bool) *fakeUpstream {
	t.Helper()
	pc, l := listenBoth(t)
	f := &fakeUpstream{addr: pc.LocalAddr().String()}
	h := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		f.mu.Lock()
		f.seen = append(f.seen, r.Copy())
		f.net = append(f.net, w.RemoteAddr().Network())
		f.mu.Unlock()
		// Names arrive in random case. Handlers see them in lower case, and
		// the reply repeats them as they came, like a real server.
		asked := r.Question[0].Name
		r.Question[0].Name = strings.ToLower(asked)
		m := new(dns.Msg)
		m.SetReply(r)
		if !handler(r, m) {
			return
		}
		if m.Question[0].Name == r.Question[0].Name && !f.changesCase.Load() {
			m.Question[0].Name = asked
		}
		if w.RemoteAddr().Network() == "udp" {
			size := dns.MinMsgSize
			if opt := r.IsEdns0(); opt != nil {
				size = int(opt.UDPSize())
			}
			m.Truncate(size)
		}
		_ = w.WriteMsg(m)
	})
	serve(t, &dns.Server{PacketConn: pc, Handler: h, UDPSize: 4096})
	serve(t, &dns.Server{Listener: l, Handler: h})
	return f
}

// listenBoth finds a port that is free for UDP and TCP.
func listenBoth(t *testing.T) (net.PacketConn, net.Listener) {
	t.Helper()
	for range 20 {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		if l, err := net.Listen("tcp", pc.LocalAddr().String()); err == nil {
			return pc, l
		}
		_ = pc.Close()
	}
	t.Fatal("no free port")
	return nil, nil
}

func serve(t *testing.T, s *dns.Server) {
	t.Helper()
	started := make(chan struct{})
	s.NotifyStartedFunc = func() { close(started) }
	go func() { _ = s.ActivateAndServe() }()
	<-started
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		_ = s.ShutdownContext(ctx)
	})
}

func header(name string, qtype uint16, ttl uint32) dns.RR_Header {
	return dns.RR_Header{Name: name, Rrtype: qtype, Class: dns.ClassINET, Ttl: ttl}
}

func aRecord(name, ip string, ttl uint32) dns.RR {
	return &dns.A{Hdr: header(name, dns.TypeA, ttl), A: net.ParseIP(ip).To4()}
}

func soaRecord(ttl, minttl uint32) dns.RR {
	return &dns.SOA{Hdr: header("test.", dns.TypeSOA, ttl), Ns: "ns.test.", Mbox: "admin.test.", Serial: 1, Minttl: minttl}
}

// answerA is a handler that gives every name the same address.
func answerA(ip string) func(r, m *dns.Msg) bool {
	return func(r, m *dns.Msg) bool {
		m.Answer = []dns.RR{aRecord(r.Question[0].Name, ip, 300)}
		return true
	}
}

func rcode(code int) func(r, m *dns.Msg) bool {
	return func(_, m *dns.Msg) bool { m.Rcode = code; return true }
}

func silent(_, _ *dns.Msg) bool { return false }

func testConfig(t *testing.T, extra string, servers ...string) Config {
	t.Helper()
	pc, l := listenBoth(t)
	port := pc.LocalAddr().(*net.UDPAddr).Port
	hl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	httpPort := hl.Addr().(*net.TCPAddr).Port
	_, _, _ = pc.Close(), l.Close(), hl.Close()
	cfg, err := parseConfig([]byte(fmt.Sprintf(`
listen: {port: %d}
http: {port: %d}
logging: {level: error}
user: root # the tests themselves must not give up root
rebind: {allow: [test]} # the fake upstreams use private addresses
upstreams: {timeout: 300ms, servers: ["%s"]}
%s`, port, httpPort, strings.Join(servers, `","`), extra)), func(c *Config) {
		if c.Remember == 0 {
			setDefault(&c.Cache.MinTTL, Duration(time.Second))
		}
		setDefault(&c.Cache.File, "none") // tests must not touch the real one
	})
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func newTestServer(t *testing.T, cfg Config) *Server {
	t.Helper()
	s, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// run starts s for real, on loopback sockets, and stops it after the test.
func run(t *testing.T, s *Server) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Start(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("shutdown: %v", err)
		}
	})
	for range 500 {
		if s.ready.Load() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("server did not become ready")
}

func startServer(t *testing.T, extra string, servers ...string) *Server {
	t.Helper()
	s := newTestServer(t, testConfig(t, extra, servers...))
	run(t, s)
	return s
}

func (s *Server) testAddr() string {
	return net.JoinHostPort(s.cfg.Listen.Address, fmt.Sprint(s.cfg.Listen.Port))
}

func question(name string, qtype uint16) *dns.Msg {
	m := new(dns.Msg)
	return m.SetQuestion(name, qtype)
}

func exchange(t *testing.T, s *Server, network string, m *dns.Msg) *dns.Msg {
	t.Helper()
	resp, _, err := (&dns.Client{Net: network, Timeout: 5 * time.Second}).Exchange(m, s.testAddr())
	if err != nil {
		t.Fatalf("%s %s: %v", network, m.Question[0].Name, err)
	}
	return resp
}

func query(t *testing.T, s *Server, name string, qtype uint16) *dns.Msg {
	t.Helper()
	return exchange(t, s, "udp", question(name, qtype))
}

func wantA(t *testing.T, m *dns.Msg, ip string) {
	t.Helper()
	if m.Rcode != dns.RcodeSuccess || len(m.Answer) == 0 {
		t.Fatalf("got %s with %d answers, want %s", dns.RcodeToString[m.Rcode], len(m.Answer), ip)
	}
	a, ok := m.Answer[len(m.Answer)-1].(*dns.A)
	if !ok || a.A.String() != ip {
		t.Fatalf("got %v, want %s", m.Answer[len(m.Answer)-1], ip)
	}
}

func wantRcode(t *testing.T, m *dns.Msg, want int) {
	t.Helper()
	if m.Rcode != want {
		t.Fatalf("got %s, want %s", dns.RcodeToString[m.Rcode], dns.RcodeToString[want])
	}
}

func mustPort(t *testing.T, addr string) int {
	t.Helper()
	a, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	return a.Port
}
