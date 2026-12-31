package app

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestResolvesThenCaches(t *testing.T) {
	up := newUpstream(t, answerA("10.0.0.1"))
	s := startServer(t, "", up.addr)
	for _, network := range []string{"udp", "tcp", "udp"} {
		m := exchange(t, s, network, question("a.test.", dns.TypeA))
		wantA(t, m, "10.0.0.1")
		if !m.RecursionAvailable {
			t.Error("recursion available flag is not set")
		}
	}
	if n := up.count("a.test."); n != 1 {
		t.Fatalf("upstream was asked %d times, want 1", n)
	}
	if h, m := s.hits.Load(), s.misses.Load(); h != 2 || m != 1 {
		t.Fatalf("hits=%d misses=%d, want 2 and 1", h, m)
	}
}

func TestSimultaneousLookupsShareOneUpstreamQuery(t *testing.T) {
	up := newUpstream(t, func(r, m *dns.Msg) bool {
		time.Sleep(100 * time.Millisecond)
		return answerA("10.0.0.1")(r, m)
	})
	s := startServer(t, "", up.addr)
	var wg sync.WaitGroup
	for range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			m, _, err := (&dns.Client{Timeout: 5 * time.Second}).Exchange(question("same.test.", dns.TypeA), s.testAddr())
			if err != nil || len(m.Answer) != 1 {
				t.Errorf("lookup failed: %v", err)
			}
		}()
	}
	wg.Wait()
	if n := up.count("same.test."); n != 1 {
		t.Fatalf("upstream was asked %d times, want 1", n)
	}
}

func TestEchoesQuestionCase(t *testing.T) {
	up := newUpstream(t, answerA("10.0.0.1"))
	s := startServer(t, "", up.addr)
	for _, name := range []string{"case.test.", "CaSe.TeSt."} {
		if got := query(t, s, name, dns.TypeA).Question[0].Name; got != name {
			t.Errorf("question came back as %q, want %q", got, name)
		}
	}
}

func TestBigAnswers(t *testing.T) {
	up := newUpstream(t, func(r, m *dns.Msg) bool {
		for range 100 {
			m.Answer = append(m.Answer, aRecord(r.Question[0].Name, "10.0.0.1", 300))
		}
		return true
	})
	s := startServer(t, "", up.addr)

	conn, err := net.Dial("udp", s.testAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	wire, _ := question("big.test.", dns.TypeA).Pack()
	_, _ = conn.Write(wire)
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 65535)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	m := new(dns.Msg)
	if err := m.Unpack(buf[:n]); err != nil {
		t.Fatal(err)
	}
	if n > 512 || !m.Truncated {
		t.Errorf("plain UDP client got %d bytes, truncated=%v; want at most 512 and truncated", n, m.Truncated)
	}

	if m := exchange(t, s, "udp", question("big.test.", dns.TypeA).SetEdns0(4096, false)); m.Truncated || len(m.Answer) != 100 {
		t.Errorf("EDNS client got %d answers, truncated=%v", len(m.Answer), m.Truncated)
	}
	if m := exchange(t, s, "tcp", question("big.test.", dns.TypeA)); m.Truncated || len(m.Answer) != 100 {
		t.Errorf("TCP client got %d answers, truncated=%v", len(m.Answer), m.Truncated)
	}
}

func TestDNSSECAnswersAreSeparate(t *testing.T) {
	up := newUpstream(t, func(r, m *dns.Msg) bool {
		ip := "10.0.0.1"
		if wantsDNSSEC(r) {
			ip = "10.0.0.2" // stands for an answer that carries signatures
		}
		return answerA(ip)(r, m)
	})
	s := startServer(t, "", up.addr)
	plain := query(t, s, "sec.test.", dns.TypeA)
	wantA(t, plain, "10.0.0.1")
	if plain.IsEdns0() != nil {
		t.Error("a client without EDNS got an EDNS record")
	}
	signed := exchange(t, s, "udp", question("sec.test.", dns.TypeA).SetEdns0(1232, true))
	wantA(t, signed, "10.0.0.2")
	if opt := signed.IsEdns0(); opt == nil || !opt.Do() {
		t.Error("the DNSSEC flag was lost")
	}
}

func TestUnknownTypesDoNotCollide(t *testing.T) {
	up := newUpstream(t, func(r, m *dns.Msg) bool {
		m.Answer = []dns.RR{aRecord(r.Question[0].Name, net.IPv4(10, 0, 0, byte(r.Question[0].Qtype-65399)).String(), 300)}
		return true
	})
	s := startServer(t, "", up.addr)
	wantA(t, query(t, s, "x.test.", 65400), "10.0.0.1")
	wantA(t, query(t, s, "x.test.", 65401), "10.0.0.2")
}

func TestOtherClassesAreNotForwarded(t *testing.T) {
	up := newUpstream(t, answerA("10.0.0.1"))
	s := startServer(t, "", up.addr)
	q := question("version.bind.", dns.TypeTXT)
	q.Question[0].Qclass = dns.ClassCHAOS
	wantRcode(t, exchange(t, s, "udp", q), dns.RcodeNotImplemented)
	if up.count("version.bind.") != 0 {
		t.Error("the query was forwarded")
	}
}

func TestServesStaleAndRefreshes(t *testing.T) {
	var mu sync.Mutex
	ip := "10.0.0.1"
	up := newUpstream(t, func(r, m *dns.Msg) bool {
		mu.Lock()
		defer mu.Unlock()
		m.Answer = []dns.RR{aRecord(r.Question[0].Name, ip, 1)}
		return true
	})
	s := startServer(t, "cache: {stale_ttl: 30s}", up.addr)
	wantA(t, query(t, s, "s.test.", dns.TypeA), "10.0.0.1")
	mu.Lock()
	ip = "10.0.0.2"
	mu.Unlock()
	time.Sleep(1100 * time.Millisecond)

	stale := query(t, s, "s.test.", dns.TypeA)
	wantA(t, stale, "10.0.0.1")
	if ttl := stale.Answer[0].Header().Ttl; ttl != staleAnswerTTL {
		t.Errorf("stale TTL is %d, want %d", ttl, staleAnswerTTL)
	}
	for range 100 {
		if up.count("s.test.") == 2 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond)
	wantA(t, query(t, s, "s.test.", dns.TypeA), "10.0.0.2")
}

func TestLocalRecords(t *testing.T) {
	up := newUpstream(t, answerA("10.0.0.1"))
	long := strings.Repeat("x", 600)
	s := startServer(t, `
records:
  NAS.home.arpa: {a: [192.168.1.10], AAAA: ["fd00::10"]}
  www.home.arpa: {CNAME: [nas.home.arpa]}
  ext.home.arpa: {CNAME: [outside.test]}
  loop1.home.arpa: {CNAME: [loop2.home.arpa]}
  loop2.home.arpa: {CNAME: [loop1.home.arpa]}
  txt.home.arpa: {TXT: ["`+long+`"]}
`, up.addr)

	m := query(t, s, "nas.home.arpa.", dns.TypeA)
	wantA(t, m, "192.168.1.10")
	if !m.Authoritative {
		t.Error("local answer is not authoritative")
	}
	if m := query(t, s, "nas.home.arpa.", dns.TypeAAAA); len(m.Answer) != 1 || m.Answer[0].(*dns.AAAA).AAAA.String() != "fd00::10" {
		t.Errorf("AAAA: %v", m.Answer)
	}
	if m := query(t, s, "nas.home.arpa.", dns.TypeTXT); m.Rcode != dns.RcodeSuccess || len(m.Answer) != 0 {
		t.Errorf("a type that is not configured: %v", m.Answer)
	}
	for name, ip := range map[string]string{"www.home.arpa.": "192.168.1.10", "ext.home.arpa.": "10.0.0.1"} {
		m := query(t, s, name, dns.TypeA)
		wantA(t, m, ip)
		if _, ok := m.Answer[0].(*dns.CNAME); !ok || len(m.Answer) != 2 {
			t.Errorf("%s: want a CNAME and an A record, got %v", name, m.Answer)
		}
	}
	if m := query(t, s, "www.home.arpa.", dns.TypeCNAME); len(m.Answer) != 1 {
		t.Errorf("CNAME query: %v", m.Answer)
	}
	wantRcode(t, query(t, s, "loop1.home.arpa.", dns.TypeA), dns.RcodeServerFailure)
	txt := exchange(t, s, "tcp", question("txt.home.arpa.", dns.TypeTXT))
	if len(txt.Answer) != 1 || strings.Join(txt.Answer[0].(*dns.TXT).Txt, "") != long {
		t.Error("long TXT value did not survive")
	}
	if up.count("nas.home.arpa.")+up.count("www.home.arpa.") != 0 {
		t.Error("a local name leaked to the upstream")
	}
	wantA(t, query(t, s, CheckName+".", dns.TypeA), "127.0.0.1")
}

func TestACL(t *testing.T) {
	up := newUpstream(t, answerA("10.0.0.1"))
	s := startServer(t, `acl: {allow: ["192.0.2.0/24"]}`, up.addr)
	wantRcode(t, query(t, s, "a.test.", dns.TypeA), dns.RcodeRefused)
	if up.count("a.test.") != 0 {
		t.Error("a refused query was forwarded")
	}
}

func TestRateLimits(t *testing.T) {
	up := newUpstream(t, answerA("10.0.0.1"))
	refused := func(s *Server, n int) (count int) {
		for range n {
			if query(t, s, "a.test.", dns.TypeA).Rcode == dns.RcodeRefused {
				count++
			}
		}
		return
	}
	if n := refused(startServer(t, "", up.addr), 400); n != 0 {
		t.Errorf("default limits refused %d of 400 queries in a burst", n)
	}
	if n := refused(startServer(t, "rate_limit: {per_client_requests_per_second: 1, per_client_burst: 5}", up.addr), 20); n < 14 {
		t.Errorf("client limit refused only %d of 20", n)
	}
	if n := refused(startServer(t, "rate_limit: {requests_per_second: 1, burst: 5}", up.addr), 20); n < 14 {
		t.Errorf("global limit refused only %d of 20", n)
	}
}

func TestClientLimiterForgetsIdleClients(t *testing.T) {
	l := newClientLimiter(testConfig(t, "", "192.0.2.1"))
	l.Allow(&net.UDPAddr{IP: net.IPv4(192, 0, 2, 9), Port: 1})
	l.items["192.0.2.9"].last = time.Now().Add(-time.Hour)
	l.lastGC = time.Now().Add(-time.Hour)
	l.Allow(&net.UDPAddr{IP: net.IPv4(192, 0, 2, 8), Port: 1})
	if len(l.items) != 1 {
		t.Fatalf("%d clients remembered, want 1", len(l.items))
	}
}

func get(t *testing.T, s *Server, path string) (int, string) {
	t.Helper()
	resp, err := http.Get("http://" + net.JoinHostPort(s.cfg.HTTP.Address, strconv.Itoa(s.cfg.HTTP.Port)) + path)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestHTTPEndpoints(t *testing.T) {
	up := newUpstream(t, answerA("10.0.0.1"))
	s := startServer(t, "", up.addr)
	query(t, s, "a.test.", dns.TypeA)
	query(t, s, "a.test.", dns.TypeA)
	for path, want := range map[string]string{
		"/live": `"alive"`, "/ready": `"redis":"disabled"`, "/health": `"status":"ok"`, "/metrics": "localdns_queries_total",
	} {
		if code, body := get(t, s, path); code != 200 || !strings.Contains(body, want) {
			t.Errorf("%s: %d %s", path, code, body)
		}
	}
	_, body := get(t, s, "/stats")
	var st Stats
	if err := json.Unmarshal([]byte(body), &st); err != nil {
		t.Fatal(err)
	}
	if st.Queries != 2 || st.CacheHits != 1 || st.HitRatePercent != 50 || len(st.Upstreams) != 1 || !st.Upstreams[0].Healthy {
		t.Errorf("stats: %+v", st)
	}
	s.ready.Store(false)
	if code, _ := get(t, s, "/ready"); code != 503 {
		t.Errorf("/ready while stopping: %d, want 503", code)
	}
	s.ready.Store(true)
}

func TestPortInUseIsExplained(t *testing.T) {
	first := startServer(t, "", "192.0.2.1")
	cfg := testConfig(t, "", "192.0.2.1")
	cfg.Listen.Port = first.cfg.Listen.Port
	err := newTestServer(t, cfg).Start(context.Background())
	if err == nil || !strings.Contains(err.Error(), "already uses this port") {
		t.Fatalf("got %v", err)
	}
}

// Statistics are optional. A program that sits on their port must not be able to
// take DNS away.
func TestWorksWithoutItsHTTPPort(t *testing.T) {
	up := newUpstream(t, answerA("10.0.0.1"))
	cfg := testConfig(t, "", up.addr)
	l, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(cfg.HTTP.Port)))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	s := newTestServer(t, cfg)
	run(t, s)
	wantA(t, query(t, s, "a.test.", dns.TypeA), "10.0.0.1")
}

func TestShutdownFinishesRunningLookups(t *testing.T) {
	up := newUpstream(t, func(r, m *dns.Msg) bool {
		if r.Question[0].Name == "slow.test." {
			time.Sleep(150 * time.Millisecond)
		}
		return answerA("10.0.0.1")(r, m)
	})
	s := newTestServer(t, testConfig(t, "", up.addr))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Start(ctx) }()
	for !s.ready.Load() {
		time.Sleep(time.Millisecond)
	}
	got := make(chan error, 1)
	go func() {
		_, _, err := (&dns.Client{Timeout: 3 * time.Second}).Exchange(question("slow.test.", dns.TypeA), s.testAddr())
		got <- err
	}()
	for up.count("slow.test.") == 0 {
		time.Sleep(time.Millisecond)
	}
	cancel()
	if err := <-got; err != nil {
		t.Errorf("a running lookup was dropped: %v", err)
	}
	if err := <-done; err != nil {
		t.Errorf("shutdown: %v", err)
	}
}

// FuzzDNSInput feeds raw packets to the handler, which must never panic and
// must always send something a client can parse.
func FuzzDNSInput(f *testing.F) {
	for _, m := range []*dns.Msg{question("a.test.", dns.TypeA), question(".", dns.TypeNS), question("nas.home.arpa.", dns.TypeA).SetEdns0(100, true), new(dns.Msg)} {
		b, _ := m.Pack()
		f.Add(b)
	}
	cfg, err := parseConfig([]byte("upstreams: {timeout: 1ms, attempts: 1, servers: [\"127.0.0.1:1\"]}\nlogging: {level: error}\nrecords: {nas.home.arpa: {A: [192.0.2.1]}}"))
	if err != nil {
		f.Fatal(err)
	}
	s, err := NewServer(cfg)
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		m := new(dns.Msg)
		if m.Unpack(b) != nil {
			return
		}
		w := &recorder{}
		s.handleDNS(w, m)
		if w.msg == nil {
			t.Fatal("no reply")
		}
		wire, err := w.msg.Pack()
		if err != nil {
			return // the question itself could not be encoded
		}
		if err := new(dns.Msg).Unpack(wire); err != nil {
			t.Fatalf("reply cannot be parsed: %v", err)
		}
	})
}

type recorder struct {
	dns.ResponseWriter
	msg *dns.Msg
}

func (r *recorder) RemoteAddr() net.Addr      { return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9} }
func (r *recorder) WriteMsg(m *dns.Msg) error { r.msg = m; return nil }
