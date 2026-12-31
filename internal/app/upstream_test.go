package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestFailover(t *testing.T) {
	for name, broken := range map[string]func(r, m *dns.Msg) bool{
		"SERVFAIL": rcode(dns.RcodeServerFailure),
		"REFUSED":  rcode(dns.RcodeRefused),
		"silent":   silent,
		"wrong question": func(_, m *dns.Msg) bool {
			m.Question[0].Name = "evil.test."
			m.Answer = []dns.RR{aRecord("evil.test.", "10.6.6.6", 300)}
			return true
		},
	} {
		t.Run(name, func(t *testing.T) {
			bad, good := newUpstream(t, broken), newUpstream(t, answerA("10.0.0.1"))
			s := startServer(t, "", bad.addr, good.addr)
			wantA(t, query(t, s, "a.test.", dns.TypeA), "10.0.0.1")
		})
	}
	t.Run("nothing listening", func(t *testing.T) {
		good := newUpstream(t, answerA("10.0.0.1"))
		s := startServer(t, "", "tcp://127.0.0.1:1", good.addr)
		wantA(t, query(t, s, "a.test.", dns.TypeA), "10.0.0.1")
	})
}

func TestDeadUpstreamCostsOneTimeout(t *testing.T) {
	dead, good := newUpstream(t, silent), newUpstream(t, answerA("10.0.0.1"))
	s := newTestServer(t, testConfig(t, "", dead.addr, good.addr)) // no warm-up
	lookup := func(name string) time.Duration {
		start := time.Now()
		if _, err := s.lookup(context.Background(), question(name, dns.TypeA).Question[0], false, false); err != nil {
			t.Fatal(err)
		}
		return time.Since(start)
	}
	if d := lookup("one.test."); d < 300*time.Millisecond {
		t.Fatalf("first lookup took %s; the dead server was not tried", d)
	}
	if d := lookup("two.test."); d > 150*time.Millisecond {
		t.Errorf("second lookup took %s; the dead server was tried first again", d)
	}
	if st := s.upstreams[0].stats(); st.Healthy || st.LastError == "" {
		t.Errorf("dead server is reported as %+v", st)
	}
	s.upstreams[0].downUntil = time.Now().Add(-time.Second)
	if byHealth(s.upstreams)[0] != s.upstreams[0] {
		t.Error("the server is not retried after its cooldown")
	}
}

func TestAllUpstreamsFailing(t *testing.T) {
	broken := newUpstream(t, rcode(dns.RcodeServerFailure))
	s := startServer(t, "", broken.addr)
	wantRcode(t, query(t, s, "a.test.", dns.TypeA), dns.RcodeServerFailure)
	if n := broken.count("a.test."); n != 1 {
		t.Errorf("asked %d times; a server that answers should be asked once", n)
	}
	query(t, s, "a.test.", dns.TypeA)
	if n := broken.count("a.test."); n != 1 {
		t.Errorf("asked %d times; a failure must not be repeated at once", n)
	}
	s.failMu.Lock()
	clear(s.failed) // as if a few seconds had passed
	s.failMu.Unlock()
	query(t, s, "a.test.", dns.TypeA)
	if n := broken.count("a.test."); n != 2 {
		t.Errorf("asked %d times; a failure must not last", n)
	}
}

func TestUpstreamWithoutEDNS(t *testing.T) {
	old := newUpstream(t, func(r, m *dns.Msg) bool {
		if r.IsEdns0() != nil {
			m.Rcode = dns.RcodeFormatError
			return true
		}
		return answerA("10.0.0.1")(r, m)
	})
	s := startServer(t, "", old.addr)
	wantA(t, query(t, s, "a.test.", dns.TypeA), "10.0.0.1")
}

func TestTruncatedUDPIsRetriedOverTCP(t *testing.T) {
	up := newUpstream(t, func(r, m *dns.Msg) bool {
		for range 200 {
			m.Answer = append(m.Answer, aRecord(r.Question[0].Name, "10.0.0.1", 300))
		}
		return true
	})
	// The scheme decides the transport here, not upstreams.transport.
	cfg := testConfig(t, "", "udp://"+up.addr)
	cfg.Upstreams.Transport = "tcp"
	s := newTestServer(t, cfg)
	m, err := s.lookup(context.Background(), question("big.test.", dns.TypeA).Question[0], false, false)
	if err != nil {
		t.Fatal(err)
	}
	if m.Truncated || len(m.Answer) != 200 {
		t.Errorf("got %d answers, truncated=%v", len(m.Answer), m.Truncated)
	}
	if _, network := up.last(); network != "tcp" {
		t.Errorf("last query used %s", network)
	}
}

func TestTCPTransport(t *testing.T) {
	up := newUpstream(t, answerA("10.0.0.1"))
	s := startServer(t, "", "tcp://"+up.addr)
	wantA(t, query(t, s, "a.test.", dns.TypeA), "10.0.0.1")
	if _, network := up.last(); network != "tcp" {
		t.Errorf("used %s", network)
	}
}

// dohServer is a DoH server with a certificate for 127.0.0.1 and example.com.
func dohServer(t *testing.T, reply func(w http.ResponseWriter, m *dns.Msg)) (*httptest.Server, *x509.CertPool) {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		q, m := new(dns.Msg), new(dns.Msg)
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/dns-message" || q.Unpack(b) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		m.SetReply(q)
		answerA("10.0.0.1")(q, m)
		reply(w, m)
	}))
	srv.EnableHTTP2 = true
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	return srv, pool
}

func writeDoH(w http.ResponseWriter, m *dns.Msg) {
	b, _ := m.Pack()
	w.Header().Set("Content-Type", "application/dns-message")
	_, _ = w.Write(b)
}

func TestDoH(t *testing.T) {
	srv, roots := dohServer(t, writeDoH)
	s := newTestServer(t, testConfig(t, "", srv.URL+"/dns-query"))
	s.tlsRoots = roots
	run(t, s)
	wantA(t, query(t, s, "a.test.", dns.TypeA), "10.0.0.1")
}

func TestDoHRejects(t *testing.T) {
	for name, reply := range map[string]func(http.ResponseWriter, *dns.Msg){
		"HTTP error": func(w http.ResponseWriter, _ *dns.Msg) { w.WriteHeader(500) },
		"HTML page": func(w http.ResponseWriter, _ *dns.Msg) {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("hi"))
		},
		"garbage": func(w http.ResponseWriter, _ *dns.Msg) {
			w.Header().Set("Content-Type", "application/dns-message")
			_, _ = w.Write([]byte("hi"))
		},
		"not a reply": func(w http.ResponseWriter, m *dns.Msg) { m.Response = false; writeDoH(w, m) },
	} {
		t.Run(name, func(t *testing.T) {
			srv, roots := dohServer(t, reply)
			s := newTestServer(t, testConfig(t, "", srv.URL))
			s.tlsRoots = roots
			run(t, s)
			wantRcode(t, query(t, s, "a.test.", dns.TypeA), dns.RcodeServerFailure)
		})
	}
	t.Run("untrusted certificate", func(t *testing.T) {
		srv, _ := dohServer(t, writeDoH)
		s := newTestServer(t, testConfig(t, "", srv.URL))
		s.tlsRoots = x509.NewCertPool()
		run(t, s)
		wantRcode(t, query(t, s, "a.test.", dns.TypeA), dns.RcodeServerFailure)
	})
}

// A DoH server given by name must be looked up through the bootstrap servers.
// The system resolver may be localdns itself.
func TestBootstrapResolvesUpstreamNames(t *testing.T) {
	srv, roots := dohServer(t, writeDoH)
	boot := newUpstream(t, func(r, m *dns.Msg) bool {
		if r.Question[0].Qtype == dns.TypeA {
			return answerA("127.0.0.1")(r, m)
		}
		return true
	})
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	s := newTestServer(t, testConfig(t, "", "https://example.com:"+port+"/dns-query"))
	s.dialer = bootstrapDialer([]string{boot.addr})
	s.tlsRoots = roots
	run(t, s)
	wantA(t, query(t, s, "a.test.", dns.TypeA), "10.0.0.1")
	if boot.count("example.com.") == 0 {
		t.Error("the bootstrap server was not asked")
	}
}

func TestDoT(t *testing.T) {
	srv, roots := dohServer(t, writeDoH) // only for its certificate
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: srv.TLS.Certificates})
	if err != nil {
		t.Fatal(err)
	}
	serve(t, &dns.Server{Listener: l, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		answerA("10.0.0.1")(r, m)
		_ = w.WriteMsg(m)
	})})
	for suffix, want := range map[string]int{
		"":             dns.RcodeSuccess, // verified by IP address
		"#example.com": dns.RcodeSuccess, // verified by name
		"#other.org":   dns.RcodeServerFailure,
	} {
		s := newTestServer(t, testConfig(t, "", "tls://"+l.Addr().String()+suffix))
		s.tlsRoots = roots
		run(t, s)
		if m := query(t, s, "a.test.", dns.TypeA); m.Rcode != want {
			t.Errorf("%q: got %s, want %s", suffix, dns.RcodeToString[m.Rcode], dns.RcodeToString[want])
		}
	}
}

// If the proxy is down, queries must fail and never go out directly.
func TestProxyFailsClosed(t *testing.T) {
	var direct atomic.Int32
	srv, roots := dohServer(t, func(w http.ResponseWriter, m *dns.Msg) { direct.Add(1); writeDoH(w, m) })
	cfg := testConfig(t, "", srv.URL)
	cfg.Upstreams.SOCKS5Proxy = "127.0.0.1:1"
	s := newTestServer(t, cfg)
	s.tlsRoots = roots
	run(t, s)
	wantRcode(t, query(t, s, "a.test.", dns.TypeA), dns.RcodeServerFailure)
	if direct.Load() != 0 {
		t.Error("the query bypassed the proxy")
	}
	_, err := s.exchange(context.Background(), question("a.test.", dns.TypeA))
	if err == nil || !strings.Contains(s.failureHint(err), "start Tor") {
		t.Errorf("no hint about the proxy for: %v", err)
	}
}
