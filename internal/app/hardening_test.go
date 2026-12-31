package app

import (
	"context"
	"crypto/x509"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestScrubDropsUnrelatedRecords(t *testing.T) {
	m := new(dns.Msg)
	m.Answer = []dns.RR{
		aRecord("bank.example.", "203.0.113.66", 300), // slipped in
		aRecord("real.cdn.example.", "203.0.113.1", 300),
		&dns.CNAME{Hdr: header("www.shop.example.", dns.TypeCNAME, 300), Target: "Real.cdn.example."},
	}
	m.Ns = []dns.RR{&dns.NS{Hdr: header("example.", dns.TypeNS, 300), Ns: "evil.example."}, soaRecord(60, 60)}
	m.Extra = []dns.RR{aRecord("evil.example.", "203.0.113.66", 300)}
	scrub(m, "WWW.shop.example.")
	if len(m.Answer) != 2 || len(m.Ns) != 1 || len(m.Extra) != 0 {
		t.Fatalf("kept %v %v %v", m.Answer, m.Ns, m.Extra)
	}
	for _, rr := range m.Answer {
		if normalizeName(rr.Header().Name) == "bank.example" {
			t.Error("the unrelated record was kept")
		}
	}
	// An alias made from a rule for the whole domain keeps that rule.
	m = new(dns.Msg)
	m.Answer = []dns.RR{
		&dns.DNAME{Hdr: header("old.example.", dns.TypeDNAME, 300), Target: "new.example."},
		&dns.CNAME{Hdr: header("a.old.example.", dns.TypeCNAME, 300), Target: "a.new.example."},
		aRecord("a.new.example.", "203.0.113.1", 300),
	}
	if scrub(m, "a.old.example."); len(m.Answer) != 3 {
		t.Errorf("kept %v", m.Answer)
	}
}

func TestForgedUDPReplyIsNotTrusted(t *testing.T) {
	up := newUpstream(t, answerA("203.0.113.1"))
	up.changesCase.Store(true) // a reply that does not repeat the name as it was sent
	s := newTestServer(t, testConfig(t, "", up.addr))
	q := question("some-long-name-with-many-letters.test.", dns.TypeA).Question[0]
	m, err := s.lookup(context.Background(), q, false, false)
	if err != nil {
		t.Fatal(err)
	}
	wantA(t, m, "203.0.113.1")
	if _, network := up.last(); network != "tcp" {
		t.Errorf("trusted the reply over %s", network)
	}
	if got := m.Answer[0].Header().Name; got != q.Name {
		t.Errorf("name came back as %q", got)
	}
	if randomCase(q.Name) == randomCase(q.Name) {
		t.Error("the case is not random")
	}
	if !strings.EqualFold(randomCase("a-1.Example."), "a-1.example.") {
		t.Error("more than the case changed")
	}
}

func TestEncryptedQuestionsAreAlike(t *testing.T) {
	for _, name := range []string{"a.b.", "a-rather-longer-name.with.several.parts.example.com."} {
		q := question(name, dns.TypeA).SetEdns0(1232, false)
		before := q.Len()
		p := private(q)
		if p.Len()%128 != 0 {
			t.Errorf("%s: %d bytes", name, p.Len())
		}
		if q.Len() != before {
			t.Error("the original was changed")
		}
		subnet := false
		for _, o := range p.IsEdns0().Option {
			if e, ok := o.(*dns.EDNS0_SUBNET); ok && e.SourceNetmask == 0 {
				subnet = true
			}
		}
		if _, err := p.Pack(); err != nil || !subnet {
			t.Errorf("err=%v, says not to share the address: %v", err, subnet)
		}
	}
}

func TestRedirects(t *testing.T) {
	var reached atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached.Add(1)
		_, _ = w.Write([]byte("ads.test\n"))
	}))
	defer plain.Close()
	mux := http.NewServeMux()
	secure := httptest.NewTLSServer(mux)
	defer secure.Close()
	mux.HandleFunc("/list", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ads.test\n")) })
	mux.HandleFunc("/moved", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/list", http.StatusFound) })
	mux.HandleFunc("/unsafe", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL, http.StatusTemporaryRedirect)
	})

	s := newTestServer(t, testConfig(t, "", secure.URL+"/unsafe"))
	s.tlsRoots = x509.NewCertPool()
	s.tlsRoots.AddCert(secure.Certificate())
	if _, err := s.readBlockList(context.Background(), secure.URL+"/moved"); err != nil {
		t.Errorf("a list may move: %v", err)
	}
	if _, err := s.readBlockList(context.Background(), secure.URL+"/unsafe"); err == nil {
		t.Error("a list came without encryption")
	}
	if _, err := s.lookup(context.Background(), question("a.test.", dns.TypeA).Question[0], false, false); err == nil {
		t.Error("a lookup followed a redirect")
	}
	if reached.Load() != 0 {
		t.Error("something was sent without encryption")
	}
}

func TestBlockListsSurviveRestart(t *testing.T) {
	var downloads atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		downloads.Add(1)
		_, _ = w.Write([]byte("ads.test\n"))
	}))
	defer srv.Close()
	path := filepath.Join(t.TempDir(), "cache")
	up := newUpstream(t, answerA("10.0.0.1"))
	start := func(extra string) *Server {
		s := newTestServer(t, testConfig(t, fmt.Sprintf("block_ads: true\nblock_lists: [%q%s]\ncache: {file: %s}", srv.URL, extra, path), up.addr))
		s.tlsRoots = x509.NewCertPool()
		s.tlsRoots.AddCert(srv.Certificate())
		return s
	}
	wait := func(s *Server) {
		for i := 0; i < 400 && len(*s.blocker.listed.Load()) == 0; i++ {
			time.Sleep(5 * time.Millisecond)
		}
		time.Sleep(50 * time.Millisecond) // let it save
	}
	first := start("")
	runOnce(t, first, func() { wait(first) })
	second := start("")
	runOnce(t, second, func() {
		if !isBlocked(t, query(t, second, "ads.test.", dns.TypeA)) {
			t.Error("not blocked right after the restart")
		}
		time.Sleep(50 * time.Millisecond)
	})
	if n := downloads.Load(); n != 1 {
		t.Errorf("downloaded %d times, want 1", n)
	}
	third := start(`, "/no/such/file"`) // other lists: the old copy does not count
	runOnce(t, third, func() { wait(third) })
	if n := downloads.Load(); n < 2 {
		t.Error("a changed setting was ignored")
	}
}

func TestStatusChecksAreNotCounted(t *testing.T) {
	up := newUpstream(t, answerA("10.0.0.1"))
	s := startServer(t, "record_names: true", up.addr)
	for range 5 {
		GetStatus(s.cfg)
	}
	if n := s.total.Load(); n != 0 {
		t.Errorf("%d questions counted, but nobody asked any", n)
	}
	if a := s.activity.report(); len(a.Sites) != 0 {
		t.Errorf("recorded %v", a.Sites)
	}
	s = startServer(t, `acl: {allow: ["192.0.2.0/24"]}`, up.addr) // no answer for those who may not ask
	if m := query(t, s, CheckName+".", dns.TypeA); m.Rcode != dns.RcodeRefused {
		t.Errorf("got %v", m)
	}
}

func TestPanicDoesNotStopTheServer(t *testing.T) {
	up := newUpstream(t, answerA("10.0.0.1"))
	s := startServer(t, "", up.addr)
	s.handleDNS(&panicWriter{}, question("a.test.", dns.TypeA))
	wantA(t, query(t, s, "b.test.", dns.TypeA), "10.0.0.1")
}

type panicWriter struct{ recorder }

func (*panicWriter) WriteMsg(*dns.Msg) error { panic("test") }

func TestTooManyLookups(t *testing.T) {
	up := newUpstream(t, answerA("10.0.0.1"))
	s := newTestServer(t, testConfig(t, "", up.addr))
	for range maxLookups {
		s.lookups <- struct{}{}
	}
	ask := func() error {
		_, err := s.lookup(context.Background(), question("a.test.", dns.TypeA).Question[0], false, false)
		return err
	}
	if ask() == nil {
		t.Error("no limit")
	}
	<-s.lookups
	if err := ask(); err != nil {
		t.Errorf("did not recover: %v", err)
	}
}

func TestRedisPasswordFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "password")
	if err := os.WriteFile(p, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := newTestServer(t, testConfig(t, "redis: {address: \"127.0.0.1:1\", password_file: "+p+"}", "192.0.2.1"))
	if s.cfg.Redis.Password != "secret" {
		t.Errorf("password is %q", s.cfg.Redis.Password)
	}
	if _, err := NewServer(testConfig(t, "redis: {address: \"127.0.0.1:1\", password_file: /no/such/file}", "192.0.2.1")); err == nil {
		t.Error("a missing file was accepted")
	}
}
