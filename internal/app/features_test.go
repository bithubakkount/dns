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

func TestParseBlockList(t *testing.T) {
	set := nameSet{}
	err := parseBlockList(strings.NewReader(`# comment
! another
127.0.0.1 localhost
0.0.0.0 0.0.0.0
0.0.0.0 Ads.Example.com tracker.example.net # two on a line
plain.example.org
*.wild.example.org
||rule.example.org^
||partial.example.org^$third-party
@@||exception.example.org^
com
two words
example.org/path
`), func(name string) { set[name] = struct{}{} })
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"ads.example.com", "tracker.example.net", "plain.example.org", "wild.example.org", "rule.example.org"}
	for _, n := range want {
		if _, ok := set[n]; !ok {
			t.Errorf("%s is missing", n)
		}
	}
	if len(set) != len(want) {
		t.Errorf("got %v", set)
	}
}

func isBlocked(t *testing.T, m *dns.Msg) bool {
	t.Helper()
	if len(m.Answer) != 1 {
		return false
	}
	a, ok := m.Answer[0].(*dns.A)
	return ok && a.A.String() == "0.0.0.0"
}

func TestBlocking(t *testing.T) {
	list := filepath.Join(t.TempDir(), "list")
	if err := os.WriteFile(list, []byte("0.0.0.0 ads.test\ntracker.test\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	up := newUpstream(t, func(r, m *dns.Msg) bool {
		if name := r.Question[0].Name; strings.HasPrefix(name, "cloaked") {
			m.Answer = []dns.RR{&dns.CNAME{Hdr: header(name, dns.TypeCNAME, 300), Target: "x.tracker.test."}, aRecord("x.tracker.test.", "10.0.0.1", 300)}
			return true
		}
		return answerA("10.0.0.1")(r, m)
	})
	s := startServer(t, fmt.Sprintf(`
block_ads: true
block_lists: [%q]
blocking: {block: [mine.test], allow: [good.ads.test, cloaked-ok.test]}
records: {own.ads.test: {A: [192.168.1.10]}}`, list), up.addr)
	for i := 0; i < 200 && len(*s.blocker.listed.Load()) == 0; i++ {
		time.Sleep(5 * time.Millisecond)
	}
	for name, want := range map[string]bool{
		"ads.test.": true, "ADS.test.": true, "sub.ads.test.": true, "mine.test.": true, "cloaked.test.": true,
		"good.ads.test.": false, "x.good.ads.test.": false, "badads.test.": false, "ok.test.": false, "cloaked-ok.test.": false,
	} {
		if got := isBlocked(t, query(t, s, name, dns.TypeA)); got != want {
			t.Errorf("%s: blocked=%v, want %v", name, got, want)
		}
	}
	wantA(t, query(t, s, "own.ads.test.", dns.TypeA), "192.168.1.10")
	if m := query(t, s, "ads.test.", dns.TypeHTTPS); m.Rcode != dns.RcodeSuccess || len(m.Answer) != 0 {
		t.Errorf("other types: %v", m)
	}
	if up.count("ads.test.") != 0 {
		t.Error("a blocked name was looked up")
	}
}

func TestBlockListDownload(t *testing.T) {
	body, status := "ads.test\n", 200
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	s := newTestServer(t, testConfig(t, fmt.Sprintf("block_ads: true\nblock_lists: [%q]", srv.URL), "192.0.2.1"))
	s.tlsRoots = x509.NewCertPool()
	s.tlsRoots.AddCert(srv.Certificate())
	if err := s.loadBlockLists(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []struct {
		status int
		body   string
	}{{500, "ads.test"}, {200, "<html>please log in</html>"}, {200, ""}} {
		status, body = bad.status, bad.body
		if err := s.loadBlockLists(context.Background()); err == nil {
			t.Errorf("accepted %+v", bad)
		}
		if blocked, _ := s.blocker.verdict("ads.test"); !blocked {
			t.Fatalf("%+v: the working list was lost", bad)
		}
	}
}

func TestOneBadBlockListDoesNotStopTheOthers(t *testing.T) {
	list := filepath.Join(t.TempDir(), "list")
	if err := os.WriteFile(list, []byte("ads.test\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	s := newTestServer(t, testConfig(t, fmt.Sprintf("block_ads: true\nblock_lists: [/no/such/list, %q]", list), "192.0.2.1"))
	if err := s.loadBlockLists(context.Background()); err == nil || !strings.Contains(err.Error(), "/no/such/list") {
		t.Errorf("the bad list is not reported: %v", err)
	}
	if blocked, _ := s.blocker.verdict("ads.test"); !blocked {
		t.Error("the good list was not used")
	}
}

// Blocking must be off unless asked for.
func TestBlockingIsOffByDefault(t *testing.T) {
	up := newUpstream(t, answerA("10.0.0.1"))
	s := startServer(t, "", up.addr)
	if s.cfg.BlockAds || s.blocker.size() != 0 {
		t.Error("blocking is on")
	}
}

func TestOldAnswersWhenUpstreamsAreDown(t *testing.T) {
	var down atomic.Bool
	up := newUpstream(t, func(r, m *dns.Msg) bool { return !down.Load() && answerA("10.0.0.1")(r, m) })
	s := newTestServer(t, testConfig(t, "cache: {stale_ttl: 1s, stale_if_error: 1h}", up.addr))
	q := question("a.test.", dns.TypeA).Question[0]
	key := cacheKey(q, false, false)
	get := func() (*dns.Msg, error) { return s.lookup(context.Background(), q, false, false) }
	if _, err := get(); err != nil {
		t.Fatal(err)
	}
	down.Store(true)
	age(s.cache, key, 10*time.Minute)

	m, err := get() // finds out that the server is down
	if err != nil {
		t.Fatalf("no old answer: %v", err)
	}
	wantA(t, m, "10.0.0.1")
	if ttl := m.Answer[0].Header().Ttl; ttl != staleAnswerTTL {
		t.Errorf("TTL %d", ttl)
	}
	start := time.Now()
	if _, err := get(); err != nil || time.Since(start) > 100*time.Millisecond {
		t.Errorf("known to be down, yet it took %s (%v)", time.Since(start), err)
	}
	if s.rescued.Load() != 2 {
		t.Errorf("counted %d", s.rescued.Load())
	}
	age(s.cache, key, time.Hour)
	if _, err := get(); err == nil {
		t.Error("an answer older than stale_if_error was used")
	}
}

func TestSpecialNamesStayHere(t *testing.T) {
	up := newUpstream(t, answerA("10.0.0.1"))
	start := func(asksHome bool) *Server {
		s := newTestServer(t, testConfig(t, "forward: {corp.internal: [\""+up.addr+"\"]}", up.addr))
		if !s.asksHome {
			t.Error("an upstream on this machine counts as private")
		}
		s.asksHome = asksHome
		run(t, s)
		return s
	}
	s := start(false) // as with a public upstream
	wantA(t, query(t, s, "localhost.", dns.TypeA), "127.0.0.1")
	wantA(t, query(t, s, "app.localhost.", dns.TypeA), "127.0.0.1")
	names := []string{"printer.local.", "nas.home.arpa.", "x.internal.", "abc.onion.", "use-application-dns.net.",
		"1.1.168.192.in-addr.arpa.", "1.0.20.172.in-addr.arpa.", "1.0.0.10.in-addr.arpa."}
	for _, n := range names {
		wantRcode(t, query(t, s, n, dns.TypePTR), dns.RcodeNameError)
		if up.count(n) != 0 {
			t.Errorf("%s was sent to the upstream", n)
		}
	}
	for _, n := range []string{"db.corp.internal.", "1.0.32.172.in-addr.arpa.", "locals.test."} {
		if query(t, s, n, dns.TypeA); up.count(n) != 1 {
			t.Errorf("%s was not looked up", n)
		}
	}
	s = start(true) // the router is the upstream and may know them
	if query(t, s, "printer.lan.", dns.TypeA); up.count("printer.lan.") != 1 {
		t.Error("the router was not asked")
	}
}

func TestForwarding(t *testing.T) {
	public, corp, lab := newUpstream(t, answerA("10.0.0.1")), newUpstream(t, answerA("10.0.0.2")), newUpstream(t, answerA("10.0.0.3"))
	s := startServer(t, fmt.Sprintf("forward: {corp.example: [%q], lab.corp.example: [%q]}", corp.addr, lab.addr), public.addr)
	// Private addresses are fine here, although corp.example is not in rebind.allow.
	wantA(t, query(t, s, "git.corp.example.", dns.TypeA), "10.0.0.2")
	wantA(t, query(t, s, "x.lab.corp.example.", dns.TypeA), "10.0.0.3")
	wantA(t, query(t, s, "notcorp.test.", dns.TypeA), "10.0.0.1")
	if public.count("git.corp.example.") != 0 {
		t.Error("a forwarded name leaked to the public upstream")
	}
}
