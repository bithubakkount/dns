package app

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestEveryQuestionIsCountedOnce(t *testing.T) {
	up := newUpstream(t, func(r, m *dns.Msg) bool {
		switch name := r.Question[0].Name; {
		case strings.HasPrefix(name, "bad"):
			m.Rcode = dns.RcodeServerFailure
			return true
		case strings.HasPrefix(name, "cloaked"):
			m.Answer = []dns.RR{&dns.CNAME{Hdr: header(name, dns.TypeCNAME, 300), Target: "ads.test."}}
			return true
		}
		return answerA("10.0.0.1")(r, m)
	})
	s := startServer(t, "record_names: true\nblocking: {block: [ads.test]}\nrecords: {nas.home.arpa: {A: [192.168.1.10]}}", up.addr)
	for _, name := range []string{"img.shop.test.", "img.shop.test.", "www.shop.test.", "ads.test.", "cloaked.test.", "bad.test.", "nas.home.arpa.", "localhost."} {
		query(t, s, name, dns.TypeA)
	}
	q := question("version.bind.", dns.TypeTXT)
	q.Question[0].Qclass = dns.ClassCHAOS
	exchange(t, s, "udp", q)

	st := GetStatus(s.cfg) // asks for the check name, which does not count
	want := Tally{FromMemory: 1, Asked: 2, Blocked: 2, Local: 2, Failed: 1, Refused: 1}
	if st.Stats == nil || st.Stats.Answers != want || st.Stats.Queries != 9 {
		t.Fatalf("got %+v, want %+v", st.Stats, want)
	}
	up.mu.Lock()
	received := len(up.seen)
	up.mu.Unlock()
	if st.Stats.Sent != uint64(received) {
		t.Errorf("says %d requests were sent, but %d arrived", st.Stats.Sent, received)
	}
	if st.Activity == nil {
		t.Fatal("no activity")
	}
	top := st.Activity.Sites[0]
	if top.Site != "shop.test" || top.Counts != (Counts{Questions: 3, FromMemory: 1, Sent: 2}) || top.Names[0].Name != "img.shop.test" || top.Names[0].Kind != "Images" {
		t.Errorf("top site is %+v", top)
	}
	var out bytes.Buffer
	PrintActivity(&out, st)
	for _, w := range []string{"9 questions from this computer", "shop.test", "Images", "Ads and trackers"} {
		if !strings.Contains(out.String(), w) {
			t.Errorf("missing %q in:\n%s", w, &out)
		}
	}
}

func TestNamesAreNotRecordedUnlessAsked(t *testing.T) {
	up := newUpstream(t, answerA("10.0.0.1"))
	s := startServer(t, "", up.addr)
	query(t, s, "private.test.", dns.TypeA)
	for _, path := range []string{"/activity", "/stats", "/metrics"} {
		if _, body := get(t, s, path); strings.Contains(body, "private") {
			t.Errorf("%s shows the name", path)
		}
	}
	if s.activity != nil {
		t.Error("names are recorded")
	}
}

func TestActivityStaysSmall(t *testing.T) {
	a := &activityLog{names: map[string]*Counts{}}
	for range 3 {
		a.count("often.test", Counts{Questions: 1})
	}
	for i := range 3 * maxActivityNames {
		a.count(fmt.Sprintf("n%d.example.com", i), Counts{Questions: 1})
	}
	if len(a.names) > maxActivityNames || a.names["often.test"] == nil {
		t.Errorf("%d names, often=%v", len(a.names), a.names["often.test"])
	}
	if r := a.report(); len(r.Sites) != 2 || len(r.Sites[0].Names) != maxNamesPerSite {
		t.Errorf("%d sites, %d names", len(r.Sites), len(r.Sites[0].Names))
	}
}

func TestSiteAndKind(t *testing.T) {
	for name, want := range map[string][2]string{
		"www.example.com":           {"example.com", otherKind},
		"example.com":               {"example.com", otherKind},
		"img3.mercado.com.ar":       {"mercado.com.ar", "Images"},
		"news.bbc.co.uk":            {"bbc.co.uk", otherKind},
		"t.co":                      {"t.co", otherKind},
		"fonts.gstatic.com":         {"gstatic.com", "Fonts"},
		"www.gstatic.com":           {"gstatic.com", "Page parts (scripts, styles)"},
		"i.ytimg.com":               {"ytimg.com", "Images"},
		"rr4---sn.googlevideo.com":  {"googlevideo.com", "Video and music"},
		"api.github.com":            {"github.com", "App data"},
		"stats.g.doubleclick.net":   {"doubleclick.net", "Ads and trackers"},
		"17-courier.push.apple.com": {"apple.com", "Apps and updates"},
		"roads.example.live":        {"example.live", otherKind}, // not "ads", not "live"
	} {
		if got := [2]string{siteOf(name), kindOf(name)}; got != want {
			t.Errorf("%s: got %q, want %q", name, got, want)
		}
	}
}

func TestRememberKeepsAnswersLonger(t *testing.T) {
	up := newUpstream(t, func(r, m *dns.Msg) bool {
		if strings.HasPrefix(r.Question[0].Name, "none") {
			m.Rcode, m.Ns = dns.RcodeNameError, []dns.RR{soaRecord(30, 30)}
			return true
		}
		m.Answer = []dns.RR{aRecord(r.Question[0].Name, "10.0.0.1", 30)}
		return true
	})
	s := startServer(t, "remember: 1h", up.addr)
	key := func(n string) string { return cacheKey(question(n, dns.TypeA).Question[0], false, false) }
	for _, n := range []string{"a.test.", "none.test."} {
		query(t, s, n, dns.TypeA)
		age(s.cache, key(n), 10*time.Minute)
		query(t, s, n, dns.TypeA)
	}
	if n := up.count("a.test."); n != 1 {
		t.Errorf("asked %d times within the hour", n)
	}
	if n := up.count("none.test."); n != 2 {
		t.Errorf("a name that did not exist was asked %d times; it may exist by now", n)
	}
	// Programs get a usable TTL, or they would ask for every single use.
	if ttl := query(t, s, "a.test.", dns.TypeA).Answer[0].Header().Ttl; ttl != 60 {
		t.Errorf("TTL %d, want 60", ttl)
	}
	age(s.cache, key("a.test."), time.Hour)
	query(t, s, "a.test.", dns.TypeA)
	if n := up.count("a.test."); n != 2 {
		t.Errorf("asked %d times after the hour, want 2", n)
	}
}

func TestRememberSetting(t *testing.T) {
	for yaml, want := range map[string]time.Duration{
		"":                                   time.Hour,
		"remember: 6h":                       6 * time.Hour,
		"cache: {min_ttl: 5m}":               5 * time.Minute,
		"remember: 2h\ncache: {min_ttl: 1s}": 2 * time.Hour,
		"cache: {max_ttl: 10m}":              10 * time.Minute,
		"remember: 24h":                      24 * time.Hour,
	} {
		if c, err := parseConfig([]byte(yaml)); err != nil || c.Cache.MinTTL.Std() != want || c.Remember.Std() != want {
			t.Errorf("%q: %s, %v; want %s", yaml, c.Cache.MinTTL.Std(), err, want)
		}
	}
	p := t.TempDir() + "/c.yaml"
	for value, ok := range map[string]bool{"6h": true, "0s": false, "-1h": false, "soon": false, "48h": false} {
		if err := SetRemember(p, value); (err == nil) != ok {
			t.Errorf("%s: %v", value, err)
		}
	}
	if c, err := LoadConfig(p); err != nil || c.Remember.Std() != 6*time.Hour {
		t.Errorf("%s %v", c.Remember.Std(), err)
	}
}

func TestForget(t *testing.T) {
	up := newUpstream(t, answerA("10.0.0.1"))
	path := t.TempDir() + "/cache"
	s := startServer(t, "record_names: true\nremember: 1h\ncache: {file: "+path+"}", up.addr)
	query(t, s, "a.test.", dns.TypeA)
	if err := syscall.Kill(syscall.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 200 && s.tally[askedUpstream].Load() != 0; i++ {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond)
	var entries []savedEntry
	if err := s.cacheFile.load(&entries); err != nil || len(entries) != 0 {
		t.Errorf("%d answers are still in the file (%v)", len(entries), err)
	}
	if a := s.activity.report(); len(a.Sites) != 0 {
		t.Errorf("still knows %+v", a.Sites)
	}
	query(t, s, "a.test.", dns.TypeA)
	if n := up.count("a.test."); n != 2 {
		t.Errorf("asked %d times, want 2", n)
	}
}

func TestStatisticsAreNotServedToOtherNames(t *testing.T) {
	s := startServer(t, "", "192.0.2.1")
	url := fmt.Sprintf("http://127.0.0.1:%d/stats", s.cfg.HTTP.Port)
	for host, want := range map[string]int{"evil.example": 403, "evil.example:8053": 403, "localhost:8053": 200, "127.0.0.1": 200, "[::1]:8053": 200} {
		r, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
		r.Host = host
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("Host %s: %d, want %d", host, resp.StatusCode, want)
		}
	}
}

func TestMacForget(t *testing.T) {
	f, m, _ := newFakeMac(t)
	if m.Forget() == nil {
		t.Error("nothing is running, but no error")
	}
	f.loaded = true
	if err := m.Forget(); err != nil {
		t.Fatal(err)
	}
	f.want(t, "kill")
}
