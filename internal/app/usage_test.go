package app

import (
	"bytes"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestUsage(t *testing.T) {
	srv, roots := dohServer(t, func(w http.ResponseWriter, m *dns.Msg) {
		time.Sleep(20 * time.Millisecond)
		writeDoH(w, m)
	})
	s := newTestServer(t, testConfig(t, "cache: {file: "+filepath.Join(t.TempDir(), "cache")+"}", srv.URL))
	s.tlsRoots = roots
	run(t, s)
	for range 3 {
		query(t, s, "a.test.", dns.TypeA)
	}
	s.saveCache()

	st := GetStatus(s.cfg)
	if st.Stats == nil {
		t.Fatal("no stats")
	}
	u := st.Stats.Usage
	if u.PID != os.Getpid() || u.MemoryBytes < 1<<20 || u.CPUSeconds <= 0 || u.AnswersInMemory != 1 {
		t.Errorf("got %+v", u)
	}
	if u.LookupDirect.MS < 20 || u.LookupDirect.Count != 1 || u.LookupTor.Count != 0 || u.MemoryAnswerMS <= 0 || u.MemoryAnswerMS >= u.LookupDirect.MS {
		t.Errorf("times: %v from memory, %v looked up", u.MemoryAnswerMS, u.LookupDirect)
	}
	// More than the bare messages, because encryption comes on top.
	if u.SentBytes < 500 || u.ReceivedBytes < 500 {
		t.Errorf("%d bytes sent, %d received", u.SentBytes, u.ReceivedBytes)
	}
	if on, _ := os.Stat(s.cfg.Cache.File); u.DiskBytes < on.Size() || on.Size() == 0 {
		t.Errorf("%d bytes on disk, the cache alone is %d", u.DiskBytes, on.Size())
	}
	var out bytes.Buffer
	PrintUsage(&out, st)
	if !strings.Contains(out.String(), "memory in use now") {
		t.Errorf("got:\n%s", &out)
	}
}

// Turning Tor on restarts localdns, so the two can only be compared if the times
// survive that.
func TestLookupTimesWithAndWithoutTor(t *testing.T) {
	file := filepath.Join(t.TempDir(), "cache")
	open := func(tor bool) *Server {
		s := newTestServer(t, testConfig(t, "cache: {file: "+file+"}\nforward: {corp.test: [\"udp://127.0.0.1:1\"]}", "udp://127.0.0.1:1"))
		s.cfg.Tor = tor
		s.restoreTimes(file)
		return s
	}
	closeTimes := func(s *Server) {
		s.saveTimes()
		_ = s.timesFile.close()
	}

	s := open(false)
	s.timeLookup("a.test.", 10*time.Millisecond)
	s.timeLookup("b.test.", 30*time.Millisecond)
	s.timeLookup("Mail.Corp.test.", time.Hour) // has its own server
	closeTimes(s)

	s = open(true)
	s.timeLookup("a.test.", 300*time.Millisecond)
	s.timeLookup("mail.corp.test.", time.Hour)
	closeTimes(s)

	s = open(false)
	u := s.usage()
	if u.LookupDirect != (LookupTime{20, 2}) || u.LookupTor != (LookupTime{300, 1}) {
		t.Errorf("without Tor %+v, through Tor %+v", u.LookupDirect, u.LookupTor)
	}
	if got := u.LookupTor.String(); got != "300 ms, average of 1" {
		t.Errorf("shown as %q", got)
	}
	s.forget()
	_ = s.timesFile.close()
	s = open(true)
	defer s.timesFile.close()
	if u := s.usage(); u.LookupDirect.Count+u.LookupTor.Count != 0 {
		t.Errorf("not forgotten: %+v", u)
	}
}

func TestReadableBytes(t *testing.T) {
	for n, want := range map[int64]string{0: "0 bytes", 999: "999 bytes", 1500: "1.5 KB", 41_000_000: "41.0 MB", 2_500_000_000: "2.5 GB"} {
		if got := readableBytes(n); got != want {
			t.Errorf("%d: %q, want %q", n, got, want)
		}
	}
}
