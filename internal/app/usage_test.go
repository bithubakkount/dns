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
	if u.LookupAnswerMS < 20 || u.MemoryAnswerMS <= 0 || u.MemoryAnswerMS >= u.LookupAnswerMS {
		t.Errorf("times: %v from memory, %v looked up", u.MemoryAnswerMS, u.LookupAnswerMS)
	}
	// More than the bare messages, because encryption comes on top.
	if u.SentBytes < 500 || u.ReceivedBytes < 500 {
		t.Errorf("%d bytes sent, %d received", u.SentBytes, u.ReceivedBytes)
	}
	if on, _ := os.Stat(s.cfg.Cache.File); u.DiskBytes != on.Size() {
		t.Errorf("%d bytes on disk, want %d", u.DiskBytes, on.Size())
	}
	var out bytes.Buffer
	PrintUsage(&out, st)
	if !strings.Contains(out.String(), "memory in use now") {
		t.Errorf("got:\n%s", &out)
	}
}

func TestReadableBytes(t *testing.T) {
	for n, want := range map[int64]string{0: "0 bytes", 999: "999 bytes", 1500: "1.5 KB", 41_000_000: "41.0 MB", 2_500_000_000: "2.5 GB"} {
		if got := readableBytes(n); got != want {
			t.Errorf("%d: %q, want %q", n, got, want)
		}
	}
}
