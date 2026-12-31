package app

import (
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func cacheFileServer(t *testing.T, path string, up *fakeUpstream) *Server {
	t.Helper()
	return newTestServer(t, testConfig(t, "cache: {stale_ttl: 1s, file: "+path+"}", up.addr))
}

// runOnce starts s, calls f and stops s again.
func runOnce(t *testing.T, s *Server, f func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Start(ctx) }()
	for !s.ready.Load() {
		time.Sleep(time.Millisecond)
	}
	f()
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestCacheSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dir", "cache")
	var moved atomic.Bool
	up := newUpstream(t, func(r, m *dns.Msg) bool {
		if moved.Load() {
			return answerA("10.0.0.2")(r, m)
		}
		return answerA("10.0.0.1")(r, m)
	})
	first := cacheFileServer(t, path, up)
	runOnce(t, first, func() {
		query(t, first, "fresh.test.", dns.TypeA)
		query(t, first, "old.test.", dns.TypeA)
		age(first.cache, cacheKey(question("old.test.", dns.TypeA).Question[0], false, false), time.Hour)
	})
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", st, err)
	}

	moved.Store(true)
	second := cacheFileServer(t, path, up)
	runOnce(t, second, func() {
		if second.restored.Load() != 2 {
			t.Errorf("restored %d answers, want 2", second.restored.Load())
		}
		wantA(t, query(t, second, "fresh.test.", dns.TypeA), "10.0.0.1")
		if n := up.count("fresh.test."); n != 1 {
			t.Errorf("a valid answer was looked up again (%d)", n)
		}
		// Expired an hour ago: used at once all the same, then refreshed.
		old := query(t, second, "old.test.", dns.TypeA)
		wantA(t, old, "10.0.0.1")
		if ttl := old.Answer[0].Header().Ttl; ttl != staleAnswerTTL {
			t.Errorf("TTL %d, want %d so that clients come back soon", ttl, staleAnswerTTL)
		}
		for i := 0; i < 200 && up.count("old.test.") < 2; i++ {
			time.Sleep(5 * time.Millisecond)
		}
		time.Sleep(20 * time.Millisecond)
		wantA(t, query(t, second, "old.test.", dns.TypeA), "10.0.0.2")
	})
}

// The long grace is for answers from before a restart only.
func TestExpiredAnswersAreNotReusedWhileRunning(t *testing.T) {
	up := newUpstream(t, answerA("10.0.0.1"))
	s := startServer(t, "cache: {stale_ttl: 1s}", up.addr)
	query(t, s, "a.test.", dns.TypeA)
	age(s.cache, cacheKey(question("a.test.", dns.TypeA).Question[0], false, false), time.Hour)
	m := query(t, s, "a.test.", dns.TypeA)
	if ttl := m.Answer[0].Header().Ttl; ttl != 300 || up.count("a.test.") != 2 {
		t.Errorf("TTL %d after %d lookups, want a new answer", ttl, up.count("a.test."))
	}
}

func TestDamagedCacheFileIsIgnored(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache")
	f, err := openCacheFile(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	entry := savedEntry{"k", cacheEntry{Msg: []byte("x"), StoredAt: now, ExpiresAt: now.Add(time.Hour), StaleAt: now.Add(time.Hour)}}
	for _, n := range []int{50, 1} { // the second is shorter and must leave nothing behind
		entries := make([]savedEntry, n)
		for i := range entries {
			entries[i] = entry
		}
		if err := f.save(entries); err != nil {
			t.Fatal(err)
		}
		var got []savedEntry
		if err := f.load(&got); err != nil || len(got) != n {
			t.Fatalf("loaded %d of %d: %v", len(got), n, err)
		}
	}
	if _, err := openCacheFile(path); err == nil {
		t.Error("two servers may write to the same file")
	}
	_ = f.close()

	good, _ := os.ReadFile(path)
	flipped := append([]byte(nil), good...)
	flipped[len(flipped)-1] ^= 1
	up := newUpstream(t, answerA("10.0.0.1"))
	for name, content := range map[string][]byte{"cut off": good[:len(good)-3], "changed": flipped, "other": []byte("hello"), "empty": nil} {
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
		s := cacheFileServer(t, path, up)
		runOnce(t, s, func() {
			if s.restored.Load() != 0 {
				t.Errorf("%s: restored %d", name, s.restored.Load())
			}
			wantA(t, query(t, s, "a.test.", dns.TypeA), "10.0.0.1")
		})
	}
	// A symbolic link could make root overwrite another file.
	link := filepath.Join(t.TempDir(), "link")
	_ = os.Symlink(path, link)
	if _, err := openCacheFile(link); err == nil {
		t.Error("followed a symbolic link")
	}
}

func TestUnusableCacheFileDoesNotStopLocaldns(t *testing.T) {
	up := newUpstream(t, answerA("10.0.0.1"))
	s := cacheFileServer(t, "/dev/null/cache", up)
	runOnce(t, s, func() { wantA(t, query(t, s, "a.test.", dns.TypeA), "10.0.0.1") })
}

// Even one changed bit must be noticed. It could be a digit of an address.
func TestEveryDamagedByteIsNoticed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache")
	f, err := openCacheFile(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.close()
	if err := f.save([]savedEntry{{"k", cacheEntry{Msg: []byte("203.0.113.1"), StaleAt: time.Now()}}}); err != nil {
		t.Fatal(err)
	}
	good, _ := os.ReadFile(path)
	for i := range good {
		bad := append([]byte(nil), good...)
		bad[i] ^= 1
		if err := os.WriteFile(path, bad, 0o600); err != nil {
			t.Fatal(err)
		}
		var got []savedEntry
		if err := f.load(&got); err == nil {
			t.Fatalf("byte %d was changed, and the file was used", i)
		}
	}
}
