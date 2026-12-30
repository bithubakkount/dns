package app

import (
	"context"
	"fmt"
	"net"
	"os"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func memoryCache(t *testing.T, extra string) *Cache {
	t.Helper()
	c := NewCache(testConfig(t, extra, "192.0.2.1"))
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func reply(answer ...dns.RR) *dns.Msg {
	m := new(dns.Msg)
	m.SetReply(question("a.test.", dns.TypeA))
	m.Answer = answer
	return m
}

func TestCacheTTL(t *testing.T) {
	a := aRecord("a.test.", "10.0.0.1", 300)
	negative := func(rc int, ns ...dns.RR) *dns.Msg {
		m := reply()
		m.Rcode, m.Ns = rc, ns
		return m
	}
	truncated := reply(a)
	truncated.Truncated = true
	for name, tc := range map[string]struct {
		msg  *dns.Msg
		want time.Duration
		ok   bool
	}{
		"answer":                     {reply(a), 300 * time.Second, true},
		"lowest TTL wins":            {reply(a, aRecord("a.test.", "10.0.0.2", 60)), time.Minute, true},
		"OPT is not a TTL":           {reply(a).SetEdns0(1232, false), 300 * time.Second, true},
		"NXDOMAIN, SOA minimum":      {negative(dns.RcodeNameError, soaRecord(3600, 60)), time.Minute, true},
		"NXDOMAIN, SOA TTL":          {negative(dns.RcodeNameError, soaRecord(30, 3600)), 30 * time.Second, true},
		"empty answer, SOA":          {negative(dns.RcodeSuccess, soaRecord(3600, 60)), time.Minute, true},
		"NXDOMAIN without SOA":       {negative(dns.RcodeNameError), 0, false},
		"SERVFAIL is not cacheable":  {negative(dns.RcodeServerFailure, soaRecord(60, 60)), 0, false},
		"truncated is not cacheable": {truncated, 0, false},
	} {
		if got, ok := cacheTTL(tc.msg); got != tc.want || ok != tc.ok {
			t.Errorf("%s: got %v %v, want %v %v", name, got, ok, tc.want, tc.ok)
		}
	}
}

func TestCacheCountsTTLDown(t *testing.T) {
	c := memoryCache(t, "")
	c.Set("k", reply(aRecord("a.test.", "10.0.0.1", 300)))
	age(c, "k", 100*time.Second)
	m, stale, source := c.Get(context.Background(), "k")
	if m == nil || stale || source != "memory" {
		t.Fatalf("got %v stale=%v source=%q", m, stale, source)
	}
	if ttl := m.Answer[0].Header().Ttl; ttl != 200 {
		t.Errorf("TTL is %d, want 200", ttl)
	}
}

// age makes an entry look as if it was stored d earlier.
func age(c *Cache, k string, d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el := c.mem[k]
	it := el.Value.(memItem)
	it.val.StoredAt = it.val.StoredAt.Add(-d)
	it.val.ExpiresAt = it.val.ExpiresAt.Add(-d)
	it.val.StaleAt = it.val.StaleAt.Add(-d)
	el.Value = it
}

func TestCacheExpiry(t *testing.T) {
	c := memoryCache(t, "cache: {stale_ttl: 30s}")
	for _, tc := range []struct {
		age        time.Duration
		hit, stale bool
	}{{59 * time.Second, true, false}, {70 * time.Second, true, true}, {91 * time.Second, false, false}} {
		c.Set("k", reply(aRecord("a.test.", "10.0.0.1", 60)))
		age(c, "k", tc.age)
		if m, stale, _ := c.Get(context.Background(), "k"); (m != nil) != tc.hit || stale != tc.stale {
			t.Errorf("after %s: hit=%v stale=%v", tc.age, m != nil, stale)
		}
	}
}

func TestCacheTTLLimits(t *testing.T) {
	c := memoryCache(t, "cache: {min_ttl: 10s, max_ttl: 60s}")
	for ttl, want := range map[uint32]time.Duration{1: 10 * time.Second, 30: 30 * time.Second, 9999: time.Minute} {
		c.Set("k", reply(aRecord("a.test.", "10.0.0.1", ttl)))
		e := c.mem["k"].Value.(memItem).val
		if got := e.ExpiresAt.Sub(e.StoredAt); got != want {
			t.Errorf("TTL %d is kept for %s, want %s", ttl, got, want)
		}
	}
}

func TestCacheEvictsLeastRecentlyUsed(t *testing.T) {
	c := memoryCache(t, "cache: {max_entries: 3}")
	set := func(k string) { c.Set(k, reply(aRecord("a.test.", "10.0.0.1", 60))) }
	set("a")
	set("b")
	set("c")
	c.Get(context.Background(), "a")
	set("d")
	for k, want := range map[string]bool{"a": true, "b": false, "c": true, "d": true} {
		if m, _, _ := c.Get(context.Background(), k); (m != nil) != want {
			t.Errorf("%s: cached=%v, want %v", k, m != nil, want)
		}
	}
	if len(c.mem) != 3 || c.lru.Len() != 3 {
		t.Errorf("sizes %d and %d, want 3", len(c.mem), c.lru.Len())
	}
}

func TestCacheReturnsPrivateCopies(t *testing.T) {
	c := memoryCache(t, "")
	c.Set("k", reply(aRecord("a.test.", "10.0.0.1", 300)))
	m, _, _ := c.Get(context.Background(), "k")
	m.Answer[0].(*dns.A).A = net.IPv4(6, 6, 6, 6)
	m, _, _ = c.Get(context.Background(), "k")
	wantA(t, m, "10.0.0.1")
}

// A Redis that hangs is the worst case: it accepts connections and is silent.
func TestLookupsSurviveHangingRedis(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	up := newUpstream(t, answerA("10.0.0.1"))
	s := startServer(t, fmt.Sprintf("redis: {address: %q, timeout: 50ms}", l.Addr()), up.addr)
	start := time.Now()
	for i := range 20 {
		wantA(t, query(t, s, fmt.Sprintf("r%d.test.", i), dns.TypeA), "10.0.0.1")
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("20 lookups took %s; Redis is not being skipped", d)
	}
	if code, body := get(t, s, "/ready"); code != 200 {
		t.Errorf("/ready: %d %s; a Redis outage is not a DNS outage", code, body)
	}
}

// Runs against a real Redis when LOCALDNS_TEST_REDIS is set, as it is in CI.
func TestRedisKeepsAnswersAcrossRestarts(t *testing.T) {
	addr := os.Getenv("LOCALDNS_TEST_REDIS")
	if addr == "" {
		t.Skip("LOCALDNS_TEST_REDIS is not set")
	}
	up := newUpstream(t, answerA("10.0.0.1"))
	redis := fmt.Sprintf("redis: {address: %q, timeout: 1s}", addr)
	name := fmt.Sprintf("redis-%d.test.", time.Now().UnixNano())
	key := cacheKey(question(name, dns.TypeA).Question[0], false, false)

	first := newTestServer(t, testConfig(t, redis, up.addr))
	if _, err := first.lookup(context.Background(), question(name, dns.TypeA).Question[0], false, false); err != nil {
		t.Fatal(err)
	}
	_ = first.cache.Close() // waits for the write

	second := newTestServer(t, testConfig(t, redis, up.addr))
	defer second.cache.Close()
	m, _, source := second.cache.Get(context.Background(), key)
	if m == nil || source != "redis" {
		t.Fatalf("after a restart the answer came from %q", source)
	}
	wantA(t, m, "10.0.0.1")
	if _, _, source := second.cache.Get(context.Background(), key); source != "memory" {
		t.Errorf("then it came from %q, want memory", source)
	}
}

func TestOldRedisAnswersAreUsedAfterRestart(t *testing.T) {
	addr := os.Getenv("LOCALDNS_TEST_REDIS")
	if addr == "" {
		t.Skip("LOCALDNS_TEST_REDIS is not set")
	}
	c := func() *Cache {
		return NewCache(testConfig(t, fmt.Sprintf("redis: {address: %q, timeout: 1s}\ncache: {stale_ttl: 1s}", addr), "192.0.2.1"))
	}
	key := fmt.Sprintf("old-%d", time.Now().UnixNano())
	first := c()
	first.Set(key, reply(aRecord("a.test.", "10.0.0.1", 1)))
	_ = first.Close()
	time.Sleep(2500 * time.Millisecond)
	second := c()
	defer second.Close()
	for _, want := range []string{"redis", "memory"} {
		if m, stale, source := second.Get(context.Background(), key); m == nil || !stale || source != want {
			t.Errorf("got %v stale=%v from %q, want an old answer from %s", m != nil, stale, source, want)
		}
	}
}
