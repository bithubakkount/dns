package app

import (
	"container/list"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	"github.com/redis/go-redis/v9"
)

type cacheEntry struct {
	Msg       []byte    `json:"msg"`
	StoredAt  time.Time `json:"stored_at"`
	ExpiresAt time.Time `json:"expires_at"`
	StaleAt   time.Time `json:"stale_at"`

	// restored marks an entry from before a restart. Expired does not mean
	// wrong, so it is used at once, however old, and refreshed meanwhile.
	restored bool
}

type memItem struct {
	key string
	val cacheEntry
}

// redisCooldown is how long Redis is skipped after it fails, so that an outage
// costs one short timeout instead of one per lookup.
const redisCooldown = 10 * time.Second

// staleAnswerTTL is the TTL put on stale answers. It is short so that clients
// come back for the refreshed record.
const staleAnswerTTL = 5

// maxNegativeMinTTL limits how long "does not exist" is kept beyond its own TTL,
// so that a new name does not stay unreachable.
const maxNegativeMinTTL = 5 * time.Minute

type Cache struct {
	mu                       sync.Mutex
	mem                      map[string]*list.Element
	lru                      *list.List
	max                      int
	maxTTL, minTTL, staleTTL time.Duration
	keepTTL                  time.Duration // how long past expiry entries are kept

	redis          *redis.Client // nil when no Redis is configured
	redisTimeout   time.Duration
	redisDownUntil atomic.Int64
	changes        atomic.Uint64
	writes         sync.WaitGroup
}

func NewCache(c Config) *Cache {
	cache := &Cache{
		mem: make(map[string]*list.Element), lru: list.New(), max: max(1, c.Cache.MaxEntries),
		maxTTL: c.Cache.MaxTTL.Std(), minTTL: c.Cache.MinTTL.Std(), staleTTL: c.Cache.StaleTTL.Std(),
		redisTimeout: c.Redis.Timeout.Std(),
	}
	cache.keepTTL = max(cache.staleTTL, c.Cache.StaleIfError.Std())
	if c.Redis.Address != "" {
		var tlsConfig *tls.Config
		if c.Redis.TLS {
			host, _, _ := net.SplitHostPort(c.Redis.Address)
			tlsConfig = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host}
		}
		cache.redis = redis.NewClient(&redis.Options{
			TLSConfig:             tlsConfig,
			Addr:                  c.Redis.Address,
			Password:              c.Redis.Password,
			DB:                    c.Redis.DB,
			Protocol:              2,
			DialTimeout:           cache.redisTimeout,
			ReadTimeout:           cache.redisTimeout,
			WriteTimeout:          cache.redisTimeout,
			ContextTimeoutEnabled: true,
			MaxRetries:            -1, // a cache miss is cheaper than a retry
			DialerRetries:         1,
			PoolSize:              16,
		})
	}
	return cache
}

func (c *Cache) Close() error {
	c.writes.Wait()
	if c.redis == nil {
		return nil
	}
	return c.redis.Close()
}

// RedisEnabled reports whether a Redis address is configured.
func (c *Cache) RedisEnabled() bool { return c.redis != nil }

func (c *Cache) Ping(ctx context.Context) error {
	if c.redis == nil {
		return nil
	}
	return c.redis.Ping(ctx).Err()
}

func (c *Cache) redisUsable() bool {
	return c.redis != nil && time.Now().UnixNano() >= c.redisDownUntil.Load()
}

func (c *Cache) noteRedis(err error) {
	if err != nil && !errors.Is(err, redis.Nil) {
		c.redisDownUntil.Store(time.Now().Add(redisCooldown).UnixNano())
	}
}

// cacheKey uses numeric types: names are only known for some types, and all
// unknown ones would otherwise share a key. The DNSSEC flags are included
// because they change what the upstream returns.
func cacheKey(q dns.Question, do, cd bool) string {
	return fmt.Sprintf("localdns:v2:%s:%d:%d:%t:%t", normalizeName(q.Name), q.Qtype, q.Qclass, do, cd)
}

// eachTTL calls f for every record whose TTL field is a TTL. In an OPT record
// it holds EDNS flags instead.
func eachTTL(msg *dns.Msg, f func(*dns.RR_Header)) {
	for _, rrs := range [][]dns.RR{msg.Answer, msg.Ns, msg.Extra} {
		for _, rr := range rrs {
			if rr != nil && rr.Header().Rrtype != dns.TypeOPT {
				f(rr.Header())
			}
		}
	}
}

func rewriteTTL(msg *dns.Msg, age time.Duration) {
	secs := uint32(max(0, age) / time.Second)
	eachTTL(msg, func(h *dns.RR_Header) { h.Ttl -= min(h.Ttl, secs) })
}

// decode turns an entry into a message, or nil if it is unusable at now.
func (e cacheEntry) decode(now time.Time, grace time.Duration) (msg *dns.Msg, stale bool) {
	m := new(dns.Msg)
	if !now.Before(e.ExpiresAt.Add(grace)) || !now.Before(e.StaleAt) || m.Unpack(e.Msg) != nil {
		return nil, false
	}
	if stale = !now.Before(e.ExpiresAt); stale {
		eachTTL(m, func(h *dns.RR_Header) { h.Ttl = staleAnswerTTL })
	} else {
		rewriteTTL(m, now.Sub(e.StoredAt))
		// An answer kept longer than its own TTL would say "0 seconds", and
		// programs would ask again for every single use.
		least := uint32(min(e.ExpiresAt.Sub(now), time.Minute) / time.Second)
		eachTTL(m, func(h *dns.RR_Header) { h.Ttl = max(h.Ttl, least) })
	}
	return m, stale
}

// Get returns a private copy of the cached answer and where it came from
// ("memory" or "redis"), or nil on a miss.
func (c *Cache) Get(ctx context.Context, k string) (msg *dns.Msg, stale bool, source string) {
	return c.get(ctx, k, c.staleTTL)
}

// GetExpired is Get for when no upstream answers: it also returns answers that
// are too old for normal use.
func (c *Cache) GetExpired(ctx context.Context, k string) *dns.Msg {
	m, _, _ := c.get(ctx, k, c.keepTTL)
	return m
}

func (c *Cache) get(ctx context.Context, k string, grace time.Duration) (msg *dns.Msg, stale bool, source string) {
	now := time.Now()
	c.mu.Lock()
	el, ok := c.mem[k]
	var e cacheEntry
	if ok {
		e = el.Value.(memItem).val
		c.lru.MoveToFront(el)
	}
	c.mu.Unlock()
	if ok {
		if e.restored {
			grace = c.keepTTL
		}
		if m, stale := e.decode(now, grace); m != nil {
			return m, stale, "memory"
		}
	}

	if !c.redisUsable() {
		return nil, false, ""
	}
	ctx, cancel := context.WithTimeout(ctx, c.redisTimeout)
	defer cancel()
	b, err := c.redis.Get(ctx, k).Bytes()
	c.noteRedis(err)
	if err != nil {
		return nil, false, ""
	}
	e = cacheEntry{}
	if json.Unmarshal(b, &e) != nil {
		return nil, false, ""
	}
	// Not in memory but in Redis: this is the first use since a restart.
	e.restored = true
	m, stale := e.decode(now, c.keepTTL)
	if m == nil {
		return nil, false, ""
	}
	c.putMemory(k, e)
	return m, stale, "redis"
}

func (c *Cache) Set(k string, msg *dns.Msg) {
	ttl, ok := cacheTTL(msg)
	if !ok {
		return
	}
	least := c.minTTL
	if msg.Rcode != dns.RcodeSuccess || len(msg.Answer) == 0 {
		least = min(least, maxNegativeMinTTL)
	}
	ttl = min(max(ttl, least), c.maxTTL)

	raw, err := msg.Pack()
	if err != nil {
		return
	}
	now := time.Now()
	e := cacheEntry{Msg: raw, StoredAt: now, ExpiresAt: now.Add(ttl), StaleAt: now.Add(ttl + c.keepTTL)}
	c.putMemory(k, e)

	if !c.redisUsable() {
		return
	}
	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	// The client is waiting for its answer, not for Redis.
	c.writes.Add(1)
	go func() {
		defer c.writes.Done()
		ctx, cancel := context.WithTimeout(context.Background(), c.redisTimeout)
		defer cancel()
		c.noteRedis(c.redis.Set(ctx, k, b, ttl+c.keepTTL).Err())
	}()
}

// Flush removes every answer from memory and Redis.
func (c *Cache) Flush() error {
	c.mu.Lock()
	clear(c.mem)
	c.lru.Init()
	c.mu.Unlock()
	c.changes.Add(1)
	if c.redis == nil {
		return nil
	}
	c.writes.Wait() // or an answer on its way would arrive after the flush
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	it := c.redis.Scan(ctx, 0, "localdns:*", 500).Iterator()
	for it.Next(ctx) {
		if err := c.redis.Del(ctx, it.Val()).Err(); err != nil {
			return err
		}
	}
	return it.Err()
}

func (c *Cache) putMemory(k string, e cacheEntry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.changes.Add(1)
	if el, ok := c.mem[k]; ok {
		el.Value = memItem{key: k, val: e}
		c.lru.MoveToFront(el)
		return
	}
	el := c.lru.PushFront(memItem{key: k, val: e})
	c.mem[k] = el
	for len(c.mem) > c.max {
		old := c.lru.Back()
		if old == nil {
			break
		}
		delete(c.mem, old.Value.(memItem).key)
		c.lru.Remove(old)
	}
}

// cacheTTL returns how long msg may be cached, and false if it must not be.
// Negative answers follow RFC 2308: the SOA decides, and without one there is
// nothing to say how long the answer holds.
func cacheTTL(m *dns.Msg) (time.Duration, bool) {
	if m.Truncated || (m.Rcode != dns.RcodeSuccess && m.Rcode != dns.RcodeNameError) {
		return 0, false
	}
	var lowest uint32
	found, soa := false, false
	note := func(ttl uint32) {
		if !found || ttl < lowest {
			lowest, found = ttl, true
		}
	}
	eachTTL(m, func(h *dns.RR_Header) { note(h.Ttl) })
	for _, rr := range m.Ns {
		if s, ok := rr.(*dns.SOA); ok {
			note(s.Minttl)
			soa = true
		}
	}
	negative := m.Rcode == dns.RcodeNameError || len(m.Answer) == 0
	if !found || negative && !soa {
		return 0, false
	}
	return time.Duration(lowest) * time.Second, true
}
