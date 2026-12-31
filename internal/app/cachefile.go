package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/gob"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"time"
)

const (
	cacheFileMagic    = "localdns cache 1\n"
	cacheFileInterval = 5 * time.Minute
	maxCacheFileBytes = 1 << 30
)

func defaultCacheFile() string {
	if runtime.GOOS == "darwin" {
		return "/var/db/localdns/cache"
	}
	return "/var/cache/localdns/cache"
}

// cacheFile keeps a copy of the memory cache across restarts. It is written as
// a whole and read once at startup, so lookups never wait for it. A copy that
// was damaged, for example by a power cut while writing, is ignored.
//
// The file is opened while still root and stays open. That way it can belong to
// root, and other programs can neither change it nor read which sites are in it.
type cacheFile struct {
	mu     sync.Mutex
	f      *os.File
	closed bool
}

type savedEntry struct {
	Key   string
	Entry cacheEntry
}

func openCacheFile(path string) (*cacheFile, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("%s is used by another localdns", path)
	}
	return &cacheFile{f: f}, nil
}

// load decodes the saved copy into v, and leaves v alone if there is none.
func (c *cacheFile) load(v any) error {
	b, err := io.ReadAll(io.NewSectionReader(c.f, 0, maxCacheFileBytes))
	if err != nil || len(b) == 0 {
		return err
	}
	head := len(cacheFileMagic) + sha256.Size
	if len(b) < head || string(b[:len(cacheFileMagic)]) != cacheFileMagic {
		return errors.New("not a cache file of this version")
	}
	if sum := sha256.Sum256(b[head:]); !bytes.Equal(sum[:], b[len(cacheFileMagic):head]) {
		return errors.New("the file is damaged")
	}
	return gob.NewDecoder(bytes.NewReader(b[head:])).Decode(v)
}

func (c *cacheFile) save(v any) error {
	var body bytes.Buffer
	if err := gob.NewEncoder(&body).Encode(v); err != nil {
		return err
	}
	sum := sha256.Sum256(body.Bytes())
	b := append(append([]byte(cacheFileMagic), sum[:]...), body.Bytes()...)

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	if _, err := c.f.WriteAt(b, 0); err != nil {
		return err
	}
	if err := c.f.Truncate(int64(len(b))); err != nil {
		return err
	}
	return c.f.Sync()
}

func (c *cacheFile) close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	return c.f.Close()
}

// export copies the usable entries, least recently used first.
func (c *Cache) export() []savedEntry {
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]savedEntry, 0, len(c.mem))
	for el := c.lru.Back(); el != nil; el = el.Prev() {
		if it := el.Value.(memItem); now.Before(it.val.StaleAt) {
			out = append(out, savedEntry{it.key, it.val})
		}
	}
	return out
}

func (c *Cache) restore(entries []savedEntry) (n int) {
	now := time.Now()
	for _, e := range entries {
		if now.Before(e.Entry.StaleAt) {
			e.Entry.restored = true
			c.putMemory(e.Key, e.Entry)
			n++
		}
	}
	return n
}

// openCacheFile restores the cache from the last run. Persistence is a
// convenience, so problems with it are logged and never stop localdns.
func (s *Server) openCacheFile() {
	path := s.cfg.Cache.File
	if path == "none" {
		return
	}
	if s.cfg.BlockAds {
		var err error
		if s.listFile, err = openCacheFile(path + "-blocklists"); err != nil {
			s.logger.Debug("block lists are not kept across restarts", "error", err)
		} else {
			s.restoreBlockLists()
		}
	}
	s.restoreTimes(path)
	f, err := openCacheFile(path)
	if err != nil {
		if errors.Is(err, os.ErrPermission) && path == defaultCacheFile() {
			s.logger.Info("the cache is not kept across restarts, because that needs root")
		} else {
			s.logger.Warn("the cache is not kept across restarts", "error", err)
		}
		return
	}
	s.cacheFile = f
	var entries []savedEntry
	if err := f.load(&entries); err != nil {
		s.logger.Warn("starting with an empty cache", "error", err)
		return
	}
	if n := s.cache.restore(entries); n > 0 {
		s.restored.Store(int64(n))
		s.logger.Info("cache restored", "answers", n)
	}
}

func (s *Server) saveCache() {
	if err := s.cacheFile.save(s.cache.export()); err != nil {
		s.logger.Warn("could not save the cache", "error", err)
	}
}

// keepCacheFile saves now and then, in case localdns does not get to stop
// properly.
func (s *Server) keepCacheFile(ctx context.Context) {
	t := time.NewTicker(cacheFileInterval)
	defer t.Stop()
	for saved := uint64(0); ; {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if n := s.cache.changes.Load(); n != saved {
				saved = n
				s.saveCache()
				s.saveTimes()
			}
		}
	}
}
