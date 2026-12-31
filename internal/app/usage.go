package app

import (
	"context"
	"fmt"
	"io"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

// Usage is what localdns costs this computer, counted since it started.
type Usage struct {
	PID             int     `json:"pid"`
	MemoryBytes     int64   `json:"memory_bytes"` // now; filled in by "localdns status"
	CPUSeconds      float64 `json:"cpu_seconds"`
	CPUPercent      float64 `json:"cpu_percent"` // average, of one processor core
	DiskBytes       int64   `json:"disk_bytes"`
	ReceivedBytes   int64   `json:"received_bytes"`
	SentBytes       int64   `json:"sent_bytes"`
	AnswersInMemory int     `json:"answers_in_memory"`
	MemoryAnswerMS  float64 `json:"memory_answer_ms"` // average time to answer
	LookupAnswerMS  float64 `json:"lookup_answer_ms"`
}

// average keeps the mean of many durations.
type average struct{ total, count atomic.Int64 }

func (a *average) add(d time.Duration) {
	a.total.Add(int64(d))
	a.count.Add(1)
}

func (a *average) ms() float64 {
	n := a.count.Load()
	if n == 0 {
		return 0
	}
	return float64(a.total.Load()) / float64(n) / float64(time.Millisecond)
}

// traffic counts bytes as they go over the network, so with the overhead of
// encryption.
type traffic struct{ sent, received atomic.Int64 }

type countedConn struct {
	net.Conn
	t *traffic
}

func (c countedConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.t.received.Add(int64(n))
	return n, err
}

func (c countedConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.t.sent.Add(int64(n))
	return n, err
}

func (t *traffic) counted(dial func(context.Context, string, string) (net.Conn, error)) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return countedConn{c, t}, nil
	}
}

func (s *Server) usage() Usage {
	u := Usage{
		PID: syscall.Getpid(), ReceivedBytes: s.traffic.received.Load(), SentBytes: s.traffic.sent.Load(),
		AnswersInMemory: s.cache.size(), MemoryAnswerMS: s.memoryTime.ms(), LookupAnswerMS: s.lookupTime.ms(),
	}
	var r syscall.Rusage
	if syscall.Getrusage(syscall.RUSAGE_SELF, &r) == nil {
		u.CPUSeconds = float64(r.Utime.Nano()+r.Stime.Nano()) / 1e9
		if up := time.Since(s.started).Seconds(); up > 1 {
			u.CPUPercent = 100 * u.CPUSeconds / up
		}
	}
	for _, f := range []*cacheFile{s.cacheFile, s.listFile} {
		if f != nil {
			u.DiskBytes += f.size()
		}
	}
	return u
}

func (c *cacheFile) size() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return 0
	}
	st, err := c.f.Stat()
	if err != nil {
		return 0
	}
	return st.Size()
}

func (c *Cache) size() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.mem)
}

// memoryOf asks the system how much memory a process has in use, or returns 0.
// A Go program only knows part of that about itself.
func memoryOf(pid int) int64 {
	out, err := exec.Command("/bin/ps", "-o", "rss=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return 0
	}
	kb, _ := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
	return kb * 1024
}

func readableBytes(n int64) string {
	units := []string{"bytes", "KB", "MB", "GB", "TB"}
	v, i := float64(n), 0
	for ; v >= 1000 && i < len(units)-1; i++ {
		v /= 1000
	}
	if i == 0 {
		return fmt.Sprintf("%d %s", n, units[0])
	}
	return fmt.Sprintf("%.1f %s", v, units[i])
}

// PrintUsage writes the numbers for people.
func PrintUsage(w io.Writer, st Status) {
	if st.Stats == nil {
		fmt.Fprintln(w, "localdns is not running")
		return
	}
	u := st.Stats.Usage
	up := (time.Duration(st.Stats.UptimeSeconds) * time.Second).String()
	for _, row := range [][2]string{
		{"running for", up},
		{"memory in use now", readableBytes(u.MemoryBytes)},
		{"processor time", fmt.Sprintf("%.1f s, on average %.2f%% of one core", u.CPUSeconds, u.CPUPercent)},
		{"files on disk", readableBytes(u.DiskBytes)},
		{"downloaded", readableBytes(u.ReceivedBytes) + ", with block lists"},
		{"uploaded", readableBytes(u.SentBytes)},
		{"answers in memory", fmt.Sprint(u.AnswersInMemory)},
		{"answer from memory takes", milliseconds(u.MemoryAnswerMS)},
		{"looking a name up takes", milliseconds(u.LookupAnswerMS)},
	} {
		fmt.Fprintf(w, "%-26s %s\n", row[0]+":", row[1])
	}
}

func milliseconds(ms float64) string {
	switch {
	case ms == 0:
		return "nothing to measure yet"
	case ms < 10:
		return fmt.Sprintf("%.2f ms", ms)
	}
	return fmt.Sprintf("%.0f ms", ms)
}
