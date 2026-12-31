package app

import (
	"fmt"
	"runtime"
	"testing"
)

// Big lists have around a million names, so what one costs matters.
func TestBlockListMemory(t *testing.T) {
	const count = 1_000_000
	heap := func() uint64 {
		var m runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	b := newBlocker(Config{})
	before := heap()
	var set hashSet
	for i := range count {
		set = append(set, nameHash(fmt.Sprintf("ads-%d.tracker%d.example", i, i%5000)))
	}
	stored := set.sorted()
	set = nil
	b.listed.Store(&stored)
	used := heap() - before
	t.Logf("%d names use %.1f MB", b.size(), float64(used)/1e6)
	if b.size() != count {
		t.Errorf("%d names, want %d", b.size(), count)
	}
	if used > 9_000_000 {
		t.Errorf("they use %d bytes", used)
	}
	for name, want := range map[string]bool{
		"ads-7.tracker7.example.": true, "sub.ADS-999999.tracker4999.example": true,
		"ads-7.tracker8.example.": false, "tracker7.example.": false, "example.": false,
	} {
		if got, _ := b.verdict(name); got != want {
			t.Errorf("%s blocked: %v, want %v", name, got, want)
		}
	}
}

func BenchmarkBlockListLookup(b *testing.B) {
	bl := newBlocker(Config{})
	var set hashSet
	for i := range 1_000_000 {
		set = append(set, nameHash(fmt.Sprintf("ads-%d.example", i)))
	}
	set = set.sorted()
	bl.listed.Store(&set)
	for b.Loop() {
		bl.verdict("www.some-website.example.com.")
	}
}
