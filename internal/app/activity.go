package app

import (
	"cmp"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Tally says how each question from this computer was answered. Every question
// is counted in exactly one place, so the numbers add up.
type Tally struct {
	FromMemory uint64 `json:"from_memory"`
	Asked      uint64 `json:"asked"` // had to be looked up while the program waited
	Blocked    uint64 `json:"blocked"`
	Local      uint64 `json:"local"` // answered by localdns itself, such as own names
	Failed     uint64 `json:"failed"`
	Refused    uint64 `json:"refused"`
}

type outcome int

const (
	fromMemory outcome = iota
	askedUpstream
	wasBlocked
	answeredHere
	hasFailed
	wasRefused
	outcomes
)

type tally [outcomes]atomic.Uint64

func (t *tally) report() Tally {
	return Tally{t[fromMemory].Load(), t[askedUpstream].Load(), t[wasBlocked].Load(),
		t[answeredHere].Load(), t[hasFailed].Load(), t[wasRefused].Load()}
}

func (t *tally) reset() {
	for i := range t {
		t[i].Store(0)
	}
}

// Counts belong to one name, one website or one kind.
type Counts struct {
	Questions  uint64 `json:"questions"`
	FromMemory uint64 `json:"from_memory"`
	Blocked    uint64 `json:"blocked"`
	Sent       uint64 `json:"sent"` // requests that left this computer
}

func (c *Counts) add(o Counts) {
	c.Questions += o.Questions
	c.FromMemory += o.FromMemory
	c.Blocked += o.Blocked
	c.Sent += o.Sent
}

type NameActivity struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
	Counts
}

type SiteActivity struct {
	Site string `json:"site"`
	Counts
	Names []NameActivity `json:"names"`
}

type KindActivity struct {
	Kind string `json:"kind"`
	Counts
}

// Activity is what /activity reports.
type Activity struct {
	Sites []SiteActivity `json:"sites"`
	Kinds []KindActivity `json:"kinds"`
}

const (
	maxActivityNames = 5000
	maxActivitySites = 100
	maxNamesPerSite  = 30
)

// activityLog counts names. It shows what someone does online, so it is off
// unless asked for, stays in memory and is never written anywhere.
type activityLog struct {
	mu    sync.Mutex
	names map[string]*Counts
}

func (a *activityLog) count(name string, c Counts) {
	name = normalizeName(name)
	if a == nil || name == "" {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	n := a.names[name]
	if n == nil {
		if len(a.names) >= maxActivityNames {
			a.dropRare()
		}
		n = &Counts{}
		a.names[name] = n
	}
	n.add(c)
}

// dropRare makes room by forgetting the half that was asked for least.
func (a *activityLog) dropRare() {
	all := make([]string, 0, len(a.names))
	for n := range a.names {
		all = append(all, n)
	}
	slices.SortFunc(all, func(x, y string) int { return cmp.Compare(a.names[x].Questions, a.names[y].Questions) })
	for _, n := range all[:len(all)/2] {
		delete(a.names, n)
	}
}

func (a *activityLog) reset() {
	if a != nil {
		a.mu.Lock()
		clear(a.names)
		a.mu.Unlock()
	}
}

func (a *activityLog) report() Activity {
	out := Activity{Sites: []SiteActivity{}, Kinds: []KindActivity{}}
	if a == nil {
		return out
	}
	sites, kinds := map[string]*SiteActivity{}, map[string]*KindActivity{}
	a.mu.Lock()
	for name, c := range a.names {
		site, kind := siteOf(name), kindOf(name)
		if c.Blocked > 0 {
			kind = "Ads and trackers"
		}
		if sites[site] == nil {
			sites[site] = &SiteActivity{Site: site}
		}
		if kinds[kind] == nil {
			kinds[kind] = &KindActivity{Kind: kind}
		}
		sites[site].add(*c)
		kinds[kind].add(*c)
		sites[site].Names = append(sites[site].Names, NameActivity{name, kind, *c})
	}
	a.mu.Unlock()

	for _, s := range sites {
		slices.SortFunc(s.Names, func(x, y NameActivity) int {
			return cmp.Or(cmp.Compare(y.Questions, x.Questions), cmp.Compare(x.Name, y.Name))
		})
		s.Names = s.Names[:min(len(s.Names), maxNamesPerSite)]
		out.Sites = append(out.Sites, *s)
	}
	for _, k := range kinds {
		out.Kinds = append(out.Kinds, *k)
	}
	slices.SortFunc(out.Sites, func(x, y SiteActivity) int {
		return cmp.Or(cmp.Compare(y.Questions, x.Questions), cmp.Compare(x.Site, y.Site))
	})
	slices.SortFunc(out.Kinds, func(x, y KindActivity) int {
		return cmp.Or(cmp.Compare(y.Questions, x.Questions), cmp.Compare(x.Kind, y.Kind))
	})
	out.Sites = out.Sites[:min(len(out.Sites), maxActivitySites)]
	return out
}

// siteOf returns the part of a name that is registered, such as example.com or
// example.com.ar. It knows the common pattern, not every country's rules.
func siteOf(name string) string {
	labels := strings.Split(name, ".")
	keep := 2
	if n := len(labels); n > 2 && len(labels[n-1]) == 2 &&
		slices.Contains([]string{"co", "com", "org", "net", "gov", "gob", "edu", "ac", "or", "ne", "go"}, labels[n-2]) {
		keep = 3
	}
	return strings.Join(labels[max(0, len(labels)-keep):], ".")
}

// kindRules guess what a name is for. DNS never says what is downloaded, so
// the words that sites use in such names are all there is to go by. The first
// match wins.
var kindRules = []struct {
	kind    string
	domains []string
	words   []string
}{
	{"Ads and trackers",
		[]string{"doubleclick.net", "google-analytics.com", "googletagmanager.com", "googlesyndication.com"},
		[]string{"ad", "ads", "adservice", "analytics", "tracking", "tracker", "telemetry", "metrics", "pixel", "beacon"}},
	{"Fonts",
		[]string{"typekit.net", "fontawesome.com"},
		[]string{"font", "fonts", "webfont", "webfonts"}},
	{"Images",
		[]string{"ytimg.com", "twimg.com", "gravatar.com", "pinimg.com"},
		[]string{"img", "imgs", "image", "images", "photo", "photos", "pic", "pics", "thumb", "thumbs", "avatar", "avatars", "icons"}},
	{"Video and music",
		[]string{"googlevideo.com", "nflxvideo.net", "ttvnw.net", "scdn.co", "vimeocdn.com"},
		[]string{"video", "videos", "audio", "stream", "streaming", "media", "hls", "live"}},
	{"Apps and updates",
		[]string{"apple.com", "icloud.com", "mzstatic.com", "aaplimg.com", "visualstudio.com", "vscode-cdn.net"},
		[]string{"push", "update", "updates", "sync", "imap", "smtp", "mail", "ntp", "time"}},
	{"Page parts (scripts, styles)",
		[]string{"gstatic.com", "jsdelivr.net", "unpkg.com", "cloudfront.net", "akamaihd.net", "fastly.net"},
		[]string{"cdn", "cdnjs", "static", "assets", "asset", "js", "css", "scripts"}},
	{"App data",
		nil,
		[]string{"api", "apis", "graphql", "ws", "wss", "gateway"}},
}

const otherKind = "Websites and other"

func kindOf(name string) string {
	words := strings.FieldsFunc(name, func(r rune) bool { return r == '.' || r == '-' || r == '_' })
	if len(words) > 0 {
		words = words[:len(words)-1] // the ending, such as "com", or "live"
	}
	for i, w := range words {
		words[i] = strings.TrimRight(w, "0123456789") // img3, cdn12
	}
	for _, rule := range kindRules {
		if slices.ContainsFunc(rule.words, func(w string) bool { return slices.Contains(words, w) }) {
			return rule.kind
		}
		for _, d := range rule.domains {
			if name == d || strings.HasSuffix(name, "."+d) {
				return rule.kind
			}
		}
	}
	return otherKind
}

// forget empties the cache, everywhere it is kept, and starts counting anew.
func (s *Server) forget() {
	if err := s.cache.Flush(); err != nil {
		s.logger.Warn("could not clear Redis", "error", err)
	}
	if s.cacheFile != nil {
		s.saveCache()
	}
	s.restored.Store(0)
	s.tally.reset()
	s.sent.Store(0)
	s.activity.reset()
	s.directTime.reset()
	s.torTime.reset()
	s.saveTimes()
	s.since.Store(time.Now().Unix())
	s.logger.Info("cache cleared")
}

// localOnly refuses requests that reached this address under another name. A
// web page could otherwise point its own name here and read the statistics.
func localOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if host != "localhost" && net.ParseIP(strings.Trim(host, "[]")) == nil {
			http.Error(w, "use an IP address or localhost", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// PrintActivity writes the numbers for people.
func PrintActivity(w io.Writer, st Status) {
	if st.Stats == nil {
		fmt.Fprintln(w, "localdns is not running")
		return
	}
	s := st.Stats
	fmt.Fprintf(w, "Since %s\n", time.Unix(s.Since, 0).Format("2 Jan 15:04"))
	for _, row := range []struct {
		n    uint64
		what string
	}{
		{s.Queries, "questions from this computer"}, {s.Answers.FromMemory, "  answered from memory"},
		{s.Answers.Blocked, "  blocked"}, {s.Answers.Local, "  answered by localdns itself"},
		{s.Answers.Asked, "  had to be looked up"}, {s.Answers.Failed + s.Answers.Refused, "  failed or refused"},
		{s.Sent, "requests sent out, including refreshes and retries"},
	} {
		fmt.Fprintf(w, "%9d %s\n", row.n, row.what)
	}
	if !st.RecordNames {
		fmt.Fprintln(w, "\nNames are not recorded. To see them: sudo localdns activity on && sudo localdns restart")
		return
	}
	if st.Activity == nil {
		return
	}
	table := func(title string) {
		fmt.Fprintf(w, "\n%-36s %9s %9s %9s %9s\n", title, "questions", "memory", "blocked", "sent out")
	}
	row := func(name string, c Counts) {
		fmt.Fprintf(w, "%-36s %9d %9d %9d %9d\n", name, c.Questions, c.FromMemory, c.Blocked, c.Sent)
	}
	table("Kind (guessed from the name)")
	for _, k := range st.Activity.Kinds {
		row(k.Kind, k.Counts)
	}
	table("Website")
	for _, site := range st.Activity.Sites[:min(25, len(st.Activity.Sites))] {
		row(site.Site, site.Counts)
	}
}
