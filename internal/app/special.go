package app

import (
	"net"
	"strings"

	"github.com/miekg/dns"
)

// neverPublic are names that no public server may be asked about: by standard
// (.onion, .invalid, the Firefox canary) they do not exist there.
//
// Firefox asks for use-application-dns.net to learn whether the network has its
// own DNS filtering. "Does not exist" makes it use the system's DNS, which is
// localdns, unless the user chose otherwise.
var neverPublic = newNameSet([]string{"onion", "invalid", "use-application-dns.net"})

// homeOnly are names that only mean something inside a private network. Asking
// a public server about them only reveals what is on it.
var homeOnly = newNameSet(append([]string{
	"local", "home.arpa", "internal", "lan",
	"10.in-addr.arpa", "168.192.in-addr.arpa", "254.169.in-addr.arpa", "127.in-addr.arpa",
	"c.f.ip6.arpa", "d.f.ip6.arpa", "8.e.f.ip6.arpa", "9.e.f.ip6.arpa", "a.e.f.ip6.arpa", "b.e.f.ip6.arpa",
}, rfc1918Reverse()...))

func rfc1918Reverse() (zones []string) {
	for _, n := range strings.Fields("16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31") {
		zones = append(zones, n+".172.in-addr.arpa")
	}
	return
}

func (set nameSet) covers(name string) bool {
	for name != "" {
		if _, ok := set[name]; ok {
			return true
		}
		_, name, _ = strings.Cut(name, ".")
	}
	return false
}

// specialName answers names that must not go to a public server.
func (s *Server) specialName(r *dns.Msg) (*dns.Msg, bool) {
	q := r.Question[0]
	name := normalizeName(q.Name)
	m := new(dns.Msg)
	m.SetReply(r)
	if name == "localhost" || strings.HasSuffix(name, ".localhost") {
		switch q.Qtype {
		case dns.TypeA:
			m.Answer = []dns.RR{localRR(q.Name, dns.TypeA, "127.0.0.1")}
		case dns.TypeAAAA:
			m.Answer = []dns.RR{localRR(q.Name, dns.TypeAAAA, "::1")}
		}
		return m, true
	}
	if s.forwardFor(name) != nil {
		return nil, false
	}
	if neverPublic.covers(name) || !s.asksHome && homeOnly.covers(name) {
		m.Rcode = dns.RcodeNameError
		return m, true
	}
	return nil, false
}

// forwardZone sends one domain to its own servers, such as those of a VPN.
type forwardZone struct {
	domain    string
	upstreams []*upstream
}

// forwardFor returns the most specific zone for name, or nil.
func (s *Server) forwardFor(name string) *forwardZone {
	var best *forwardZone
	for i := range s.forwards {
		z := &s.forwards[i]
		if (name == z.domain || strings.HasSuffix(name, "."+z.domain)) && (best == nil || len(z.domain) > len(best.domain)) {
			best = z
		}
	}
	return best
}

func (s *Server) upstreamsFor(name string) []*upstream {
	if z := s.forwardFor(normalizeName(name)); z != nil {
		return z.upstreams
	}
	return s.upstreams
}

func parseForwards(cfg Config) ([]forwardZone, error) {
	var zones []forwardZone
	for domain, servers := range cfg.Forward {
		sub := cfg
		sub.Upstreams.Servers = servers
		sub.Upstreams.Transport = "udp"
		ups, err := parseUpstreams(sub)
		if err != nil {
			return nil, err
		}
		zones = append(zones, forwardZone{domain: normalizeName(strings.TrimPrefix(domain, "*.")), upstreams: ups})
	}
	return zones, nil
}

// private reports whether u is a server inside a private network.
func (u *upstream) private() bool {
	host, _, err := net.SplitHostPort(u.addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && isPrivate(ip)
}
