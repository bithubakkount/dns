package app

import (
	"net"
	"strings"

	"github.com/miekg/dns"
)

// privateNets are addresses that a public name has no business pointing at.
var privateNets = mustCIDRs(
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/12", "192.168.0.0/16",
	"192.0.0.0/24", "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4",
	"::/127", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8", "64:ff9b:1::/48",
)

// These IPv6 addresses stand for an IPv4 address, at the given offset.
var (
	nat64  = mustCIDRs("64:ff9b::/96")[0]
	sixTo4 = mustCIDRs("2002::/16")[0]
)

func mustCIDRs(cidrs ...string) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(cidrs))
	for _, c := range cidrs {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			panic(err)
		}
		out = append(out, n)
	}
	return out
}

func isPrivate(ip net.IP) bool {
	if ip.To4() == nil && ip.To16() != nil {
		switch {
		case nat64.Contains(ip):
			ip = ip.To16()[12:]
		case sixTo4.Contains(ip):
			ip = ip.To16()[2:6]
		}
	}
	for _, n := range privateNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func anyPrivate(ips []net.IP) bool {
	for _, ip := range ips {
		if isPrivate(ip) {
			return true
		}
	}
	return false
}

// pointsInside reports whether rr would send a browser to a private address.
func pointsInside(rr dns.RR) bool {
	var params []dns.SVCBKeyValue
	switch r := rr.(type) {
	case *dns.A:
		return isPrivate(r.A)
	case *dns.AAAA:
		return isPrivate(r.AAAA)
	case *dns.HTTPS:
		params = r.Value
	case *dns.SVCB:
		params = r.Value
	}
	for _, p := range params {
		switch h := p.(type) {
		case *dns.SVCBIPv4Hint:
			if anyPrivate(h.Hint) {
				return true
			}
		case *dns.SVCBIPv6Hint:
			if anyPrivate(h.Hint) {
				return true
			}
		}
	}
	return false
}

// stripPrivate removes records that point a public name at a private address.
// Otherwise a web page could rebind its own name to a router or another device
// at home and talk to it from the browser. It reports whether it removed any.
func (s *Server) stripPrivate(name string, msg *dns.Msg) bool {
	name = normalizeName(name)
	if s.forwardFor(name) != nil {
		return false // pointing inside is what a forwarded domain is for
	}
	for _, allowed := range s.cfg.Rebind.Allow {
		if name == allowed || strings.HasSuffix(name, "."+allowed) {
			return false
		}
	}
	removed := false
	for _, section := range []*[]dns.RR{&msg.Answer, &msg.Ns, &msg.Extra} {
		kept := make([]dns.RR, 0, len(*section))
		for _, rr := range *section {
			if pointsInside(rr) {
				removed = true
				continue
			}
			kept = append(kept, rr)
		}
		*section = kept
	}
	if removed {
		msg.AuthenticatedData = false
	}
	return removed
}
