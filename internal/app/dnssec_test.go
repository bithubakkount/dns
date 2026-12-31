package app

import (
	"context"
	"crypto"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// signedWorld is a small internet with real keys and signatures:
//
//	.                 signed
//	test.             signed, NSEC
//	safe.test.        signed, NSEC, with a wildcard and aliases
//	hash.test.        signed, NSEC3
//	plain.test.       not signed, and test. proves it
//	out.hash.test.    not signed, hidden by an opt-out range
type signedWorld struct {
	zones   map[string]*testZone
	anchors []*dns.DS
	asked   int
	tamper  func(q dns.Question, m *dns.Msg)
}

type testZone struct {
	name   string
	key    *dns.DNSKEY
	priv   crypto.Signer
	nsec3  bool
	sets   map[string]map[uint16][]dns.RR // by normalized owner
	expire time.Time
}

func newSignedWorld(t *testing.T) *signedWorld {
	t.Helper()
	w := &signedWorld{zones: map[string]*testZone{}}
	for _, z := range []struct {
		name          string
		signed, nsec3 bool
	}{{"", true, false}, {"test", true, false}, {"safe.test", true, false}, {"hash.test", true, true}, {"plain.test", false, false}, {"out.hash.test", false, false}} {
		zone := &testZone{name: z.name, nsec3: z.nsec3, sets: map[string]map[uint16][]dns.RR{}, expire: time.Now().Add(24 * time.Hour)}
		w.zones[z.name] = zone
		zone.add(&dns.SOA{Hdr: header(dns.Fqdn(z.name), dns.TypeSOA, 300), Ns: "ns.test.", Mbox: "admin.test.", Serial: 1, Refresh: 1, Retry: 1, Expire: 1, Minttl: 300})
		zone.add(&dns.NS{Hdr: header(dns.Fqdn(z.name), dns.TypeNS, 300), Ns: "ns.test."})
		if z.signed {
			zone.key = &dns.DNSKEY{Hdr: header(dns.Fqdn(z.name), dns.TypeDNSKEY, 300), Flags: 257, Protocol: 3, Algorithm: dns.ECDSAP256SHA256}
			priv, err := zone.key.Generate(256)
			if err != nil {
				if os.Getenv("CI") != "" {
					t.Fatalf("cannot make keys: %v", err)
				}
				t.Skip("needs the real DNS library")
			}
			zone.priv = priv.(crypto.Signer)
			zone.add(zone.key)
		}
		if z.name == "" {
			w.anchors = []*dns.DS{zone.key.ToDS(dns.SHA256)}
			continue
		}
		parent := w.zoneFor(parentOf(z.name))
		parent.add(&dns.NS{Hdr: header(dns.Fqdn(z.name), dns.TypeNS, 300), Ns: "ns.test."})
		if z.signed {
			ds := zone.key.ToDS(dns.SHA256)
			ds.Hdr.Ttl = 300
			parent.add(ds)
		}
	}
	a := func(zone, name string) { w.zones[zone].add(aRecord(name, "203.0.113.1", 300)) }
	a("safe.test", "www.safe.test.")
	a("safe.test", "*.wild.safe.test.")
	a("safe.test", "deep.empty.safe.test.")
	a("hash.test", "www.hash.test.")
	a("hash.test", "*.wild.hash.test.")
	a("plain.test", "www.plain.test.")
	a("out.hash.test", "www.out.hash.test.")
	alias := func(name, target string) {
		w.zones["safe.test"].add(&dns.CNAME{Hdr: header(name, dns.TypeCNAME, 300), Target: target})
	}
	alias("alias.safe.test.", "www.hash.test.")
	alias("toplain.safe.test.", "www.plain.test.")
	alias("nowhere.safe.test.", "missing.hash.test.")
	w.zones["safe.test"].add(&dns.DNAME{Hdr: header("moved.safe.test.", dns.TypeDNAME, 300), Target: "wild.safe.test."})
	return w
}

func (z *testZone) add(rr dns.RR) {
	h := rr.Header()
	owner := normalizeName(h.Name)
	if z.sets[owner] == nil {
		z.sets[owner] = map[uint16][]dns.RR{}
	}
	z.sets[owner][h.Rrtype] = append(z.sets[owner][h.Rrtype], rr)
}

func (w *signedWorld) zoneFor(name string) *testZone {
	for {
		if z := w.zones[name]; z != nil {
			return z
		}
		name = parentOf(name)
	}
}

// signed returns copies of set, for owner, with their signature.
func (z *testZone) signed(set []dns.RR, owner string) (out []dns.RR) {
	for _, rr := range set {
		c := dns.Copy(rr)
		out = append(out, c)
	}
	if z.key == nil {
		return out
	}
	sig := &dns.RRSIG{Hdr: dns.RR_Header{Ttl: 300}, Algorithm: z.key.Algorithm, KeyTag: z.key.KeyTag(), SignerName: dns.Fqdn(z.name),
		Inception: uint32(z.expire.Add(-48 * time.Hour).Unix()), Expiration: uint32(z.expire.Unix())}
	if err := sig.Sign(z.priv, out); err != nil {
		panic(err)
	}
	for _, rr := range append(slices.Clone(out), sig) { // a wildcard is signed as such, and answered as the name
		rr.Header().Name = dns.Fqdn(owner)
	}
	return append(out, sig)
}

func (z *testZone) types(owner string) []uint16 {
	var types []uint16
	for t := range z.sets[owner] {
		types = append(types, t)
	}
	if z.key != nil {
		types = append(types, dns.TypeRRSIG)
		if !z.nsec3 {
			types = append(types, dns.TypeNSEC)
		}
	}
	slices.Sort(types)
	return types
}

// denial returns every record that says what does not exist, which is more than
// a real server sends and just as valid.
func (z *testZone) denial() (out []dns.RR) {
	out = z.signed(z.sets[z.name][dns.TypeSOA], z.name)
	if z.key == nil {
		return out
	}
	names := []string{}
	for n := range z.sets {
		names = append(names, n)
	}
	if !z.nsec3 {
		slices.SortFunc(names, compareNames)
		for i, n := range names {
			r := &dns.NSEC{Hdr: header(dns.Fqdn(n), dns.TypeNSEC, 300), NextDomain: dns.Fqdn(names[(i+1)%len(names)]), TypeBitMap: z.types(n)}
			out = append(out, z.signed([]dns.RR{r}, n)...)
		}
		return out
	}
	hashes := map[string]string{}
	for _, n := range names {
		if d := z.sets[n]; n != z.name && d[dns.TypeNS] != nil && d[dns.TypeDS] == nil {
			continue // left out, as opt-out allows
		}
		for ; ; n = parentOf(n) {
			hashes[strings.ToLower(dns.HashName(dns.Fqdn(n), dns.SHA1, 1, "ab"))] = n
			if n == z.name {
				break
			}
		}
	}
	order := []string{}
	for h := range hashes {
		order = append(order, h)
	}
	slices.Sort(order)
	for i, h := range order {
		n := hashes[h]
		r := &dns.NSEC3{Hdr: header(h+"."+dns.Fqdn(z.name), dns.TypeNSEC3, 300), Hash: dns.SHA1, Flags: nsec3OptOut, Iterations: 1, SaltLength: 1, Salt: "ab",
			HashLength: 20, NextDomain: strings.ToUpper(order[(i+1)%len(order)]), TypeBitMap: z.types(n)}
		out = append(out, z.signed([]dns.RR{r}, h+"."+z.name)...)
	}
	return out
}

func (w *signedWorld) answer(q dns.Question) *dns.Msg {
	m := new(dns.Msg)
	m.Response = true
	m.Question = []dns.Question{q}
	name := normalizeName(q.Name)
	for range 8 {
		z := w.zoneFor(name)
		if q.Qtype == dns.TypeDS && w.zones[name] != nil && name != "" {
			z = w.zoneFor(parentOf(name))
		}
		if set := z.sets[name][q.Qtype]; set != nil {
			m.Answer = append(m.Answer, z.signed(set, name)...)
			return m
		}
		if set := z.sets[name][dns.TypeCNAME]; set != nil {
			m.Answer = append(m.Answer, z.signed(set, name)...)
			name = normalizeName(set[0].(*dns.CNAME).Target)
			continue
		}
		if up := parentOf(name); z.sets[up][dns.TypeDNAME] != nil {
			d := z.sets[up][dns.TypeDNAME]
			target := strings.TrimSuffix(name, up) + normalizeName(d[0].(*dns.DNAME).Target)
			m.Answer = append(m.Answer, z.signed(d, up)...)
			m.Answer = append(m.Answer, &dns.CNAME{Hdr: header(dns.Fqdn(name), dns.TypeCNAME, 300), Target: dns.Fqdn(target)})
			name = target
			continue
		}
		exists := false
		for owner := range z.sets {
			exists = exists || isWithin(owner, name)
		}
		if set := z.sets["*."+parentOf(name)][q.Qtype]; set != nil && !exists {
			m.Answer = append(m.Answer, z.signed(set, name)...)
			m.Ns = z.denial()
			return m
		}
		if !exists && z.sets["*."+parentOf(name)] == nil {
			m.Rcode = dns.RcodeNameError
		}
		m.Ns = z.denial()
		return m
	}
	panic("alias loop")
}

func (w *signedWorld) validator() *validator {
	v := newValidator(func(_ context.Context, name string, qtype uint16) (*dns.Msg, error) {
		return w.serve(dns.Question{Name: dns.Fqdn(name), Qtype: qtype, Qclass: dns.ClassINET}), nil
	})
	v.anchors = w.anchors
	return v
}

func (w *signedWorld) serve(q dns.Question) *dns.Msg {
	w.asked++
	m := w.answer(q)
	if w.tamper != nil {
		w.tamper(q, m)
	}
	return m
}

func (w *signedWorld) check(v *validator, name string, qtype uint16) (bool, *dns.Msg, error) {
	q := dns.Question{Name: name, Qtype: qtype, Qclass: dns.ClassINET}
	m := w.serve(q)
	secure, err := v.check(context.Background(), q, m)
	return secure, m, err
}

func TestDNSSECAcceptsWhatIsRight(t *testing.T) {
	w := newSignedWorld(t)
	v := w.validator()
	for _, c := range []struct {
		name   string
		qtype  uint16
		secure bool
		rcode  int
	}{
		{"www.safe.test.", dns.TypeA, true, 0},
		{"WWW.Safe.Test.", dns.TypeA, true, 0},
		{"www.hash.test.", dns.TypeA, true, 0},
		{"any.wild.safe.test.", dns.TypeA, true, 0},
		{"any.wild.hash.test.", dns.TypeA, true, 0},
		{"alias.safe.test.", dns.TypeA, true, 0},
		{"alias.safe.test.", dns.TypeCNAME, true, 0},
		{"x.moved.safe.test.", dns.TypeA, true, 0},
		{"safe.test.", dns.TypeDS, true, 0},
		{"safe.test.", dns.TypeDNSKEY, true, 0},
		// does not exist, or not with this type
		{"missing.safe.test.", dns.TypeA, true, 3},
		{"missing.test.", dns.TypeA, true, 3},
		{"www.safe.test.", dns.TypeAAAA, true, 0},
		{"empty.safe.test.", dns.TypeA, true, 0},
		{"any.wild.safe.test.", dns.TypeAAAA, true, 0},
		{"www.hash.test.", dns.TypeAAAA, true, 0},
		{"safe.test.", dns.TypeAAAA, true, 0},
		{"plain.test.", dns.TypeDS, true, 0},
		{"missing.hash.test.", dns.TypeA, false, 3}, // opt-out leaves room for doubt
		{"nowhere.safe.test.", dns.TypeA, false, 3},
		// not signed, and that is proved
		{"www.plain.test.", dns.TypeA, false, 0},
		{"missing.plain.test.", dns.TypeA, false, 3},
		{"www.out.hash.test.", dns.TypeA, false, 0},
		{"toplain.safe.test.", dns.TypeA, false, 0},
	} {
		secure, m, err := w.check(v, c.name, c.qtype)
		if err != nil || secure != c.secure || m.Rcode != c.rcode {
			t.Errorf("%s %s: secure=%v rcode=%d err=%v, want secure=%v rcode=%d", c.name, dns.TypeToString[c.qtype], secure, m.Rcode, err, c.secure, c.rcode)
		}
	}
	before := w.asked
	if _, _, err := w.check(v, "www.safe.test.", dns.TypeA); err != nil || w.asked != before+1 {
		t.Errorf("asked %d times for known keys (%v)", w.asked-before-1, err)
	}
}

func only(name string, qtype uint16, f func(*dns.Msg)) func(dns.Question, *dns.Msg) {
	return func(q dns.Question, m *dns.Msg) {
		if strings.EqualFold(q.Name, name) && q.Qtype == qtype {
			f(m)
		}
	}
}

func dropTypes(types ...uint16) func(*dns.Msg) {
	return func(m *dns.Msg) {
		drop := func(rr dns.RR) bool { return slices.Contains(types, rr.Header().Rrtype) }
		m.Answer, m.Ns = slices.DeleteFunc(m.Answer, drop), slices.DeleteFunc(m.Ns, drop)
	}
}

func forgeA(m *dns.Msg) {
	for _, rr := range m.Answer {
		if a, ok := rr.(*dns.A); ok {
			a.A = net.IPv4(203, 0, 113, 66).To4()
		}
	}
}

// Everything a dishonest provider, or someone in between, could try. The operator
// of a zone above is not in this list: whoever runs "com" decides which keys count
// for every name in it, so DNSSEC cannot protect against them.
func TestDNSSECRejectsForgeries(t *testing.T) {
	const www, hash, wild = "www.safe.test.", "www.hash.test.", "any.wild.safe.test."
	forged := func(name string) dns.RR { return aRecord(name, "203.0.113.66", 300) }
	for title, c := range map[string]struct {
		name   string
		qtype  uint16
		tamper func(w *signedWorld) func(dns.Question, *dns.Msg)
	}{
		"changed address": {www, dns.TypeA, func(*signedWorld) func(dns.Question, *dns.Msg) { return only(www, dns.TypeA, forgeA) }},
		"added address": {www, dns.TypeA, func(*signedWorld) func(dns.Question, *dns.Msg) {
			return only(www, dns.TypeA, func(m *dns.Msg) { m.Answer = append(m.Answer, forged(www)) })
		}},
		"signature removed": {www, dns.TypeA, func(*signedWorld) func(dns.Question, *dns.Msg) {
			return only(www, dns.TypeA, func(m *dns.Msg) { forgeA(m); dropTypes(dns.TypeRRSIG)(m) })
		}},
		"all DNSSEC removed": {www, dns.TypeA, func(*signedWorld) func(dns.Question, *dns.Msg) {
			return func(_ dns.Question, m *dns.Msg) {
				forgeA(m)
				dropTypes(dns.TypeRRSIG, dns.TypeDS, dns.TypeNSEC, dns.TypeNSEC3)(m)
			}
		}},
		"claims to be unsigned, without proof": {www, dns.TypeA, func(*signedWorld) func(dns.Question, *dns.Msg) {
			return func(q dns.Question, m *dns.Msg) {
				if q.Qtype == dns.TypeDS && q.Name == "safe.test." {
					m.Answer = nil
				}
				if q.Qtype == dns.TypeA {
					forgeA(m)
					dropTypes(dns.TypeRRSIG)(m)
				}
			}
		}},
		"claims to be unsigned, with the proof of another domain": {www, dns.TypeA, func(w *signedWorld) func(dns.Question, *dns.Msg) {
			return func(q dns.Question, m *dns.Msg) {
				if q.Qtype == dns.TypeDS && q.Name == "safe.test." {
					m.Answer, m.Ns = nil, nil
					for _, rr := range w.zones["test"].denial() {
						if normalizeName(rr.Header().Name) == "plain.test" {
							m.Ns = append(m.Ns, rr)
						}
					}
				}
				if q.Qtype == dns.TypeA {
					forgeA(m)
					dropTypes(dns.TypeRRSIG)(m)
				}
			}
		}},
		"signed with another key": {www, dns.TypeA, func(w *signedWorld) func(dns.Question, *dns.Msg) {
			return only(www, dns.TypeA, func(m *dns.Msg) {
				z := *w.zones["safe.test"]
				z.key = &dns.DNSKEY{Hdr: z.key.Hdr, Flags: 257, Protocol: 3, Algorithm: dns.ECDSAP256SHA256}
				priv, _ := z.key.Generate(256)
				z.priv = priv.(crypto.Signer)
				m.Answer = z.signed([]dns.RR{forged(www)}, "www.safe.test")
			})
		}},
		"signed by an unrelated zone": {www, dns.TypeA, func(w *signedWorld) func(dns.Question, *dns.Msg) {
			return only(www, dns.TypeA, func(m *dns.Msg) { m.Answer = w.zones["hash.test"].signed([]dns.RR{forged(www)}, "www.safe.test") })
		}},
		"replaced key": {www, dns.TypeA, func(w *signedWorld) func(dns.Question, *dns.Msg) {
			return only("safe.test.", dns.TypeDNSKEY, func(m *dns.Msg) {
				m.Answer = w.zones["hash.test"].signed(w.zones["hash.test"].sets["hash.test"][dns.TypeDNSKEY], "safe.test")
			})
		}},
		"expired": {www, dns.TypeA, func(w *signedWorld) func(dns.Question, *dns.Msg) {
			w.zones["safe.test"].expire = time.Now().Add(-time.Hour)
			return nil
		}},
		"not valid yet": {www, dns.TypeA, func(w *signedWorld) func(dns.Question, *dns.Msg) {
			w.zones["safe.test"].expire = time.Now().Add(100 * time.Hour)
			return nil
		}},
		"says it does not exist, without proof": {www, dns.TypeA, func(*signedWorld) func(dns.Question, *dns.Msg) {
			return only(www, dns.TypeA, func(m *dns.Msg) { m.Answer, m.Rcode = nil, dns.RcodeNameError })
		}},
		"says it does not exist, with real records that do not prove it": {www, dns.TypeA, func(w *signedWorld) func(dns.Question, *dns.Msg) {
			return only(www, dns.TypeA, func(m *dns.Msg) { m.Answer, m.Ns, m.Rcode = nil, w.zones["safe.test"].denial(), dns.RcodeNameError })
		}},
		"says it has no address, though it has": {www, dns.TypeA, func(w *signedWorld) func(dns.Question, *dns.Msg) {
			return only(www, dns.TypeA, func(m *dns.Msg) { m.Answer, m.Ns = nil, w.zones["safe.test"].denial() })
		}},
		"the same with hashed names": {hash, dns.TypeA, func(w *signedWorld) func(dns.Question, *dns.Msg) {
			return only(hash, dns.TypeA, func(m *dns.Msg) { m.Answer, m.Ns, m.Rcode = nil, w.zones["hash.test"].denial(), dns.RcodeNameError })
		}},
		"the zone above says it does not exist": {www, dns.TypeA, func(w *signedWorld) func(dns.Question, *dns.Msg) {
			return only(www, dns.TypeA, func(m *dns.Msg) { m.Answer, m.Ns, m.Rcode = nil, w.zones["test"].denial(), dns.RcodeNameError })
		}},
		"wildcard used for a name that exists": {www, dns.TypeA, func(w *signedWorld) func(dns.Question, *dns.Msg) {
			w.zones["safe.test"].add(aRecord("*.safe.test.", "203.0.113.9", 300))
			return only(www, dns.TypeA, func(m *dns.Msg) {
				z := w.zones["safe.test"]
				m.Answer, m.Ns = z.signed(z.sets["*.safe.test"][dns.TypeA], "www.safe.test"), z.denial()
			})
		}},
		"wildcard without proof": {wild, dns.TypeA, func(*signedWorld) func(dns.Question, *dns.Msg) {
			return only(wild, dns.TypeA, func(m *dns.Msg) { m.Ns = nil })
		}},
		"alias changed": {"alias.safe.test.", dns.TypeA, func(*signedWorld) func(dns.Question, *dns.Msg) {
			return only("alias.safe.test.", dns.TypeA, func(m *dns.Msg) {
				m.Answer[0].(*dns.CNAME).Target = "www.plain.test."
				m.Answer = append(m.Answer[:2], forged("www.plain.test."))
			})
		}},
		"end of the alias changed": {"alias.safe.test.", dns.TypeA, func(*signedWorld) func(dns.Question, *dns.Msg) {
			return only("alias.safe.test.", dns.TypeA, forgeA)
		}},
		"end of the alias removed": {"alias.safe.test.", dns.TypeA, func(*signedWorld) func(dns.Question, *dns.Msg) {
			return only("alias.safe.test.", dns.TypeA, func(m *dns.Msg) { m.Answer = m.Answer[:2] })
		}},
		"wrong root key": {www, dns.TypeA, func(w *signedWorld) func(dns.Question, *dns.Msg) {
			w.anchors = rootAnchors
			return nil
		}},
	} {
		t.Run(title, func(t *testing.T) {
			w := newSignedWorld(t)
			w.tamper = c.tamper(w)
			if secure, m, err := w.check(w.validator(), c.name, c.qtype); !isBogus(err) {
				t.Errorf("accepted (secure=%v, err=%v): %v", secure, err, m)
			}
		})
	}
}

// The server as a whole: right answers pass, forged ones fail, and a client
// that did not ask for signatures does not get them.
func TestDNSSECInTheServer(t *testing.T) {
	w := newSignedWorld(t)
	forge := false
	w.tamper = func(q dns.Question, m *dns.Msg) {
		if forge && q.Name == "www.hash.test." {
			forgeA(m)
		}
	}
	up := newUpstream(t, func(r, m *dns.Msg) bool {
		a := w.serve(r.Question[0])
		m.Rcode, m.Answer, m.Ns = a.Rcode, a.Answer, a.Ns
		return true
	})
	s := newTestServer(t, testConfig(t, "dnssec: true", "tcp://"+up.addr))
	s.validator.anchors = w.anchors
	run(t, s)
	m := query(t, s, "www.safe.test.", dns.TypeA)
	wantA(t, m, "203.0.113.1")
	if !m.AuthenticatedData || len(m.Answer) != 1 {
		t.Errorf("checked=%v, %d records", m.AuthenticatedData, len(m.Answer))
	}
	m = exchange(t, s, "tcp", question("www.safe.test.", dns.TypeA).SetEdns0(4096, true))
	if len(m.Answer) != 2 {
		t.Errorf("a client that wants signatures got %v", m.Answer)
	}
	wantA(t, query(t, s, "www.plain.test.", dns.TypeA), "203.0.113.1")
	wantRcode(t, query(t, s, "missing.safe.test.", dns.TypeA), dns.RcodeNameError)
	forge = true
	wantRcode(t, query(t, s, "www.hash.test.", dns.TypeA), dns.RcodeServerFailure)
	if s.bogus.Load() != 1 {
		t.Errorf("counted %d", s.bogus.Load())
	}
}

func TestDNSSECGivesUpOnTooMuchWork(t *testing.T) {
	w := newSignedWorld(t)
	z := w.zones["safe.test"]
	w.tamper = only("www.safe.test.", dns.TypeA, func(m *dns.Msg) {
		sig := m.Answer[1].(*dns.RRSIG)
		m.Answer = m.Answer[:1]
		for i := range 1000 {
			bad := *sig
			bad.Signature = z.signed([]dns.RR{aRecord(fmt.Sprintf("n%d.safe.test.", i%3), "203.0.113.1", 300)}, "x.safe.test")[1].(*dns.RRSIG).Signature
			m.Answer = append(m.Answer, &bad)
		}
	})
	if _, _, err := w.check(w.validator(), "www.safe.test.", dns.TypeA); !isBogus(err) || !strings.Contains(err.Error(), "too many") {
		t.Errorf("got %v", err)
	}
}

func TestCompareNames(t *testing.T) {
	// The example from RFC 4034, section 6.1.
	order := []string{"example", "a.example", "yljkjljk.a.example", "z.a.example", "zabc.a.example", "z.example", `\001.z.example`, "*.z.example", `\200.z.example`}
	for i := range order {
		for j := range order {
			got := compareNames(order[i], order[j])
			if (got < 0) != (i < j) || (got == 0) != (i == j) {
				t.Errorf("%s and %s: %d", order[i], order[j], got)
			}
		}
	}
	if compareNames("Z.example", "z.example") != 0 {
		t.Error("the case matters, but should not")
	}
}

func TestProofsOfAbsence(t *testing.T) {
	nsec := func(owner, next string, types ...uint16) *dns.NSEC {
		return &dns.NSEC{Hdr: header(owner, dns.TypeNSEC, 300), NextDomain: next, TypeBitMap: types}
	}
	p := &proofs{zone: "z", nsec: []*dns.NSEC{
		nsec("z.", "b.z.", dns.TypeSOA, dns.TypeNS), nsec("b.z.", "sub.z.", dns.TypeA),
		nsec("sub.z.", "x.empty.z.", dns.TypeNS), // out of order on purpose: hands over sub.z
		nsec("t.z.", "z.", dns.TypeA),
	}}
	for name, want := range map[string]bool{"a.z": true, "b.z": false, "c.z": true, "u.z": true, "other": false, "a.sub.z": false} {
		if p.covers(name) != want {
			t.Errorf("%s: covered=%v, want %v", name, !want, want)
		}
	}
	for _, c := range []struct {
		name  string
		qtype uint16
		want  bool
	}{{"b.z", dns.TypeAAAA, true}, {"b.z", dns.TypeA, false}, {"sub.z", dns.TypeA, false}, {"sub.z", dns.TypeDS, true}, {"z", dns.TypeA, true}} {
		if ok, _ := p.noType(c.name, c.qtype); ok != c.want {
			t.Errorf("%s %s: %v, want %v", c.name, dns.TypeToString[c.qtype], ok, c.want)
		}
	}
	if ok, _ := p.noName("b.z"); ok {
		t.Error("a name that exists was proved not to")
	}
}

// FuzzDNSSEC feeds the validator nonsense, both as the answer and as the keys and
// proofs it asks for. It must not panic, and must not find any of it genuine.
func FuzzDNSSEC(f *testing.F) {
	add := func(m *dns.Msg) {
		if b, err := m.Pack(); err == nil {
			f.Add(b, b)
		}
	}
	add(question("www.safe.test.", dns.TypeA))
	m := reply(aRecord("www.safe.test.", "203.0.113.1", 300))
	m.Ns = []dns.RR{soaRecord(60, 60), &dns.NSEC{Hdr: header("a.test.", dns.TypeNSEC, 60), NextDomain: "z.test.", TypeBitMap: []uint16{1, 46, 47}},
		&dns.RRSIG{Hdr: header("a.test.", dns.TypeRRSIG, 60), TypeCovered: dns.TypeNSEC, Algorithm: 13, Labels: 2, SignerName: "test.", Signature: "AAAA"}}
	add(m)
	f.Fuzz(func(t *testing.T, answer, other []byte) {
		m, o := new(dns.Msg), new(dns.Msg)
		if m.Unpack(answer) != nil || o.Unpack(other) != nil || len(m.Question) != 1 {
			return
		}
		v := newValidator(func(context.Context, string, uint16) (*dns.Msg, error) { return o.Copy(), nil })
		q := m.Question[0]
		scrub(m, q.Name)
		if secure, err := v.check(context.Background(), q, m); secure && err == nil {
			t.Fatalf("accepted as genuine: %v", m)
		}
		// The parts that only run once signatures are right.
		p := &proofs{zone: normalizeName(q.Name)}
		for _, rr := range append(o.Answer, o.Ns...) {
			switch r := rr.(type) {
			case *dns.NSEC:
				p.nsec = append(p.nsec, r)
			case *dns.NSEC3:
				p.nsec3 = append(p.nsec3, r)
			}
		}
		for _, name := range []string{normalizeName(q.Name), "x." + normalizeName(q.Name), ""} {
			p.noName(name)
			p.noType(name, q.Qtype)
		}
	})
}
