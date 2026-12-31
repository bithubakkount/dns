package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/sync/singleflight"
)

// rootAnchors are the fingerprints of the keys of the DNS root, published by
// IANA (https://www.iana.org/dnssec/files). All trust starts here. The second
// key signs since October 2026; the first is still valid but retired.
var rootAnchors = []*dns.DS{
	{KeyTag: 20326, Algorithm: dns.RSASHA256, DigestType: dns.SHA256, Digest: "E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D"},
	{KeyTag: 38696, Algorithm: dns.RSASHA256, DigestType: dns.SHA256, Digest: "683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16"},
}

const (
	// maxSignatureChecks bounds the work one answer can cause (KeyTrap).
	maxSignatureChecks = 64
	// maxNSEC3Iterations: beyond this a zone counts as unsigned (RFC 9276).
	maxNSEC3Iterations = 150
	maxTrustedZones    = 5000
	nsec3OptOut        = 1
	typeNXNAME         = 128 // "this name does not exist", in compact denials
)

// bogusError means that an answer fails the check: it was changed on the way,
// or its owner made a mistake. Either way it must not be used.
type bogusError struct{ reason string }

func (e bogusError) Error() string { return "DNSSEC check failed: " + e.reason }

func bogus(format string, a ...any) error { return bogusError{fmt.Sprintf(format, a...)} }

// validator checks answers against the keys of the DNS root, so that not even
// the DNS provider can change them. It covers signed domains only; for others
// it checks the proof that they really are unsigned.
type validator struct {
	ask     func(ctx context.Context, name string, qtype uint16) (*dns.Msg, error)
	anchors []*dns.DS
	now     func() time.Time

	mu    sync.Mutex
	cuts  map[string]cut
	group singleflight.Group
}

type cutKind int

const (
	notCut   cutKind = iota // an ordinary name inside its parent's zone
	signed                  // a zone with keys that its parent vouches for
	unsigned                // a zone that its parent says is not signed
)

// cut is what is known about one name: whether a zone begins there.
type cut struct {
	kind  cutKind
	keys  []*dns.DNSKEY
	until time.Time
}

func newValidator(ask func(context.Context, string, uint16) (*dns.Msg, error)) *validator {
	return &validator{ask: ask, anchors: rootAnchors, now: time.Now, cuts: map[string]cut{}}
}

// check validates the answer to q. It reports whether everything in it is
// signed, and returns a bogusError if something that should be signed is not.
func (v *validator) check(ctx context.Context, q dns.Question, msg *dns.Msg) (secure bool, err error) {
	if q.Qtype == dns.TypeANY || q.Qtype == dns.TypeRRSIG {
		return false, nil // made up from parts, so there is nothing to check
	}
	work := maxSignatureChecks
	secure = true
	name := normalizeName(q.Name)
	found := false
	proofs := &proofSet{v: v, msg: msg, work: &work, verified: map[string][]dns.RR{}}

	sets := rrsets(msg.Answer)
	for _, set := range sets {
		owner, rrtype := normalizeName(set[0].Header().Name), set[0].Header().Rrtype
		if rrtype == dns.TypeCNAME && len(signaturesFor(msg.Answer, owner, rrtype)) == 0 && fromDNAME(set[0].(*dns.CNAME), sets) {
			continue // implied by the DNAME record, which is checked itself
		}
		ok, err := v.checkSet(ctx, set, msg, proofs, &work)
		if err != nil {
			return false, err
		}
		secure = secure && ok
	}
	// Follow the aliases to the name that the answer is really about.
	for range len(sets) + 1 {
		next := ""
		for _, set := range sets {
			if normalizeName(set[0].Header().Name) != name {
				continue
			}
			if set[0].Header().Rrtype == q.Qtype {
				found = true
			} else if c, ok := set[0].(*dns.CNAME); ok {
				next = normalizeName(c.Target)
			}
		}
		if found || next == "" {
			break
		}
		name = next
	}
	if found {
		return secure, nil
	}
	ok, err := v.checkDenial(ctx, name, q.Qtype, msg, proofs)
	return secure && ok, err
}

// checkSet validates one group of records with the same name and type.
func (v *validator) checkSet(ctx context.Context, set []dns.RR, msg *dns.Msg, proofs *proofSet, work *int) (bool, error) {
	owner, rrtype := normalizeName(set[0].Header().Name), set[0].Header().Rrtype
	sigs := signaturesFor(msg.Answer, owner, rrtype)
	if len(sigs) == 0 {
		home := owner
		if rrtype == dns.TypeDS {
			home = parentOf(owner) // these belong to the zone above
		}
		zone, t, err := v.trustFor(ctx, home, work)
		if err != nil {
			return false, err
		}
		if t.kind == signed {
			return false, bogus("%s in the signed zone %q has no signature", owner, zone)
		}
		return false, nil
	}
	signer := normalizeName(sigs[0].SignerName)
	if !isWithin(owner, signer) {
		return false, bogus("%s is signed by %q, which is not above it", owner, signer)
	}
	zone, t, err := v.trustFor(ctx, signer, work)
	if err != nil {
		return false, err
	}
	if t.kind != signed {
		return false, nil
	}
	if zone != signer {
		return false, bogus("%s is signed by %q, which is not a zone", owner, signer)
	}
	sig, err := v.verify(set, sigs, zone, t.keys, work)
	if err != nil {
		return false, err
	}
	// Fewer labels than the name has: it was made from a wildcard. That is only
	// right if the name itself does not exist.
	if have := countLabels(owner); int(sig.Labels) < have && !strings.HasPrefix(owner, "*.") {
		labels := strings.Split(owner, ".")
		nextCloser := strings.Join(labels[have-int(sig.Labels)-1:], ".")
		p, err := proofs.from(zone, t.keys)
		if err != nil {
			return false, err
		}
		if !p.covers(owner) && !p.covers3(nextCloser) {
			return false, bogus("no proof that %s may come from a wildcard", owner)
		}
	}
	return true, nil
}

// checkDenial validates the claim that name does not exist, or has no records
// of this type.
func (v *validator) checkDenial(ctx context.Context, name string, qtype uint16, msg *dns.Msg, proofs *proofSet) (bool, error) {
	signer := ""
	hasSigner := false
	for _, rr := range msg.Ns {
		if sig, ok := rr.(*dns.RRSIG); ok {
			s := normalizeName(sig.SignerName)
			if isWithin(name, s) && (!hasSigner || len(s) > len(signer)) {
				signer, hasSigner = s, true
			}
		}
	}
	home := name
	if qtype == dns.TypeDS && name != "" {
		home = parentOf(name)
	}
	if !hasSigner {
		zone, t, err := v.trustFor(ctx, home, proofs.work)
		if err != nil {
			return false, err
		}
		if t.kind == signed {
			return false, bogus("no proof from the signed zone %q that %s does not exist", zone, name)
		}
		return false, nil
	}
	zone, t, err := v.trustFor(ctx, signer, proofs.work)
	if err != nil {
		return false, err
	}
	if t.kind != signed {
		return false, nil
	}
	if zone != signer {
		return false, bogus("the proof about %s is signed by %q, which is not a zone", name, signer)
	}
	p, err := proofs.from(zone, t.keys)
	if err != nil {
		return false, err
	}
	if p.tooManyIterations() {
		return false, nil
	}
	ok, optOut := false, false
	if msg.Rcode == dns.RcodeNameError {
		ok, optOut = p.noName(name)
	} else {
		ok, optOut = p.noType(name, qtype)
	}
	if !ok {
		return false, bogus("no valid proof that %s does not exist", name)
	}
	return !optOut, nil
}

// trustFor walks down from the root to name. It returns the last zone on the
// way, or the first that is not signed, since nothing below that can be checked.
func (v *validator) trustFor(ctx context.Context, name string, work *int) (string, cut, error) {
	zone := ""
	t, err := v.cutAt(ctx, "", cut{}, "", work)
	if err != nil || name == "" {
		return zone, t, err
	}
	labels := strings.Split(name, ".")
	for i := len(labels) - 1; i >= 0; i-- {
		candidate := strings.Join(labels[i:], ".")
		c, err := v.cutAt(ctx, zone, t, candidate, work)
		if err != nil {
			return "", cut{}, err
		}
		switch c.kind {
		case signed:
			zone, t = candidate, c
		case unsigned:
			return candidate, c, nil
		}
	}
	return zone, t, nil
}

func (v *validator) cutAt(ctx context.Context, parent string, pt cut, name string, work *int) (cut, error) {
	v.mu.Lock()
	c, ok := v.cuts[name]
	v.mu.Unlock()
	if ok && v.now().Before(c.until) {
		return c, nil
	}
	if *work <= 0 {
		return cut{}, bogus("too much work")
	}
	r, err, _ := v.group.Do(name, func() (any, error) {
		own := maxSignatureChecks
		var c cut
		var err error
		if name == "" {
			c, err = v.fetchKeys(ctx, "", v.anchors, &own)
		} else {
			c, err = v.findCut(ctx, parent, pt, name, &own)
		}
		if err != nil {
			return nil, err
		}
		v.mu.Lock()
		defer v.mu.Unlock()
		if len(v.cuts) >= maxTrustedZones {
			clear(v.cuts)
		}
		v.cuts[name] = c
		return c, nil
	})
	if err != nil {
		return cut{}, err
	}
	return r.(cut), nil
}

// findCut asks parent whether a zone begins at name, and whether it is signed.
func (v *validator) findCut(ctx context.Context, parent string, pt cut, name string, work *int) (cut, error) {
	msg, err := v.ask(ctx, name, dns.TypeDS)
	if err != nil {
		return cut{}, err
	}
	var ds []*dns.DS
	var set []dns.RR
	for _, rr := range msg.Answer {
		if d, ok := rr.(*dns.DS); ok && normalizeName(d.Hdr.Name) == name {
			ds, set = append(ds, d), append(set, d)
		}
	}
	if len(ds) > 0 {
		if _, err := v.verify(set, signaturesFor(msg.Answer, name, dns.TypeDS), parent, pt.keys, work); err != nil {
			return cut{}, err
		}
		ds = slices.DeleteFunc(ds, func(d *dns.DS) bool {
			return !supported(d.Algorithm) || d.DigestType != dns.SHA256 && d.DigestType != dns.SHA384
		})
		if len(ds) == 0 { // signed in a way that nobody should rely on any more
			return cut{kind: unsigned, until: v.until(set, 5*time.Minute, time.Hour)}, nil
		}
		return v.fetchKeys(ctx, name, ds, work)
	}

	within := cut{kind: notCut, until: v.until(msg.Ns, 5*time.Minute, time.Hour)}
	for _, rr := range msg.Answer {
		if c, ok := rr.(*dns.CNAME); ok && normalizeName(c.Hdr.Name) == name {
			// An alias cannot be the start of a zone.
			if _, err := v.verify([]dns.RR{c}, signaturesFor(msg.Answer, name, dns.TypeCNAME), parent, pt.keys, work); err != nil {
				return cut{}, err
			}
			return within, nil
		}
	}
	p, err := (&proofSet{v: v, msg: msg, work: work, verified: map[string][]dns.RR{}}).from(parent, pt.keys)
	if err != nil {
		return cut{}, err
	}
	none := cut{kind: unsigned, until: within.until}
	if p.tooManyIterations() {
		return none, nil
	}
	if types, ok := p.typesAt(name); ok {
		switch {
		case slices.Contains(types, dns.TypeDS), slices.Contains(types, dns.TypeSOA) && name != "":
			return cut{}, bogus("contradicting proof about the keys of %s", name)
		case slices.Contains(types, dns.TypeNS):
			return none, nil
		}
		return within, nil
	}
	if p.covers(name) {
		return within, nil
	}
	if _, nextCloser, ok := p.encloser3(name); ok {
		if p.optOut3(nextCloser) {
			return none, nil // there may be an unsigned zone here
		}
		return within, nil
	}
	return cut{}, bogus("no proof that %s is not signed", name)
}

// fetchKeys gets the keys of a zone and checks them against ds.
func (v *validator) fetchKeys(ctx context.Context, name string, ds []*dns.DS, work *int) (cut, error) {
	msg, err := v.ask(ctx, name, dns.TypeDNSKEY)
	if err != nil {
		return cut{}, err
	}
	var set []dns.RR
	var keys, vouched []*dns.DNSKEY
	for _, rr := range msg.Answer {
		k, ok := rr.(*dns.DNSKEY)
		if !ok || normalizeName(k.Hdr.Name) != name {
			continue
		}
		set = append(set, k)
		if k.Flags&dns.ZONE == 0 || k.Flags&dns.REVOKE != 0 || k.Protocol != 3 || !supported(k.Algorithm) {
			continue
		}
		keys = append(keys, k)
		for _, d := range ds {
			if d.KeyTag != k.KeyTag() || d.Algorithm != k.Algorithm {
				continue
			}
			if own := k.ToDS(d.DigestType); own != nil && strings.EqualFold(own.Digest, d.Digest) {
				vouched = append(vouched, k)
				break
			}
		}
	}
	if len(vouched) == 0 {
		return cut{}, bogus("%q has no key that its parent vouches for", name)
	}
	if _, err := v.verify(set, signaturesFor(msg.Answer, name, dns.TypeDNSKEY), name, vouched, work); err != nil {
		return cut{}, err
	}
	return cut{kind: signed, keys: keys, until: v.until(set, time.Minute, 24*time.Hour)}, nil
}

// verify checks that one of sigs is a valid signature of set by one of keys.
func (v *validator) verify(set []dns.RR, sigs []*dns.RRSIG, zone string, keys []*dns.DNSKEY, work *int) (*dns.RRSIG, error) {
	owner := normalizeName(set[0].Header().Name)
	reason := "no signature"
	for _, sig := range sigs {
		if normalizeName(sig.SignerName) != zone || int(sig.Labels) > countLabels(owner) {
			reason = "signed by the wrong zone"
			continue
		}
		if !sig.ValidityPeriod(v.now()) {
			reason = "the signature has expired, or this computer's clock is wrong"
			continue
		}
		for _, k := range keys {
			if k.Algorithm != sig.Algorithm || k.KeyTag() != sig.KeyTag {
				continue
			}
			if *work--; *work < 0 {
				return nil, bogus("%s: too many signatures", owner)
			}
			if sig.Verify(k, set) == nil {
				return sig, nil
			}
			reason = "wrong signature"
		}
	}
	return nil, bogus("%s %s: %s", owner, dns.TypeToString[set[0].Header().Rrtype], reason)
}

// until limits how long something learned from rrs is remembered.
func (v *validator) until(rrs []dns.RR, least, most time.Duration) time.Time {
	ttl := most
	for _, rr := range rrs {
		ttl = min(ttl, time.Duration(rr.Header().Ttl)*time.Second)
	}
	return v.now().Add(max(ttl, least))
}

func supported(algorithm uint8) bool {
	switch algorithm {
	case dns.RSASHA256, dns.RSASHA512, dns.ECDSAP256SHA256, dns.ECDSAP384SHA384, dns.ED25519:
		return true
	}
	return false
}

// proofSet holds the NSEC and NSEC3 records of a message, which say what does
// not exist.
type proofSet struct {
	v        *validator
	msg      *dns.Msg
	work     *int
	verified map[string][]dns.RR // per zone
}

type proofs struct {
	zone  string
	nsec  []*dns.NSEC
	nsec3 []*dns.NSEC3
}

// from returns the records that zone has signed.
func (p *proofSet) from(zone string, keys []*dns.DNSKEY) (*proofs, error) {
	rrs, done := p.verified[zone]
	if !done {
		for _, set := range rrsets(p.msg.Ns) {
			h := set[0].Header()
			if h.Rrtype != dns.TypeNSEC && h.Rrtype != dns.TypeNSEC3 {
				continue
			}
			sigs := signaturesFor(p.msg.Ns, normalizeName(h.Name), h.Rrtype)
			sigs = slices.DeleteFunc(sigs, func(s *dns.RRSIG) bool { return normalizeName(s.SignerName) != zone })
			if len(sigs) == 0 {
				continue // about another zone on the way
			}
			sig, err := p.v.verify(set, sigs, zone, keys, p.work)
			if err != nil {
				return nil, err
			}
			if owner := normalizeName(h.Name); int(sig.Labels) < countLabels(owner) && !strings.HasPrefix(owner, "*.") {
				continue // a wildcard cannot vouch for a particular name
			}
			rrs = append(rrs, set...)
		}
		p.verified[zone] = rrs
	}
	out := &proofs{zone: zone}
	for _, rr := range rrs {
		switch r := rr.(type) {
		case *dns.NSEC:
			out.nsec = append(out.nsec, r)
		case *dns.NSEC3:
			out.nsec3 = append(out.nsec3, r)
		}
	}
	return out, nil
}

func (p *proofs) tooManyIterations() bool {
	return slices.ContainsFunc(p.nsec3, func(r *dns.NSEC3) bool { return r.Iterations > maxNSEC3Iterations })
}

// typesAt returns which types name has, if there is a record about exactly it.
func (p *proofs) typesAt(name string) ([]uint16, bool) {
	for _, r := range p.nsec {
		if normalizeName(r.Hdr.Name) == name {
			return r.TypeBitMap, true
		}
	}
	for _, r := range p.nsec3 {
		if r.Match(dns.Fqdn(name)) {
			return r.TypeBitMap, true
		}
	}
	return nil, false
}

// handsOver reports whether a name with these types passes everything below it
// to another zone, so that this zone cannot say what exists there.
func handsOver(types []uint16) bool {
	return slices.Contains(types, dns.TypeDNAME) || slices.Contains(types, dns.TypeNS) && !slices.Contains(types, dns.TypeSOA)
}

// coveredBy returns the NSEC record whose gap name falls into, or nil.
func (p *proofs) coveredBy(name string) *dns.NSEC {
	for _, r := range p.nsec {
		owner, next := normalizeName(r.Hdr.Name), normalizeName(r.NextDomain)
		if owner != name && isWithin(name, owner) && handsOver(r.TypeBitMap) {
			continue
		}
		last := compareNames(owner, next) >= 0 // the final gap reaches to the end
		if isWithin(name, p.zone) && compareNames(owner, name) < 0 && (last || compareNames(name, next) < 0) {
			return r
		}
	}
	return nil
}

func (p *proofs) covers(name string) bool { return p.coveredBy(name) != nil }

func (p *proofs) covers3(name string) bool {
	return slices.ContainsFunc(p.nsec3, func(r *dns.NSEC3) bool { return r.Cover(dns.Fqdn(name)) })
}

func (p *proofs) optOut3(name string) bool {
	return slices.ContainsFunc(p.nsec3, func(r *dns.NSEC3) bool { return r.Flags&nsec3OptOut != 0 && r.Cover(dns.Fqdn(name)) })
}

// encloser3 finds the closest existing name above name, and the name one label
// longer, which is proved not to exist (RFC 5155, section 8.3).
func (p *proofs) encloser3(name string) (encloser, nextCloser string, ok bool) {
	for nextCloser = name; nextCloser != "" && nextCloser != p.zone; nextCloser = encloser {
		encloser = parentOf(nextCloser)
		if !isWithin(encloser, p.zone) {
			break
		}
		for _, r := range p.nsec3 {
			if r.Match(dns.Fqdn(encloser)) {
				return encloser, nextCloser, !handsOver(r.TypeBitMap) && p.covers3(nextCloser)
			}
		}
	}
	return "", "", false
}

// encloser finds the closest existing name above name from an NSEC gap.
func encloser(name string, r *dns.NSEC) string {
	a := commonParent(name, normalizeName(r.Hdr.Name))
	if b := commonParent(name, normalizeName(r.NextDomain)); countLabels(b) > countLabels(a) {
		return b
	}
	return a
}

// noName checks the proof that name does not exist, not even by a wildcard.
func (p *proofs) noName(name string) (ok, optOut bool) {
	if r := p.coveredBy(name); r != nil {
		if isWithin(normalizeName(r.NextDomain), name) {
			return false, false // it exists, because of names below it
		}
		return p.covers(wildcard(encloser(name, r))), false
	}
	if types, found := p.typesAt(name); found {
		return slices.Contains(types, typeNXNAME), false
	}
	if enc, next, found := p.encloser3(name); found {
		return p.covers3(wildcard(enc)), p.optOut3(next)
	}
	return false, false
}

// noType checks the proof that name has no records of this type.
func (p *proofs) noType(name string, qtype uint16) (ok, optOut bool) {
	lacks := func(types []uint16) bool {
		if slices.Contains(types, qtype) || slices.Contains(types, dns.TypeCNAME) {
			return false
		}
		// The parent only speaks about the DS records of a zone it hands over.
		return qtype == dns.TypeDS || !handsOver(types) || slices.Contains(types, dns.TypeDNAME)
	}
	if types, found := p.typesAt(name); found {
		return lacks(types), false
	}
	if r := p.coveredBy(name); r != nil {
		if next := normalizeName(r.NextDomain); next != name && isWithin(next, name) {
			return true, false // exists only because of names below it
		}
		types, found := p.typesAt(wildcard(encloser(name, r)))
		return found && lacks(types), false
	}
	if enc, next, found := p.encloser3(name); found {
		if p.optOut3(next) {
			return true, true
		}
		types, found := p.typesAt(wildcard(enc))
		return found && lacks(types), false
	}
	return false, false
}

func wildcard(name string) string {
	if name == "" {
		return "*"
	}
	return "*." + name
}

// fromDNAME reports whether c follows from a DNAME record in sets.
func fromDNAME(c *dns.CNAME, sets [][]dns.RR) bool {
	owner := normalizeName(c.Hdr.Name)
	for _, set := range sets {
		if d, ok := set[0].(*dns.DNAME); ok {
			from, to := normalizeName(d.Hdr.Name), normalizeName(d.Target)
			if prefix, ok := strings.CutSuffix(owner, "."+from); ok && normalizeName(c.Target) == strings.TrimSuffix(prefix+"."+to, ".") {
				return true
			}
		}
	}
	return false
}

// rrsets groups records by name and type, without signatures.
func rrsets(rrs []dns.RR) (sets [][]dns.RR) {
	index := map[string]int{}
	for _, rr := range rrs {
		if rr == nil || rr.Header().Rrtype == dns.TypeRRSIG {
			continue
		}
		key := fmt.Sprintf("%s/%d", normalizeName(rr.Header().Name), rr.Header().Rrtype)
		i, ok := index[key]
		if !ok {
			i = len(sets)
			index[key] = i
			sets = append(sets, nil)
		}
		sets[i] = append(sets[i], rr)
	}
	return sets
}

func signaturesFor(rrs []dns.RR, owner string, rrtype uint16) (sigs []*dns.RRSIG) {
	for _, rr := range rrs {
		if s, ok := rr.(*dns.RRSIG); ok && s.TypeCovered == rrtype && normalizeName(s.Hdr.Name) == owner {
			sigs = append(sigs, s)
		}
	}
	return sigs
}

// stripDNSSEC removes what a client did not ask for.
func stripDNSSEC(msg *dns.Msg, qtype uint16) {
	drop := func(rr dns.RR) bool {
		switch t := rr.Header().Rrtype; t {
		case dns.TypeRRSIG, dns.TypeNSEC, dns.TypeNSEC3:
			return t != qtype
		}
		return false
	}
	msg.Answer = slices.DeleteFunc(msg.Answer, drop)
	msg.Ns = slices.DeleteFunc(msg.Ns, drop)
}

// Names below are normalized: lower case, without the final dot, "" for the root.

func parentOf(name string) string {
	labels := dns.SplitDomainName(dns.Fqdn(name))
	if len(labels) <= 1 {
		return ""
	}
	return strings.Join(labels[1:], ".")
}

func countLabels(name string) int {
	if name == "" {
		return 0
	}
	return len(dns.SplitDomainName(dns.Fqdn(name)))
}

func commonParent(a, b string) string {
	for !isWithin(b, a) {
		a = parentOf(a)
	}
	return a
}

// compareNames orders names as DNSSEC does: by label, from the right.
func compareNames(a, b string) int {
	x, y := dns.SplitDomainName(dns.Fqdn(a)), dns.SplitDomainName(dns.Fqdn(b))
	for i := 1; i <= min(len(x), len(y)); i++ {
		if c := bytes.Compare(labelBytes(x[len(x)-i]), labelBytes(y[len(y)-i])); c != 0 {
			return c
		}
	}
	return len(x) - len(y)
}

// labelBytes undoes the escapes that text form uses for unusual bytes.
func labelBytes(label string) []byte {
	out := make([]byte, 0, len(label))
	for i := 0; i < len(label); i++ {
		if label[i] != '\\' || i+1 >= len(label) {
			out = append(out, label[i])
			continue
		}
		if d := label[i+1:]; len(d) >= 3 && isDigit(d[0]) && isDigit(d[1]) && isDigit(d[2]) {
			out = append(out, byte(int(d[0]-'0')*100+int(d[1]-'0')*10+int(d[2]-'0')))
			i += 3
			continue
		}
		i++
		out = append(out, label[i])
	}
	return bytes.ToLower(out)
}

func isDigit(c byte) bool { return '0' <= c && c <= '9' }

// isBogus reports whether err means that an answer failed the check.
func isBogus(err error) bool {
	var b bogusError
	return errors.As(err, &b)
}
