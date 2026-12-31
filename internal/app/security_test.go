package app

import (
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"

	"github.com/miekg/dns"
)

func TestPrivateAddresses(t *testing.T) {
	for ip, want := range map[string]bool{
		"10.1.2.3": true, "127.0.0.1": true, "192.168.1.1": true, "172.31.0.1": true, "169.254.169.254": true,
		"0.0.0.0": true, "100.100.1.1": true, "::1": true, "::": true, "fd00::1": true, "fe80::1": true,
		"::ffff:192.168.1.1": true, "64:ff9b::c0a8:101": true,
		"2002:c0a8:101::1": true, "255.255.255.255": true, "224.0.0.251": true, "ff02::fb": true, "2002:101:101::1": false,
		"1.1.1.1": false, "172.32.0.1": false, "2606:4700::1": false, "64:ff9b::101:101": false,
	} {
		if got := isPrivate(net.ParseIP(ip)); got != want {
			t.Errorf("%s: private=%v, want %v", ip, got, want)
		}
	}
}

func TestBlocksRebinding(t *testing.T) {
	up := newUpstream(t, func(r, m *dns.Msg) bool {
		name := r.Question[0].Name
		m.Answer = []dns.RR{aRecord(name, "192.168.1.1", 300), aRecord(name, "203.0.113.7", 300)}
		return true
	})
	s := startServer(t, `
records:
  mine.home.arpa: {A: [192.168.1.10]}`, up.addr)
	s.cfg.Rebind.Allow = []string{"trusted.example"}

	for range 2 { // the second answer comes from the cache
		m := query(t, s, "evil.example.", dns.TypeA)
		wantA(t, m, "203.0.113.7")
		if len(m.Answer) != 1 {
			t.Errorf("a private address got through: %v", m.Answer)
		}
	}
	if s.rebinds.Load() != 2 {
		t.Errorf("counted %d", s.rebinds.Load())
	}
	for name, want := range map[string]int{"trusted.example.": 2, "sub.trusted.example.": 2, "nottrusted.example.": 1} {
		if m := query(t, s, name, dns.TypeA); len(m.Answer) != want {
			t.Errorf("%s: %d addresses, want %d", name, len(m.Answer), want)
		}
	}
	wantA(t, query(t, s, "mine.home.arpa.", dns.TypeA), "192.168.1.10")
}

func TestBlocksRebindingThroughHTTPSRecords(t *testing.T) {
	hint := func(ip string) dns.RR {
		return &dns.HTTPS{SVCB: dns.SVCB{Hdr: header("a.example.", dns.TypeHTTPS, 300), Target: ".",
			Value: []dns.SVCBKeyValue{&dns.SVCBIPv4Hint{Hint: []net.IP{net.ParseIP(ip)}}}}}
	}
	v6 := &dns.SVCB{Hdr: header("a.example.", 64, 300), Target: ".",
		Value: []dns.SVCBKeyValue{&dns.SVCBIPv6Hint{Hint: []net.IP{net.ParseIP("fd00::1")}}}}
	if !pointsInside(hint("192.168.1.1")) || !pointsInside(v6) || pointsInside(hint("203.0.113.7")) {
		t.Error("address hints are not judged correctly")
	}
}

// Dropping root cannot be undone, so it is tested in a child process.
func TestGivesUpRoot(t *testing.T) {
	if os.Getenv("LOCALDNS_DROP") == "1" {
		dropped, err := dropPrivileges("nobody")
		if err != nil || !dropped {
			t.Fatalf("dropped=%v err=%v", dropped, err)
		}
		if syscall.Getuid() == 0 || syscall.Geteuid() == 0 || syscall.Getegid() == 0 {
			t.Fatal("still root")
		}
		if groups, _ := syscall.Getgroups(); len(groups) > 1 {
			t.Fatalf("still in groups %v", groups)
		}
		if _, err := os.ReadFile("/etc/shadow"); err == nil {
			t.Fatal("can still read a root-only file")
		}
		return
	}
	if os.Geteuid() != 0 {
		if dropped, err := dropPrivileges("nobody"); dropped || err != nil {
			t.Errorf("without root there is nothing to do, got %v %v", dropped, err)
		}
		t.Skip("needs root")
	}
	if _, err := dropPrivileges("no-such-user-here"); err == nil {
		t.Error("an unknown user was accepted")
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestGivesUpRoot$")
	cmd.Env = append(os.Environ(), "LOCALDNS_DROP=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("%v\n%s", err, out)
	}
}

func TestDoctorChecksDNSSEC(t *testing.T) {
	for want, bad := range map[string]func(r, m *dns.Msg) bool{
		"rejects forged": rcode(dns.RcodeServerFailure),
		"does not check": answerA("203.0.113.7"),
	} {
		up := newUpstream(t, func(r, m *dns.Msg) bool {
			if r.Question[0].Name == badSignature {
				return bad(r, m)
			}
			return true
		})
		if out, _ := doctor(testConfig(t, "", up.addr)); !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}
