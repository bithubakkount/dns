package app

import (
	"bytes"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func doctor(cfg Config) (string, bool) {
	var b bytes.Buffer
	ok := Doctor(&b, cfg, "test.yaml")
	return b.String(), ok
}

func TestDoctorOnWorkingServer(t *testing.T) {
	up := newUpstream(t, func(r, m *dns.Msg) bool {
		m.Rcode, m.Ns = dns.RcodeNameError, []dns.RR{soaRecord(300, 300)}
		if r.Question[0].Name == "." {
			m.Rcode = dns.RcodeSuccess
		}
		return true
	})
	s := startServer(t, "", up.addr)
	out, _ := doctor(s.cfg)
	for _, want := range []string{"answered in", "localdns answered", "from the cache"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	// Tests cannot use port 53, and that is all it should complain about.
	if strings.Count(out, "FAIL") != 1 || !strings.Contains(out, "only ask port 53") {
		t.Errorf("unexpected findings:\n%s", out)
	}
}

func TestDoctorFindsProblems(t *testing.T) {
	good := newUpstream(t, answerA("10.0.0.1"))
	t.Run("not running", func(t *testing.T) {
		out, ok := doctor(testConfig(t, "", good.addr))
		if ok || !strings.Contains(out, "start it") {
			t.Errorf("got:\n%s", out)
		}
	})
	t.Run("upstream down", func(t *testing.T) {
		s := startServer(t, "", "tcp://127.0.0.1:1")
		out, ok := doctor(s.cfg)
		if ok || !strings.Contains(out, "FAIL  tcp://127.0.0.1:1") || !strings.Contains(out, "fix the upstream servers") {
			t.Errorf("got:\n%s", out)
		}
	})
	t.Run("one upstream of two down", func(t *testing.T) {
		s := startServer(t, "", "tcp://127.0.0.1:1", good.addr)
		out, _ := doctor(s.cfg)
		if strings.Contains(out, "FAIL  tcp://127.0.0.1:1") || !strings.Contains(out, "note  tcp://127.0.0.1:1") {
			t.Errorf("got:\n%s", out)
		}
	})
	t.Run("another DNS server on the port", func(t *testing.T) {
		other := newUpstream(t, func(_, _ *dns.Msg) bool { return true })
		cfg := testConfig(t, "", good.addr)
		cfg.Listen.Port = mustPort(t, other.addr)
		out, ok := doctor(cfg)
		if ok || !strings.Contains(out, "stop the other DNS server") {
			t.Errorf("got:\n%s", out)
		}
	})
	t.Run("proxy down", func(t *testing.T) {
		cfg := testConfig(t, "", "https://192.0.2.1/dns-query")
		cfg.Upstreams.SOCKS5Proxy = "127.0.0.1:1"
		if out, ok := doctor(cfg); ok || !strings.Contains(out, "check that Tor") {
			t.Errorf("got:\n%s", out)
		}
	})
}
