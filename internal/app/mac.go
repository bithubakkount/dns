package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"
)

const (
	macService  = "system/io.github.bithubakkount.localdns"
	macPlist    = "/Library/LaunchDaemons/io.github.bithubakkount.localdns.plist"
	macPrevious = "/etc/localdns/previous-dns"
	macTool     = "/Library/PrivilegedHelperTools/localdns"
	macApp      = "/Applications/localdns.app"
	macPackage  = "io.github.bithubakkount.localdns.pkg"
	automatic   = "Empty" // what networksetup calls "whatever the network says"
)

// systemTools are full paths because this runs as root. Under sudo, PATH can
// still start with folders like Homebrew's, where any program may put a file.
var systemTools = map[string]string{
	"launchctl":    "/bin/launchctl",
	"networksetup": "/usr/sbin/networksetup",
	"dscacheutil":  "/usr/bin/dscacheutil",
	"killall":      "/usr/bin/killall",
	"route":        "/sbin/route",
	"lsof":         "/usr/sbin/lsof",
	"pkgutil":      "/usr/sbin/pkgutil",
}

// Mac starts and stops the installed service together with this Mac's DNS
// settings. The two belong together: a Mac that is still pointed at a stopped
// localdns has no working DNS.
type Mac struct {
	Out       io.Writer
	previous  string // file with the DNS servers from before, per network service
	plist     string
	run       func(name string, args ...string) (string, error)
	probe     func(cfg Config, name string) error
	pause     time.Duration
	installed []string // everything that Uninstall removes

	torDir, torData, torPlist string
	listening                 func(addr string) bool
	chown                     func(path string) error
}

// NewMac returns the controls for this computer, or an error elsewhere.
func NewMac(out io.Writer) (*Mac, error) {
	if runtime.GOOS != "darwin" {
		return nil, errors.New("start, stop and restart are only available on macOS")
	}
	return &Mac{Out: out, previous: macPrevious, plist: macPlist, pause: time.Second, probe: probe,
		torDir: macTorDir, torData: macTorData, torPlist: macTorPlist, listening: listening, chown: giveToNobody,
		installed: []string{macPlist, macTool, macTorPlist, macTorDir, macTorData, "/usr/local/bin/localdns", "/var/db/localdns", "/var/log/localdns.log", "/etc/localdns", macApp},
		run: func(name string, args ...string) (string, error) {
			b, err := exec.Command(systemTools[name], args...).CombinedOutput()
			return strings.TrimSpace(string(b)), err
		}}, nil
}

// probe checks that localdns answers name with success.
func probe(cfg Config, name string) error {
	qtype := dns.TypeA
	resp, _, err := ask(net.JoinHostPort(cfg.Listen.Address, fmt.Sprint(cfg.Listen.Port)), name, qtype)
	switch {
	case err != nil:
		return err
	case resp.Rcode != dns.RcodeSuccess:
		return fmt.Errorf("answered %s", dns.RcodeToString[resp.Rcode])
	case name == CheckName && len(resp.Answer) == 0:
		return errors.New("another DNS server answered")
	}
	return nil
}

func (m *Mac) say(format string, a ...any) { fmt.Fprintf(m.Out, format+"\n", a...) }

func (m *Mac) loaded() bool {
	_, err := m.run("launchctl", "print", macService)
	return err == nil
}

// load registers a service with macOS, which also starts it.
func (m *Mac) load(plist string, loaded func() bool) error {
	for try := 0; !loaded(); try++ {
		out, err := m.run("launchctl", "bootstrap", "system", plist)
		if err == nil {
			break
		}
		if try == 10 { // a job that is still stopping cannot be loaded yet
			return fmt.Errorf("launchctl bootstrap: %s", out)
		}
		time.Sleep(m.pause)
	}
	return nil
}

func (m *Mac) waitFor(cfg Config, name string, limit time.Duration) error {
	var err error
	for waited := time.Duration(0); waited <= limit; waited += time.Second {
		if err = m.probe(cfg, name); err == nil {
			return nil
		}
		time.Sleep(m.pause)
	}
	return err
}

// Start runs localdns, now and at every boot, and points service at it. An
// empty service means the connection in use. The DNS settings only change once
// localdns has proved that it can resolve names.
func (m *Mac) Start(cfg Config, service string) error {
	if cfg.Listen.Port != 53 {
		return fmt.Errorf("macOS only asks port 53, but listen.port is %d", cfg.Listen.Port)
	}
	if out, err := m.run("launchctl", "enable", macService); err != nil {
		return fmt.Errorf("launchctl enable: %s", out)
	}
	if err := m.syncTor(cfg); err != nil {
		return err
	}
	if err := m.load(m.plist, m.loaded); err != nil {
		return err
	}
	if err := m.waitFor(cfg, CheckName, 15*time.Second); err != nil {
		if other := m.portUser(); other != "" {
			return fmt.Errorf("%s already uses port 53, which localdns needs. Stop it and try again. Your DNS settings were left alone", other)
		}
		return fmt.Errorf("localdns does not answer, so your DNS settings were left alone (%v); see /var/log/localdns.log", err)
	}
	limit := 15 * time.Second
	if cfg.Upstreams.SOCKS5Proxy != "" {
		m.say("Waiting for Tor to connect")
		limit = time.Minute
	}
	if err := m.waitFor(cfg, "example.com", limit); err != nil {
		return fmt.Errorf("localdns runs but cannot resolve names, so your DNS settings were left alone (%v); run: localdns doctor", err)
	}
	return m.connect(cfg, service)
}

func (m *Mac) connect(cfg Config, service string) error {
	if service == "" {
		service = m.activeService()
	}
	current, err := m.servers(service)
	if err != nil {
		return err
	}
	if slices.Equal(current, []string{cfg.Listen.Address}) {
		m.say("%s already uses localdns", service)
		return nil
	}
	saved := m.saved()
	saved[service] = current
	if err := m.save(saved); err != nil {
		return err
	}
	if out, err := m.run("networksetup", "-setdnsservers", service, cfg.Listen.Address); err != nil {
		return fmt.Errorf("networksetup: %s", out)
	}
	m.flush()
	m.say("%s now uses localdns", service)
	return nil
}

// Stop puts the previous DNS servers back and then stops localdns, also for
// the next boots.
func (m *Mac) Stop(cfg Config) error {
	services, err := m.services()
	if err != nil {
		return err
	}
	saved := m.saved()
	for _, service := range services {
		current, err := m.servers(service)
		if err != nil || !slices.Equal(current, []string{cfg.Listen.Address}) {
			continue
		}
		before := saved[service]
		if len(before) == 0 {
			before = []string{automatic}
		}
		if out, err := m.run("networksetup", append([]string{"-setdnsservers", service}, before...)...); err != nil {
			return fmt.Errorf("cannot restore the DNS servers of %s, so localdns keeps running: %s", service, out)
		}
		m.say("%s uses its previous DNS servers again", service)
	}
	if err := os.Remove(m.previous); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	m.flush()
	if m.loaded() {
		if out, err := m.run("launchctl", "bootout", macService); err != nil {
			return fmt.Errorf("launchctl bootout: %s", out)
		}
	}
	if out, err := m.run("launchctl", "disable", macService); err != nil {
		return fmt.Errorf("launchctl disable: %s", out)
	}
	if err := m.stopTor(); err != nil {
		return err
	}
	m.say("localdns is stopped")
	return nil
}

// Uninstall puts the previous DNS servers back and removes localdns, its
// settings and the app. If the DNS servers cannot be put back, it removes
// nothing, because localdns is then still needed.
func (m *Mac) Uninstall(cfg Config) error {
	if err := m.Stop(cfg); err != nil {
		return err
	}
	var errs []error
	for _, path := range m.installed {
		errs = append(errs, os.RemoveAll(path))
	}
	_, _ = m.run("pkgutil", "--forget", macPackage) // fails if it was not installed as a package
	if err := errors.Join(errs...); err != nil {
		return err
	}
	m.say("localdns is removed")
	return nil
}

// Restart applies a changed configuration. A stopped localdns stays stopped.
func (m *Mac) Restart(cfg Config) error {
	if !m.loaded() {
		m.say("localdns is not running; the change applies when it starts")
		return nil
	}
	if err := m.syncTor(cfg); err != nil {
		return err
	}
	if out, err := m.run("launchctl", "kickstart", "-k", macService); err != nil {
		return fmt.Errorf("launchctl kickstart: %s", out)
	}
	if err := m.waitFor(cfg, CheckName, 15*time.Second); err != nil {
		return fmt.Errorf("localdns does not answer after the restart (%v); see /var/log/localdns.log, or run: sudo localdns stop", err)
	}
	m.flush()
	m.say("localdns restarted")
	return nil
}

// portUser names a program other than localdns that listens on port 53.
func (m *Mac) portUser() string {
	out, _ := m.run("lsof", "-nP", "-iUDP:53", "-iTCP:53")
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(strings.TrimSuffix(line, " (LISTEN)"))
		if len(f) < 3 || strings.HasPrefix(f[0], "localdns") {
			continue
		}
		if at := f[len(f)-1]; at == "127.0.0.1:53" || at == "*:53" {
			return fmt.Sprintf("%s (process %s)", f[0], f[1])
		}
	}
	return ""
}

// Forget clears the cache of the running localdns and of macOS.
func (m *Mac) Forget() error {
	if !m.loaded() {
		return errors.New("localdns is not running")
	}
	if out, err := m.run("launchctl", "kill", "SIGHUP", macService); err != nil {
		return fmt.Errorf("launchctl kill: %s", out)
	}
	m.flush()
	m.say("All remembered answers are forgotten")
	return nil
}

func (m *Mac) flush() {
	_, _ = m.run("dscacheutil", "-flushcache")
	_, _ = m.run("killall", "-HUP", "mDNSResponder")
}

// services lists the network services that are turned on, such as "Wi-Fi".
func (m *Mac) services() ([]string, error) {
	out, err := m.run("networksetup", "-listallnetworkservices")
	if err != nil {
		return nil, fmt.Errorf("networksetup: %s", out)
	}
	var names []string
	for i, line := range strings.Split(out, "\n") {
		if i > 0 && line != "" && !strings.HasPrefix(line, "*") { // the first line is an explanation
			names = append(names, line)
		}
	}
	return names, nil
}

// activeService finds the connection in use. Behind a VPN there is no direct
// answer, and Wi-Fi is the best guess.
func (m *Mac) activeService() string {
	route, _ := m.run("route", "-n", "get", "default")
	_, device, _ := strings.Cut(route, "interface: ")
	device, _, _ = strings.Cut(device, "\n")
	order, _ := m.run("networksetup", "-listnetworkserviceorder")
	name := ""
	for _, line := range strings.Split(order, "\n") {
		if device != "" && strings.HasSuffix(line, "Device: "+strings.TrimSpace(device)+")") && name != "" {
			return name
		}
		if _, after, ok := strings.Cut(line, ") "); ok && strings.HasPrefix(line, "(") {
			name = after
		}
	}
	return "Wi-Fi"
}

// servers returns the DNS servers set for service, or none if automatic.
func (m *Mac) servers(service string) ([]string, error) {
	out, err := m.run("networksetup", "-getdnsservers", service)
	if err != nil {
		return nil, fmt.Errorf("networksetup: %s", out)
	}
	return onlyAddresses(strings.Fields(out)), nil
}

// onlyAddresses returns words if they are all IP addresses. Otherwise they are
// a sentence saying that there are none.
func onlyAddresses(words []string) []string {
	for _, w := range words {
		if net.ParseIP(w) == nil {
			return nil
		}
	}
	return words
}

// saved reads the remembered DNS servers: for each service its name, then one
// server per line, with an empty line between services.
func (m *Mac) saved() map[string][]string {
	all := map[string][]string{}
	b, _ := os.ReadFile(m.previous)
	for _, block := range strings.Split(string(b), "\n\n") {
		lines := strings.Split(strings.TrimSpace(block), "\n")
		if lines[0] != "" {
			all[lines[0]] = onlyAddresses(lines[1:])
		}
	}
	return all
}

func (m *Mac) save(all map[string][]string) error {
	var b strings.Builder
	for service, servers := range all {
		if len(servers) == 0 {
			servers = []string{automatic}
		}
		fmt.Fprintf(&b, "%s\n%s\n\n", service, strings.Join(servers, "\n"))
	}
	if err := os.MkdirAll(filepath.Dir(m.previous), 0o755); err != nil {
		return err
	}
	return os.WriteFile(m.previous, []byte(b.String()), 0o644)
}

// Status is what the desktop app shows.
type Status struct {
	Version      string    `json:"version"`
	Running      bool      `json:"running"`
	InUse        bool      `json:"in_use"` // this computer asks localdns
	Tor          bool      `json:"tor"`
	TorReady     bool      `json:"tor_ready"`     // something listens at the Tor address
	TorIncluded  bool      `json:"tor_included"`  // came with the installer
	TorInstalled bool      `json:"tor_installed"` // and is set up
	BlockAds     bool      `json:"block_ads"`
	BlockLists   []string  `json:"block_lists"`
	Remember     int64     `json:"remember_seconds"`
	RecordNames  bool      `json:"record_names"`
	DNSSEC       bool      `json:"dnssec"`
	Stats        *Stats    `json:"stats,omitempty"`
	Activity     *Activity `json:"activity,omitempty"`
}

// GetStatus reads the settings in cfg and asks the running localdns, if any.
func GetStatus(cfg Config) Status {
	st := Status{Version: Version, Tor: cfg.Tor, BlockAds: cfg.BlockAds, BlockLists: cfg.BlockLists,
		Remember: int64(cfg.Remember.Std().Seconds()), RecordNames: cfg.RecordNames, DNSSEC: cfg.DNSSEC,
		TorIncluded: exists(filepath.Join(macTorDir, "tor")), TorInstalled: exists(macTorPlist)}
	proxy := cfg.Upstreams.SOCKS5Proxy
	if proxy == "" {
		proxy = DefaultTorProxy
	}
	st.TorReady = listening(proxy)
	if probe(cfg, CheckName) != nil {
		return st
	}
	st.Running = true
	if stats, err := fetchStats(cfg); err == nil {
		stats.Usage.MemoryBytes = memoryOf(stats.Usage.PID)
		st.Stats = &stats
	}
	var activity Activity
	if cfg.RecordNames && fetchJSON(cfg, "/activity", &activity) == nil {
		st.Activity = &activity
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupHost(ctx, CheckName)
	st.InUse = err == nil && slices.Contains(ips, "127.0.0.1")
	return st
}

// PrintStatus writes st for people, or as JSON for programs.
func PrintStatus(w io.Writer, st Status, asJSON bool) {
	if asJSON {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(st)
		return
	}
	word := map[bool]string{true: "yes", false: "no"}
	fmt.Fprintf(w, "running:                %s\nused by this computer:  %s\nthrough Tor:            %s\nad blocking:            %s\n",
		word[st.Running], word[st.InUse], word[st.Tor], word[st.BlockAds])
	for _, l := range st.BlockLists {
		fmt.Fprintf(w, "block list:             %s\n", l)
	}
	if st.Stats != nil {
		fmt.Fprintf(w, "queries:                %d, %.1f%% from cache, %d blocked\n", st.Stats.Queries, st.Stats.HitRatePercent, st.Stats.Blocked)
	}
}
