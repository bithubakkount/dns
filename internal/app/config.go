package app

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"
	"gopkg.in/yaml.v3"
)

type Duration time.Duration

func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	v, err := time.ParseDuration(value.Value)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", value.Value, err)
	}
	*d = Duration(v)
	return nil
}
func (d Duration) Std() time.Duration { return time.Duration(d) }

type Config struct {
	// Tor sends every lookup through Tor. It fills in upstreams.socks5_proxy.
	Tor bool `yaml:"tor"`
	// User is who localdns becomes after opening its ports as root.
	User string `yaml:"user"`
	// BlockAds turns the block lists on. Blocking holds the details.
	BlockAds bool `yaml:"block_ads"`
	// DNSSEC checks signatures here, instead of trusting the provider to.
	DNSSEC bool `yaml:"dnssec"`
	// Remember is the shortest time to keep an answer, whatever the site says.
	Remember Duration `yaml:"remember"`
	// RecordNames counts lookups per name, for the activity report.
	RecordNames bool `yaml:"record_names"`
	// BlockLists are the lists to use. On one line, so that commands and the
	// desktop app can change them without touching the rest of the file.
	BlockLists []string `yaml:"block_lists"`
	Blocking   struct {
		Lists   []string `yaml:"lists"`
		Block   []string `yaml:"block"`
		Allow   []string `yaml:"allow"`
		Refresh Duration `yaml:"refresh"`
	} `yaml:"blocking"`
	// Forward sends single domains to their own servers.
	Forward map[string][]string `yaml:"forward"`
	Rebind  struct {
		// Allow lists domains that may resolve to private addresses.
		Allow []string `yaml:"allow"`
	} `yaml:"rebind"`
	Listen struct {
		Address string `yaml:"address"`
		Port    int    `yaml:"port"`
	} `yaml:"listen"`
	HTTP struct {
		Address string `yaml:"address"`
		Port    int    `yaml:"port"`
	} `yaml:"http"`
	Redis struct {
		Address  string `yaml:"address"`
		Password string `yaml:"password"`
		// PasswordFile keeps the password out of this file, which everyone on
		// the computer can read. It is read before giving up root.
		PasswordFile string   `yaml:"password_file"`
		TLS          bool     `yaml:"tls"`
		DB           int      `yaml:"db"`
		Timeout      Duration `yaml:"timeout"`
	} `yaml:"redis"`
	Cache struct {
		MaxEntries int `yaml:"max_entries"`
		// File keeps the cache across restarts. "none" turns that off.
		File     string   `yaml:"file"`
		MaxTTL   Duration `yaml:"max_ttl"`
		MinTTL   Duration `yaml:"min_ttl"`
		StaleTTL Duration `yaml:"stale_ttl"`
		// StaleIfError is how long after its expiry an answer may still be
		// used when no upstream can be reached.
		StaleIfError Duration `yaml:"stale_if_error"`
	} `yaml:"cache"`
	Upstreams struct {
		Servers   []string `yaml:"servers"`
		Timeout   Duration `yaml:"timeout"`
		Attempts  int      `yaml:"attempts"`
		Transport string   `yaml:"transport"`
		// Bootstrap servers resolve upstream host names. The system resolver
		// cannot be used for that: once the machine points at localdns, it
		// would be asking itself.
		Bootstrap []string `yaml:"bootstrap"`
		// DoHServerName has never had any effect. It is still accepted so that
		// existing files keep loading.
		DoHServerName string `yaml:"doh_server_name"`
		DoTServerName string `yaml:"dot_server_name"`
		SOCKS5Proxy   string `yaml:"socks5_proxy"`
	} `yaml:"upstreams"`
	ACL struct {
		Allow []string `yaml:"allow"`
	} `yaml:"acl"`
	RateLimit struct {
		RequestsPerSecond          int `yaml:"requests_per_second"`
		Burst                      int `yaml:"burst"`
		PerClientRequestsPerSecond int `yaml:"per_client_requests_per_second"`
		PerClientBurst             int `yaml:"per_client_burst"`
	} `yaml:"rate_limit"`
	ShutdownTimeout Duration `yaml:"shutdown_timeout"`
	Logging         struct {
		Level  string `yaml:"level"`
		Format string `yaml:"format"`
	} `yaml:"logging"`
	Records map[string]map[string][]string `yaml:"records"`
}

// DefaultConfigPaths are searched, in order, when no --config is given. The
// current directory is left out on purpose: localdns is started as root, and
// should not take orders from whatever folder it is started in.
var DefaultConfigPaths = []string{
	"/etc/localdns/localdns.yaml",
	"/opt/homebrew/etc/localdns/localdns.yaml",
	"/usr/local/etc/localdns/localdns.yaml",
}

// FindConfig returns the first default config file that exists, or "" when
// there is none and the built-in defaults apply.
func FindConfig() string {
	for _, p := range DefaultConfigPaths {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

// LoadConfig reads and validates a config file. An empty path yields the
// built-in defaults: loopback only, encrypted (DoH) upstreams, memory cache.
// Overrides, such as command-line flags, apply before validation.
func LoadConfig(path string, overrides ...func(*Config)) (Config, error) {
	if path == "" {
		return parseConfig([]byte("upstreams: {transport: doh}"), overrides...)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	return parseConfig(b, overrides...)
}

func parseConfig(b []byte, overrides ...func(*Config)) (Config, error) {
	var c Config
	// Reject unknown keys, so that a typo is an error and not a setting that
	// silently does nothing.
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil && !errors.Is(err, io.EOF) {
		return c, err
	}
	for _, o := range overrides {
		o(&c)
	}
	c.applyDefaults()
	return c, c.validate()
}

func setDefault[T comparable](v *T, def T) {
	var zero T
	if *v == zero {
		*v = def
	}
}

func (c *Config) applyDefaults() {
	setDefault(&c.User, "nobody")
	setDefault(&c.Listen.Address, "127.0.0.1")
	setDefault(&c.Listen.Port, 53)
	setDefault(&c.HTTP.Address, "127.0.0.1")
	setDefault(&c.HTTP.Port, 8053)
	setDefault(&c.Redis.Timeout, Duration(100*time.Millisecond))
	setDefault(&c.Cache.MaxEntries, 20000)
	setDefault(&c.Cache.File, defaultCacheFile())
	setDefault(&c.Cache.MaxTTL, Duration(24*time.Hour))
	if c.Remember != 0 {
		c.Cache.MinTTL = c.Remember
	}
	setDefault(&c.Cache.MinTTL, min(Duration(time.Hour), c.Cache.MaxTTL))
	c.Remember = c.Cache.MinTTL
	setDefault(&c.Cache.StaleTTL, Duration(30*time.Second))
	setDefault(&c.Cache.StaleIfError, Duration(24*time.Hour))
	setDefault(&c.Blocking.Refresh, Duration(24*time.Hour))
	if c.BlockLists == nil {
		c.BlockLists = c.Blocking.Lists // where they used to be
	}
	if c.BlockLists == nil {
		c.BlockLists = []string{DefaultBlockList}
	}

	u := &c.Upstreams
	setDefault(&u.Timeout, Duration(2*time.Second))
	setDefault(&u.Attempts, 2)
	u.Transport = strings.ToLower(strings.TrimSpace(u.Transport))
	setDefault(&u.Transport, "udp")
	if len(u.Servers) == 0 {
		switch u.Transport {
		case "doh":
			u.Servers = []string{"https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"}
		default:
			u.Servers = []string{"1.1.1.1", "8.8.8.8"}
		}
	}
	if len(u.Bootstrap) == 0 {
		u.Bootstrap = []string{"1.1.1.1:53", "8.8.8.8:53"}
	}
	if c.Tor {
		setDefault(&u.SOCKS5Proxy, DefaultTorProxy)
		// A new Tor connection takes seconds, so the usual timeout is too short.
		u.Timeout = max(u.Timeout, Duration(5*time.Second))
	}
	u.SOCKS5Proxy = strings.TrimPrefix(strings.TrimPrefix(u.SOCKS5Proxy, "socks5h://"), "socks5://")

	// Fail closed: an empty ACL must not turn the resolver into an open one
	// if the listen address is later changed away from loopback.
	if len(c.ACL.Allow) == 0 {
		c.ACL.Allow = []string{"127.0.0.0/8", "::1/128"}
	}
	// Every program on this machine shares one client address, so the
	// per-client limit has to fit a whole computer opening a browser session.
	setDefault(&c.RateLimit.RequestsPerSecond, 2000)
	setDefault(&c.RateLimit.Burst, 4000)
	setDefault(&c.RateLimit.PerClientRequestsPerSecond, 1000)
	setDefault(&c.RateLimit.PerClientBurst, 2000)
	setDefault(&c.ShutdownTimeout, Duration(10*time.Second))
	setDefault(&c.Logging.Level, "info")
	setDefault(&c.Logging.Format, "json")
}

func (c *Config) validate() error {
	for _, l := range []struct {
		name, addr string
		port       int
	}{{"listen", c.Listen.Address, c.Listen.Port}, {"http", c.HTTP.Address, c.HTTP.Port}} {
		if net.ParseIP(l.addr) == nil && l.addr != "localhost" {
			return fmt.Errorf("%s.address must be an IP address, got %q", l.name, l.addr)
		}
		if l.port < 1 || l.port > 65535 {
			return fmt.Errorf("%s.port must be between 1 and 65535, got %d", l.name, l.port)
		}
	}
	for name, n := range map[string]int{
		"cache.max_entries":                         c.Cache.MaxEntries,
		"upstreams.attempts":                        c.Upstreams.Attempts,
		"rate_limit.requests_per_second":            c.RateLimit.RequestsPerSecond,
		"rate_limit.burst":                          c.RateLimit.Burst,
		"rate_limit.per_client_requests_per_second": c.RateLimit.PerClientRequestsPerSecond,
		"rate_limit.per_client_burst":               c.RateLimit.PerClientBurst,
	} {
		if n < 0 {
			return fmt.Errorf("%s must not be negative", name)
		}
	}
	for name, d := range map[string]Duration{
		"cache.min_ttl": c.Cache.MinTTL, "cache.max_ttl": c.Cache.MaxTTL, "cache.stale_ttl": c.Cache.StaleTTL,
		"cache.stale_if_error": c.Cache.StaleIfError, "blocking.refresh": c.Blocking.Refresh,
		"redis.timeout": c.Redis.Timeout, "upstreams.timeout": c.Upstreams.Timeout, "shutdown_timeout": c.ShutdownTimeout,
	} {
		if d < 0 {
			return fmt.Errorf("%s must not be negative", name)
		}
	}
	if c.Cache.File != "none" && !filepath.IsAbs(c.Cache.File) {
		return fmt.Errorf("cache.file: %q must be a full path, or none", c.Cache.File)
	}
	if c.Cache.MinTTL > c.Cache.MaxTTL {
		return errors.New("remember (or cache.min_ttl) must not be larger than cache.max_ttl")
	}

	if c.Redis.Address != "" {
		host, _, err := net.SplitHostPort(c.Redis.Address)
		if err != nil {
			return fmt.Errorf("redis.address %q must be host:port", c.Redis.Address)
		}
		// Whoever can write to Redis can redirect any site.
		if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) &&
			(!c.Redis.TLS || c.Redis.Password == "" && c.Redis.PasswordFile == "") {
			return errors.New("redis: a server on another machine needs both tls: true and a password")
		}
	}
	for _, l := range c.BlockLists {
		if !strings.HasPrefix(l, "https://") && !strings.HasPrefix(l, "/") {
			return fmt.Errorf("block_lists: %q must be an https:// address or a full file path", l)
		}
	}
	for key, names := range map[string][]string{"block": c.Blocking.Block, "allow": c.Blocking.Allow} {
		for _, n := range names {
			if name := normalizeName(strings.TrimPrefix(n, "*.")); name == "" || strings.ContainsAny(name, "/:* ") {
				return fmt.Errorf("blocking.%s: invalid domain %q", key, n)
			}
		}
	}
	zones, err := parseForwards(*c)
	if err != nil {
		return fmt.Errorf("forward: %w", err)
	}
	for _, z := range zones {
		if z.domain == "" || len(z.upstreams) == 0 {
			return errors.New("forward: every entry needs a domain and at least one server")
		}
		for _, u := range z.upstreams {
			if c.isSelf(u.addr) {
				return fmt.Errorf("forward: %s: %q is localdns itself, which would loop", z.domain, u.label)
			}
			if c.Upstreams.SOCKS5Proxy != "" && !u.private() {
				return fmt.Errorf("forward: %s: %q would bypass the proxy; with Tor only private addresses are allowed", z.domain, u.label)
			}
		}
	}
	if f := c.Redis.PasswordFile; f != "" && !filepath.IsAbs(f) {
		return fmt.Errorf("redis.password_file: %q must be a full path", f)
	}
	for i, d := range c.Rebind.Allow {
		name := normalizeName(strings.TrimPrefix(d, "*."))
		if _, ok := dns.IsDomainName(name); !ok || name == "" {
			return fmt.Errorf("rebind.allow: invalid domain %q", d)
		}
		c.Rebind.Allow[i] = name
	}

	switch c.Upstreams.Transport {
	case "udp", "tcp", "dot", "doh":
	default:
		return fmt.Errorf("unsupported upstreams.transport %q (use udp, tcp, dot or doh)", c.Upstreams.Transport)
	}
	ups, err := parseUpstreams(*c)
	if err != nil {
		return err
	}
	for _, u := range ups {
		if c.isSelf(u.addr) {
			return fmt.Errorf("upstream %q is localdns itself, which would loop", u.label)
		}
	}
	for i, b := range c.Upstreams.Bootstrap {
		addr := withPort(b, "53")
		host, _, err := net.SplitHostPort(addr)
		if err != nil || net.ParseIP(host) == nil {
			return fmt.Errorf("upstreams.bootstrap %q must be an IP address", b)
		}
		if c.isSelf(addr) {
			return fmt.Errorf("upstreams.bootstrap %q is localdns itself, which would loop", b)
		}
		c.Upstreams.Bootstrap[i] = addr
	}
	if p := c.Upstreams.SOCKS5Proxy; p != "" {
		host, port, err := net.SplitHostPort(p)
		if err != nil || host == "" || port == "" {
			return fmt.Errorf("upstreams.socks5_proxy %q must be host:port", p)
		}
		// Only DoH goes through the proxy. Refuse anything else, because it
		// would reach the upstream directly while looking proxied.
		for _, u := range ups {
			if u.transport != "doh" {
				return fmt.Errorf("upstreams.socks5_proxy only works with DoH; %q would bypass the proxy", u.label)
			}
		}
	}

	for _, cidr := range c.ACL.Allow {
		if _, _, err := net.ParseCIDR(cidr); err != nil {
			return fmt.Errorf("invalid ACL %q: %w", cidr, err)
		}
	}
	return c.normalizeRecords()
}

// isSelf reports whether addr is this resolver's own DNS listener.
func (c *Config) isSelf(addr string) bool {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || port != fmt.Sprint(c.Listen.Port) {
		return false
	}
	if host == "localhost" || host == c.Listen.Address {
		return true
	}
	ip, listen := net.ParseIP(host), net.ParseIP(c.Listen.Address)
	return ip != nil && listen != nil && (ip.Equal(listen) || listen.IsUnspecified() && ip.IsLoopback())
}

// normalizeRecords makes names and types case-insensitive and rejects values
// that could never be served.
func (c *Config) normalizeRecords() error {
	out := make(map[string]map[string][]string, len(c.Records))
	for rawName, types := range c.Records {
		name := normalizeName(rawName)
		if _, ok := dns.IsDomainName(name); !ok || name == "" {
			return fmt.Errorf("records: invalid name %q", rawName)
		}
		if out[name] != nil {
			return fmt.Errorf("records: %q is defined twice", name)
		}
		out[name] = map[string][]string{}
		for rawType, values := range types {
			typ := strings.ToUpper(rawType)
			for _, v := range values {
				ip, ok := net.ParseIP(v), true
				switch typ {
				case "A":
					ok = ip != nil && ip.To4() != nil
				case "AAAA":
					ok = ip != nil && ip.To4() == nil
				case "CNAME":
					_, ok = dns.IsDomainName(v)
				case "TXT":
				default:
					return fmt.Errorf("records: %s: unsupported type %q (use A, AAAA, CNAME or TXT)", name, rawType)
				}
				if !ok {
					return fmt.Errorf("records: %s: invalid %s value %q", name, typ, v)
				}
			}
			out[name][typ] = append(out[name][typ], values...)
		}
		if n := len(out[name]["CNAME"]); n > 1 || n == 1 && len(out[name]) > 1 {
			return fmt.Errorf("records: %s: a CNAME must be the only record for its name", name)
		}
	}
	c.Records = out
	return nil
}

func allowedIP(ip net.IP, nets []*net.IPNet) bool {
	return ip != nil && slices.ContainsFunc(nets, func(n *net.IPNet) bool { return n.Contains(ip) })
}

func normalizeName(s string) string {
	return strings.ToLower(strings.TrimSuffix(s, "."))
}
