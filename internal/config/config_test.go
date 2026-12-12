package config

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/daika7ana/sigil-dns/internal/providers"
	"github.com/daika7ana/sigil-dns/internal/resolver"
	"github.com/daika7ana/sigil-dns/internal/state"
)

func TestDefault(t *testing.T) {
	c := Default()

	if c.SchemaVersion != SchemaVersion {
		t.Errorf("SchemaVersion = %d, want %d", c.SchemaVersion, SchemaVersion)
	}
	if c.Profile != DefaultProfileName {
		t.Errorf("Profile = %q, want %q", c.Profile, DefaultProfileName)
	}

	p, ok := c.Profiles[DefaultProfileName]
	if !ok {
		t.Fatalf("default profile %q missing", DefaultProfileName)
	}
	if len(p.Upstreams) == 0 {
		t.Error("default profile has no upstreams")
	}
	if DefaultCacheSizeBytes != 16<<20 {
		t.Errorf("DefaultCacheSizeBytes = %d, want %d", DefaultCacheSizeBytes, 16<<20)
	}
	if p.Cache == nil || !p.Cache.Enabled || p.Cache.SizeBytes != DefaultCacheSizeBytes {
		t.Errorf("default cache = %+v, want enabled %d", p.Cache, DefaultCacheSizeBytes)
	}
}

// TestNormalizeBootstrapNilVsEmpty pins A1: only an omitted field gets the
// default; an explicit empty list (NextDNS Ultralow) stays empty.
func TestNormalizeBootstrapNilVsEmpty(t *testing.T) {
	cases := []struct {
		name  string
		extra string
		want  []string
	}{
		{"omitted gets the default", "", []string{resolver.DefaultBootstrap}},
		{"explicit empty stays empty", "    bootstrap: []\n", []string{}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			body := "profiles:\n  default:\n    upstreams: [\"https://dns.quad9.net/dns-query\"]\n" + tc.extra
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}

			c, err := Load(path)
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			got := c.Profiles[DefaultProfileName].Bootstrap
			if !slices.Equal(got, tc.want) || (got == nil) != (tc.want == nil) {
				t.Fatalf("Bootstrap = %v (nil=%v), want %v (nil=%v)", got, got == nil, tc.want, tc.want == nil)
			}
		})
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")

	c := Default()
	c.Profiles[DefaultProfileName] = Profile{
		Upstreams: []string{"https://dns.quad9.net/dns-query", "tls://dns.quad9.net:853"},
		Bootstrap: []string{"9.9.9.9", "2620:fe::fe"},
		Cache:     &Cache{Enabled: true, SizeBytes: 1 << 20},
		PerDomain: []PerDomain{{Domains: []string{"corp.example"}, Upstream: "tls://10.0.0.1"}},
		Filtering: Filtering{Enabled: true, BlockResponse: "0.0.0.0"},
	}
	if err := c.Save(path); err != nil {
		t.Fatalf("Save: %v", err)
	}

	got, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	p := got.Profiles[DefaultProfileName]
	if !slices.Equal(p.Upstreams, c.Profiles[DefaultProfileName].Upstreams) {
		t.Errorf("upstreams = %v", p.Upstreams)
	}
	if !slices.Equal(p.Bootstrap, c.Profiles[DefaultProfileName].Bootstrap) {
		t.Errorf("bootstrap = %v", p.Bootstrap)
	}
	if p.Cache == nil || p.Cache.SizeBytes != 1<<20 {
		t.Errorf("cache = %+v", p.Cache)
	}
	if len(p.PerDomain) != 1 || p.PerDomain[0].Upstream != "tls://10.0.0.1" {
		t.Errorf("per_domain = %+v", p.PerDomain)
	}
	if !p.Filtering.Enabled || p.Filtering.BlockResponse != "0.0.0.0" {
		t.Errorf("filtering = %+v", p.Filtering)
	}
}

func TestValidationErrors(t *testing.T) {
	valid := func() *Config {
		return &Config{
			SchemaVersion: SchemaVersion,
			Profile:       "default",
			Log:           LogConfig{Level: LogLevelOff, MaxSizeMB: DefaultLogMaxSizeMB, KeepMB: DefaultLogKeepMB},
			Profiles: map[string]Profile{
				"default": {
					Upstreams: []string{"https://dns.quad9.net/dns-query"},
					Cache:     &Cache{Enabled: true, SizeBytes: DefaultCacheSizeBytes},
				},
			},
		}
	}

	cases := []struct {
		name   string
		mutate func(*Config)
	}{
		{"missing active profile", func(c *Config) { c.Profile = "ghost" }},
		{"empty upstreams", func(c *Config) {
			c.Profiles["default"] = Profile{Cache: &Cache{Enabled: true, SizeBytes: 1024}}
		}},
		{"blank upstream", func(c *Config) {
			c.Profiles["default"] = Profile{Upstreams: []string{"  "}, Cache: &Cache{Enabled: true, SizeBytes: 1024}}
		}},
		{"bootstrap is not an IP", func(c *Config) {
			p := c.Profiles["default"]
			p.Bootstrap = []string{"example.com"}
			c.Profiles["default"] = p
		}},
		{"negative cache", func(c *Config) {
			c.Profiles["default"] = Profile{Upstreams: []string{"x"}, Cache: &Cache{Enabled: false, SizeBytes: -1}}
		}},
		{"missing cache block", func(c *Config) { c.Profiles["default"] = Profile{Upstreams: []string{"x"}} }},
		{"bad per_domain", func(c *Config) {
			c.Profiles["default"] = Profile{
				Upstreams: []string{"x"},
				Cache:     &Cache{Enabled: true, SizeBytes: 1024},
				PerDomain: []PerDomain{{Domains: nil, Upstream: ""}},
			}
		}},
		{"bad per_domain domain", func(c *Config) {
			c.Profiles["default"] = Profile{
				Upstreams: []string{"x"},
				Cache:     &Cache{Enabled: true, SizeBytes: 1024},
				PerDomain: []PerDomain{{Domains: []string{"bad/domain"}, Upstream: "tls://10.0.0.1"}},
			}
		}},
		{"bad per_domain upstream", func(c *Config) {
			c.Profiles["default"] = Profile{
				Upstreams: []string{"x"},
				Cache:     &Cache{Enabled: true, SizeBytes: 1024},
				PerDomain: []PerDomain{{Domains: []string{"corp.example"}, Upstream: "://bad"}},
			}
		}},
		{"bad block_response", func(c *Config) {
			c.Profiles["default"] = Profile{
				Upstreams: []string{"x"},
				Cache:     &Cache{Enabled: true, SizeBytes: 1024},
				Filtering: Filtering{BlockResponse: "1.2.3.4"},
			}
		}},
		{"bad filtering list", func(c *Config) {
			c.Profiles["default"] = Profile{
				Upstreams: []string{"x"},
				Cache:     &Cache{Enabled: true, SizeBytes: 1024},
				Filtering: Filtering{Lists: []FilterList{{URL: ""}}},
			}
		}},
		{"fallback profile missing", func(c *Config) {
			p := c.Profiles["default"]
			p.FallbackProfile = "ghost"
			c.Profiles["default"] = p
		}},
		{"fallback profile self", func(c *Config) {
			p := c.Profiles["default"]
			p.FallbackProfile = "default"
			c.Profiles["default"] = p
		}},
		{"negative failover_after", func(c *Config) {
			p := c.Profiles["default"]
			p.FailoverAfterSeconds = -1
			c.Profiles["default"] = p
		}},
		{"failover_after too large", func(c *Config) {
			p := c.Profiles["default"]
			p.FailoverAfterSeconds = MaxFailoverSeconds + 1
			c.Profiles["default"] = p
		}},
		{"negative fallback_timeout", func(c *Config) {
			p := c.Profiles["default"]
			p.FallbackTimeoutSeconds = -1
			c.Profiles["default"] = p
		}},
		{"fallback_timeout too large", func(c *Config) {
			p := c.Profiles["default"]
			p.FallbackTimeoutSeconds = MaxFailoverSeconds + 1
			c.Profiles["default"] = p
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := valid()
			tc.mutate(c)
			if err := c.Validate(); err == nil {
				t.Fatalf("Validate() = nil, want error for %s", tc.name)
			}
		})
	}

	if err := valid().Validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
}

func TestLoadMissingAndBadYAML(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "nope.yaml")); !errors.Is(err, ErrNoConfig) {
		t.Fatalf("Load missing = %v, want ErrNoConfig", err)
	}

	bad := filepath.Join(t.TempDir(), "bad.yaml")
	if err := os.WriteFile(bad, []byte("schema_version: [not,a,scalar]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(bad); err == nil {
		t.Fatal("Load bad YAML = nil, want error")
	}

	// An empty, whitespace-only, or comments-only file is rejected: silently
	// defaulting would hide a truncated or wiped config.
	for _, content := range [][]byte{nil, []byte("  \n\t\n"), []byte("# only a comment\n")} {
		empty := filepath.Join(t.TempDir(), "empty.yaml")
		if err := os.WriteFile(empty, content, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(empty); err == nil {
			t.Fatalf("Load(%q) = nil, want an empty-config error", content)
		}
	}
}

// TestLoadRejectsUnknownFields: strict decoding surfaces a typo instead of
// silently falling back to defaults.
func TestLoadRejectsUnknownFields(t *testing.T) {
	base := "schema_version: 1\nprofile: default\n" +
		"profiles:\n  default:\n    upstreams: [\"https://dns.quad9.net/dns-query\"]\n"

	for _, extra := range []string{"unknown_key: 1\n", "bootstap: [9.9.9.9]\n"} {
		path := filepath.Join(t.TempDir(), "config.yaml")
		if err := os.WriteFile(path, []byte(extra+base), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil {
			t.Fatalf("Load with unknown field %q = nil, want error", extra)
		}
	}
}

// TestLoadLegacyModeKey pins 0.1.x compatibility: every config saved by 0.1.0/
// 0.1.1 carries "mode: off".  It is accepted and ignored, and Save drops it.
func TestLoadLegacyModeKey(t *testing.T) {
	body := "schema_version: 1\nmode: off\nprofile: default\n" +
		"profiles:\n  default:\n    upstreams: [\"https://dns.quad9.net/dns-query\"]\n"

	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	c, err := Load(path)
	if err != nil {
		t.Fatalf("Load with the legacy mode key: %v", err)
	}
	if c.Mode != "off" {
		t.Fatalf("Mode = %q, want off", c.Mode)
	}

	if err := c.Save(path); err != nil {
		t.Fatalf("Save: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "mode:") {
		t.Errorf("Save wrote the retired mode key:\n%s", raw)
	}
}

func TestLoadSchemaVersionPresence(t *testing.T) {
	base := "profile: default\n" +
		"profiles:\n  default:\n    upstreams: [\"https://dns.quad9.net/dns-query\"]\n"

	cases := []struct {
		name    string
		prefix  string
		wantErr bool
	}{
		{"absent defaults to 1", "", false},
		{"explicit 1", "schema_version: 1\n", false},
		{"explicit 0 rejected", "schema_version: 0\n", true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(path, []byte(tc.prefix+base), 0o600); err != nil {
				t.Fatal(err)
			}
			c, err := Load(path)
			if tc.wantErr {
				if err == nil {
					t.Fatal("Load = nil, want error")
				}

				return
			}
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if c.SchemaVersion != SchemaVersion {
				t.Fatalf("SchemaVersion = %d, want %d", c.SchemaVersion, SchemaVersion)
			}
		})
	}
}

// TestCacheSizeZero pins C5: an explicit 0 is valid (and round-trips) only
// while the cache is disabled.
func TestCacheSizeZero(t *testing.T) {
	base := "schema_version: 1\nprofile: default\n" +
		"profiles:\n  default:\n    upstreams: [\"https://dns.quad9.net/dns-query\"]\n"

	t.Run("disabled zero round-trips", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "config.yaml")
		body := base + "    cache: {enabled: false, size_bytes: 0}\n"
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		c, err := Load(path)
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if cache := c.Profiles[DefaultProfileName].Cache; cache.Enabled || cache.SizeBytes != 0 {
			t.Fatalf("cache = %+v, want disabled with size 0", cache)
		}
		if err = c.Save(path); err != nil {
			t.Fatalf("Save: %v", err)
		}
		got, err := Load(path)
		if err != nil {
			t.Fatalf("Load after Save: %v", err)
		}
		if cache := got.Profiles[DefaultProfileName].Cache; cache.Enabled || cache.SizeBytes != 0 {
			t.Fatalf("cache after round-trip = %+v, want disabled with size 0", cache)
		}
	})

	t.Run("enabled zero rejected", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "config.yaml")
		body := base + "    cache: {enabled: true, size_bytes: 0}\n"
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil {
			t.Fatal("Load accepted size_bytes: 0 with the cache enabled")
		}
	})

	t.Run("absent size defaults while enabled", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "config.yaml")
		body := base + "    cache: {enabled: true}\n"
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		c, err := Load(path)
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if got := c.Profiles[DefaultProfileName].Cache.SizeBytes; got != DefaultCacheSizeBytes {
			t.Fatalf("size_bytes = %d, want the default %d", got, DefaultCacheSizeBytes)
		}
	})
}

func TestResolvePrecedence(t *testing.T) {
	cfg := &Config{
		SchemaVersion: SchemaVersion,
		Profile:       "default",
		Profiles: map[string]Profile{
			"default": {
				Upstreams: []string{"https://cfg-default"},
				Bootstrap: []string{"1.1.1.1"},
				Cache:     &Cache{Enabled: true, SizeBytes: 1 << 20},
			},
			"other": {
				Upstreams: []string{"https://cfg-other"},
				Bootstrap: []string{"2.2.2.2"},
				Cache:     &Cache{Enabled: false, SizeBytes: 2 << 20},
				PerDomain: []PerDomain{{Domains: []string{"corp.example"}, Upstream: "tls://10.0.0.1"}},
			},
		},
	}

	t.Run("config only", func(t *testing.T) {
		r, err := Resolve(cfg, Overrides{})
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(r.Upstreams, []string{"https://cfg-default"}) || !slices.Equal(r.Bootstrap, []string{"1.1.1.1"}) {
			t.Errorf("resolved = %+v", r)
		}
		if r.Cache.SizeBytes != 1<<20 {
			t.Errorf("cache = %+v", r.Cache)
		}
	})

	t.Run("flag overrides upstream only", func(t *testing.T) {
		r, err := Resolve(cfg, Overrides{Upstream: "https://flag"})
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(r.Upstreams, []string{"https://flag"}) {
			t.Errorf("upstreams = %v", r.Upstreams)
		}
		if !slices.Equal(r.Bootstrap, []string{"1.1.1.1"}) {
			t.Errorf("bootstrap should stay from config, got %v", r.Bootstrap)
		}
	})

	t.Run("flag overrides both, comma split", func(t *testing.T) {
		r, err := Resolve(cfg, Overrides{Upstream: "https://a,https://b", Bootstrap: "9.9.9.9, 2620:fe::fe"})
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(r.Upstreams, []string{"https://a", "https://b"}) {
			t.Errorf("upstreams = %v", r.Upstreams)
		}
		if !slices.Equal(r.Bootstrap, []string{"9.9.9.9", "2620:fe::fe"}) {
			t.Errorf("bootstrap = %v", r.Bootstrap)
		}
	})

	t.Run("profile override", func(t *testing.T) {
		r, err := Resolve(cfg, Overrides{Profile: "other"})
		if err != nil {
			t.Fatal(err)
		}
		if r.ProfileName != "other" || !slices.Equal(r.Upstreams, []string{"https://cfg-other"}) {
			t.Errorf("resolved = %+v", r)
		}
		if r.Cache.Enabled {
			t.Errorf("cache should follow the selected profile: %+v", r.Cache)
		}
		if len(r.PerDomain) != 1 || r.PerDomain[0].Upstream != "tls://10.0.0.1" {
			t.Errorf("per_domain should follow the selected profile: %+v", r.PerDomain)
		}
	})

	t.Run("nil config uses defaults", func(t *testing.T) {
		r, err := Resolve(nil, Overrides{})
		if err != nil {
			t.Fatal(err)
		}
		if len(r.Upstreams) == 0 || len(r.Bootstrap) == 0 {
			t.Errorf("defaults not applied: %+v", r)
		}
		if r.Filtering.BlockResponse != "0.0.0.0" || r.Filtering.BlockTTL == 0 {
			t.Errorf("filtering defaults not applied: %+v", r.Filtering)
		}
		if r.Filtering.Enabled {
			t.Errorf("filtering should default off: %+v", r.Filtering)
		}
	})

	t.Run("unknown profile errors", func(t *testing.T) {
		if _, err := Resolve(cfg, Overrides{Profile: "ghost"}); err == nil {
			t.Fatal("want error for unknown profile")
		}
	})
}

func TestFallbackProfile(t *testing.T) {
	cfg := &Config{
		SchemaVersion: SchemaVersion,
		Profile:       "primary",
		Log:           LogConfig{Level: LogLevelOff, MaxSizeMB: DefaultLogMaxSizeMB, KeepMB: DefaultLogKeepMB},
		Profiles: map[string]Profile{
			"primary": {
				Upstreams:       []string{"https://primary.example/dns-query"},
				Bootstrap:       []string{"1.1.1.1"},
				FallbackProfile: "backup",
				Cache:           &Cache{Enabled: true, SizeBytes: 1024},
			},
			"backup": {
				Upstreams: []string{"tls://backup.example:853"},
				Bootstrap: []string{"9.9.9.9"},
				Provider:  "Quad9",
				Protocol:  "dot",
				Cache:     &Cache{Enabled: true, SizeBytes: 1024},
			},
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}

	r, err := Resolve(cfg, Overrides{})
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if !slices.Equal(r.FallbackUpstreams, []string{"tls://backup.example:853"}) {
		t.Errorf("FallbackUpstreams = %v", r.FallbackUpstreams)
	}
	if !slices.Equal(r.FallbackBootstrap, []string{"9.9.9.9"}) {
		t.Errorf("FallbackBootstrap = %v", r.FallbackBootstrap)
	}
	if r.FallbackProvider != "Quad9" || r.FallbackProtocol != "dot" {
		t.Errorf("fallback metadata = %q/%q", r.FallbackProvider, r.FallbackProtocol)
	}
	if r.FallbackProfileName != "backup" {
		t.Errorf("FallbackProfileName = %q, want backup", r.FallbackProfileName)
	}
	if r.FailoverAfter != 10*time.Second || r.FallbackTimeout != 5*time.Second {
		t.Errorf("failover budgets = %v/%v, want 10s/5s", r.FailoverAfter, r.FallbackTimeout)
	}
	// The primary's own endpoints are untouched.
	if !slices.Equal(r.Upstreams, []string{"https://primary.example/dns-query"}) {
		t.Errorf("Upstreams = %v", r.Upstreams)
	}

	// Explicit budgets reach the resolved settings.
	bp := cfg.Profiles["primary"]
	bp.FailoverAfterSeconds = 2
	bp.FallbackTimeoutSeconds = 3
	cfg.Profiles["primary"] = bp
	r, err = Resolve(cfg, Overrides{})
	if err != nil {
		t.Fatalf("Resolve explicit budgets: %v", err)
	}
	if r.FailoverAfter != 2*time.Second || r.FallbackTimeout != 3*time.Second {
		t.Errorf("failover budgets = %v/%v, want 2s/3s", r.FailoverAfter, r.FallbackTimeout)
	}

	// Renaming the fallback follows the reference.
	if err = cfg.RenameProfile("backup", "spare"); err != nil {
		t.Fatalf("RenameProfile: %v", err)
	}
	if got := cfg.Profiles["primary"].FallbackProfile; got != "spare" {
		t.Errorf("reference after rename = %q, want spare", got)
	}

	// A referenced profile cannot be deleted until the reference is cleared.
	if err = cfg.DeleteProfile("spare"); err == nil {
		t.Fatal("deleting a referenced fallback profile was allowed")
	}
	p := cfg.Profiles["primary"]
	p.FallbackProfile = ""
	cfg.Profiles["primary"] = p
	if err = cfg.DeleteProfile("spare"); err != nil {
		t.Fatalf("delete after clearing: %v", err)
	}
	if err = cfg.Validate(); err != nil {
		t.Fatalf("Validate after delete: %v", err)
	}
}

// TestFailoverTimingDefaults pins the YAML keys and the zero-means-default
// rule for the two failover budgets.
func TestFailoverTimingDefaults(t *testing.T) {
	t.Run("omitted gets the defaults", func(t *testing.T) {
		c := loadConfig(t, "profiles:\n  default:\n    upstreams: [\"https://dns.quad9.net/dns-query\"]\n")
		p := c.Profiles[DefaultProfileName]
		if p.FailoverAfterSeconds != DefaultFailoverAfterSeconds {
			t.Errorf("failover_after_seconds = %d, want %d", p.FailoverAfterSeconds, DefaultFailoverAfterSeconds)
		}
		if p.FallbackTimeoutSeconds != DefaultFallbackTimeoutSeconds {
			t.Errorf("fallback_timeout_seconds = %d, want %d", p.FallbackTimeoutSeconds, DefaultFallbackTimeoutSeconds)
		}
		if p.FailoverAfter() != 10*time.Second || p.FallbackTimeout() != 5*time.Second {
			t.Errorf("durations = %v/%v, want 10s/5s", p.FailoverAfter(), p.FallbackTimeout())
		}
	})

	t.Run("explicit values round-trip", func(t *testing.T) {
		c := loadConfig(t, "profiles:\n  default:\n    upstreams: [\"https://dns.quad9.net/dns-query\"]\n"+
			"    failover_after_seconds: 2\n    fallback_timeout_seconds: 3\n")
		p := c.Profiles[DefaultProfileName]
		if p.FailoverAfter() != 2*time.Second || p.FallbackTimeout() != 3*time.Second {
			t.Errorf("durations = %v/%v, want 2s/3s", p.FailoverAfter(), p.FallbackTimeout())
		}
	})
}

// loadConfig writes body to a temp config file and loads it.
func loadConfig(t *testing.T, body string) (c *Config) {
	t.Helper()

	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	c, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	return c
}

func TestInitIdempotence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")

	if err := Init(path); err != nil {
		t.Fatalf("Init: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("config not written: %v", err)
	}

	if err := Init(path); !errors.Is(err, ErrExists) {
		t.Fatalf("second Init = %v, want ErrExists", err)
	}

	// The existing file must be left untouched.
	if _, err := Load(path); err != nil {
		t.Fatalf("Load after Init: %v", err)
	}
}

// TestInitRefusesWhileLocked verifies Init takes the same lock the elevated
// helper holds, so it cannot write a config while a save is in flight.
func TestInitRefusesWhileLocked(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")

	lock, err := state.AcquireLock(state.LockPath(path))
	if err != nil {
		t.Fatalf("AcquireLock: %v", err)
	}

	if err := Init(path); err == nil {
		t.Fatal("Init succeeded while the config lock was held")
	}
	if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("Init wrote a config under a held lock: %v", err)
	}

	if err := lock.Release(); err != nil {
		t.Fatalf("Release: %v", err)
	}
	// The first Init hardened the directory's ACL (AcquireLockSecure), which
	// removes a non-elevated user's access by design — the real path runs
	// elevated.  Re-acquiring therefore needs an admin token, which the CI
	// runner is not, so the post-release phase is a POSIX-only check.
	if runtime.GOOS == "windows" {
		t.Log("skipping the post-release phase on a non-elevated token")
		return
	}
	if err := Init(path); err != nil {
		t.Fatalf("Init after release: %v", err)
	}
}

// TestProfileOps covers the structural profile operations and every reject
// case.
func TestProfileOps(t *testing.T) {
	t.Run("add trims and stores", func(t *testing.T) {
		c := Default()
		if err := c.AddProfile("  work  "); err != nil {
			t.Fatalf("AddProfile: %v", err)
		}
		if _, ok := c.Profiles["work"]; !ok {
			t.Fatalf("profile not added: %v", c.Profiles)
		}
	})

	t.Run("add rejects existing/empty/long/control", func(t *testing.T) {
		c := Default()
		if err := c.AddProfile("default"); err == nil {
			t.Error("duplicate name accepted")
		}
		if err := c.AddProfile("   "); err == nil {
			t.Error("empty name accepted")
		}
		if err := c.AddProfile(strings.Repeat("a", 65)); err == nil {
			t.Error("over-long name accepted")
		}
		if err := c.AddProfile("bad\x00name"); err == nil {
			t.Error("control character accepted")
		}
	})

	t.Run("set active unknown rejected", func(t *testing.T) {
		c := Default()
		if err := c.SetActiveProfile("ghost"); err == nil {
			t.Error("unknown active profile accepted")
		}
	})

	t.Run("rename", func(t *testing.T) {
		c := Default()
		if err := c.AddProfile("work"); err != nil {
			t.Fatal(err)
		}
		if err := c.RenameProfile("ghost", "x"); err == nil {
			t.Error("unknown from accepted")
		}
		if err := c.RenameProfile("work", "default"); err == nil {
			t.Error("collision accepted")
		}
		if err := c.RenameProfile("work", "work"); err == nil {
			t.Error("from==to accepted")
		}

		// Renaming the active profile moves the active selection.
		if err := c.RenameProfile("default", "main"); err != nil {
			t.Fatalf("rename active: %v", err)
		}
		if c.Profile != "main" {
			t.Fatalf("active profile = %q, want main", c.Profile)
		}
		if _, ok := c.Profiles["main"]; !ok {
			t.Fatal("renamed profile missing")
		}
		if _, ok := c.Profiles["default"]; ok {
			t.Fatal("old profile name still present")
		}
	})

	t.Run("delete", func(t *testing.T) {
		c := Default()
		if err := c.DeleteProfile("ghost"); err == nil {
			t.Error("unknown delete accepted")
		}
		if err := c.DeleteProfile("default"); err == nil {
			t.Error("active delete accepted")
		}
		if err := c.AddProfile("work"); err != nil {
			t.Fatal(err)
		}
		if err := c.DeleteProfile("work"); err != nil {
			t.Fatalf("delete inactive: %v", err)
		}

		// Deleting the last profile is refused.
		last := Default()
		if err := last.DeleteProfile(DefaultProfileName); err == nil {
			t.Error("deleting the only profile accepted")
		}
	})
}

// TestCloneProfileIsDeep guards the aliasing hazard a value copy would have.
func TestCloneProfileIsDeep(t *testing.T) {
	original := Profile{
		Upstreams: []string{"https://a", "https://b"},
		Bootstrap: []string{"1.1.1.1"},
		Cache:     &Cache{Enabled: true, SizeBytes: 1024},
		PerDomain: []PerDomain{{Domains: []string{"corp.example"}, Upstream: "tls://10.0.0.1", Enabled: new(false)}},
		Filtering: Filtering{Lists: []FilterList{{URL: "https://list.example/x", Enabled: true}}},
	}

	clone := cloneProfile(original)

	clone.Upstreams[0] = "https://changed"
	clone.Bootstrap[0] = "2.2.2.2"
	clone.Cache.SizeBytes = 999
	clone.PerDomain[0].Domains[0] = "changed.example"
	*clone.PerDomain[0].Enabled = true
	clone.Filtering.Lists[0].URL = "https://changed"

	if original.Upstreams[0] != "https://a" {
		t.Error("Upstreams aliased")
	}
	if original.Bootstrap[0] != "1.1.1.1" {
		t.Error("Bootstrap aliased")
	}
	if original.Cache.SizeBytes != 1024 {
		t.Error("Cache pointer aliased")
	}
	if original.PerDomain[0].Domains[0] != "corp.example" {
		t.Error("PerDomain inner slice aliased")
	}
	if original.PerDomain[0].Enabled == nil || *original.PerDomain[0].Enabled {
		t.Error("PerDomain Enabled pointer aliased")
	}
	if original.Filtering.Lists[0].URL != "https://list.example/x" {
		t.Error("Filtering lists aliased")
	}
}

// TestPerDomainIsEnabled pins the nil-means-enabled default: an absent field
// (legacy config or a new rule) is enabled, and only an explicit false disables.
func TestPerDomainIsEnabled(t *testing.T) {
	if !(PerDomain{}).IsEnabled() {
		t.Error("an absent Enabled should be enabled")
	}

	off, on := false, true
	if (PerDomain{Enabled: &off}).IsEnabled() {
		t.Error("Enabled=false should be disabled")
	}
	if !(PerDomain{Enabled: &on}).IsEnabled() {
		t.Error("Enabled=true should be enabled")
	}
}

// TestPerDomainBypass pins the two rule kinds: a bypass rule needs no upstream,
// serializes without an upstream key and round-trips, while a forward rule still
// requires one and a bypass rule must not carry one.
func TestPerDomainBypass(t *testing.T) {
	t.Run("bypass rule is valid and round-trips", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "config.yaml")
		c := Default()
		c.Profiles[DefaultProfileName] = Profile{
			Upstreams: []string{"https://dns.quad9.net/dns-query"},
			Cache:     &Cache{Enabled: true, SizeBytes: DefaultCacheSizeBytes},
			PerDomain: []PerDomain{{Domains: []string{"local.example"}, Bypass: true}},
		}
		if err := c.Save(path); err != nil {
			t.Fatalf("Save: %v", err)
		}

		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("ReadFile: %v", err)
		}
		if strings.Contains(string(data), "upstream:") {
			t.Errorf("bypass rule serialized an upstream key:\n%s", data)
		}

		got, err := Load(path)
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		pd := got.Profiles[DefaultProfileName].PerDomain
		if len(pd) != 1 || !pd[0].Bypass || pd[0].Upstream != "" {
			t.Errorf("per_domain = %+v, want one bypass rule with no upstream", pd)
		}
	})

	t.Run("bypass rule with an upstream is rejected", func(t *testing.T) {
		c := Default()
		c.Profiles[DefaultProfileName] = Profile{
			Upstreams: []string{"https://dns.quad9.net/dns-query"},
			Cache:     &Cache{Enabled: true, SizeBytes: DefaultCacheSizeBytes},
			PerDomain: []PerDomain{{Domains: []string{"local.example"}, Bypass: true, Upstream: "tls://10.0.0.1"}},
		}
		if err := c.Validate(); err == nil {
			t.Error("a bypass rule with an upstream should be rejected")
		}
	})

	t.Run("non-bypass rule with a blank upstream is rejected", func(t *testing.T) {
		c := Default()
		c.Profiles[DefaultProfileName] = Profile{
			Upstreams: []string{"https://dns.quad9.net/dns-query"},
			Cache:     &Cache{Enabled: true, SizeBytes: DefaultCacheSizeBytes},
			PerDomain: []PerDomain{{Domains: []string{"corp.example"}}},
		}
		if err := c.Validate(); err == nil {
			t.Error("a non-bypass rule with a blank upstream should be rejected")
		}
	})
}

// TestApplySelection checks Expand results plus the display-only metadata.
func TestApplySelection(t *testing.T) {
	t.Run("nextdns", func(t *testing.T) {
		p := Profile{}
		sel := providers.Selection{Provider: providers.NextDNS, ID: "abc", Protocol: providers.DoT}
		if err := p.ApplySelection(sel); err != nil {
			t.Fatalf("ApplySelection: %v", err)
		}
		if !slices.Equal(p.Upstreams, []string{"tls://abc.dns.nextdns.io:853"}) {
			t.Errorf("upstreams = %v", p.Upstreams)
		}
		if p.Provider != "nextdns" || p.Variant != "ultralow" || p.Protocol != "dot" {
			t.Errorf("metadata = %q/%q/%q", p.Provider, p.Variant, p.Protocol)
		}
		if p.Bootstrap == nil || len(p.Bootstrap) != 0 {
			t.Errorf("ultralow bootstrap should stay explicitly empty, got %v", p.Bootstrap)
		}
	})

	t.Run("controld defaults protocol", func(t *testing.T) {
		p := Profile{}
		if err := p.ApplySelection(providers.Selection{Provider: providers.ControlD, ID: "xyz"}); err != nil {
			t.Fatalf("ApplySelection: %v", err)
		}
		if !slices.Equal(p.Upstreams, []string{"https://dns.controld.com/xyz"}) {
			t.Errorf("upstreams = %v", p.Upstreams)
		}
		if p.Protocol != "doh" || p.Variant != "custom" {
			t.Errorf("metadata = %q/%q/%q", p.Provider, p.Variant, p.Protocol)
		}
	})

	t.Run("invalid selection leaves profile unchanged", func(t *testing.T) {
		p := Profile{Upstreams: []string{"https://keep"}}
		err := p.ApplySelection(providers.Selection{Provider: providers.Quad9, Variant: "bogus"})
		if err == nil {
			t.Fatal("bogus variant accepted")
		}
		if !slices.Equal(p.Upstreams, []string{"https://keep"}) {
			t.Errorf("profile mutated on error: %v", p.Upstreams)
		}
	})
}

func TestValidBootstrap(t *testing.T) {
	valid := []string{"9.9.9.9", "1.1.1.1:53", "2620:fe::fe", "[2620:fe::fe]:53", " 9.9.9.9 "}
	for _, s := range valid {
		if !ValidBootstrap(s) {
			t.Errorf("ValidBootstrap(%q) = false, want true", s)
		}
	}

	invalid := []string{"", "   ", "example.com", "9.9.9.999", "1.1.1.1:abc", "1.1.1.1:99999"}
	for _, s := range invalid {
		if ValidBootstrap(s) {
			t.Errorf("ValidBootstrap(%q) = true, want false", s)
		}
	}
}

// TestValidDomain covers the per-domain syntax: optional wildcard, one trailing
// dot, non-empty labels of at most 63 bytes, and the empty unqualified form.
func TestValidDomain(t *testing.T) {
	valid := []string{
		"example.com", "*.example.com", "localhost", "example.com.", "  example.com  ",
		"a-b.example", strings.Repeat("a", 63) + ".com",
		"", ".", // the documented unqualified / single-label form
	}
	for _, d := range valid {
		if err := ValidDomain(d); err != nil {
			t.Errorf("ValidDomain(%q) = %v, want nil", d, err)
		}
	}

	invalid := []string{
		"*", "*.", "/", "a/b", "a b", "a\x00b",
		"example..com", ".example.com", "example.com..",
		"corp:443", "example.com:443",
		strings.Repeat("a", 64) + ".com",
		strings.Repeat(strings.Repeat("a", 63)+".", 4),
	}
	for _, d := range invalid {
		if err := ValidDomain(d); err == nil {
			t.Errorf("ValidDomain(%q) = nil, want error", d)
		}
	}
}

// TestPerDomainRouteKinds checks the three valid rule shapes and that the
// per-domain upstream goes through the resolver's own parser.
func TestPerDomainRouteKinds(t *testing.T) {
	cases := []struct {
		name    string
		pd      PerDomain
		wantErr bool
	}{
		{"forward", PerDomain{Domains: []string{"corp.example"}, Upstream: "tls://10.0.0.1"}, false},
		{"wildcard", PerDomain{Domains: []string{"*.corp.example"}, Upstream: "https://dns.example/dns-query"}, false},
		{"exclusion", PerDomain{Domains: []string{"corp.example"}, Upstream: "#"}, false},
		{"bypass", PerDomain{Domains: []string{"printer.lan"}, Bypass: true}, false},
		{"unqualified", PerDomain{Domains: []string{""}, Upstream: "tls://10.0.0.1"}, false},
		{"bad upstream", PerDomain{Domains: []string{"corp.example"}, Upstream: "://bad"}, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := Default()
			c.Profiles[DefaultProfileName] = Profile{
				Upstreams: []string{"https://dns.quad9.net/dns-query"},
				Cache:     &Cache{Enabled: true, SizeBytes: DefaultCacheSizeBytes},
				PerDomain: []PerDomain{tc.pd},
			}
			if err := c.Validate(); (err != nil) != tc.wantErr {
				t.Fatalf("Validate() err = %v, wantErr = %v", err, tc.wantErr)
			}
		})
	}
}

// TestExampleConfigLoads guards the shipped config.example.yaml.
func TestExampleConfigLoads(t *testing.T) {
	path := filepath.Join("..", "..", "config.example.yaml")
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		t.Skip("config.example.yaml not present")
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("config.example.yaml does not load: %v", err)
	}

	for name, p := range cfg.Profiles {
		if p.Provider != "" {
			pr, ok := providers.Lookup(p.Provider)
			if !ok {
				t.Fatalf("profile %q: unknown provider %q", name, p.Provider)
			}
			if p.Variant != "" && !slices.ContainsFunc(pr.Variants, func(v providers.Variant) bool {
				return v.Name == p.Variant
			}) {
				t.Fatalf("profile %q: unknown variant %q for provider %q", name, p.Variant, p.Provider)
			}
			if p.Protocol != "" {
				proto := providers.Protocol(p.Protocol)
				if !proto.Valid() {
					t.Fatalf("profile %q: unknown protocol %q", name, p.Protocol)
				}
				if !slices.Contains(pr.Protocols, proto) {
					t.Fatalf("profile %q: protocol %q not offered by provider %q", name, p.Protocol, p.Provider)
				}
			}
		}
	}
}

// TestProfileMetadataRoundTrip checks the display-only provider/variant/protocol
// fields survive Save/Load/Resolve, are trimmed, and default to empty.
func TestProfileMetadataRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")

	c := Default()
	p := c.Profiles[DefaultProfileName]
	p.Provider = "  NextDNS  "
	p.Variant = "ultralow"
	p.Protocol = "doh"
	c.Profiles[DefaultProfileName] = p

	if err := c.Save(path); err != nil {
		t.Fatalf("Save: %v", err)
	}

	got, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	gp := got.Profiles[DefaultProfileName]
	if gp.Provider != "NextDNS" || gp.Variant != "ultralow" || gp.Protocol != "doh" {
		t.Fatalf("metadata not preserved: %+v", gp)
	}

	r, err := Resolve(got, Overrides{})
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if r.Provider != "NextDNS" || r.Protocol != "doh" {
		t.Fatalf("metadata not resolved: provider=%q protocol=%q", r.Provider, r.Protocol)
	}

	// A config without metadata still loads (older files).
	bare := Default()
	if bare.Profiles[DefaultProfileName].Provider != "" {
		t.Fatal("default profile should have empty metadata")
	}
}

// TestLogConfigDefaultsAndParse covers the log block (LOGGING_PLAN §2): absent
// block defaults to off, a block parses, and KeepMB is clamped.
func TestLogConfigDefaultsAndParse(t *testing.T) {
	if d := Default(); d.Log.Level != LogLevelOff || d.Log.MaxSizeMB != DefaultLogMaxSizeMB ||
		d.Log.KeepMB != DefaultLogKeepMB {
		t.Fatalf("default log = %+v", d.Log)
	}

	// A block parses.
	path := filepath.Join(t.TempDir(), "config.yaml")
	body := "schema_version: 1\nprofile: default\n" +
		"log:\n  level: debug\n  max_size_mb: 5\n  keep_mb: 2\n" +
		"profiles:\n  default:\n    upstreams: [\"https://dns.quad9.net/dns-query\"]\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	c, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.Log.Level != LogLevelDebug || c.Log.MaxSizeMB != 5 || c.Log.KeepMB != 2 {
		t.Fatalf("parsed log = %+v", c.Log)
	}

	// An absent block defaults to off.
	bare := filepath.Join(t.TempDir(), "config.yaml")
	body = "schema_version: 1\nprofile: default\n" +
		"profiles:\n  default:\n    upstreams: [\"https://dns.quad9.net/dns-query\"]\n"
	if err = os.WriteFile(bare, []byte(body), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	bc, err := Load(bare)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if bc.Log.Level != LogLevelOff || bc.Log.MaxSizeMB != DefaultLogMaxSizeMB {
		t.Fatalf("absent log block = %+v", bc.Log)
	}

	// KeepMB > MaxSizeMB is clamped by normalize.
	clamp := LogConfig{Level: LogLevelInfo, MaxSizeMB: 4, KeepMB: 9}
	clamp.normalize()
	if clamp.KeepMB != 4 {
		t.Fatalf("clamped KeepMB = %d, want 4", clamp.KeepMB)
	}

	// An overflowing MaxSizeMB is clamped so the MiB->bytes shift cannot wrap.
	overflow := LogConfig{Level: LogLevelInfo, MaxSizeMB: 1 << 62, KeepMB: 9}
	overflow.normalize()
	if overflow.MaxSizeMB != MaxLogSizeMB || overflow.KeepMB != 9 {
		t.Fatalf("overflow clamp = %+v", overflow)
	}
}

// TestLogConfigValidate covers the invalid cases (LOGGING_PLAN §2).
func TestLogConfigValidate(t *testing.T) {
	badLevel := Default()
	badLevel.Log.Level = "verbose"
	if err := badLevel.Validate(); err == nil {
		t.Fatal("unknown log level accepted")
	}

	badPath := Default()
	badPath.Log.Path = "relative.log"
	if err := badPath.Validate(); err == nil {
		t.Fatal("relative log path accepted")
	}

	dirOnly := Default()
	dirOnly.Log.Path = string(filepath.Separator)
	if err := dirOnly.Validate(); err == nil {
		t.Fatal("directory log path accepted")
	}

	for _, dev := range []string{`\\.\PhysicalDrive0`, `\\?\C:\sigildns.log`} {
		device := Default()
		device.Log.Path = dev
		if err := device.Validate(); err == nil {
			t.Fatalf("device log path %q accepted", dev)
		}
	}

	// ValidateLogPath checks against SystemDir(), which on Windows resolves the
	// ProgramData KnownFolder (not the ProgramData env var).  Use the real data
	// dir so the test holds on both platforms.
	dir := SystemDir()
	if dir == "" {
		t.Skip("SystemDir unavailable")
	}
	good := Default()
	good.Log = LogConfig{Level: LogLevelInfo, Path: filepath.Join(dir, "sigildns.log"), MaxSizeMB: 5, KeepMB: 2}
	if err := good.Validate(); err != nil {
		t.Fatalf("valid log config rejected: %v", err)
	}

	// The log must not alias the config/state files or their locks: the
	// service truncates and rotates it.
	for _, system := range []string{SystemPath(), SystemStatePath()} {
		if system == "" {
			continue
		}
		for _, name := range []string{filepath.Base(system), filepath.Base(system) + ".lock"} {
			alias := Default()
			alias.Log = LogConfig{Level: LogLevelInfo, Path: filepath.Join(dir, name), MaxSizeMB: 5, KeepMB: 2}
			if err := alias.Validate(); err == nil {
				t.Fatalf("log path aliasing %q accepted", name)
			}
		}
	}

	// A log path outside the SigilDNS data directory would let LocalSystem
	// truncate and re-ACL an arbitrary file (for example the hosts file).
	outside := Default()
	outside.Log = LogConfig{
		Level: LogLevelInfo, Path: filepath.Join(t.TempDir(), "sigildns.log"),
		MaxSizeMB: 5, KeepMB: 2,
	}
	if err := outside.Validate(); err == nil {
		t.Fatal("log path outside the SigilDNS data directory accepted")
	}

	// A sibling prefix must not pass as being inside the directory.
	sibling := Default()
	sibling.Log = LogConfig{
		Level: LogLevelInfo, Path: dir + "2" + string(filepath.Separator) + "sigildns.log",
		MaxSizeMB: 5, KeepMB: 2,
	}
	if err := sibling.Validate(); err == nil {
		t.Fatal("sibling-prefixed log path accepted")
	}
}

// TestValidateListURL covers the filter-list source validator: only http(s) and
// absolute drive paths are loadable by the LocalSystem service.
func TestValidateListURL(t *testing.T) {
	good := []string{
		"https://example.com/hosts.txt",
		"HTTPS://example.com/hosts.txt",
		`C:\lists\hosts.txt`,
		`d:/lists/hosts.txt`,
	}
	for _, u := range good {
		if err := ValidateListURL(u); err != nil {
			t.Errorf("ValidateListURL(%q): %v", u, err)
		}
	}

	bad := []string{
		"",
		"   ",
		`\\attacker\share\hosts.txt`,
		"//attacker/share/hosts.txt",
		`\\.\PhysicalDrive0`,
		`\\?\C:\lists\hosts.txt`,
		`relative\hosts.txt`,
		"/etc/hosts",
		"ftp://example.com/hosts.txt",
		"http://example.com/hosts.txt",
		"HTTP://example.com/hosts.txt",
		`C:\lists\..\..\Windows\System32\drivers\etc\hosts`,
	}
	for _, u := range bad {
		if err := ValidateListURL(u); err == nil {
			t.Errorf("ValidateListURL(%q) accepted", u)
		}
	}
}
