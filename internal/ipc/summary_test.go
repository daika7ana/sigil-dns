package ipc

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/daika7ana/sigil-dns/internal/config"
	"github.com/daika7ana/sigil-dns/internal/version"
)

// plantedConfig contains a resolver id (as a DoH path), a DoT host-label id, and
// a list URL with a secret path.  None may appear in a summary.
const plantedConfig = `schema_version: 1
profile: default
profiles:
  default:
    provider: NextDNS
    variant: ultralow
    protocol: doh
    upstreams:
      - https://dns.nextdns.io/SECRET123
    bootstrap: [9.9.9.9]
    cache: { enabled: true, size_bytes: 67108864 }
    per_domain:
      - domains: ["corp.example"]
        upstream: "tls://SECRETID.dns.controld.com:853"
    filtering:
      enabled: true
      block_response: 0.0.0.0
      block_ttl: 3600
      lists:
        - url: https://lists.example.com/path/to/SECRETLIST.txt
          enabled: true
        - url: 'C:\Users\alice\lists\ads.txt'
          enabled: true
`

func writeConfigFile(t *testing.T, body string) (path string) {
	t.Helper()

	path = filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	return path
}

func TestInfo(t *testing.T) {
	srv := NewServer(&fakeLifecycle{}, nil)

	resp := srv.Handle(context.Background(), Caller{Admin: false},
		Request{Version: ProtocolVersion, Method: MethodInfo})
	if !resp.OK {
		t.Fatalf("info: %+v", resp)
	}

	var info Info
	if err := json.Unmarshal(resp.Data, &info); err != nil {
		t.Fatalf("unmarshal info: %v", err)
	}
	if info.ProtocolVersion != ProtocolVersion {
		t.Errorf("ProtocolVersion = %d, want %d", info.ProtocolVersion, ProtocolVersion)
	}
	if info.AppVersion != version.Version {
		t.Errorf("AppVersion = %q, want %q", info.AppVersion, version.Version)
	}
	if info.Capabilities&CapConfigSummary == 0 || info.Capabilities&CapReload == 0 {
		t.Errorf("Capabilities = %b, want info/config_summary/reload", info.Capabilities)
	}
}

// TestConfigSummaryNeverLeaksSecrets is the core sanitization proof.
func TestConfigSummaryNeverLeaksSecrets(t *testing.T) {
	path := writeConfigFile(t, plantedConfig)

	srv := NewServer(&fakeLifecycle{}, nil).SetConfigPath(path)
	resp := srv.Handle(context.Background(), Caller{Admin: false},
		Request{Version: ProtocolVersion, Method: MethodConfigSummary})
	if !resp.OK {
		t.Fatalf("config_summary: %+v", resp)
	}

	// Assert on the raw bytes of both the payload and the whole envelope.
	raw := string(resp.Data)
	envelope, _ := json.Marshal(resp)

	for _, secret := range []string{"SECRET123", "SECRETID", "SECRETLIST"} {
		if strings.Contains(raw, secret) || strings.Contains(string(envelope), secret) {
			t.Fatalf("summary leaked %q: %s", secret, raw)
		}
	}
	for _, forbidden := range []string{
		"dns.nextdns.io/",
		"lists.example.com/path",
		"/path/to/",
		"dns.controld.com",
		`C:\Users\alice`,
	} {
		if strings.Contains(raw, forbidden) {
			t.Fatalf("summary leaked URL part %q: %s", forbidden, raw)
		}
	}

	var sum ConfigSummary
	if err := json.Unmarshal(resp.Data, &sum); err != nil {
		t.Fatalf("unmarshal summary: %v", err)
	}
	if !sum.ConfigValid {
		t.Fatalf("ConfigValid = false: %+v", sum)
	}
	if sum.Profile != "default" || sum.Provider != "NextDNS" || sum.Variant != "ultralow" || sum.Protocol != "doh" {
		t.Errorf("labels/profile wrong: %+v", sum)
	}
	if !sum.IDSet {
		t.Error("id_set should be true for a DoH path id")
	}
	if sum.PerDomainCount != 1 || sum.ListCount != 2 {
		t.Errorf("counts = %d/%d, want 1/2", sum.PerDomainCount, sum.ListCount)
	}
	if len(sum.Lists) != 2 || sum.Lists[0].Host != "https://lists.example.com" ||
		sum.Lists[1].Host != "local file" || !sum.Lists[0].Enabled || !sum.Lists[1].Enabled {
		t.Errorf("lists = %+v, want host/local file enabled", sum.Lists)
	}
	if len(sum.Bootstrap) != 1 || sum.Bootstrap[0] != "9.9.9.9" {
		t.Errorf("bootstrap = %v", sum.Bootstrap)
	}
	if !sum.FilteringEnabled || sum.BlockResponse != "0.0.0.0" || sum.BlockTTL != 3600 {
		t.Errorf("filtering settings wrong: %+v", sum)
	}
	if !sum.CacheEnabled || sum.CacheSizeBytes != 67108864 {
		t.Errorf("cache settings wrong: %+v", sum)
	}
}

// TestConfigSummaryProfiles asserts the per-profile list is present, sorted,
// active-marked, provider-aware for id_set, and never leaks a resolver id.
func TestConfigSummaryProfiles(t *testing.T) {
	const planted = "SECRETPLANT"
	body := `schema_version: 1
profile: beta
profiles:
  zebra:
    provider: nextdns
    variant: ultralow
    protocol: doh
    upstreams: [https://dns.nextdns.io/` + planted + `]
    cache: { enabled: true, size_bytes: 1048576 }
  alpha:
    provider: quad9
    variant: secure
    protocol: doh
    upstreams: [https://dns.quad9.net/dns-query]
    cache: { enabled: true, size_bytes: 1048576 }
  beta:
    upstreams: [https://freedns.controld.com/p0]
    fallback_profile: alpha
    failover_after_seconds: 15
    fallback_timeout_seconds: 4
    cache: { enabled: true, size_bytes: 1048576 }
`
	path := writeConfigFile(t, body)

	srv := NewServer(&fakeLifecycle{}, nil).SetConfigPath(path)
	resp := srv.Handle(context.Background(), Caller{Admin: false},
		Request{Version: ProtocolVersion, Method: MethodConfigSummary})
	if !resp.OK {
		t.Fatalf("config_summary: %+v", resp)
	}

	raw := string(resp.Data)
	if strings.Contains(raw, planted) || strings.Contains(raw, "dns.nextdns.io") {
		t.Fatalf("summary leaked an id or upstream: %s", raw)
	}

	var sum ConfigSummary
	if err := json.Unmarshal(resp.Data, &sum); err != nil {
		t.Fatal(err)
	}
	if len(sum.Profiles) != 3 {
		t.Fatalf("Profiles = %+v, want 3", sum.Profiles)
	}

	names := []string{sum.Profiles[0].Name, sum.Profiles[1].Name, sum.Profiles[2].Name}
	if !slices.Equal(names, []string{"alpha", "beta", "zebra"}) {
		t.Fatalf("Profiles not sorted: %v", names)
	}
	if sum.Profiles[0].Active || !sum.Profiles[1].Active || sum.Profiles[2].Active {
		t.Fatalf("active flags wrong: %+v", sum.Profiles)
	}
	if got := sum.Profiles[1].FallbackProfile; got != "alpha" {
		t.Errorf("beta fallback = %q, want alpha", got)
	}
	if got := sum.Profiles[1].FailoverAfterSeconds; got != 15 {
		t.Errorf("beta failover_after_seconds = %d, want 15", got)
	}
	if got := sum.Profiles[1].FallbackTimeoutSeconds; got != 4 {
		t.Errorf("beta fallback_timeout_seconds = %d, want 4", got)
	}
	// An unset budget reports the resolved default, not zero.
	if got := sum.Profiles[0].FailoverAfterSeconds; got != config.DefaultFailoverAfterSeconds {
		t.Errorf("alpha failover_after_seconds = %d, want the default", got)
	}
	if got := sum.Profiles[0].FallbackTimeoutSeconds; got != config.DefaultFallbackTimeoutSeconds {
		t.Errorf("alpha fallback_timeout_seconds = %d, want the default", got)
	}
	for _, key := range []string{`"failover_after_seconds":15`, `"fallback_timeout_seconds":4`} {
		if !strings.Contains(raw, key) {
			t.Errorf("summary JSON missing %s", key)
		}
	}

	alpha := sum.Profiles[0]
	if alpha.Provider != "quad9" || alpha.Variant != "secure" || alpha.Protocol != "doh" {
		t.Errorf("alpha metadata = %+v", alpha)
	}
	if alpha.IDSet {
		t.Error("alpha (quad9) id_set should be false")
	}

	zebra := sum.Profiles[2]
	if !zebra.IDSet {
		t.Error("zebra (nextdns) id_set should be true")
	}

	// The top-level value is the active profile's, computed the same way.
	if sum.IDSet != sum.Profiles[1].IDSet {
		t.Errorf("top-level id_set = %v, per-profile = %v", sum.IDSet, sum.Profiles[1].IDSet)
	}
}

// TestPerDomainSummaryEnabled proves the per-rule enabled flag is reported and
// an absent field defaults to enabled (legacy configs stay active).
func TestPerDomainSummaryEnabled(t *testing.T) {
	body := `schema_version: 1
profile: default
profiles:
  default:
    upstreams: [https://freedns.controld.com/p0]
    cache: { enabled: true, size_bytes: 1048576 }
    per_domain:
      - domains: ["off.example"]
        upstream: "tls://10.0.0.1"
        enabled: false
      - domains: ["on.example"]
        upstream: "tls://10.0.0.2"
`
	sum := LoadSummary(writeConfigFile(t, body))
	if !sum.ConfigValid {
		t.Fatalf("config invalid: %+v", sum)
	}
	if len(sum.Profiles) != 1 || len(sum.Profiles[0].PerDomain) != 2 {
		t.Fatalf("per-domain summary = %+v, want 2 rules", sum.Profiles)
	}

	rules := sum.Profiles[0].PerDomain
	if rules[0].Enabled {
		t.Errorf("rule 0 Enabled = true, want false")
	}
	if !rules[1].Enabled {
		t.Errorf("rule 1 Enabled = false, want true (absent field)")
	}
}

// TestPerDomainSummaryBypass proves the bypass flag is carried in the sanitized
// view and still never exposes an upstream.
func TestPerDomainSummaryBypass(t *testing.T) {
	body := `schema_version: 1
profile: default
profiles:
  default:
    upstreams: [https://freedns.controld.com/p0]
    cache: { enabled: true, size_bytes: 1048576 }
    per_domain:
      - domains: ["local.example"]
        bypass: true
      - domains: ["corp.example"]
        upstream: "tls://10.0.0.1"
`
	sum := LoadSummary(writeConfigFile(t, body))
	if !sum.ConfigValid {
		t.Fatalf("config invalid: %+v", sum)
	}

	rules := sum.Profiles[0].PerDomain
	if len(rules) != 2 || !rules[0].Bypass || rules[1].Bypass {
		t.Errorf("per-domain = %+v, want a bypass then a forward rule", rules)
	}
}

func TestConfigSummaryBrokenConfig(t *testing.T) {
	path := writeConfigFile(t, "schema_version: [not,a,scalar]\n")
	srv := NewServer(&fakeLifecycle{}, nil).SetConfigPath(path)
	resp := srv.Handle(context.Background(), Caller{Admin: false},
		Request{Version: ProtocolVersion, Method: MethodConfigSummary})
	if !resp.OK {
		t.Fatalf("config_summary on broken config: %+v", resp)
	}

	var sum ConfigSummary
	if err := json.Unmarshal(resp.Data, &sum); err != nil {
		t.Fatal(err)
	}
	if sum.ConfigValid {
		t.Error("ConfigValid should be false for a broken config")
	}
	if sum.ConfigError == "" || sum.Revision == "" {
		t.Fatalf("summary = %+v", sum)
	}
}

// TestPrivilegeTable asserts the classification covers every method and that
// every admin method is rejected for a non-admin caller.
func TestPrivilegeTable(t *testing.T) {
	want := map[Method]Privilege{
		MethodStatus:          ReadOnly,
		MethodInfo:            ReadOnly,
		MethodConfigSummary:   ReadOnly,
		MethodEnable:          Admin,
		MethodReload:          Admin,
		MethodRestore:         Admin,
		MethodRefreshLists:    Admin,
		MethodClearCache:      Admin,
		MethodPauseFiltering:  Admin,
		MethodResumeFiltering: Admin,
	}
	if len(methodPrivileges) != len(want) {
		t.Fatalf("privilege table has %d entries, want %d", len(methodPrivileges), len(want))
	}
	for m, p := range want {
		got, ok := methodPrivileges[m]
		if !ok {
			t.Fatalf("method %q missing from privilege table", m)
		}
		if got != p {
			t.Fatalf("method %q privilege = %v, want %v", m, got, p)
		}
	}

	reloader := &fakeReloader{sum: ConfigSummary{Profile: "default"}}
	srv := NewServer(&fakeLifecycle{}, nil).SetReloader(reloader)
	ctx := context.Background()

	for m, p := range methodPrivileges {
		resp := srv.Handle(ctx, Caller{Admin: false}, Request{Version: ProtocolVersion, Method: m})
		if p == Admin {
			if resp.OK || resp.Error != ErrForbidden.Error() {
				t.Errorf("method %q non-admin = %+v, want ErrForbidden", m, resp)
			}
		} else if !resp.OK {
			t.Errorf("read-only method %q non-admin = %+v, want ok", m, resp)
		}
	}

	if reloadMethod := Method("bogus"); reloadMethod.valid() {
		t.Fatal("bogus method reported valid")
	}
}

func TestStatusPipeRejectsAdminMethods(t *testing.T) {
	// The status pipe serves with a read-only authorizer; admin methods must be
	// rejected even though the server could handle them.
	srv := NewServer(&fakeLifecycle{}, nil).SetReloader(&fakeReloader{}).SanitizeStatus()
	ctx := context.Background()

	for _, m := range []Method{MethodEnable, MethodReload, MethodRefreshLists, MethodClearCache, MethodPauseFiltering, MethodResumeFiltering} {
		resp := srv.Handle(ctx, ReadOnlyAuthorizer(nil), Request{Version: ProtocolVersion, Method: m})
		if resp.OK || resp.Error != ErrForbidden.Error() {
			t.Errorf("%s on status pipe = %+v, want ErrForbidden", m, resp)
		}
	}
}

type fakeReloader struct {
	sum   ConfigSummary
	err   error
	calls int
}

func (f *fakeReloader) Reload(context.Context) (ConfigSummary, error) {
	f.calls++

	return f.sum, f.err
}

func TestReloadMethod(t *testing.T) {
	reloader := &fakeReloader{sum: ConfigSummary{Profile: "default", Provider: "Quad9"}}
	srv := NewServer(&fakeLifecycle{}, nil).SetReloader(reloader)
	ctx := context.Background()

	// Admin succeeds and returns the summary.
	resp := srv.Handle(ctx, Caller{Admin: true}, Request{Version: ProtocolVersion, Method: MethodReload})
	if !resp.OK {
		t.Fatalf("reload: %+v", resp)
	}
	var sum ConfigSummary
	if err := json.Unmarshal(resp.Data, &sum); err != nil {
		t.Fatal(err)
	}
	if sum.Provider != "Quad9" || reloader.calls != 1 {
		t.Fatalf("reload result = %+v, calls = %d", sum, reloader.calls)
	}

	// Reloader error propagates.
	reloader.err = errors.New("boom")
	resp = srv.Handle(ctx, Caller{Admin: true}, Request{Version: ProtocolVersion, Method: MethodReload})
	if resp.OK || !strings.Contains(resp.Error, "boom") {
		t.Fatalf("reload error = %+v", resp)
	}

	// No reloader configured -> unsupported.
	bare := NewServer(&fakeLifecycle{}, nil)
	resp = bare.Handle(ctx, Caller{Admin: true}, Request{Version: ProtocolVersion, Method: MethodReload})
	if resp.OK || resp.Error != ErrUnsupported.Error() {
		t.Fatalf("reload without reloader = %+v, want ErrUnsupported", resp)
	}
}

func TestRevisionChanges(t *testing.T) {
	path := writeConfigFile(t, plantedConfig)
	first := Revision(path)
	if first == "" {
		t.Fatal("Revision returned empty for an existing file")
	}

	// Change the content (and size) and the token must change.
	time.Sleep(10 * time.Millisecond)
	if err := os.WriteFile(path, []byte(plantedConfig+"# trailing comment\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if second := Revision(path); second == first {
		t.Fatalf("Revision did not change after edit: %q", second)
	}

	if got := Revision(filepath.Join(t.TempDir(), "missing.yaml")); got != "" {
		t.Fatalf("Revision(missing) = %q, want empty", got)
	}
}

func TestSanitizedConfigError(t *testing.T) {
	if got := SanitizedConfigError(config.ErrNoConfig); got != "config file not found" {
		t.Errorf("ErrNoConfig = %q", got)
	}
	if got := SanitizedConfigError(errors.New("yaml: line 3: https://dns.nextdns.io/SECRET123")); strings.Contains(got, "SECRET123") {
		t.Errorf("SanitizedConfigError leaked a secret: %q", got)
	}
}

// TestConfigSummaryIDSetMatchesProfile proves the top-level id_set uses the same
// provider-aware detector as the per-profile value: a ControlD free preset
// (/p0) carries no private id even though its DoH path is non-standard.
func TestConfigSummaryIDSetMatchesProfile(t *testing.T) {
	body := `schema_version: 1
profile: free
profiles:
  free:
    provider: controld
    variant: p0
    protocol: doh
    upstreams: [https://freedns.controld.com/p0]
`
	path := writeConfigFile(t, body)

	srv := NewServer(&fakeLifecycle{}, nil).SetConfigPath(path)
	resp := srv.Handle(context.Background(), Caller{Admin: false},
		Request{Version: ProtocolVersion, Method: MethodConfigSummary})
	if !resp.OK {
		t.Fatalf("config_summary: %+v", resp)
	}

	var sum ConfigSummary
	if err := json.Unmarshal(resp.Data, &sum); err != nil {
		t.Fatal(err)
	}
	if sum.IDSet {
		t.Error("top-level id_set should be false for a ControlD free preset")
	}
	if len(sum.Profiles) != 1 || sum.Profiles[0].IDSet {
		t.Fatalf("per-profile id_set = %+v, want one profile with false", sum.Profiles)
	}
}

func TestConfigSummaryCacheTracksFileChanges(t *testing.T) {
	path := writeConfigFile(t, `schema_version: 1
profile: first
profiles:
  first:
    upstreams: [https://dns.quad9.net/dns-query]
`)
	reloader := &fakeReloader{sum: ConfigSummary{Profile: "reloaded"}}
	srv := NewServer(&fakeLifecycle{}, nil).SetConfigPath(path).SetReloader(reloader)
	ctx := context.Background()
	req := Request{Version: ProtocolVersion, Method: MethodConfigSummary}

	resp := srv.Handle(ctx, Caller{Admin: false}, req)
	if !resp.OK {
		t.Fatalf("first config_summary: %+v", resp)
	}
	if !srv.summaryCached {
		t.Fatal("summary cache was not populated on valid config")
	}
	var sum ConfigSummary
	if err := json.Unmarshal(resp.Data, &sum); err != nil {
		t.Fatal(err)
	}
	if sum.Profile != "first" {
		t.Fatalf("first profile = %q, want first", sum.Profile)
	}

	// Second call hits the cache and returns the same summary.
	resp2 := srv.Handle(ctx, Caller{Admin: false}, req)
	if !resp2.OK || string(resp2.Data) != string(resp.Data) {
		t.Fatalf("cached response mismatch: %+v", resp2)
	}

	// Modify config.yaml (different content/size and bumped mtime).
	time.Sleep(10 * time.Millisecond)
	if err := os.WriteFile(path, []byte(`schema_version: 1
profile: second
profiles:
  second:
    upstreams: [https://freedns.controld.com/p0]
`), 0o600); err != nil {
		t.Fatal(err)
	}
	resp3 := srv.Handle(ctx, Caller{Admin: false}, req)
	if !resp3.OK {
		t.Fatalf("modified config_summary: %+v", resp3)
	}
	var sum3 ConfigSummary
	if err := json.Unmarshal(resp3.Data, &sum3); err != nil {
		t.Fatal(err)
	}
	if sum3.Profile != "second" {
		t.Fatalf("modified profile = %q, want second", sum3.Profile)
	}

	// Broken YAML returns ConfigValid=false and does not populate the cache.
	time.Sleep(10 * time.Millisecond)
	if err := os.WriteFile(path, []byte("schema_version: [bad\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	respBroken := srv.Handle(ctx, Caller{Admin: false}, req)
	if !respBroken.OK {
		t.Fatalf("broken config_summary: %+v", respBroken)
	}
	var sumBroken ConfigSummary
	if err := json.Unmarshal(respBroken.Data, &sumBroken); err != nil {
		t.Fatal(err)
	}
	if sumBroken.ConfigValid {
		t.Fatal("broken config reported ConfigValid=true")
	}
	if srv.summaryCached {
		t.Fatal("broken config populated summary cache")
	}

	// Removing the file falls back to defaults (ConfigValid=true, Revision="").
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	respMissing := srv.Handle(ctx, Caller{Admin: false}, req)
	if !respMissing.OK {
		t.Fatalf("missing config_summary: %+v", respMissing)
	}
	var sumMissing ConfigSummary
	if err := json.Unmarshal(respMissing.Data, &sumMissing); err != nil {
		t.Fatal(err)
	}
	if !sumMissing.ConfigValid || sumMissing.Revision != "" {
		t.Fatalf("missing config summary = %+v, want ConfigValid=true and empty Revision", sumMissing)
	}
	if !srv.summaryCached {
		t.Fatal("valid default fallback did not populate summary cache")
	}

	// MethodReload invalidates the summary cache.
	if r := srv.Handle(ctx, Caller{Admin: true}, Request{Version: ProtocolVersion, Method: MethodReload}); !r.OK {
		t.Fatalf("reload: %+v", r)
	}
	if srv.summaryCached {
		t.Fatal("MethodReload did not invalidate summary cache")
	}

	// Concurrent MethodConfigSummary calls must be race-free.
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 10 {
				r := srv.Handle(ctx, Caller{Admin: false}, req)
				if !r.OK {
					t.Errorf("concurrent config_summary failed: %+v", r)
				}
			}
		}()
	}
	wg.Wait()
}
