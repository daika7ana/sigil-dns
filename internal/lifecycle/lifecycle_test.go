package lifecycle

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/daika7ana/sigil-dns/internal/health"
	"github.com/daika7ana/sigil-dns/internal/intercept"
	"github.com/daika7ana/sigil-dns/internal/resolver"
	"github.com/daika7ana/sigil-dns/internal/state"
)

// testResolver is a resolverHandle that records Start/Shutdown into a shared
// event log instead of binding sockets.
type testResolver struct {
	events      *[]string
	stats       resolver.Stats
	addrs       []string
	cacheClears int
	pauses      int
	resumes     int
}

func (r *testResolver) Start(context.Context) error {
	*r.events = append(*r.events, "bind")

	return nil
}

func (r *testResolver) Shutdown(context.Context) error {
	*r.events = append(*r.events, "shutdown")

	return nil
}

func (r *testResolver) SyntheticName() string { return "probe.sigildns-test.invalid." }
func (r *testResolver) UDPAddrs() []string {
	if r.addrs != nil {
		return r.addrs
	}

	return []string{"127.0.0.1:53"}
}
func (r *testResolver) RefreshLists(context.Context) error { return nil }
func (r *testResolver) ClearCache()                        { r.cacheClears++ }
func (r *testResolver) PauseFiltering(time.Duration)       { r.pauses++ }
func (r *testResolver) ResumeFiltering()                   { r.resumes++ }
func (r *testResolver) Stats() resolver.Stats              { return r.stats }

// testIntercept is an intercept.Controller that records calls, captures the
// dirty flag it observes when Enable runs (proving the snapshot was persisted
// first), and can fail on demand.
type testIntercept struct {
	events        *[]string
	store         *state.Store
	enableErr     error
	disableErr    error
	enabled       int
	disabled      int
	servers       []string
	dirtyAtEnable *bool
	onEnable      func()
}

func (i *testIntercept) Enable(_ context.Context, _, servers []string) error {
	*i.events = append(*i.events, "intercept-enable")
	i.enabled++
	i.servers = servers
	if st, err := i.store.Load(); err == nil {
		dirty := st.Dirty
		i.dirtyAtEnable = &dirty
	}
	if i.onEnable != nil {
		i.onEnable()
	}

	return i.enableErr
}

func (i *testIntercept) Disable(context.Context) error {
	*i.events = append(*i.events, "intercept-disable")
	i.disabled++

	return i.disableErr
}

// testEnv wires a Lifecycle to hermetic fakes and a temp state path.
type testEnv struct {
	lc     *Lifecycle
	store  *state.Store
	ic     *testIntercept
	events *[]string
	path   string
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()

	path := filepath.Join(t.TempDir(), "state.json")
	events := &[]string{}

	lc := New(Config{
		StatePath: path,
		Logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	store := state.NewStore(path)
	ic := &testIntercept{events: events, store: store}

	lc.ic = ic
	lc.newResolver = func(context.Context, resolver.Config) (resolverHandle, error) {
		return &testResolver{events: events}, nil
	}
	lc.checkHealth = func(context.Context, health.Target) health.Result {
		*events = append(*events, "health")

		return health.Result{OK: true, Ours: true, IPv4: true, Detail: "ok"}
	}
	lc.flushDNS = func(context.Context) { *events = append(*events, "flush") }

	// The OS-resolver verification and the plain-DNS probe are hermetic: the
	// probe name resolves to our synthetic answer and the leak verdict is fixed.
	lc.lookupHost = func(context.Context, string) ([]string, error) {
		return []string{resolver.ProbeIPv4}, nil
	}
	lc.leakProbe = func(context.Context) state.Leak {
		return state.Leak{Checked: true, Open: true, Servers: []string{"203.0.113.1"}, CheckedAt: time.Now().UTC()}
	}
	lc.probeNRPT = func(context.Context) (intercept.NRPTState, error) {
		return intercept.NRPTState{}, nil
	}
	lc.hasV4Route = func() (bool, error) { return true, nil }

	// Windows cannot delete a file with an open handle, so a test that leaves a
	// session enabled must release it before t.TempDir cleanup runs.
	t.Cleanup(lc.release)

	return &testEnv{lc: lc, store: store, ic: ic, events: events, path: path}
}

// seed writes st to the state file.
func (e *testEnv) seed(t *testing.T, st *state.State) {
	t.Helper()

	if err := e.store.Save(st); err != nil {
		t.Fatalf("seed state: %v", err)
	}
}

// dirtyState is a persisted state left behind by a crash: mode on, dirty set.
func dirtyState() *state.State {
	return &state.State{
		SchemaVersion: state.SchemaVersion,
		Mode:          state.ModeOn,
		Intercept:     state.MechanismNRPT,
		Dirty:         true,
	}
}

func indexOf(events []string, want string) int {
	for i, e := range events {
		if e == want {
			return i
		}
	}

	return -1
}

func countEvents(events []string, want string) (n int) {
	for _, e := range events {
		if e == want {
			n++
		}
	}

	return n
}

// TestStartupAlwaysEnables: a running service always intercepts, so Startup
// readies an enable regardless of the persisted mode (off, missing, or a dirty
// crash leftover).
func TestStartupAlwaysEnables(t *testing.T) {
	tests := []struct {
		name string
		seed *state.State
	}{
		{"no state", nil},
		{"mode off", &state.State{SchemaVersion: state.SchemaVersion, Mode: state.ModeOff}},
		{"dirty leftover", dirtyState()},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newTestEnv(t)
			if tt.seed != nil {
				e.seed(t, tt.seed)
			}

			ctx := context.Background()
			if err := e.lc.Startup(ctx); err != nil {
				t.Fatalf("Startup: %v", err)
			}
			if err := e.lc.Enable(ctx); err != nil {
				t.Fatalf("Enable after Startup: %v", err)
			}

			st, err := e.store.Load()
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if st.Mode != state.ModeOn || !st.Dirty {
				t.Fatalf("state = %+v, want mode=on dirty=true", st)
			}
			// A crash leftover rule must survive Startup: it is the only thing
			// keeping DNS fail-closed between boot and the resolver listening.
			if e.ic.disabled != 0 {
				t.Fatalf("intercept disable = %d, want 0", e.ic.disabled)
			}
		})
	}
}

// TestRestoreKeepsLiveSessionLock: a control-pipe Restore runs while the
// service already holds the lock; it must not release it under the running
// session.
// TestRestoreRefusesLiveSession: Restore is crash/dirty recovery only.  On a
// live session it must refuse (Disable is the way down), so the SCM never says
// Running with interception off, and the session lock stays held.
func TestRestoreRefusesLiveSession(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()

	if err := e.lc.Enable(ctx); err != nil {
		t.Fatalf("Enable: %v", err)
	}
	if e.lc.lock == nil {
		t.Fatal("Enable did not retain the lock")
	}

	if err := e.lc.Restore(ctx); !errors.Is(err, ErrNotRunning) {
		t.Fatalf("Restore err = %v, want ErrNotRunning", err)
	}
	if e.lc.lock == nil {
		t.Fatal("Restore released a lock it did not acquire")
	}
	st, lErr := e.store.Load()
	if lErr != nil {
		t.Fatalf("Load: %v", lErr)
	}
	if st.Mode != state.ModeOn {
		t.Fatalf("state = %+v, want mode=on left untouched", st)
	}

	if err := e.lc.Disable(ctx); err != nil {
		t.Fatalf("Disable: %v", err)
	}
	if e.lc.lock != nil {
		t.Fatal("Disable did not release the lock")
	}
}

// TestDisableKeepsLockOnRestoreFailure: a failed restore leaves interception on
// and the resolver running, so the session lock must stay held.
func TestDisableKeepsLockOnRestoreFailure(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()

	if err := e.lc.Enable(ctx); err != nil {
		t.Fatalf("Enable: %v", err)
	}
	e.ic.disableErr = errors.New("nrpt failed")

	if err := e.lc.Disable(ctx); !errors.Is(err, ErrRestore) {
		t.Fatalf("Disable err = %v, want ErrRestore", err)
	}
	if e.lc.lock == nil {
		t.Fatal("failed restore released the session lock")
	}

	e.lc.release()
}

// TestDisableKeepLockRetainsLock: reload disables the old session without
// dropping the lock it is about to hand to the replacement.
func TestDisableKeepLockRetainsLock(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()

	if err := e.lc.Enable(ctx); err != nil {
		t.Fatalf("Enable: %v", err)
	}
	if err := e.lc.DisableKeepLock(ctx); err != nil {
		t.Fatalf("DisableKeepLock: %v", err)
	}
	if e.lc.lock == nil {
		t.Fatal("DisableKeepLock released the session lock")
	}

	e.lc.release()
}

// TestLifecycleInvariants pins the enable/disable/restore safety invariants with
// hermetic fakes; the default New wiring is unchanged (the production defaults
// are the real resolver, health.Check and the OS flush).
func TestLifecycleInvariants(t *testing.T) {
	tests := []struct {
		name  string
		setup func(*testing.T, *testEnv)
		run   func(context.Context, *testEnv) error
		check func(*testing.T, *testEnv, error)
	}{
		{
			name: "enable order: bind, health, snapshot+dirty, intercept, flush",
			run:  func(ctx context.Context, e *testEnv) error { return e.lc.Enable(ctx) },
			check: func(t *testing.T, e *testEnv, err error) {
				t.Helper()
				if err != nil {
					t.Fatalf("Enable: %v", err)
				}
				want := []string{"bind", "health", "intercept-enable", "flush"}
				if !reflect.DeepEqual(*e.events, want) {
					t.Fatalf("events = %v, want %v", *e.events, want)
				}
				// The snapshot+dirty marker must be persisted before interception
				// is applied.
				if e.ic.dirtyAtEnable == nil || !*e.ic.dirtyAtEnable {
					t.Fatal("intercept Enable ran before the dirty marker was persisted")
				}
				st, err := e.store.Load()
				if err != nil {
					t.Fatalf("Load: %v", err)
				}
				if st.Mode != state.ModeOn || !st.Dirty {
					t.Fatalf("state = %+v, want mode=on dirty=true", st)
				}
				// NRPT must advertise only the addresses that actually bound.
				if !reflect.DeepEqual(st.NameServers, []string{"127.0.0.1"}) {
					t.Fatalf("NameServers = %v, want [127.0.0.1]", st.NameServers)
				}
				// The leak probe result is persisted so the status pipe can
				// expose it.
				if st.Leak == nil || !st.Leak.Checked || !st.Leak.Open || !reflect.DeepEqual(st.Leak.Servers, []string{"203.0.113.1"}) {
					t.Fatalf("Leak = %+v, want checked+open+[203.0.113.1]", st.Leak)
				}
				if !reflect.DeepEqual(e.ic.servers, st.NameServers) {
					t.Fatalf("intercept servers = %v, want %v", e.ic.servers, st.NameServers)
				}
			},
		},
		{
			name: "second enable is a no-op while enabled",
			run: func(ctx context.Context, e *testEnv) error {
				if err := e.lc.Enable(ctx); err != nil {
					return err
				}

				return e.lc.Enable(ctx)
			},
			check: func(t *testing.T, e *testEnv, err error) {
				t.Helper()
				if err != nil {
					t.Fatalf("Enable twice: %v", err)
				}
				want := []string{"bind", "health", "intercept-enable", "flush"}
				if !reflect.DeepEqual(*e.events, want) {
					t.Fatalf("events = %v, want %v", *e.events, want)
				}
				if e.ic.enabled != 1 {
					t.Fatalf("intercept enable = %d, want 1", e.ic.enabled)
				}
			},
		},
		{
			name: "enable leaves a crash leftover rule in place until the rewrite",
			setup: func(t *testing.T, e *testEnv) {
				t.Helper()
				e.seed(t, dirtyState())
			},
			run: func(ctx context.Context, e *testEnv) error { return e.lc.Enable(ctx) },
			check: func(t *testing.T, e *testEnv, err error) {
				t.Helper()
				if err != nil {
					t.Fatalf("Enable: %v", err)
				}
				// The leftover rule keeps DNS fail-closed from boot until the
				// resolver listens; ic.Enable replaces it, so nothing is
				// removed first.
				want := []string{"bind", "health", "intercept-enable", "flush"}
				if !reflect.DeepEqual(*e.events, want) {
					t.Fatalf("events = %v, want %v", *e.events, want)
				}
				if e.ic.disabled != 0 || e.ic.enabled != 1 {
					t.Fatalf("intercept disable/enable = %d/%d, want 0/1", e.ic.disabled, e.ic.enabled)
				}
			},
		},
		{
			name: "enable failure restores and stops the resolver",
			setup: func(t *testing.T, e *testEnv) {
				t.Helper()
				e.ic.enableErr = errors.New("boom")
			},
			run: func(ctx context.Context, e *testEnv) error { return e.lc.Enable(ctx) },
			check: func(t *testing.T, e *testEnv, err error) {
				t.Helper()
				if err == nil || !strings.Contains(err.Error(), "enabling interception") {
					t.Fatalf("Enable err = %v, want enabling-interception error", err)
				}
				if indexOf(*e.events, "shutdown") < 0 {
					t.Fatal("resolver was not stopped after a successful restore")
				}
				st, lErr := e.store.Load()
				if lErr != nil {
					t.Fatalf("Load: %v", lErr)
				}
				if st.Dirty || st.Mode != state.ModeOff {
					t.Fatalf("state = %+v, want dirty=false mode=off", st)
				}
				if e.ic.disabled != 1 {
					t.Fatalf("intercept disable = %d, want 1", e.ic.disabled)
				}
			},
		},
		{
			name: "enable failure keeps dirty and resolver when restore fails",
			setup: func(t *testing.T, e *testEnv) {
				t.Helper()
				e.ic.enableErr = errors.New("boom")
				e.ic.disableErr = errors.New("restore failed")
			},
			run: func(ctx context.Context, e *testEnv) error { return e.lc.Enable(ctx) },
			check: func(t *testing.T, e *testEnv, err error) {
				t.Helper()
				if err == nil || !strings.Contains(err.Error(), "enabling interception") {
					t.Fatalf("Enable err = %v, want enabling-interception error", err)
				}
				if indexOf(*e.events, "shutdown") >= 0 {
					t.Fatal("resolver was stopped although interception could not be restored")
				}
				st, lErr := e.store.Load()
				if lErr != nil {
					t.Fatalf("Load: %v", lErr)
				}
				if !st.Dirty || st.Mode != state.ModeOn {
					t.Fatalf("state = %+v, want dirty=true preserved", st)
				}
				if e.lc.res == nil {
					t.Fatal("resolver should stay up so DNS is not pointed at a dead port")
				}
			},
		},
		{
			name: "enable refuses a non-53 listener",
			setup: func(t *testing.T, e *testEnv) {
				t.Helper()
				e.lc.newResolver = func(context.Context, resolver.Config) (resolverHandle, error) {
					return &testResolver{events: e.events, addrs: []string{"127.0.0.1:5353"}}, nil
				}
			},
			run: func(ctx context.Context, e *testEnv) error { return e.lc.Enable(ctx) },
			check: func(t *testing.T, e *testEnv, err error) {
				t.Helper()
				if err == nil || !strings.Contains(err.Error(), "port 53") {
					t.Fatalf("Enable err = %v, want a port-53 refusal", err)
				}
				if indexOf(*e.events, "intercept-enable") >= 0 {
					t.Fatal("interception was applied to a listener on a custom port")
				}
				if indexOf(*e.events, "shutdown") < 0 {
					t.Fatal("resolver was not stopped after the port refusal")
				}
				if e.lc.lock != nil {
					t.Fatal("failed enable released the session lock")
				}
			},
		},
		{
			name: "disable when off is a no-op returning nil",
			run:  func(ctx context.Context, e *testEnv) error { return e.lc.Disable(ctx) },
			check: func(t *testing.T, e *testEnv, err error) {
				t.Helper()
				if err != nil {
					t.Fatalf("Disable: %v", err)
				}
			},
		},
		{
			name: "disable restores before stopping the resolver",
			run: func(ctx context.Context, e *testEnv) error {
				if err := e.lc.Enable(ctx); err != nil {
					return err
				}

				return e.lc.Disable(ctx)
			},
			check: func(t *testing.T, e *testEnv, err error) {
				t.Helper()
				if err != nil {
					t.Fatalf("Enable+Disable: %v", err)
				}
				disable := indexOf(*e.events, "intercept-disable")
				shutdown := indexOf(*e.events, "shutdown")
				if disable < 0 || shutdown < 0 || disable > shutdown {
					t.Fatalf("events = %v, want intercept-disable before shutdown", *e.events)
				}
			},
		},
		{
			name: "status without state returns ErrNoState",
			run: func(context.Context, *testEnv) error {
				return nil
			},
			check: func(t *testing.T, e *testEnv, _ error) {
				t.Helper()
				if _, err := e.lc.Status(); !errors.Is(err, state.ErrNoState) {
					t.Fatalf("Status err = %v, want ErrNoState", err)
				}
			},
		},
		{
			name: "restore clears dirty only after success",
			setup: func(t *testing.T, e *testEnv) {
				t.Helper()
				e.seed(t, dirtyState())
			},
			run: func(ctx context.Context, e *testEnv) error { return e.lc.Restore(ctx) },
			check: func(t *testing.T, e *testEnv, err error) {
				t.Helper()
				if err != nil {
					t.Fatalf("Restore: %v", err)
				}
				st, lErr := e.store.Load()
				if lErr != nil {
					t.Fatalf("Load: %v", lErr)
				}
				if st.Dirty || st.Mode != state.ModeOff {
					t.Fatalf("state = %+v, want dirty=false mode=off", st)
				}
			},
		},
		{
			name: "restore keeps dirty on failure",
			setup: func(t *testing.T, e *testEnv) {
				t.Helper()
				e.seed(t, dirtyState())
				e.ic.disableErr = errors.New("restore failed")
			},
			run: func(ctx context.Context, e *testEnv) error { return e.lc.Restore(ctx) },
			check: func(t *testing.T, e *testEnv, err error) {
				t.Helper()
				if err == nil {
					t.Fatal("Restore should fail")
				}
				st, lErr := e.store.Load()
				if lErr != nil {
					t.Fatalf("Load: %v", lErr)
				}
				if !st.Dirty {
					t.Fatalf("state = %+v, want dirty=true kept on failure", st)
				}
				if e.lc.lock != nil {
					t.Fatal("a Restore that acquired the lock must release it on failure too")
				}
			},
		},
		{
			name: "restore with corrupt state disables and recovers",
			setup: func(t *testing.T, e *testEnv) {
				t.Helper()
				if runtime.GOOS == "windows" {
					// On Windows, Restore's AcquireLockSecure takes ownership of
					// the temp directory for Administrators, so the test process
					// can no longer read back the clean state file it just wrote
					// (the service runs as SYSTEM, which can).  Windows ACL
					// behavior is covered by the winacl/state windows tests.
					t.Skip("state file is admin-only on Windows")
				}
				if err := os.WriteFile(e.path, []byte("{not valid json"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			run: func(ctx context.Context, e *testEnv) error { return e.lc.Restore(ctx) },
			check: func(t *testing.T, e *testEnv, err error) {
				t.Helper()
				if err != nil {
					t.Fatalf("Restore: %v, want recovery", err)
				}
				if e.ic.disabled != 1 {
					t.Fatalf("intercept disable = %d, want 1 (best-effort cleanup)", e.ic.disabled)
				}
				if _, sErr := os.Stat(e.path + ".corrupt"); sErr != nil {
					t.Fatalf("corrupt state was not quarantined: %v", sErr)
				}
				st, lErr := e.store.Load()
				if lErr != nil {
					t.Fatalf("Load after recovery: %v", lErr)
				}
				if st.Mode != state.ModeOff || st.Dirty {
					t.Fatalf("state = %+v, want a clean off state", st)
				}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestEnv(t)
			if tc.setup != nil {
				tc.setup(t, env)
			}

			err := tc.run(context.Background(), env)
			tc.check(t, env, err)
		})
	}
}

// TestEnableFailureRestoresWhenStateVanishes: a failed interception apply may
// have already changed Windows DNS; removing state.json must not turn the
// cleanup into a no-op.
func TestEnableFailureRestoresWhenStateVanishes(t *testing.T) {
	env := newTestEnv(t)
	env.ic.enableErr = errors.New("nrpt failed")
	env.ic.onEnable = func() { _ = os.Remove(env.path) }

	err := env.lc.Enable(context.Background())
	if err == nil || !strings.Contains(err.Error(), "enabling interception") {
		t.Fatalf("Enable err = %v, want enabling-interception error", err)
	}
	if env.ic.disabled != 1 {
		t.Fatalf("intercept disable = %d, want 1 after the state file vanished", env.ic.disabled)
	}
	if env.lc.res != nil {
		t.Fatal("resolver should have been stopped after a successful cleanup")
	}
	if env.lc.lock != nil {
		t.Fatal("failed enable released the session lock")
	}
}

// TestEnableAbortsWhenSystemPathUnverified: a listener only loopback can reach
// must not be reported as enabled.  The unwind is the same as a failed
// interception apply: restore, stop the resolver, and leave a clean off state.
func TestEnableAbortsWhenSystemPathUnverified(t *testing.T) {
	env := newTestEnv(t)
	env.lc.lookupHost = func(context.Context, string) ([]string, error) {
		return []string{"203.0.113.9"}, nil
	}

	err := env.lc.Enable(context.Background())
	if err == nil || !strings.Contains(err.Error(), "verifying system DNS interception") {
		t.Fatalf("Enable err = %v, want a system-path verification error", err)
	}
	if env.ic.disabled != 1 {
		t.Fatalf("intercept disable = %d, want 1", env.ic.disabled)
	}
	if env.lc.res != nil {
		t.Fatal("resolver should have been stopped after the failed verification")
	}
	if env.lc.lock != nil {
		t.Fatal("failed enable released the session lock")
	}

	st, lErr := env.store.Load()
	if lErr != nil {
		t.Fatalf("Load: %v", lErr)
	}
	if st.Mode != state.ModeOff || st.Dirty {
		t.Fatalf("state = %+v, want mode=off dirty=false", st)
	}
}

// TestClearCacheClearsResolver proves the cache action reaches the running
// resolver, not only the OS cache.
func TestClearCacheClearsResolver(t *testing.T) {
	env := newTestEnv(t)
	res := &testResolver{events: env.events}
	env.lc.res = res

	if err := env.lc.ClearCache(context.Background()); err != nil {
		t.Fatalf("ClearCache: %v", err)
	}
	if res.cacheClears != 1 {
		t.Fatalf("resolver cache clears = %d, want 1", res.cacheClears)
	}
}

// TestPauseFilteringAndRuntimeStats: pausing is resolver-scoped, flushes the OS
// cache on success, and the status counters come from the live resolver.
func TestPauseFilteringAndRuntimeStats(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()

	if err := env.lc.PauseFiltering(ctx); !errors.Is(err, ErrNotRunning) {
		t.Fatalf("pause without a resolver = %v, want ErrNotRunning", err)
	}
	if err := env.lc.ResumeFiltering(ctx); !errors.Is(err, ErrNotRunning) {
		t.Fatalf("resume without a resolver = %v, want ErrNotRunning", err)
	}
	if q, b, until := env.lc.RuntimeStats(); q != 0 || b != 0 || !until.IsZero() {
		t.Fatalf("stats without a resolver = %d/%d/%v", q, b, until)
	}

	res := &testResolver{events: env.events, stats: resolver.Stats{Queries: 7, Blocked: 2}}
	env.lc.setResolver(res)

	if err := env.lc.PauseFiltering(ctx); err != nil {
		t.Fatalf("PauseFiltering: %v", err)
	}
	if res.pauses != 1 {
		t.Fatalf("pauses = %d, want 1", res.pauses)
	}
	if q, b, _ := env.lc.RuntimeStats(); q != 7 || b != 2 {
		t.Fatalf("stats = %d/%d, want 7/2", q, b)
	}

	if err := env.lc.ResumeFiltering(ctx); err != nil {
		t.Fatalf("ResumeFiltering: %v", err)
	}
	if res.resumes != 1 {
		t.Fatalf("resumes = %d, want 1", res.resumes)
	}
}

// TestPauseFilteringExpiryFlushes: when the fixed pause expires on its own, the
// resolver cache and the OS DNS cache are flushed as they are on an early
// resume, so an answer allowed during the pause does not outlive it.
func TestPauseFilteringExpiryFlushes(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()

	flushes := make(chan struct{}, 8)
	// The expiry flush runs on the timer goroutine and can overlap the
	// PauseFiltering flush, so the shared event log needs a lock.
	var mu sync.Mutex
	env.lc.flushDNS = func(context.Context) {
		mu.Lock()
		*env.events = append(*env.events, "flush")
		mu.Unlock()
		flushes <- struct{}{}
	}

	if err := env.lc.Enable(ctx); err != nil {
		t.Fatalf("Enable: %v", err)
	}
	<-flushes // enable flush

	env.lc.pauseDuration = 20 * time.Millisecond
	if err := env.lc.PauseFiltering(ctx); err != nil {
		t.Fatalf("PauseFiltering: %v", err)
	}

	// PauseFiltering flushes through the injected hook, so take that signal
	// first; the expiry path then flushes again.
	select {
	case <-flushes:
	case <-time.After(2 * time.Second):
		t.Fatal("PauseFiltering did not flush the caches")
	}

	select {
	case <-flushes:
	case <-time.After(2 * time.Second):
		t.Fatal("automatic pause expiry did not flush the caches")
	}

	res, ok := env.lc.resolver().(*testResolver)
	if !ok {
		t.Fatal("resolver is not the test resolver")
	}
	if res.resumes != 1 {
		t.Fatalf("resumes = %d, want 1 after automatic expiry", res.resumes)
	}
	mu.Lock()
	n := countEvents(*env.events, "flush")
	mu.Unlock()
	if n != 3 {
		t.Fatalf("flush count = %d, want 3 (enable, pause, expiry)", n)
	}
}

// TestPauseFilteringEarlyResumeCancelsExpiry: resuming before the deadline
// flushes once and must suppress the scheduled expiry flush.
func TestPauseFilteringEarlyResumeCancelsExpiry(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()

	flushes := make(chan struct{}, 8)
	env.lc.flushDNS = func(context.Context) {
		*env.events = append(*env.events, "flush")
		flushes <- struct{}{}
	}

	if err := env.lc.Enable(ctx); err != nil {
		t.Fatalf("Enable: %v", err)
	}
	<-flushes // enable flush

	env.lc.pauseDuration = 100 * time.Millisecond
	if err := env.lc.PauseFiltering(ctx); err != nil {
		t.Fatalf("PauseFiltering: %v", err)
	}
	<-flushes // pause flush

	if err := env.lc.ResumeFiltering(ctx); err != nil {
		t.Fatalf("ResumeFiltering: %v", err)
	}

	<-flushes // early resume flush

	select {
	case <-flushes:
		t.Fatal("early resume did not cancel the expiry flush")
	case <-time.After(200 * time.Millisecond):
	}

	res, ok := env.lc.resolver().(*testResolver)
	if !ok {
		t.Fatal("resolver is not the test resolver")
	}
	if res.resumes != 1 {
		t.Fatalf("resumes = %d, want 1", res.resumes)
	}
	if n := countEvents(*env.events, "flush"); n != 3 {
		t.Fatalf("flush count = %d, want 3 (enable, pause, resume)", n)
	}
}

// TestEnableToleratesCatchAllConflict: a foreign catch-all NRPT rule explains an
// unverified system path (SPEC §4.5), so enable must warn and keep running
// instead of stopping the service.
func TestEnableToleratesCatchAllConflict(t *testing.T) {
	env := newTestEnv(t)
	env.lc.lookupHost = func(context.Context, string) ([]string, error) {
		return []string{"203.0.113.9"}, nil
	}
	env.lc.probeNRPT = func(context.Context) (intercept.NRPTState, error) {
		return intercept.NRPTState{CatchAllConflict: true, Conflicts: []string{"VPN|."}}, nil
	}

	if err := env.lc.Enable(context.Background()); err != nil {
		t.Fatalf("Enable: %v", err)
	}
	if env.ic.disabled != 0 {
		t.Fatalf("intercept disable = %d, want 0", env.ic.disabled)
	}
	if env.lc.resolver() == nil {
		t.Fatal("resolver should stay up")
	}
	st, err := env.store.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if st.Mode != state.ModeOn {
		t.Fatalf("Mode = %q, want on", st.Mode)
	}
}

// TestEnableRetriesSystemPath: a first lookup that misses is retried after a
// flush, and an IPv6 probe answer is accepted.
func TestEnableRetriesSystemPath(t *testing.T) {
	env := newTestEnv(t)
	calls := 0
	env.lc.lookupHost = func(context.Context, string) ([]string, error) {
		calls++
		if calls == 1 {
			return []string{"203.0.113.9"}, nil
		}

		return []string{resolver.ProbeIPv6}, nil
	}

	if err := env.lc.Enable(context.Background()); err != nil {
		t.Fatalf("Enable: %v", err)
	}
	if calls != 2 {
		t.Fatalf("lookup calls = %d, want 2", calls)
	}
	if n := countEvents(*env.events, "flush"); n != 2 {
		t.Fatalf("flush events = %d, want 2 (initial + retry)", n)
	}
}

// TestResolverConfigCarriesFailoverTiming: the failover budgets and the
// fallback name reach the resolver config unchanged.
func TestResolverConfigCarriesFailoverTiming(t *testing.T) {
	l := &Lifecycle{cfg: Config{
		FallbackProfile: "backup",
		FailoverAfter:   2 * time.Second,
		FallbackTimeout: 3 * time.Second,
	}}

	got := l.resolverConfig()
	if got.FallbackProfile != "backup" || got.FailoverAfter != 2*time.Second || got.FallbackTimeout != 3*time.Second {
		t.Fatalf("failover wiring = (%q, %v, %v), want (backup, 2s, 3s)",
			got.FallbackProfile, got.FailoverAfter, got.FallbackTimeout)
	}
}

// TestRestoreClearsLeak: a leak verdict only means something while interception
// is on; the off transition must drop the previous session's verdict.
func TestRestoreClearsLeak(t *testing.T) {
	env := newTestEnv(t)
	st := dirtyState()
	st.Leak = &state.Leak{Checked: true, Open: true, Servers: []string{"203.0.113.1"}}
	env.seed(t, st)

	if err := env.lc.Restore(context.Background()); err != nil {
		t.Fatalf("Restore: %v", err)
	}

	got, err := env.store.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got.Mode != state.ModeOff || got.Dirty || got.Leak != nil {
		t.Fatalf("state = %+v, want clean off with no leak", got)
	}
}

// TestHealth: the post-enable probe reports ErrNotRunning without a resolver,
// nil for a healthy one or an upstream-only outage (while updating live Status
// health), and the check detail when stage A fails (local listener not ours).
func TestHealth(t *testing.T) {
	env := newTestEnv(t)
	env.lc.healthRetryWindow = 0 // a deliberate failure must not sleep out the boot-retry window

	ctx := context.Background()

	if err := env.lc.Health(ctx); !errors.Is(err, ErrNotRunning) {
		t.Fatalf("Health without resolver err = %v, want ErrNotRunning", err)
	}

	if err := env.lc.Enable(ctx); err != nil {
		t.Fatalf("Enable: %v", err)
	}
	if err := env.lc.Health(ctx); err != nil {
		t.Fatalf("Health: %v", err)
	}

	// Stage B failure (upstream unreachable while our listener answers): must
	// not return an error so the drift loop keeps protection enabled, and must
	// update the live health reported by Status.
	env.lc.checkHealth = func(context.Context, health.Target) health.Result {
		return health.Result{OK: false, Ours: true, IPv4: false, IPv6: false, Detail: "upstream timeout"}
	}
	if err := env.lc.Health(ctx); err != nil {
		t.Fatalf("Health on upstream-only failure err = %v, want nil", err)
	}
	st, err := env.lc.Status()
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if st.Health == nil || !st.Health.Ours || st.Health.IPv4 || st.Health.Detail != "upstream timeout" {
		t.Fatalf("Status.Health = %+v, want Ours=true IPv4=false detail=upstream timeout", st.Health)
	}

	// Recovery: once upstream answers again, live Status health clears.
	env.lc.checkHealth = func(context.Context, health.Target) health.Result {
		return health.Result{OK: true, Ours: true, IPv4: true, IPv6: true, Detail: "ok"}
	}
	if err := env.lc.Health(ctx); err != nil {
		t.Fatalf("Health after recovery: %v", err)
	}
	st, err = env.lc.Status()
	if err != nil {
		t.Fatalf("Status after recovery: %v", err)
	}
	if st.Health == nil || !st.Health.Ours || !st.Health.IPv4 || !st.Health.IPv6 || st.Health.Detail != "ok" {
		t.Fatalf("Status.Health after recovery = %+v, want healthy ok", st.Health)
	}

	// Stage A failure (local listener wedged or foreign): still returns error.
	env.lc.checkHealth = func(context.Context, health.Target) health.Result {
		return health.Result{OK: false, Ours: false, Detail: "stage A 127.0.0.1:53: not ours"}
	}
	if err := env.lc.Health(ctx); err == nil || !strings.Contains(err.Error(), "not ours") {
		t.Fatalf("Health on stage-A failure err = %v, want the check detail", err)
	}
}

// TestHealthProbeOutlastsFailover: the stage-B budget covers a resolution that
// burns the whole failover window before the fallback answers, which is a
// success, not an "upstream unreachable" failure.
func TestHealthProbeOutlastsFailover(t *testing.T) {
	env := newTestEnv(t)
	env.lc.cfg.FailoverAfter = 10 * time.Second
	env.lc.cfg.FallbackTimeout = 5 * time.Second
	env.lc.cfg.FallbackProfile = "backup"

	var got health.Target
	env.lc.checkHealth = func(_ context.Context, target health.Target) health.Result {
		got = target

		return health.Result{OK: true, Ours: true, IPv4: true, Detail: "ok"}
	}
	if err := env.lc.Enable(context.Background()); err != nil {
		t.Fatalf("Enable: %v", err)
	}
	if err := env.lc.Health(context.Background()); err != nil {
		t.Fatalf("Health: %v", err)
	}
	if want := env.lc.cfg.FailoverAfter + env.lc.cfg.FallbackTimeout; got.Timeout <= want {
		t.Fatalf("probe timeout %v does not exceed the failover window %v", got.Timeout, want)
	}
}

// TestHealthProbeFloor: the config-independent lifecycle (restore) keeps the
// 5 s probe floor when no failover settings are supplied.
func TestHealthProbeFloor(t *testing.T) {
	env := newTestEnv(t)

	var got health.Target
	env.lc.checkHealth = func(_ context.Context, target health.Target) health.Result {
		got = target

		return health.Result{OK: true, Ours: true, IPv4: true, Detail: "ok"}
	}
	if err := env.lc.Enable(context.Background()); err != nil {
		t.Fatalf("Enable: %v", err)
	}
	if err := env.lc.Health(context.Background()); err != nil {
		t.Fatalf("Health: %v", err)
	}
	if got.Timeout != health.DefaultTimeout {
		t.Fatalf("probe timeout = %v, want the %v floor", got.Timeout, health.DefaultTimeout)
	}
}

// TestEnableRetriesHealthWhileUpstreamNotReady: a boot race leaves the upstream
// unreachable on the first check; Enable retries and succeeds, and the check
// runs exactly twice.
func TestEnableRetriesHealthWhileUpstreamNotReady(t *testing.T) {
	env := newTestEnv(t)
	env.lc.healthRetryWindow = 5 * time.Second
	env.lc.healthRetryDelay = time.Millisecond

	calls := 0
	env.lc.checkHealth = func(context.Context, health.Target) health.Result {
		calls++
		*env.events = append(*env.events, "health")
		if calls == 1 {
			return health.Result{OK: false, Ours: true, Detail: "upstream unreachable"}
		}

		return health.Result{OK: true, Ours: true, IPv4: true, Detail: "ok"}
	}

	if err := env.lc.Enable(context.Background()); err != nil {
		t.Fatalf("Enable: %v", err)
	}
	if calls != 2 {
		t.Fatalf("health checks = %d, want 2", calls)
	}
	if n := countEvents(*env.events, "health"); n != 2 {
		t.Fatalf("health events = %d, want 2", n)
	}
}

// TestEnableWaitsForV4Route: the default-route gate returns at once when the
// route is already there, polls until it appears, gives up at its budget, and
// never blocks enable on a check error.
func TestEnableWaitsForV4Route(t *testing.T) {
	const (
		budget = 300 * time.Millisecond
		poll   = 50 * time.Millisecond
	)

	tests := []struct {
		name        string
		check       func(calls int) (bool, error)
		wantCalls   int
		minCalls    int
		minElapsed  time.Duration
		wantWaitLog bool
	}{
		{"present", func(int) (bool, error) { return true, nil }, 1, 1, 0, false},
		{"appears after two polls", func(calls int) (bool, error) { return calls > 2, nil }, -1, 3, 2 * poll, true},
		{"never appears", func(int) (bool, error) { return false, nil }, -1, 2, budget - poll, true},
		{"check error", func(int) (bool, error) { return false, errors.New("no route table") }, 1, 1, 0, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := newTestEnv(t)
			env.lc.v4RouteWaitBudget = budget
			env.lc.v4RoutePollInterval = poll

			calls := 0
			env.lc.hasV4Route = func() (bool, error) {
				calls++

				return tt.check(calls)
			}

			var logs strings.Builder
			env.lc.logger = slog.New(slog.NewTextHandler(&logs, nil))

			start := time.Now()
			if err := env.lc.Enable(context.Background()); err != nil {
				t.Fatalf("Enable: %v", err)
			}
			elapsed := time.Since(start)

			if tt.wantCalls >= 0 && calls != tt.wantCalls {
				t.Fatalf("route checks = %d, want %d", calls, tt.wantCalls)
			}
			if calls < tt.minCalls {
				t.Fatalf("route checks = %d, want at least %d", calls, tt.minCalls)
			}
			if elapsed < tt.minElapsed {
				t.Fatalf("Enable took %v, want at least %v", elapsed, tt.minElapsed)
			}
			if got := strings.Contains(logs.String(), "waiting for IPv4 default route"); got != tt.wantWaitLog {
				t.Fatalf("wait log = %v, want %v in:\n%s", got, tt.wantWaitLog, logs.String())
			}
		})
	}
}

// TestV4RouteGateWaitsOnce: a later call checks the route but never waits
// again, so a reload on a live network pays nothing.
func TestV4RouteGateWaitsOnce(t *testing.T) {
	env := newTestEnv(t)
	env.lc.v4RouteWaitBudget = 200 * time.Millisecond
	env.lc.v4RoutePollInterval = 20 * time.Millisecond
	env.lc.hasV4Route = func() (bool, error) { return false, nil }

	env.lc.waitForV4Route(context.Background())

	start := time.Now()
	env.lc.waitForV4Route(context.Background())
	if elapsed := time.Since(start); elapsed > 50*time.Millisecond {
		t.Fatalf("second wait took %v, want no wait", elapsed)
	}
}

// TestV4RouteWaitHonoursCancel: cancelling during the wait returns promptly
// instead of sitting out the budget.
func TestV4RouteWaitHonoursCancel(t *testing.T) {
	env := newTestEnv(t)
	env.lc.v4RouteWaitBudget = 5 * time.Second
	env.lc.v4RoutePollInterval = 20 * time.Millisecond

	var logs strings.Builder
	env.lc.logger = slog.New(slog.NewTextHandler(&logs, nil))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	env.lc.hasV4Route = func() (bool, error) {
		if strings.Contains(logs.String(), "waiting for IPv4 default route") {
			cancel()
		}

		return false, nil
	}

	start := time.Now()
	_ = env.lc.Enable(ctx)

	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("Enable took %v after cancel, want a prompt return", elapsed)
	}
}

// TestEnableDoesNotRetryForeignListener: a foreign process on :53 never becomes
// ours, so a stage-A failure must fail the enable immediately.
func TestEnableDoesNotRetryForeignListener(t *testing.T) {
	env := newTestEnv(t)
	env.lc.healthRetryWindow = time.Minute
	env.lc.healthRetryDelay = time.Millisecond

	calls := 0
	env.lc.checkHealth = func(context.Context, health.Target) health.Result {
		calls++

		return health.Result{OK: false, Ours: false, Detail: "foreign listener"}
	}

	err := env.lc.Enable(context.Background())
	if err == nil || !strings.Contains(err.Error(), "health check failed") {
		t.Fatalf("Enable err = %v, want a health-check failure", err)
	}
	if calls != 1 {
		t.Fatalf("health checks = %d, want 1 (no retry for a foreign listener)", calls)
	}
	if env.lc.res != nil {
		t.Fatal("resolver should have been stopped")
	}
}

// TestEnableHealthRetryWindowExpires: when the retry budget expires with our
// listener answering (stage A OK) and only the upstream unreachable (offline
// boot), Enable warns and proceeds so interception and filtering stay active.
func TestEnableHealthRetryWindowExpires(t *testing.T) {
	env := newTestEnv(t)
	env.lc.healthRetryWindow = 0
	env.lc.healthRetryDelay = time.Millisecond

	calls := 0
	env.lc.checkHealth = func(context.Context, health.Target) health.Result {
		calls++

		return health.Result{OK: false, Ours: true, Detail: "upstream unreachable"}
	}

	if err := env.lc.Enable(context.Background()); err != nil {
		t.Fatalf("Enable err = %v, want nil on upstream-only failure", err)
	}
	if calls != 1 {
		t.Fatalf("health checks = %d, want 1", calls)
	}
	if env.ic.enabled != 1 {
		t.Fatalf("intercept enabled = %d, want 1", env.ic.enabled)
	}
	st, err := env.lc.Status()
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if st.Health == nil || !st.Health.Ours || st.Health.IPv4 || st.Health.Detail != "upstream unreachable" {
		t.Fatalf("Status.Health = %+v, want Ours=true IPv4=false detail=upstream unreachable", st.Health)
	}
}
