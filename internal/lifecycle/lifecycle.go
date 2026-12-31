// Package lifecycle orchestrates the enable/disable/restore sequence.
//
// Enable follows the strict order from the spec: bind listeners, run the
// two-stage health check, persist the snapshot and atomic dirty marker, apply
// interception, then flush DNS.  Nothing touches interception until the
// resolver is proven listening and forwarding.
package lifecycle

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daika7ana/sigil-dns/internal/health"
	"github.com/daika7ana/sigil-dns/internal/intercept"
	"github.com/daika7ana/sigil-dns/internal/resolver"
	"github.com/daika7ana/sigil-dns/internal/state"
)

// ErrNotRunning is returned when a resolver-scoped operation is requested while
// no resolver is running.
var ErrNotRunning = errors.New("resolver is not running")

// FilteringPauseDuration is the fixed pause interval offered in the GUI.  A
// fixed interval keeps the control-pipe method parameterless.
const FilteringPauseDuration = 15 * time.Minute

// A cold boot beats DHCPv4, so Enable waits briefly for the default route
// before the health check.
const (
	defaultV4RouteWaitBudget   = 8 * time.Second
	defaultV4RoutePollInterval = 500 * time.Millisecond
)

// ErrRestore marks a failure to remove interception.  The resolver is still
// running in that case, so callers must not stop it and point DNS at a dead
// port; the service keeps serving and can retry.
var ErrRestore = errors.New("restoring interception")

// Config configures a Lifecycle.
type Config struct {
	Logger         *slog.Logger
	StatePath      string
	ProfileName    string
	Upstreams      []string
	Bootstrap      []string
	Rules          []resolver.Rule
	Bypass         []string
	Filter         resolver.FilterConfig
	Listen         []string
	CacheSizeBytes int
	CacheDisabled  bool

	// FallbackUpstreams/FallbackBootstrap answer when the upstreams above fail.
	FallbackUpstreams []string
	FallbackBootstrap []string

	// FailoverAfter bounds the profile's own exchange, retries included;
	// FallbackTimeout bounds the fallback profile's exchange.  FallbackProfile
	// is the fallback profile's name, used only for the "fallback used" log.
	FailoverAfter   time.Duration
	FallbackTimeout time.Duration
	FallbackProfile string
}

// resolverHandle is the lifecycle's view of the running resolver.  The
// production *resolver.Resolver satisfies it; the interface exists so tests can
// inject a stub without binding sockets.
type resolverHandle interface {
	Start(ctx context.Context) error
	Shutdown(ctx context.Context) error
	SyntheticName() string
	UDPAddrs() []string
	RefreshLists(ctx context.Context) error
	ClearCache()
	PauseFiltering(d time.Duration)
	ResumeFiltering()
	Stats() resolver.Stats
}

// Lifecycle owns the resolver, state store, and interception controller.
type Lifecycle struct {
	lock   *state.Lock
	res    resolverHandle
	store  *state.Store
	ic     intercept.Controller
	logger *slog.Logger
	cfg    Config

	// resMu guards res: a status read may call RuntimeStats while Enable or
	// Disable swaps the resolver.
	resMu sync.RWMutex

	// lastHealth holds the latest health result from Enable or periodic Health
	// probes, overlaid onto Status while ModeOn so live upstream outages and
	// recoveries surface without rewriting state.json.  upstreamDegraded tracks
	// transition state so repeated offline probes do not spam warning logs.
	lastHealth       atomic.Pointer[state.Health]
	upstreamDegraded atomic.Bool

	// pauseDuration is the filtering pause length.  It is a field so tests can
	// shorten it; production keeps FilteringPauseDuration.
	pauseDuration time.Duration

	// healthRetryWindow is how long Enable keeps retrying an upstream-not-ready
	// health check (a boot race: the service starts before the network is up).
	// healthRetryDelay is the pause between attempts.  Fields so tests can
	// shorten them; production keeps the constants below.
	healthRetryWindow time.Duration
	healthRetryDelay  time.Duration

	// v4RouteWaitBudget bounds the IPv4 default-route wait before the health
	// check; v4RoutePollInterval is the pause between checks.  Fields so tests
	// can shorten them.  hasV4Route is the platform check, and v4GateDone keeps
	// the wait to one per Lifecycle (the boot start).
	v4RouteWaitBudget   time.Duration
	v4RoutePollInterval time.Duration
	hasV4Route          func() (bool, error)
	v4GateDone          atomic.Bool

	// pauseMu guards pauseTimer and pauseSeq.  pauseSeq invalidates a timer
	// callback that had already started when a pause was replaced or canceled.
	pauseMu    sync.Mutex
	pauseTimer *time.Timer
	pauseSeq   uint64

	// newResolver, checkHealth and flushDNS are the injectable dependencies;
	// New points them at production and tests replace them to stay hermetic.
	newResolver func(ctx context.Context, cfg resolver.Config) (resolverHandle, error)
	checkHealth func(ctx context.Context, t health.Target) health.Result
	flushDNS    func(ctx context.Context)

	// lookupHost proves the system resolver path reaches our listener; leakProbe
	// checks whether the adapters' plain-DNS servers still answer directly;
	// probeNRPT supplies the foreign-rule context for an unverified path.
	lookupHost func(ctx context.Context, host string) ([]string, error)
	leakProbe  func(ctx context.Context) (lk state.Leak)
	probeNRPT  func(ctx context.Context) (st intercept.NRPTState, err error)
}

// New returns a Lifecycle for cfg.
func New(cfg Config) (l *Lifecycle) {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default().With("component", "lifecycle")
	}

	l = &Lifecycle{
		cfg:           cfg,
		store:         state.NewStore(cfg.StatePath),
		ic:            intercept.New(logger),
		logger:        logger,
		pauseDuration: FilteringPauseDuration,
		newResolver:   func(ctx context.Context, c resolver.Config) (resolverHandle, error) { return resolver.New(ctx, c) },
		checkHealth:   health.Check,
		lookupHost:    net.DefaultResolver.LookupHost,
		probeNRPT:     intercept.ProbeNRPT,

		healthRetryWindow: 10 * time.Second,
		healthRetryDelay:  2 * time.Second,

		v4RouteWaitBudget:   defaultV4RouteWaitBudget,
		v4RoutePollInterval: defaultV4RoutePollInterval,
		hasV4Route:          hasIPv4DefaultRoute,
	}
	l.flushDNS = l.flush
	l.leakProbe = l.detectLeak

	return l
}

// detectLeak probes the adapters' plain-DNS servers with a bounded timeout.  A
// failed probe is a warning, not an enable failure: it yields an unchecked
// result, so the status simply carries no leak claim.
func (l *Lifecycle) detectLeak(ctx context.Context) (lk state.Leak) {
	c, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	r, err := intercept.DetectLeak(c)
	if err != nil {
		// An abandoned probe (the enable stopped waiting for it) is not a probe
		// failure, and its error would only bury the enable error.
		if ctx.Err() != nil {
			return state.Leak{}
		}

		l.logger.WarnContext(ctx, "plain-DNS leak probe failed", "err", err)

		return state.Leak{}
	}

	return state.Leak{
		Checked:   true,
		Open:      r.Open,
		Servers:   r.Servers,
		CheckedAt: time.Now().UTC(),
	}
}

// Enable binds the resolver, runs the health check, snapshots state, and
// applies interception.  On success the resolver is left running and the
// single-instance lock is held until Disable.  An already-enabled session is
// left untouched.  The caller blocks on its signal context and then calls
// Disable.
func (l *Lifecycle) Enable(ctx context.Context) (err error) {
	// A lock adopted for a reload must survive a failed enable: the reload
	// hands it back to the old session for rollback.
	adopted := l.lock != nil
	if err = l.acquire(); err != nil {
		return err
	}
	defer func() {
		if err != nil && !adopted {
			l.release()
		}
	}()

	// Enable is idempotent: a client Enable can race service startup, and a
	// running enabled session must not be torn down and re-enabled.
	if st, sErr := l.store.Load(); sErr == nil && st.Mode == state.ModeOn && l.resolver() != nil {
		return nil
	}

	// A crash-leftover rule is not removed first: it keeps DNS fail-closed until
	// step 5, and ic.Enable replaces our tagged rule anyway.

	// A resolver left by a now-disabled session is stopped before rebinding.
	if err = l.stopResolver(ctx); err != nil {
		return err
	}

	// 1. Bind listeners.
	res, err := l.startResolver(ctx)
	if err != nil {
		return err
	}

	// 2. Refuse a listener that interception cannot reach.  The NRPT rule
	// advertises a bare loopback host (always port 53), so a custom port would
	// pass the health check and then point system DNS at an unanswered port.
	servers, err := interceptServers(res)
	if err != nil {
		_ = l.stopResolver(ctx)

		return err
	}

	// A v4 route makes dnsproxy's first dial pin a v4 POP; the v6 one dies in
	// the boot window.  After bind so a foreign :53 fails fast, even though a
	// crash-leftover NRPT rule stays pointed here during the wait.
	l.waitForV4Route(ctx)

	// 3. Two-stage health check.  It is retried only while the failure is an
	// upstream still not ready (a boot race before the network is up); a foreign
	// listener on :53 never becomes ours, so it fails at once.  The leak probe
	// runs alongside it — warning-only metadata, so its PowerShell time must not
	// add to the health check's serial runtime.
	probeCtx, stopProbe := context.WithCancel(ctx)
	defer stopProbe()
	leakCh := make(chan state.Leak, 1)
	go func() { leakCh <- l.leakProbe(probeCtx) }()

	// The window opens on the first failure, so a slow first attempt (an upstream
	// that times out rather than refusing) still gets its retry.
	var deadline time.Time
	inWindow := func() bool { return deadline.IsZero() || time.Now().Before(deadline) }

	hr := l.healthCheck(ctx, res)
	for !hr.OK && hr.Ours && l.healthRetryWindow > 0 && inWindow() {
		if deadline.IsZero() {
			deadline = time.Now().Add(l.healthRetryWindow)
		}

		l.logger.WarnContext(ctx, "health check not ready; retrying", "detail", hr.Detail)
		select {
		case <-ctx.Done():
			_ = l.stopResolver(ctx)

			return ctx.Err()
		case <-time.After(l.healthRetryDelay):
		}
		hr = l.healthCheck(ctx, res)
	}
	if ctx.Err() != nil {
		_ = l.stopResolver(context.Background())

		return ctx.Err()
	}
	if !hr.Ours {
		_ = l.stopResolver(ctx)

		return fmt.Errorf("health check failed: %s", hr.Detail)
	}
	if !hr.OK {
		l.upstreamDegraded.Store(true)
		l.logger.WarnContext(ctx, "upstream health check failed; enabling anyway", "detail", hr.Detail)
	} else {
		l.upstreamDegraded.Store(false)
	}

	// 4. Persist the atomic dirty marker.
	lk := <-leakCh

	sh := toStateHealth(hr)
	l.lastHealth.Store(sh)

	st := &state.State{
		SchemaVersion: state.SchemaVersion,
		Mode:          state.ModeOn,
		Intercept:     state.MechanismNRPT,
		Dirty:         true,
		Upstream:      strings.Join(l.upstreamsOrDefault(), ","),
		Health:        sh,
		Bypass:        l.cfg.Bypass,
		NameServers:   servers,
	}
	if lk.Checked {
		st.Leak = &lk
	}
	if err = l.store.Save(st); err != nil {
		_ = l.stopResolver(ctx)

		return err
	}

	// 5. Apply interception to the listeners that actually bound.
	if err = l.ic.Enable(ctx, l.cfg.Bypass, servers); err != nil {
		enableErr := fmt.Errorf("enabling interception: %w", err)

		// A partial apply must not be left pointing at a resolver we are about
		// to stop.  Restore first; if that fails, leave the resolver running so
		// DNS still works and the caller can retry.
		if rErr := l.restore(ctx); rErr != nil {
			return errors.Join(enableErr, rErr)
		}
		if sErr := l.stopResolver(ctx); sErr != nil {
			return errors.Join(enableErr, sErr)
		}

		return enableErr
	}

	// 6. Flush DNS.
	l.flushDNS(ctx)

	// 7. Prove the OS resolver (getaddrinfo → Dnscache → NRPT) actually reaches
	// our listener.  A listener that only loopback clients can reach would leave
	// "enabled" meaning "silently leaking".
	if vErr := l.verifySystemPath(ctx, res.SyntheticName()); vErr != nil {
		verifyErr := fmt.Errorf("verifying system DNS interception: %w", vErr)

		// A foreign catch-all NRPT rule takes precedence on Windows.  SPEC §4.5
		// says detect and warn, never fight it, and never refuse to run: the
		// unverified path is explained, not a broken listener.
		if obs, pErr := l.probeNRPT(ctx); pErr == nil && obs.CatchAllConflict {
			l.logger.WarnContext(ctx,
				"system DNS path answered outside Sigil DNS; a conflicting catch-all NRPT rule is present",
				"err", vErr, "rules", obs.Conflicts,
			)
		} else {
			l.logger.ErrorContext(ctx, "system DNS path unverified", "err", vErr)

			// Same unwind as a failed interception apply: never leave
			// interception pointing at a resolver we are about to stop.
			if rErr := l.restore(ctx); rErr != nil {
				return errors.Join(verifyErr, rErr)
			}
			if sErr := l.stopResolver(ctx); sErr != nil {
				return errors.Join(verifyErr, sErr)
			}

			return verifyErr
		}
	}

	// Never log upstreams: a DoT/DoQ URL carries the resolver id as a hostname
	// label, so even redacted scheme+host leaks it.  Log the profile name and
	// the upstream count instead.
	l.logger.InfoContext(ctx, "enabled", "profile", l.cfg.ProfileName, "upstreams", len(l.upstreamsOrDefault()), "health", hr.Detail)

	return nil
}

// waitForV4Route waits up to v4RouteWaitBudget for an IPv4 default route on the
// first call only, then returns regardless: a missing route (v6-only network)
// must not fail enable, and a reload never needs the boot wait.
func (l *Lifecycle) waitForV4Route(ctx context.Context) {
	if l.hasV4Route == nil || l.v4RouteWaitBudget <= 0 || l.v4RoutePollInterval <= 0 {
		return
	}

	ok, err := l.hasV4Route()
	if err != nil {
		l.logger.DebugContext(ctx, "IPv4 default route check failed", "err", err)
	}
	if ok || err != nil {
		l.v4GateDone.Store(true)

		return
	}
	if l.v4GateDone.Load() {
		return
	}
	l.v4GateDone.Store(true)

	l.logger.InfoContext(ctx, "waiting for IPv4 default route", "budget", l.v4RouteWaitBudget)

	deadline := time.NewTimer(l.v4RouteWaitBudget)
	defer deadline.Stop()
	tick := time.NewTicker(l.v4RoutePollInterval)
	defer tick.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-deadline.C:
			return
		case <-tick.C:
			ok, err = l.hasV4Route()
			if err != nil {
				l.logger.DebugContext(ctx, "IPv4 default route check failed", "err", err)
			}
			if ok || err != nil {
				if ok {
					l.logger.InfoContext(ctx, "IPv4 default route present")
				}

				return
			}
		}
	}
}

// verifySystemPath resolves name through the OS resolver until it returns one of
// our synthetic answers, flushing the cache between attempts.  It proves the
// whole system path — not just a direct loopback query — reaches Sigil DNS.
func (l *Lifecycle) verifySystemPath(ctx context.Context, name string) (err error) {
	const attempts = 3
	for i := range attempts {
		addrs, lErr := l.lookupHost(ctx, name)
		if lErr == nil {
			for _, a := range addrs {
				if a == resolver.ProbeIPv4 || a == resolver.ProbeIPv6 {
					return nil
				}
			}
		}

		if i == attempts-1 {
			break
		}

		l.flushDNS(ctx)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}

	return fmt.Errorf("system resolver did not return the loopback probe answer for %s after %d attempts", name, attempts)
}

// Disable restores interception, flushes, stops the resolver, and clears the
// dirty marker.  It is idempotent.
func (l *Lifecycle) Disable(ctx context.Context) (err error) {
	if err = l.acquire(); err != nil {
		return err
	}

	if err = l.disable(ctx); err != nil {
		// Keep the lock: a failed restore leaves interception (and possibly the
		// resolver) alive, so another process must not take over.
		return err
	}
	l.release()

	return nil
}

// DisableKeepLock is Disable without releasing the session lock.  Reload uses
// it so the lock is held across the disable/enable swap and its rollback.
func (l *Lifecycle) DisableKeepLock(ctx context.Context) (err error) {
	if err = l.acquire(); err != nil {
		return err
	}

	return l.disable(ctx)
}

// TakeLock transfers the held session lock to the caller and forgets it.
func (l *Lifecycle) TakeLock() (lk *state.Lock) {
	lk = l.lock
	l.lock = nil

	return lk
}

// AdoptLock makes l hold lk, the other half of the reload hand-off.
func (l *Lifecycle) AdoptLock(lk *state.Lock) { l.lock = lk }

// disable implements Disable without taking the lock.
func (l *Lifecycle) disable(ctx context.Context) (err error) {
	// 1. Restore interception before stopping the resolver.  If the restore
	// fails, the resolver is still up, so DNS does not point at a dead port;
	// the caller can retry.
	if iErr := l.ic.Disable(ctx); iErr != nil {
		return fmt.Errorf("%w: %v", ErrRestore, iErr)
	}

	// 2. Flush.
	l.flushDNS(ctx)

	// 3. Stop resolver.
	if sErr := l.stopResolver(ctx); sErr != nil {
		return sErr
	}

	// 4. Clear dirty marker.
	return l.markClean()
}

// Restore undoes interception from the persisted state.  It is idempotent,
// refuses to run against a live resolver (a running session must use Disable),
// keeps the dirty marker set on partial failure, and drops the session lock on
// return when this call acquired it.
func (l *Lifecycle) Restore(ctx context.Context) (err error) {
	// Restore is the crash/dirty-recovery undo, never a way to disarm a live
	// session: that would leave the SCM Running with interception off and the
	// resolver still up.  A running session must be stopped through Disable.
	if l.resolver() != nil {
		return ErrNotRunning
	}

	// A running service already holds the lock; only drop it when this call
	// acquired it, or a concurrent client could race the live session.
	acquired := l.lock == nil
	if err = l.acquire(); err != nil {
		return err
	}
	if acquired {
		defer l.release()
	}

	return l.restore(ctx)
}

// restore removes interception and clears the dirty marker.  It is the undo
// used by Restore, disable and the stop path, and is never called before an
// Enable — that would only open a boot-window leak.
func (l *Lifecycle) restore(ctx context.Context) (err error) {
	st, lErr := l.store.Load()
	if lErr != nil && !errors.Is(lErr, state.ErrNoState) {
		// A corrupt state file must not block cleanup (M2): undo any partial
		// interception, then quarantine the bad file and record a clean off
		// state so the next start can proceed.  If interception cannot be
		// proven down, stay fail-closed and surface the errors.
		if dErr := l.ic.Disable(ctx); dErr != nil {
			return errors.Join(lErr, dErr)
		}
		if errors.Is(lErr, state.ErrCorrupt) {
			if rErr := l.store.MarkClean(); rErr != nil {
				return errors.Join(lErr, rErr)
			}
			l.logger.WarnContext(ctx, "quarantined a corrupt state file", "err", lErr)

			return nil
		}

		return lErr
	}
	if err = l.ic.Disable(ctx); err != nil {
		return fmt.Errorf("restoring interception (state kept dirty): %w", err)
	}

	l.flushDNS(ctx)

	if lErr == nil && st.Dirty {
		// MarkClean records the off transition and drops the previous session's
		// leak verdict, so a stopped service cannot keep reporting one.
		return l.markClean()
	}

	return nil
}

// Startup readies a session: a running service always means protection is on,
// so the caller must Enable next, and the lock is retained for it.
//
// A crash leftover is left in place: it keeps DNS fail-closed until Enable
// rewrites our tagged rule.  A failed enable still disarms via the stop path.
func (l *Lifecycle) Startup(ctx context.Context) (err error) {
	return l.acquire()
}

// Run starts the resolver in the foreground without touching interception.
// It blocks until ctx is canceled.  Intended for dev and CI.
func (l *Lifecycle) Run(ctx context.Context) (err error) {
	if err = l.acquire(); err != nil {
		return err
	}
	defer l.release()

	res, err := l.startResolver(ctx)
	if err != nil {
		return err
	}

	l.logger.InfoContext(ctx, "resolver running", "listen", res.UDPAddrs())

	<-ctx.Done()

	return l.stopResolver(context.Background())
}

// Status returns the persisted state, or state.ErrNoState.  When interception
// is on and a live health result has been recorded, it overlays the latest
// health so upstream outages and recoveries appear without disk writes.
func (l *Lifecycle) Status() (st *state.State, err error) {
	st, err = l.store.Load()
	if err != nil || st == nil {
		return st, err
	}
	if st.Mode == state.ModeOn {
		if h := l.lastHealth.Load(); h != nil {
			cp := *h
			st.Health = &cp
		}
	}

	return st, nil
}

// Health runs the two-stage health check against the running resolver.  It
// returns ErrNotRunning when no resolver is up, and an error only when stage A
// fails (the local loopback listener is not ours or stopped answering).  A
// stage-B failure (upstream unreachable, e.g. internet down) updates the live
// health status and logs a warning without returning an error, so interception
// and filtering stay enabled across network outages.
func (l *Lifecycle) Health(ctx context.Context) error {
	res := l.resolver()
	if res == nil {
		return ErrNotRunning
	}

	hr := l.healthCheck(ctx, res)
	l.lastHealth.Store(toStateHealth(hr))

	if !hr.Ours {
		return fmt.Errorf("health check failed: %s", hr.Detail)
	}
	if !hr.OK {
		if l.upstreamDegraded.CompareAndSwap(false, true) {
			l.logger.WarnContext(ctx, "upstream health check failed; keeping protection enabled", "detail", hr.Detail)
		} else {
			l.logger.DebugContext(ctx, "upstream health check still failing", "detail", hr.Detail)
		}

		return nil
	}
	if l.upstreamDegraded.CompareAndSwap(true, false) {
		l.logger.InfoContext(ctx, "upstream health check recovered", "detail", hr.Detail)
	}

	return nil
}

// RefreshLists re-downloads the running resolver's filter lists and rebuilds
// its filter engine (SPEC §15.1).  It then flushes the OS DNS cache so a
// previously blocked answer does not outlive the refreshed lists.  It returns
// ErrNotRunning when no resolver is active.
func (l *Lifecycle) RefreshLists(ctx context.Context) (err error) {
	res := l.resolver()
	if res == nil {
		return ErrNotRunning
	}

	if err = res.RefreshLists(ctx); err != nil {
		return err
	}

	// The lists are already live; a failed ipconfig must not report the
	// refresh as failed (Enable treats the same failure as a warning).
	l.flushDNS(ctx)

	return nil
}

// ClearCache clears the running resolver's cache and the OS DNS cache.  A
// stopped resolver still gets the OS flush: there is no in-process cache to
// clear, and the Windows cache may hold an answer that predates a rule change.
func (l *Lifecycle) ClearCache(ctx context.Context) (err error) {
	if res := l.resolver(); res != nil {
		res.ClearCache()
	}

	return FlushDNS(ctx)
}

// PauseFiltering suspends the running resolver's filter stage for
// FilteringPauseDuration and flushes the OS cache, so an answer blocked just
// before the pause does not outlive it.  Interception stays on and queries keep
// resolving; only filtering is skipped.
func (l *Lifecycle) PauseFiltering(ctx context.Context) (err error) {
	res := l.resolver()
	if res == nil {
		return ErrNotRunning
	}

	// Invalidate any previous pause before starting a new one, so an old
	// expiry callback cannot resume this pause.
	l.stopPauseTimer()

	res.PauseFiltering(l.pauseDuration)
	l.schedulePauseExpiry(res)
	l.flushDNS(ctx)

	return nil
}

// ResumeFiltering turns the running resolver's filtering back on before the
// pause expires and flushes the OS cache, so an answer allowed during the
// pause does not outlive it.  Interception is untouched.
func (l *Lifecycle) ResumeFiltering(ctx context.Context) (err error) {
	res := l.resolver()
	if res == nil {
		return ErrNotRunning
	}

	l.stopPauseTimer()
	res.ResumeFiltering()
	l.flushDNS(ctx)

	return nil
}

// schedulePauseExpiry arranges the cache flush that automatic pause expiry
// needs.  The resolver stops filtering on its own by deadline; only the caches
// (the resolver's and the OS DNS cache) would otherwise keep an answer obtained
// during the pause.
func (l *Lifecycle) schedulePauseExpiry(res resolverHandle) {
	l.pauseMu.Lock()
	defer l.pauseMu.Unlock()

	l.pauseSeq++
	seq := l.pauseSeq
	l.pauseTimer = time.AfterFunc(l.pauseDuration, func() { l.expirePause(seq, res) })
}

// expirePause runs when a pause deadline passes.
func (l *Lifecycle) expirePause(seq uint64, res resolverHandle) {
	l.pauseMu.Lock()
	defer l.pauseMu.Unlock()

	if seq != l.pauseSeq {
		return
	}
	l.pauseTimer = nil
	res.ResumeFiltering()
	l.flushDNS(context.Background())
}

// stopPauseTimer cancels the pending expiry callback and invalidates one that
// has already started.  It waits for a running callback to finish, so the
// caller can safely shut the resolver down afterwards.
func (l *Lifecycle) stopPauseTimer() {
	l.pauseMu.Lock()
	defer l.pauseMu.Unlock()

	if l.pauseTimer != nil {
		l.pauseTimer.Stop()
		l.pauseTimer = nil
	}
	l.pauseSeq++
}

// RuntimeStats returns the live resolver counters for the sanitized status
// DTO.  It never takes the lifecycle lock, so a status read cannot block behind
// a slow reload, and it is safe while Enable/Disable swap the resolver.
func (l *Lifecycle) RuntimeStats() (queries, blocked uint64, pausedUntil time.Time) {
	res := l.resolver()
	if res == nil {
		return 0, 0, time.Time{}
	}

	s := res.Stats()

	return s.Queries, s.Blocked, s.PausedUntil
}

// resolverConfig builds the resolver configuration from the lifecycle config.
func (l *Lifecycle) resolverConfig() (cfg resolver.Config) {
	return resolver.Config{
		Logger:         l.logger,
		Upstreams:      l.upstreamsOrDefault(),
		Bootstrap:      l.bootstrapOrDefault(),
		Rules:          l.cfg.Rules,
		Filter:         l.cfg.Filter,
		Listen:         l.cfg.Listen,
		CacheSizeBytes: l.cfg.CacheSizeBytes,
		CacheDisabled:  l.cfg.CacheDisabled,

		FallbackUpstreams: l.cfg.FallbackUpstreams,
		FallbackBootstrap: l.cfg.FallbackBootstrap,
		FallbackProfile:   l.cfg.FallbackProfile,
		FailoverAfter:     l.cfg.FailoverAfter,
		FallbackTimeout:   l.cfg.FallbackTimeout,
	}
}

// healthCheck runs the two-stage health check against res.
func (l *Lifecycle) healthCheck(ctx context.Context, res resolverHandle) (r health.Result) {
	// Stage B sends a real name upstream, so its probe must outlast a
	// fallback-answered stall: that is a success, not an unreachable upstream.
	// FailoverAfter is a deadline only with a fallback; otherwise the bound is
	// the per-exchange upstream timeout.  The extra second is headroom.
	probe := l.cfg.FailoverAfter + time.Second
	if l.cfg.FallbackProfile != "" {
		probe += l.cfg.FallbackTimeout
	}
	if probe < health.DefaultTimeout {
		probe = health.DefaultTimeout
	}
	// Check runs stage A then B per address, so a dual-stack listener can use
	// close to two probe budgets under one context.
	c, cancel := context.WithTimeout(ctx, 2*probe+time.Second)
	defer cancel()

	return l.checkHealth(c, health.Target{
		Synthetic: res.SyntheticName(),
		UDPAddrs:  res.UDPAddrs(),
		Timeout:   probe,
	})
}

// stopResolver shuts the resolver down if running.
func (l *Lifecycle) stopResolver(ctx context.Context) (err error) {
	res := l.resolver()
	if res == nil {
		return nil
	}

	// A pause expiry callback must finish before the resolver is torn down.
	l.stopPauseTimer()

	err = res.Shutdown(ctx)
	l.setResolver(nil)
	l.lastHealth.Store(nil)
	l.upstreamDegraded.Store(false)

	return err
}

// markClean clears the dirty marker.  A missing state file is not an error, and
// MarkClean replaces a corrupt one with a clean off state.
func (l *Lifecycle) markClean() (err error) {
	err = l.store.MarkClean()
	if errors.Is(err, state.ErrNoState) {
		return nil
	}

	return err
}

// startResolver binds and starts the resolver, shutting it down if the bind
// succeeded but Start failed.  It leaves l.res set on success.
func (l *Lifecycle) startResolver(ctx context.Context) (res resolverHandle, err error) {
	res, err = l.newResolver(ctx, l.resolverConfig())
	if err != nil {
		return nil, err
	}
	if err = res.Start(ctx); err != nil {
		_ = res.Shutdown(ctx)

		return nil, err
	}
	l.setResolver(res)

	return res, nil
}

// resolver returns the current resolver, or nil when none is running.
func (l *Lifecycle) resolver() (res resolverHandle) {
	l.resMu.RLock()
	defer l.resMu.RUnlock()

	return l.res
}

// setResolver swaps the resolver pointer.
func (l *Lifecycle) setResolver(res resolverHandle) {
	l.resMu.Lock()
	l.res = res
	l.resMu.Unlock()
}

// acquire takes the single-instance lock, or is a no-op if already held.
func (l *Lifecycle) acquire() (err error) {
	if l.lock != nil {
		return nil
	}

	l.lock, err = state.AcquireLockSecure(state.LockPath(l.cfg.StatePath))

	return err
}

// release drops the single-instance lock.
func (l *Lifecycle) release() {
	if l.lock != nil {
		_ = l.lock.Release()
		l.lock = nil
	}
}

// flush flushes the OS DNS cache.  It is a no-op off Windows.
func (l *Lifecycle) flush(ctx context.Context) {
	if err := FlushDNS(ctx); err != nil {
		l.logger.WarnContext(ctx, "ipconfig /flushdns failed", "err", err)
	}
}

// upstreamsOrDefault returns the configured upstreams or the resolver default.
func (l *Lifecycle) upstreamsOrDefault() (ups []string) {
	if len(l.cfg.Upstreams) > 0 {
		return l.cfg.Upstreams
	}

	return []string{resolver.DefaultUpstream}
}

// bootstrapOrDefault returns the configured bootstrap or the default.  An
// explicit empty list is kept: it means no bootstrap (NextDNS Ultralow).
func (l *Lifecycle) bootstrapOrDefault() (b []string) {
	if l.cfg.Bootstrap != nil {
		return l.cfg.Bootstrap
	}

	return []string{resolver.DefaultBootstrap}
}

// interceptServers returns the resolver's bound loopback UDP hosts for the NRPT
// rule.  The rule has no port field (it always targets 53), so a listener on
// any other port must be refused instead of silently advertised as :53.
func interceptServers(res resolverHandle) (servers []string, err error) {
	for _, addr := range res.UDPAddrs() {
		host, port, sErr := net.SplitHostPort(addr)
		if sErr != nil {
			continue
		}
		ip, pErr := netip.ParseAddr(host)
		if pErr != nil || !ip.IsLoopback() {
			continue
		}
		if port != "53" {
			return nil, fmt.Errorf("listener %s is not on port 53; interception only supports port 53 (use the run command for a resolver-only custom port)", addr)
		}
		servers = append(servers, host)
	}
	if len(servers) == 0 {
		return nil, errors.New("no loopback listener on port 53 to intercept")
	}

	return servers, nil
}

// toStateHealth converts a health result for persistence.
func toStateHealth(r health.Result) (h *state.Health) {
	return &state.Health{
		Ours:   r.Ours,
		IPv4:   r.IPv4,
		IPv6:   r.IPv6,
		Detail: r.Detail,
	}
}
