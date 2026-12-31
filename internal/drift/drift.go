// Package drift implements interception drift detection and reconciliation
// (SPEC §4.6).
//
// NotifyIpInterfaceChange only fires on adapter up/down, so a registry watcher
// on the Tcpip/Tcpip6 interface keys plus a periodic reconcile loop compare the
// expected interception state with reality: re-apply on drift, or warn and
// auto-disable on persistent drift.  Conflicting NRPT rules (e.g. a VPN's) are
// surfaced as a warning, never fought.
//
// The decision logic is a pure function so it is fully testable off Windows.
package drift

import (
	"context"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/daika7ana/sigil-dns/internal/intercept"
)

// Defaults for the reconcile loop (SPEC §4.6 specifies 30-60 s).
const (
	defaultInterval    = 45 * time.Second
	defaultMaxAttempts = 3

	// defaultMaxHealthFails is how many consecutive post-enable health failures
	// disable interception.  One transient probe failure must not take the
	// service down.
	defaultMaxHealthFails = 3

	// maxProbeFails is how many consecutive probe errors stop supervision.
	// After that we cannot tell whether interception is still on, so the
	// service must stop rather than run blind.
	maxProbeFails = 3

	// bypassRetryIntervals spaces retries of a bypass-only exemption that could
	// not be applied.  It is best-effort, so keep the rate low.
	bypassRetryIntervals = 10
)

// State is an abstraction of the interception state used for comparisons.
type State struct {
	// Namespaces are the expected (or observed) NRPT namespaces, dot-free.
	Namespaces []string

	// Servers maps a namespace to its NameServers when that is part of the
	// expectation (the catch-all). A namespace absent from the map is not
	// compared.
	Servers map[string][]string

	// NRPTConflicts are foreign equal-or-more-specific NRPT rules.
	NRPTConflicts []string

	// NRPTOurs is true when our NRPT rule is present.
	NRPTOurs bool
}

// Decision is the outcome of comparing expected and actual state.
type Decision int

// Decisions.
const (
	// DecisionOK means the state matches.
	DecisionOK Decision = iota

	// DecisionApply means drift was detected and interception must be re-applied.
	DecisionApply

	// DecisionConflict means a foreign rule conflicts; warn, do not fight.
	DecisionConflict
)

// Decide compares the expected state with the actual state.  It is pure.
//
//   - any expected namespace missing from the actual rules -> DecisionApply,
//     before the conflict check so a foreign rule never masks a missing one;
//   - a foreign NRPT rule conflicts only when we rely on NRPT -> DecisionConflict;
//   - otherwise -> DecisionOK.
func Decide(expected, actual State) (d Decision) {
	if expectedMissing(expected, actual) {
		return DecisionApply
	}

	if expected.NRPTOurs && actual.NRPTOurs && len(actual.NRPTConflicts) > 0 {
		return DecisionConflict
	}

	return DecisionOK
}

// namespaceKey normalizes an NRPT namespace to its dot-free comparison key.
// DNS names compare case-insensitively.
func namespaceKey(ns string) string { return intercept.NormalizeNamespace(ns) }

// expectedNamespaces is the catch-all plus every bypass namespace, deduped and
// normalized for comparison with the observed rule set.
func expectedNamespaces(bypass []string) (out []string) {
	seen := map[string]bool{"": true}
	out = append(out, "") // the catch-all "."

	for _, domain := range bypass {
		ns := intercept.NRPTNamespace(domain)
		if ns == "" {
			continue
		}
		key := namespaceKey(ns)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, key)
	}

	return out
}

// expectedMissing reports whether the actual rule set differs from expected:
// a missing expected namespace, a stale extra "Sigil DNS" rule, or a
// catch-all with the wrong name servers all count as drift.
func expectedMissing(expected, actual State) bool {
	if len(expected.Namespaces) == 0 {
		// Legacy callers only set the boolean.
		return expected.NRPTOurs && !actual.NRPTOurs
	}

	want := make(map[string]bool, len(expected.Namespaces))
	for _, ns := range expected.Namespaces {
		want[namespaceKey(ns)] = true
	}
	present := make(map[string]bool, len(actual.Namespaces))
	for _, ns := range actual.Namespaces {
		key := namespaceKey(ns)
		present[key] = true

		if !want[key] {
			// Our own stale rule (e.g. a removed bypass exemption).
			return true
		}
	}
	for key := range want {
		if !present[key] {
			return true
		}
	}

	for ns, servers := range expected.Servers {
		if !sameServers(servers, actual.Servers[namespaceKey(ns)]) {
			return true
		}
	}

	return false
}

// sameServers compares two name-server lists as canonical-IP sets.  Windows may
// reformat IPv6 literals, so parse before comparing; non-IP strings fall back
// to case-insensitive text.
func sameServers(want, got []string) bool {
	a := make(map[string]struct{}, len(want))
	for _, s := range want {
		a[canonServer(s)] = struct{}{}
	}
	b := make(map[string]struct{}, len(got))
	for _, s := range got {
		b[canonServer(s)] = struct{}{}
	}
	if len(a) != len(b) {
		return false
	}
	for s := range a {
		if _, ok := b[s]; !ok {
			return false
		}
	}

	return true
}

func canonServer(s string) string {
	s = strings.TrimSpace(s)
	if ip, err := netip.ParseAddr(s); err == nil {
		return ip.String()
	}

	return strings.ToLower(s)
}

// catchAllMissing reports whether the expected catch-all (key "") is absent
// from the actual rules or points at the wrong name servers.  A catch-all
// mismatch is a protection failure, so it drives strikes and auto-disable.
func catchAllMissing(expected, actual State) bool {
	if len(expected.Namespaces) == 0 {
		return expected.NRPTOurs && !actual.NRPTOurs
	}

	wants := false
	for _, ns := range expected.Namespaces {
		if namespaceKey(ns) == "" {
			wants = true

			break
		}
	}
	if !wants {
		return false
	}

	present := false
	for _, ns := range actual.Namespaces {
		if namespaceKey(ns) == "" {
			present = true

			break
		}
	}
	if !present {
		return true
	}
	if servers, ok := expected.Servers[""]; ok {
		return !sameServers(servers, actual.Servers[""])
	}

	return false
}

// Observation is what a Prober reports: the expected state and the observed one.
type Observation struct {
	Expected State
	Actual   State
}

// Prober observes the current interception state.
type Prober interface {
	Probe(ctx context.Context) (obs Observation, err error)
}

// Applier re-applies interception on drift.
type Applier interface {
	Apply(ctx context.Context) (err error)
}

// Disabler turns interception off (used on persistent drift).
type Disabler interface {
	Disable(ctx context.Context) (err error)
}

// Options configures a Reconciler.
type Options struct {
	Prober      Prober
	Applier     Applier
	Disabler    Disabler
	Logger      *slog.Logger
	Interval    time.Duration
	MaxAttempts int

	// OnDisable runs after the auto-disable attempt on persistent drift so the
	// service host can stop (a running service is never left unprotected).
	OnDisable func()

	// Health probes the running resolver (when interception is on).  Consecutive
	// local-listener (stage-A) failures auto-disable like persistent drift: a
	// bound but wedged resolver would otherwise be a silent system-wide outage
	// reported as healthy.  Upstream-only outages are non-fatal and must return
	// nil so interception and filtering stay enabled when the internet is down.
	Health func(ctx context.Context) error
}

// Reconciler periodically compares expected and actual interception state and
// reconciles drift.  It also exposes Start/Stop so it can be a service Watcher.
type Reconciler struct {
	prober      Prober
	applier     Applier
	disabler    Disabler
	health      func(ctx context.Context) error
	logger      *slog.Logger
	interval    time.Duration
	maxAttempts int
	onDisable   func()

	// maxHealthFails is how many consecutive health failures auto-disable; it
	// is a field so tests can shrink it.
	maxHealthFails int

	// healthFails counts consecutive health-check failures.  reconcile is
	// serialized, so no lock is needed.
	healthFails int

	// probeFails counts consecutive probe errors.  Same serialization.
	probeFails int

	// bypassRetryAt is when a failed bypass-only re-apply may be retried.  A
	// permanently rejected exemption is best-effort and must never auto-disable
	// protection, but one transient failure must not freeze it until restart.
	bypassRetryAt    time.Time
	bypassRetryDelay time.Duration

	mu     sync.Mutex
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// NewReconciler returns a Reconciler for opts.
func NewReconciler(opts Options) (r *Reconciler) {
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default().With("component", "drift")
	}

	interval := opts.Interval
	if interval <= 0 {
		interval = defaultInterval
	}

	maxAttempts := opts.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = defaultMaxAttempts
	}

	return &Reconciler{
		prober:           opts.Prober,
		applier:          opts.Applier,
		disabler:         opts.Disabler,
		health:           opts.Health,
		logger:           logger,
		interval:         interval,
		maxAttempts:      maxAttempts,
		onDisable:        opts.OnDisable,
		maxHealthFails:   defaultMaxHealthFails,
		bypassRetryDelay: bypassRetryIntervals * interval,
	}
}

// Run reconciles immediately and then on every tick or nudge, until ctx is
// canceled.  It returns nil when it stops, including after auto-disabling on
// persistent drift.
func (r *Reconciler) Run(ctx context.Context, nudge <-chan struct{}) (err error) {
	ticker := time.NewTicker(r.interval)
	defer ticker.Stop()

	attempts := 0
	for {
		if r.reconcile(ctx, &attempts) {
			return nil
		}

		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		case <-nudge:
		}
	}
}

// reconcile performs one comparison and its action.  It returns true when the
// loop should stop (persistent drift, after auto-disabling).
func (r *Reconciler) reconcile(ctx context.Context, attempts *int) (stop bool) {
	if r.prober == nil {
		// No platform hooks (e.g. a non-Windows build): nothing to reconcile.
		return false
	}

	obs, err := r.prober.Probe(ctx)
	if err != nil {
		r.probeFails++
		if r.probeFails < maxProbeFails {
			r.logger.WarnContext(ctx, "drift probe failed", "err", err, "consecutive", r.probeFails)

			return false
		}

		// A persistent probe failure means supervision is blind: it cannot
		// tell whether interception is still on.  Stop the service so the
		// stop path restores interception (a failing probe may not even know
		// what to disable).
		r.logger.ErrorContext(ctx, "drift probe failing persistently; stopping supervision",
			"consecutive", r.probeFails, "err", err)

		if r.onDisable != nil {
			r.onDisable()
		}

		return true
	}

	r.probeFails = 0

	switch Decide(obs.Expected, obs.Actual) {
	case DecisionOK:
		if *attempts > 0 {
			r.logger.InfoContext(ctx, "drift resolved")
		}
		*attempts = 0
		r.bypassRetryAt = time.Time{}

		if r.checkHealth(ctx, obs) {
			return true
		}

	case DecisionConflict:
		r.logger.WarnContext(ctx,
			"conflicting NRPT rule detected; not fighting it (VPN/other DNS tool)",
			"rules", obs.Actual.NRPTConflicts,
		)

		// A VPN catch-all must not hide a wedged resolver.
		if r.checkHealth(ctx, obs) {
			return true
		}

	case DecisionApply:
		return r.repair(ctx, obs, attempts)
	}

	return false
}

// repair re-applies interception, re-probes, and escalates persistent drift.
// It returns true when the loop should stop.
func (r *Reconciler) repair(ctx context.Context, obs Observation, attempts *int) (stop bool) {
	// Only a bypass exemption is missing and it failed recently: it is
	// best-effort, so never retry into the auto-disable path before the
	// backoff expires.
	if !catchAllMissing(obs.Expected, obs.Actual) &&
		!r.bypassRetryAt.IsZero() && time.Now().Before(r.bypassRetryAt) {
		r.logger.WarnContext(ctx,
			"bypass exemption missing; not retrying until rules are clean",
			"expected", obs.Expected.Namespaces, "actual", obs.Actual.Namespaces,
		)

		return false
	}

	r.logger.WarnContext(ctx, "interception drift detected; re-applying", "attempt", *attempts+1,
		"expected", obs.Expected.Namespaces, "actual", obs.Actual.Namespaces,
		"expected_servers", obs.Expected.Servers, "actual_servers", obs.Actual.Servers)

	if r.applier != nil {
		if aErr := r.applier.Apply(ctx); aErr != nil {
			r.logger.ErrorContext(ctx, "re-apply failed", "err", aErr)
		}
	}

	// A strike is a re-apply that did not stick, so probe again instead of
	// counting the detection: only the third failed re-apply disables.
	after, pErr := r.prober.Probe(ctx)
	if pErr != nil {
		r.logger.WarnContext(ctx, "drift re-probe failed", "err", pErr)

		return false
	}

	switch Decide(after.Expected, after.Actual) {
	case DecisionOK:
		*attempts = 0
		r.bypassRetryAt = time.Time{}

	case DecisionApply:
		if !catchAllMissing(after.Expected, after.Actual) {
			r.logger.WarnContext(ctx,
				"bypass exemption could not be applied; catch-all protection is active",
				"expected", after.Expected.Namespaces, "actual", after.Actual.Namespaces,
			)
			r.bypassRetryAt = time.Now().Add(r.bypassRetryDelay)
			*attempts = 0

			return false
		}

		*attempts++

		if *attempts < r.maxAttempts {
			r.logger.WarnContext(ctx, "drift persists after re-apply", "attempts", *attempts,
				"expected", after.Expected.Namespaces, "actual", after.Actual.Namespaces,
				"expected_servers", after.Expected.Servers, "actual_servers", after.Actual.Servers)

			return false
		}

		r.logger.ErrorContext(ctx,
			"persistent drift; auto-disabling interception",
			"attempts", *attempts,
			"expected", after.Expected.Namespaces, "actual", after.Actual.Namespaces,
			"expected_servers", after.Expected.Servers, "actual_servers", after.Actual.Servers,
		)

		if r.disabler != nil {
			if dErr := r.disabler.Disable(ctx); dErr != nil {
				// Do not stop with interception still active: that would
				// leave DNS pointed at a dead resolver.  Keep the service
				// up and retry from a clean attempt count.
				r.logger.ErrorContext(ctx, "auto-disable failed; keeping service up", "err", dErr)
				*attempts = 0

				return false
			}
		}

		if r.onDisable != nil {
			r.onDisable()
		}

		return true
	}

	return false
}

// checkHealth probes the running resolver while interception is on and reports
// whether the loop must stop: maxHealthFails consecutive failures auto-disable
// like persistent drift.  A nil Health or an off observation (no expected
// namespaces) is a no-op.
func (r *Reconciler) checkHealth(ctx context.Context, obs Observation) (stop bool) {
	if r.health == nil || len(obs.Expected.Namespaces) == 0 {
		return false
	}

	if hErr := r.health(ctx); hErr != nil {
		r.healthFails++
		r.logger.WarnContext(ctx, "resolver health check failed", "err", hErr, "consecutive", r.healthFails)

		if r.healthFails < r.maxHealthFails {
			return false
		}

		r.logger.ErrorContext(ctx, "resolver unhealthy; auto-disabling interception",
			"consecutive", r.healthFails, "err", hErr)

		if r.disabler != nil {
			if dErr := r.disabler.Disable(ctx); dErr != nil {
				// Never stop with interception pointing at a wedged resolver:
				// keep the service up and start counting again.
				r.logger.ErrorContext(ctx, "auto-disable failed; keeping service up", "err", dErr)
				r.healthFails = 0

				return false
			}
		}

		if r.onDisable != nil {
			r.onDisable()
		}

		return true
	}

	r.healthFails = 0

	return false
}

// Start launches the reconcile loop and the registry watcher in the background.
func (r *Reconciler) Start() {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.cancel != nil {
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel

	nudge := make(chan struct{}, 1)

	r.wg.Add(2)
	go func() {
		defer r.wg.Done()
		_ = r.Run(ctx, nudge)
	}()
	go func() {
		defer r.wg.Done()
		watchRegistry(ctx, nudge)
	}()
}

// Stop stops the reconcile loop and the registry watcher.
func (r *Reconciler) Stop() {
	r.mu.Lock()
	cancel := r.cancel
	r.cancel = nil
	r.mu.Unlock()

	if cancel == nil {
		return
	}

	cancel()
	r.wg.Wait()
}
