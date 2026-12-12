// Package resolver owns the embedded dnsproxy Proxy: it binds the loopback
// listeners, carries the upstream configuration, and answers DNS over plain
// UDP/TCP on 127.0.0.1:53 and [::1]:53.
package resolver

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"github.com/AdguardTeam/dnsproxy/proxy"
	"github.com/AdguardTeam/dnsproxy/upstream"
	"github.com/c2h5oh/datasize"
	"github.com/daika7ana/sigil-dns/internal/filter"
	"github.com/miekg/dns"
)

// Defaults for the walking skeleton.
const (
	// DefaultUpstream is ControlD's free unfiltered endpoint; it needs no
	// account id.
	DefaultUpstream = "https://freedns.controld.com/p0"

	// DefaultBootstrap is ControlD's free IPv4 bootstrap address.
	DefaultBootstrap = "76.76.2.11:53"

	// DefaultCacheSizeBytes is 16 MiB.
	DefaultCacheSizeBytes = 16 << 20

	// ProbeIPv4 is answered for synthetic-name A queries.
	ProbeIPv4 = "192.0.2.53"

	// ProbeIPv6 is answered for synthetic-name AAAA queries.
	ProbeIPv6 = "2001:db8::53"

	// upstreamTimeout bounds one upstream exchange.  Kept short so a dead or
	// blackholed primary reaches the fallback promptly.
	upstreamTimeout = 5 * time.Second

	// Boot settling blackholes the primary for seconds; right after start a
	// stalled primary must cost seconds, not the full failover budget.
	startupFailoverAfter  = 3 * time.Second
	startupFailoverWindow = 60 * time.Second
)

// defaultListen is the dual-stack loopback listener set.
var defaultListen = []string{"127.0.0.1:53", "[::1]:53"}

// newUpstream and newBootstrapResolver are the constructors.  They are variables
// so tests can observe that a failed construction closes everything it built.
var (
	newUpstream          = upstream.AddressToUpstream
	newBootstrapResolver = upstream.NewUpstreamResolver
)

// Block-response modes for filtering.
const (
	// BlockResponseZero answers blocked A/AAAA queries with 0.0.0.0 and ::.
	BlockResponseZero = "0.0.0.0"

	// BlockResponseNXDOMAIN answers blocked queries with NXDOMAIN.
	BlockResponseNXDOMAIN = "nxdomain"

	// DefaultBlockTTL is the default TTL for hand-built filtered responses.
	DefaultBlockTTL uint32 = 3600
)

// FilterConfig configures DNS filtering.
type FilterConfig struct {
	BlockResponse string
	Lists         []filter.List
	TTL           uint32
	Enabled       bool
}

// Rule is a per-domain routing rule (dnsmasq style).  Domains use the dnsmasq
// conventions: an empty string means unqualified (single-label) names only, a
// "*.sub.domain" entry matches subdomains but not the base domain, and an
// Upstream of "#" excludes the domains from any reserved upstream so they fall
// back to the default pool.
type Rule struct {
	Domains  []string
	Upstream string
}

// Config configures a Resolver.
type Config struct {
	Logger         *slog.Logger
	Upstreams      []string
	Bootstrap      []string
	Rules          []Rule
	Filter         FilterConfig
	Listen         []string
	CacheSizeBytes int
	CacheDisabled  bool

	// FallbackUpstreams answer queries when the main upstreams time out or
	// fail.  They use FallbackBootstrap for hostname resolution.
	FallbackUpstreams []string
	FallbackBootstrap []string

	// FallbackProfile is the fallback profile's name, used only in the log
	// line.
	FallbackProfile string
	// FailoverAfter bounds the active profile's exchange, retries included; 0
	// means no deadline.
	FailoverAfter time.Duration
	// FallbackTimeout bounds the fallback profile's exchange in total; 0 means
	// the existing upstreamTimeout (5s).
	FallbackTimeout time.Duration
}

// filterState is the atomically-swappable filtering state.
type filterState struct {
	engine        *filter.Engine
	blockResponse string
	ttl           uint32
}

// Resolver is a running (or startable) loopback DNS resolver.
type Resolver struct {
	logger            *slog.Logger
	upstreamConf      *proxy.UpstreamConfig
	fallbackConf      *proxy.UpstreamConfig
	handler           *probeHandler
	proxy             *proxy.Proxy
	bootstrap         []*upstream.UpstreamResolver
	fallbackBootstrap []*upstream.UpstreamResolver
	filterState       atomic.Pointer[filterState]
	filterCfg         FilterConfig
	listen            []string
	stats             *stats
	cacheSize         int
	cacheDisabled     bool
	fallbackLim       *upstreamLimiter
}

// New builds a Resolver.  It creates the upstreams but does not bind anything
// until Start is called.  ctx bounds the initial filter-list download, so a
// canceled start or reload does not wait for the fetch timeout.
func New(ctx context.Context, cfg Config) (r *Resolver, err error) {
	// Same guard as the startup failover cap: only a fallback-configured
	// resolver treats boot-window upstream errors as info.
	var startupLog time.Duration
	if len(cfg.FallbackUpstreams) > 0 && cfg.FailoverAfter > 0 {
		startupLog = startupFailoverWindow
	}
	r = &Resolver{
		logger:        quietUpstreamErrors(loggerOrDefault(cfg.Logger), startupLog),
		filterCfg:     cfg.Filter,
		listen:        cfg.Listen,
		stats:         &stats{},
		cacheSize:     cfg.CacheSizeBytes,
		cacheDisabled: cfg.CacheDisabled,
		fallbackLim:   newUpstreamLimiter(time.Now),
	}
	if len(r.listen) == 0 {
		r.listen = defaultListen
	}
	if r.cacheSize <= 0 {
		r.cacheSize = DefaultCacheSizeBytes
	}

	upstreamAddrs := cfg.Upstreams
	if len(upstreamAddrs) == 0 {
		upstreamAddrs = []string{DefaultUpstream}
	}

	opts := &upstream.Options{
		Logger:  r.logger,
		Timeout: upstreamTimeout,
	}

	// Build one plain-DNS resolver per bootstrap address and combine them in
	// parallel, so dual-stack bootstrap lists work.
	boots, err := newBootstrapResolvers(cfg.Bootstrap)
	if err != nil {
		return nil, err
	}
	r.bootstrap = boots
	if len(boots) > 0 {
		opts.Bootstrap = parallelResolvers(boots)
	}

	var ups []upstream.Upstream
	// A configured fallback makes FailoverAfter a per-query deadline on the
	// shared handler context; the wrapper is what makes a plain upstream honor
	// it, since dnsproxy retries a timed-out exchange with a fresh timeout.
	wrapFailover := len(cfg.FallbackUpstreams) > 0 && cfg.FailoverAfter > 0
	for _, addr := range upstreamAddrs {
		u, uErr := newUpstream(addr, opts)
		if uErr != nil {
			if u != nil {
				_ = u.Close()
			}
			closeUpstreams(ups)
			_ = r.closeBootstrap()

			return nil, fmt.Errorf("creating upstream %q: %w", addr, uErr)
		}
		if wrapFailover {
			u = &boundedUpstream{Upstream: u}
		}
		ups = append(ups, u)
	}

	r.upstreamConf = &proxy.UpstreamConfig{Upstreams: ups}

	// The fallback profile answers only when every main upstream fails; it is
	// resolved with its own bootstrap so the two profiles never couple.
	if len(cfg.FallbackUpstreams) > 0 {
		fBoots, fErr := newBootstrapResolvers(cfg.FallbackBootstrap)
		if fErr != nil {
			closeUpstreams(ups)
			_ = r.closeBootstrap()

			return nil, fmt.Errorf("fallback: %w", fErr)
		}
		r.fallbackBootstrap = fBoots

		fOpts := &upstream.Options{Logger: r.logger, Timeout: upstreamTimeout}
		if cfg.FallbackTimeout > 0 {
			fOpts.Timeout = cfg.FallbackTimeout
		}
		if len(fBoots) > 0 {
			fOpts.Bootstrap = parallelResolvers(fBoots)
		}

		var fUps []upstream.Upstream
		// Key by profile only; the URL, resolver id and query name never reach
		// the log (SPEC §15.2/§15.3).
		onFallback := func(d time.Duration) {
			key := "fallback used\x00" + cfg.FallbackProfile
			if suppressed, emit := r.fallbackLim.allow(key); emit {
				attrs := []any{"fallback_profile", cfg.FallbackProfile, "duration", d}
				if suppressed > 0 {
					attrs = append(attrs, slog.Int64("suppressed", suppressed))
				}
				r.logger.Info("fallback used", attrs...)
			}
		}
		for _, addr := range cfg.FallbackUpstreams {
			u, uErr := newUpstream(addr, fOpts)
			if uErr != nil {
				if u != nil {
					_ = u.Close()
				}
				closeUpstreams(fUps)
				closeUpstreams(ups)
				_ = r.closeBootstrap()
				_ = r.closeFallbackBootstrap()

				return nil, fmt.Errorf("fallback: creating upstream %q: %w", addr, uErr)
			}
			fUps = append(fUps, &boundedUpstream{
				Upstream:  u,
				timeout:   cfg.FallbackTimeout,
				onSuccess: onFallback,
			})
		}

		r.fallbackConf = &proxy.UpstreamConfig{Upstreams: fUps}
	}

	if len(cfg.Rules) > 0 {
		var rulesConf *proxy.UpstreamConfig
		rulesConf, err = parseRules(cfg.Rules, opts)
		if err != nil {
			_ = r.closeBuiltUpstreams()
			_ = r.closeBootstrap()
			_ = r.closeFallbackBootstrap()

			return nil, err
		}

		// Rule upstreams get the same budget as the default ones; otherwise a
		// plain rule server retries past FailoverAfter.
		if wrapFailover {
			for _, m := range []map[string][]upstream.Upstream{
				rulesConf.DomainReservedUpstreams,
				rulesConf.SpecifiedDomainUpstreams,
			} {
				for domain, ups := range m {
					for i := range ups {
						ups[i] = &boundedUpstream{Upstream: ups[i]}
					}
					m[domain] = ups
				}
			}
		}

		// Rules are fixed for the resolver's lifetime; a rule change means a
		// restart, so there is no live cache to flush here.
		r.upstreamConf.DomainReservedUpstreams = rulesConf.DomainReservedUpstreams
		r.upstreamConf.SpecifiedDomainUpstreams = rulesConf.SpecifiedDomainUpstreams
		r.upstreamConf.SubdomainExclusions = rulesConf.SubdomainExclusions
	}

	r.handler = &probeHandler{
		synthetic:     SyntheticName(),
		state:         &r.filterState,
		stats:         r.stats,
		failoverAfter: cfg.FailoverAfter,
		hasFallback:   len(cfg.FallbackUpstreams) > 0,
		startedAt:     time.Now(),
	}
	if cfg.Filter.Enabled && len(cfg.Filter.Lists) > 0 {
		if err = r.reloadFilter(ctx, cfg.Filter); err != nil {
			_ = r.closeBuiltUpstreams()
			_ = r.closeBootstrap()
			_ = r.closeFallbackBootstrap()

			return nil, err
		}
	}

	return r, nil
}

// RefreshLists re-downloads the configured filter lists, rebuilds the filter
// engine, and clears the resolver cache.  It is safe when filtering is
// disabled: reloadFilter then clears the filter state and the cache.
func (r *Resolver) RefreshLists(ctx context.Context) (err error) {
	return r.reloadFilter(ctx, r.filterCfg)
}

// reloadFilter loads the lists and swaps in a new filter state.
func (r *Resolver) reloadFilter(ctx context.Context, fc FilterConfig) (err error) {
	if !fc.Enabled || len(fc.Lists) == 0 {
		if fc.Enabled {
			r.logger.WarnContext(ctx, "filtering is enabled but no list is enabled; nothing will be blocked")
		}
		r.setFilterState(nil)
		r.ClearCache()

		return nil
	}

	raw, err := filter.LoadAll(ctx, fc.Lists)
	if err != nil {
		if len(raw) == 0 {
			return fmt.Errorf("loading filter lists: %w", err)
		}
		r.logger.WarnContext(ctx, "some filter lists failed to load", "err", err)
	}
	if len(raw) == 0 {
		r.setFilterState(nil)
		r.ClearCache()

		return nil
	}

	ttl := fc.TTL
	if ttl == 0 {
		ttl = DefaultBlockTTL
	}

	eng, err := filter.New(raw)
	if err != nil {
		return fmt.Errorf("building filter engine: %w", err)
	}

	r.setFilterState(&filterState{
		engine:        eng,
		blockResponse: fc.BlockResponse,
		ttl:           ttl,
	})
	r.ClearCache()

	return nil
}

// setFilterState swaps in st, closing the previous engine.  Reload is expected
// to be called while idle; a request in flight may briefly use the old engine.
func (r *Resolver) setFilterState(st *filterState) {
	old := r.filterState.Swap(st)
	if old != nil && old.engine != nil {
		_ = old.engine.Close()
	}
}

// closeUpstreams closes a partially built upstream list.
func closeUpstreams(ups []upstream.Upstream) {
	for _, u := range ups {
		_ = u.Close()
	}
}

// closeBuiltUpstreams closes the upstream configurations New built.  It is used
// when construction fails, and by Shutdown when no proxy owns them; the proxy
// path closes them itself.
func (r *Resolver) closeBuiltUpstreams() (err error) {
	var errs []error
	if r.upstreamConf != nil {
		errs = append(errs, r.upstreamConf.Close())
		r.upstreamConf = nil
	}
	if r.fallbackConf != nil {
		errs = append(errs, r.fallbackConf.Close())
		r.fallbackConf = nil
	}

	return errors.Join(errs...)
}

// newBootstrapResolvers creates one plain-DNS resolver per bootstrap address,
// closing any earlier ones on failure.
func newBootstrapResolvers(addrs []string) (boots []*upstream.UpstreamResolver, err error) {
	for _, addr := range addrs {
		boot, bErr := newBootstrapResolver(addr, nil)
		if bErr != nil {
			// A rejected address can still return a usable upstream; dnsproxy
			// makes closing it the caller's responsibility.
			if boot != nil {
				_ = boot.Close()
			}
			_ = closeBootstrapResolvers(boots)

			return nil, fmt.Errorf("creating bootstrap resolver %q: %w", addr, bErr)
		}
		boots = append(boots, boot)
	}

	return boots, nil
}

// parallelResolvers adapts concrete bootstrap resolvers to the parallel
// resolver dnsproxy expects.
func parallelResolvers(boots []*upstream.UpstreamResolver) (p upstream.ParallelResolver) {
	for _, b := range boots {
		p = append(p, b)
	}

	return p
}

// parseRules converts structured rules into a proxy.UpstreamConfig holding only
// the per-domain upstreams.  The maps are built by dnsproxy's own dnsmasq
// parser (proxy.ParseUpstreamsConfig, exported in v0.86.0), so the matching
// semantics — more-specific-wins, //, *.sub.domain, and # exclusions — are
// exactly dnsproxy's.
func parseRules(rules []Rule, opts *upstream.Options) (conf *proxy.UpstreamConfig, err error) {
	lines, err := rulesToLines(rules)
	if err != nil {
		return nil, err
	}

	conf, err = proxy.ParseUpstreamsConfig(lines, opts)
	if err != nil {
		if conf != nil {
			_ = conf.Close()
		}

		return nil, fmt.Errorf("parsing per-domain rules: %w", err)
	}

	if len(conf.Upstreams) > 0 {
		// Every generated line carries a domain list, so this cannot happen;
		// fail loudly rather than silently add a default upstream.
		_ = conf.Close()

		return nil, errors.New("internal error: per-domain rule without domains")
	}

	return conf, nil
}

// ValidateRuleUpstream reports whether u is a per-domain upstream the dnsproxy
// parser accepts.  It parses one synthetic rule with zero options, the same
// configuration parseRules gets for a bootstrap-free profile.  Whitespace is
// rejected: dnsproxy splits an upstream on spaces (strings.Fields), so
// "tls://1.1.1.1 tls://1.0.0.1" would silently become two load-balanced
// upstreams.  The error is static, so no URL can leak into a caller-visible
// message.
func ValidateRuleUpstream(u string) (err error) {
	if strings.ContainsAny(u, " \t\r\n") {
		return errors.New("invalid per-domain upstream")
	}
	if strings.TrimSpace(u) == "" {
		return errors.New("invalid per-domain upstream")
	}

	conf, parseErr := proxy.ParseUpstreamsConfig(
		[]string{"[/sigildns-validate.invalid/]" + u},
		&upstream.Options{},
	)
	if conf != nil {
		_ = conf.Close()
	}
	if parseErr != nil {
		return errors.New("invalid per-domain upstream")
	}

	return nil
}

// ValidateRuleDomain reports whether d is a per-domain rule domain the dnsproxy
// parser accepts.  It runs the same parser parseRules runs at reload, so a
// value that passes here cannot fail later at resolver construction (which
// would stop the service, per the fail-closed invariant).  The error is
// static, so no value can leak into a caller-visible message.
func ValidateRuleDomain(d string) (err error) {
	d = strings.TrimSuffix(strings.TrimSpace(d), ".")
	if d == "" {
		// The documented unqualified form (also written ".").
		return nil
	}

	conf, parseErr := proxy.ParseUpstreamsConfig(
		[]string{"[/" + d + "/]udp://192.0.2.1"},
		&upstream.Options{},
	)
	if conf != nil {
		_ = conf.Close()
	}
	if parseErr != nil {
		return errors.New("invalid per-domain domain")
	}

	return nil
}

// rulesToLines renders structured rules in dnsmasq syntax:
// "[/domain1/domain2/]upstream".  An empty domain entry becomes the unqualified
// (//) form; a "#" upstream is an exclusion.
func rulesToLines(rules []Rule) (lines []string, err error) {
	for i, rule := range rules {
		if strings.TrimSpace(rule.Upstream) == "" {
			return nil, fmt.Errorf("rule %d: empty upstream", i)
		}
		if len(rule.Domains) == 0 {
			return nil, fmt.Errorf("rule %d: no domains", i)
		}

		domains := make([]string, len(rule.Domains))
		for j, d := range rule.Domains {
			if strings.Contains(d, "/") {
				return nil, fmt.Errorf("rule %d: domain %q contains %q", i, d, "/")
			}
			// Accept both "example.com" and "example.com.".
			domains[j] = strings.TrimSuffix(strings.TrimSpace(d), ".")
		}

		lines = append(lines, "[/"+strings.Join(domains, "/")+"/]"+rule.Upstream)
	}

	return lines, nil
}

// SyntheticName returns a per-process random name that only this resolver's
// handler answers.  It proves a loopback endpoint is ours, not another process.
func (r *Resolver) SyntheticName() (name string) { return r.handler.synthetic }

// SyntheticName generates a fresh random probe name.
func SyntheticName() (name string) { return rand.Text() + ".sigildns-probe.invalid." }

// Start binds the listeners and begins serving.  If the dual-stack listen set
// fails (e.g. IPv6 is disabled), it retries IPv4-only so enabling is not
// aborted by a ::1 bind failure.
func (r *Resolver) Start(ctx context.Context) (err error) {
	p, err := r.build(r.listen)
	if err == nil {
		err = p.Start(ctx)
	}
	if err != nil {
		if v4 := ipv4Addrs(r.listen); len(v4) != 0 && len(v4) != len(r.listen) {
			r.logger.WarnContext(ctx, "dual-stack bind failed, retrying IPv4-only", "err", err)

			var p4 *proxy.Proxy
			p4, err = r.build(v4)
			if err == nil {
				err = p4.Start(ctx)
			}
			if err == nil {
				r.proxy = p4

				return nil
			}
		}

		return fmt.Errorf(
			"binding DNS listeners on %v (another process may hold port 53, "+
				"e.g. Windows ICS/SharedAccess from Hyper-V/WSL/Docker): %w",
			r.listen, err,
		)
	}

	r.proxy = p

	return nil
}

// build constructs a Proxy for the given listen addresses, sharing upstreams.
func (r *Resolver) build(addrs []string) (p *proxy.Proxy, err error) {
	udp, tcp, err := parseAddrs(addrs)
	if err != nil {
		return nil, err
	}

	return proxy.New(&proxy.Config{
		Logger:         r.logger,
		UDPListenAddr:  udp,
		TCPListenAddr:  tcp,
		UpstreamConfig: r.upstreamConf,
		Fallbacks:      r.fallbackConf,
		RequestHandler: r.handler,
		CacheEnabled:   !r.cacheDisabled,
		CacheSizeBytes: datasize.ByteSize(r.cacheSize),
		// Ask validating upstreams for AD/RRSIGs; sigildns does not validate itself.
		DNSSECEnabled: true,
	})
}

// parseAddrs resolves host:port strings into UDP and TCP listen addresses.
func parseAddrs(addrs []string) (udp []*net.UDPAddr, tcp []*net.TCPAddr, err error) {
	for _, a := range addrs {
		u, uErr := net.ResolveUDPAddr("udp", a)
		if uErr != nil {
			return nil, nil, fmt.Errorf("resolving UDP addr %q: %w", a, uErr)
		}
		t, tErr := net.ResolveTCPAddr("tcp", a)
		if tErr != nil {
			return nil, nil, fmt.Errorf("resolving TCP addr %q: %w", a, tErr)
		}

		udp = append(udp, u)
		tcp = append(tcp, t)
	}

	return udp, tcp, nil
}

// ipv4Addrs returns the subset of addrs whose host is an IPv4 address.
func ipv4Addrs(addrs []string) (v4 []string) {
	for _, a := range addrs {
		ap, err := netip.ParseAddrPort(a)
		if err != nil {
			continue
		}
		if ap.Addr().Is4() {
			v4 = append(v4, a)
		}
	}

	return v4
}

// UDPAddrs returns the bound UDP listen addresses, or nil if not started.
func (r *Resolver) UDPAddrs() (addrs []string) {
	if r.proxy == nil {
		return nil
	}
	for _, a := range r.proxy.Addrs(proxy.ProtoUDP) {
		addrs = append(addrs, a.String())
	}

	return addrs
}

// ClearCache flushes the resolver cache.  Call on every state change.
func (r *Resolver) ClearCache() {
	if r.proxy != nil {
		r.proxy.ClearCache()
	}
}

// Shutdown stops the listeners and closes the upstreams.  The bootstrap
// resolvers' upstreams are closed separately since dnsproxy does not own them.
func (r *Resolver) Shutdown(ctx context.Context) (err error) {
	var errs []error
	if r.proxy != nil {
		errs = append(errs, r.proxy.Shutdown(ctx))
		r.proxy = nil
		r.upstreamConf = nil
		r.fallbackConf = nil
	} else {
		errs = append(errs, r.closeBuiltUpstreams())
	}
	errs = append(errs, r.closeBootstrap(), r.closeFallbackBootstrap())
	r.setFilterState(nil)

	return errors.Join(errs...)
}

// closeBootstrap closes the bootstrap upstreams if any were created.
func (r *Resolver) closeBootstrap() (err error) {
	err = closeBootstrapResolvers(r.bootstrap)
	r.bootstrap = nil

	return err
}

// closeFallbackBootstrap closes the fallback profile's bootstrap upstreams.
func (r *Resolver) closeFallbackBootstrap() (err error) {
	err = closeBootstrapResolvers(r.fallbackBootstrap)
	r.fallbackBootstrap = nil

	return err
}

// closeBootstrapResolvers closes and clears boots.
func closeBootstrapResolvers(boots []*upstream.UpstreamResolver) (err error) {
	errs := make([]error, 0, len(boots))
	for _, b := range boots {
		errs = append(errs, b.Close())
	}

	return errors.Join(errs...)
}

// probeHandler answers the synthetic probe name itself, applies DNS filtering,
// and forwards everything else to the default resolver via Proxy.Resolve.
// Order is fixed: synthetic short-circuit, then filter, then Resolve exactly
// once (filtering must run before Resolve, whose internal cache ignores a
// pre-set dctx.Res).
type probeHandler struct {
	synthetic     string
	state         *atomic.Pointer[filterState]
	stats         *stats
	failoverAfter time.Duration
	hasFallback   bool
	startedAt     time.Time
}

// ServeDNS implements proxy.Handler.
func (h *probeHandler) ServeDNS(ctx context.Context, p *proxy.Proxy, dctx *proxy.DNSContext) (err error) {
	req := dctx.Req
	if len(req.Question) == 1 && strings.EqualFold(req.Question[0].Name, h.synthetic) {
		dctx.Res = probeResponse(req)

		return nil
	}

	// The health probe is not user traffic; every other query counts, including
	// cache hits, because this handler runs before dnsproxy's cache.
	h.stats.queries.Add(1)

	if len(req.Question) == 1 && !h.stats.paused() {
		if st := h.state.Load(); st != nil && st.engine != nil {
			q := req.Question[0]
			res := st.engine.Match(q.Name, q.Qtype)

			if resp := buildFilterResponse(req, res, st); resp != nil {
				// A rewrite supplies a real answer, as does a hosts mapping to
				// a real address; neither is a block.
				if res.Action != filter.ActionRewrite && !hostsOverride(res) {
					h.stats.blocked.Add(1)
				}
				dctx.Res = resp

				return nil
			}
		}
	}

	// dnsproxy starts the fallback with context.WithoutCancel, so expiring this
	// deadline cuts the primary's retries without cutting the fallback.
	if h.hasFallback && h.failoverAfter > 0 {
		budget := h.failoverAfter
		if time.Since(h.startedAt) < startupFailoverWindow {
			budget = min(budget, startupFailoverAfter)
		}

		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, budget)
		defer cancel()
	}

	return p.Resolve(ctx, dctx)
}

// hostsOverride reports whether a hosts rule maps the name to a real address,
// e.g. "192.168.1.10 intranet.local".  That is an answer, not a block; only
// empty or 0.0.0.0/:: hosts matches count as blocks.
func hostsOverride(res filter.Result) bool {
	if res.Action != filter.ActionHosts {
		return false
	}
	for _, ip := range res.Hosts {
		if !ip.IsUnspecified() {
			return true
		}
	}

	return false
}

// boundedUpstream races an exchange against its deadline and optionally reports
// a successful one.  dnsproxy's plain and DoT upstreams retry a failed exchange
// with context.WithoutCancel and a fresh per-attempt timeout, so returning when
// the request context expires is the only way to make the deadline a total
// budget; the abandoned exchange finishes in the background.  The request is
// copied because dns.Client may modify the message it is given, and the
// fallback may start while this exchange is still unwinding.
type boundedUpstream struct {
	upstream.Upstream               // embeds Address and Close
	timeout           time.Duration // 0: only the caller's context bounds it
	onSuccess         func(time.Duration)
}

// Exchange implements upstream.Upstream.
func (u *boundedUpstream) Exchange(ctx context.Context, req *dns.Msg) (resp *dns.Msg, err error) {
	if u.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, u.timeout)
		defer cancel()
	}

	start := time.Now()
	type result struct {
		resp *dns.Msg
		err  error
	}
	ch := make(chan result, 1)
	req = req.Copy()
	go func() {
		r, e := u.Upstream.Exchange(ctx, req)
		ch <- result{r, e}
	}()

	deliver := func(res result) (*dns.Msg, error) {
		if res.err == nil && res.resp != nil && u.onSuccess != nil {
			u.onSuccess(time.Since(start))
		}

		return res.resp, res.err
	}

	select {
	case res := <-ch:
		return deliver(res)
	case <-ctx.Done():
		// A response landing exactly on the deadline must not be discarded just
		// because select also saw the cancellation.
		select {
		case res := <-ch:
			return deliver(res)
		default:
			return nil, ctx.Err()
		}
	}
}

// probeResponse builds the answer for a synthetic-name query.
func probeResponse(req *dns.Msg) (resp *dns.Msg) {
	resp = &dns.Msg{}
	resp.SetReply(req)

	q := req.Question[0]
	hdr := dns.RR_Header{
		Name:   q.Name,
		Rrtype: q.Qtype,
		Class:  dns.ClassINET,
		Ttl:    0,
	}

	switch q.Qtype {
	case dns.TypeA:
		resp.Answer = append(resp.Answer, &dns.A{Hdr: hdr, A: net.ParseIP(ProbeIPv4).To4()})
	case dns.TypeAAAA:
		resp.Answer = append(resp.Answer, &dns.AAAA{Hdr: hdr, AAAA: net.ParseIP(ProbeIPv6)})
	}

	return resp
}

// loggerOrDefault returns l or a prefixed default logger.
func loggerOrDefault(l *slog.Logger) (logger *slog.Logger) {
	if l != nil {
		return l
	}

	return slog.Default().With("component", "resolver")
}
