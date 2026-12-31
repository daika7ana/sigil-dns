# Limitations and interception surface

Sigil DNS intercepts the **Windows DNS Client** path — the resolver that
normal Windows applications use. It does not, and without a kernel driver
cannot, intercept traffic that never asks the OS resolver. This page is the
honest version of that boundary.

The data directory `%ProgramData%\SigilDNS` (holding `config.yaml`, `state.json`
and the log) is owned by Administrators and ACLed to SYSTEM + Administrators on
every save and service start. That closes a first-run race: as the folder's
owner, a standard user who pre-created it holds implicit `WRITE_DAC` and could
re-ACL it to read resolver ids. If you need a previous owner kept, delete or
take ownership of the folder first.

## What is intercepted

- Applications that resolve names through the standard OS resolver
  (`getaddrinfo` / `DnsQuery`). This is the overwhelming majority of software:
  browsers (with Secure DNS off), mail clients, updaters, CLIs.
- Queries on every adapter, present and future, because interception is a single
  NRPT rule with namespace `.` (`Add-DnsClientNrptRule -Namespace '.' -NameServers
  127.0.0.1,::1`), not per-adapter settings.
- Both address families when available: the resolver listens on
  `127.0.0.1:53` and `[::1]:53`; if the `::1` bind fails (IPv6 disabled) it
  retries IPv4-only and the NRPT rule advertises the addresses that actually
  bound.

## What is not intercepted

| Scenario | Why it bypasses |
|---|---|
| **Apps with hardcoded resolver IPs or their own stub resolver** | They send DNS straight to `8.8.8.8` or a DoH endpoint themselves and never consult the OS resolver. |
| **Browsers with built-in Secure DNS (DoH)** | The browser resolves names itself over HTTPS to its own chosen provider. You must disable Secure DNS in each browser. |
| **`hosts` file / LLMNR / mDNS / NetBIOS** | These resolve locally without DNS at all. Sigil DNS never sees them. |
| **DNS-level blocklists** | The blocklists only see traffic that reaches the resolver, so they inherit every gap above. |

## DNSSEC

DNSSEC validation is delegated to the upstream resolver. With the cache enabled
(the default), queries carry the DO bit, so validating presets (Quad9,
Cloudflare, AdGuard DNS, Google Public DNS, NextDNS, ControlD, OpenBLD) return authenticated
answers and signatures are cached.

Sigil DNS does not validate DNSSEC itself, and cannot without a validating
recursor: block, hosts and rewrite answers are synthesized locally and can never
carry a valid signature. Filtered names are therefore intentionally unsigned.
A plain UDP/53 custom upstream can also have the upstream's AD bit stripped by
an on-path attacker; prefer DoH/DoT/DoQ if that matters.

## What silently breaks or leaks

### Boot window

A clean `stop`, `disable`, or normal shutdown removes the rule, so between boot
and the next enable lookups use the adapters' DNS servers; the window is the
service start plus resolver startup (filter download, health check, and up to
about 10 s of upstream retry when the network is not up yet). The first enable
after a service start also waits up to 8 s whenever no IPv4 default route is
present yet (a v6-only network, or DHCPv4 still settling after boot, resume, or
a reconnect); later enables and reloads skip that wait. A start-order
change cannot remove it — a boot-start driver is out of scope. A crash leftover
is not removed first, so those boots stay fail-closed, and it is recoverable
without a start (`sigildns restore`; the GUI offers **Restore now** only while
the service is running with a leftover to clean up). A zero
window would mean keeping the rule while stopped: no DNS at all if the service
never starts.

### New or transient adapters

NRPT is machine-wide, so a newly connected adapter is covered as soon as Windows
consults the rule — there is no per-adapter setup to miss. The registry watcher
on the Tcpip/Tcpip6 interface keys plus a 45 s reconcile loop re-check our rule
and re-apply it if it disappeared (for example after a driver reset or a
policy refresh), but the window between the change and the reconcile is real.

Enabling does not just add the rule: it resolves a private probe name through
the normal Windows resolver stack and requires our own answer. If Windows is
not actually using the rule (a broken DNS Client state), enable fails and DNS is
restored instead of reporting "protected" while the ISP answers. A policy
outranking ours is the exception: when a foreign **catch-all** NRPT rule (a VPN
or a Group Policy) is present, the miss is expected and the service warns and
keeps running instead of refusing to start — the same "detect and warn, never
fight" rule the drift loop follows.

### Direct plain DNS to the configured servers

An application that sends UDP/TCP 53 straight to the adapter's configured DNS
server — a hardcoded resolver, its own stub resolver, or a VPN client — never
asks Windows, so NRPT never sees it. Sigil DNS cannot close that path without a
firewall rule or a kernel driver (see the bottom of this page).

What it does instead is report it. On enable, and again whenever interception is
re-applied, it asks each configured non-loopback DNS server directly for a
random name. If one answers, the status payload carries
`leak.open: true` with the answering server addresses, and the Status hero shows
a `DNS leak path open.` chip (a caution chip, not a warning: a reachable adapter
DNS server is the normal case on almost every machine, so the headline stays
"Protected"). If none answers, the chip reads `No DNS leak detected.`. The
limits of that indicator:

- it is **detection, not prevention** — the path stays open until the app is
  reconfigured or a firewall rule blocks port 53;
- it probes **UDP only**; a server reachable only over TCP/53 would read closed;
- a host firewall that drops the probe reads "closed" even if an app is allowed
  through, which is why the chip says "No DNS leak detected" rather than
  "the path is closed";
- it says nothing about **DoH/DoT from an app**, which use 443/853 and never
  touch port 53.

The result is refreshed only on enable and on a drift re-apply; after a DHCP
renewal changes the adapter's DNS servers it can stay stale until one of those
happens. `checked_at` in `status` says when it last ran. A probe that cannot run
records no verdict rather than repeating the previous one, and disabling drops
the verdict entirely.

### VPN that installs NRPT rules

A VPN can install an equal-or-more-specific NRPT rule (for example a catch-all
`{.}` rule). Windows gives the more specific rule precedence, so:

- our rule may be **overridden** for the VPN's namespaces, and
- the VPN's own DNS may **hard-break** because it expects to own resolution.

Sigil DNS detects conflicting foreign NRPT rules and **warns instead of
fighting them**. It does not rewrite the VPN's rules. If VPN DNS stops working,
remove the VPN or stop Sigil DNS.

### Per-domain bypass rules

A `per_domain` rule with `bypass: true` deliberately sends its domains to the
system's normal DNS instead of the resolver. On Windows this is a more-specific
NRPT rule with no name servers (an exemption), so the DNS client uses its normal
interface DNS for those names.

- **They leave the encrypted path.** Bypassed names are not covered by the
  encrypted upstream, the blocklists/filtering, or the cache; they go out however
  the machine's normal DNS is configured (often plaintext UDP/TCP 53).
- **The exemption is verified and has a fallback.** The empty-name-server NRPT
  encoding is not first-class in the Windows DnsClient cmdlets, so Sigil DNS
  verifies the exemption after enabling. If it did not take effect, it pins the
  interface's current non-loopback DNS servers for that namespace instead; if
  even that cannot be verified it logs a warning and the domain keeps being
  resolved by Sigil DNS normally. An enable never fails because one bypass
  could not be applied.
- **Multi-homed fallback.** The fallback uses the union of non-loopback DNS
  servers across interfaces, which is not necessarily Windows' normal
  per-interface choice, and a DHCP renewal can overwrite it.
- **A domain GPO overrides local rules.** A machine-wide domain GPO NRPT policy
  takes precedence over all local NRPT rules, so do not use bypass where such a
  policy exists.

### Captive portals (pre-auth)

Before you authenticate to a Wi-Fi captive portal, the portal works by
intercepting plain DNS and HTTP. With encrypted upstreams and NRPT interception
active, the bootstrap lookup for the DoH endpoint fails and you may be unable to
reach the login page. It backs off on failure so you can reach the portal, but
this is a known rough edge: **disable Sigil DNS first on a network you have
not yet authenticated to.**

### Persistent drift

If Windows, Group Policy, MDM/Intune, or another DNS tool keeps rewriting the
interception out from under the service, the reconcile loop retries. After 3
consecutive failed re-applies it **auto-disables, logs
an error, and stops the service** rather than looping forever or running
unprotected. `status` then shows interception off; fix the conflicting tool and
start the service again. If the auto-disable itself fails, the service keeps
running with its resolver up and retries, because stopping would leave DNS
pointed at a dead port.

The same loop probes resolver health after enable. If the local loopback
listener stops answering (a wedged or hijacked resolver, stage A), 3 consecutive
failed checks take that same fail-closed path instead of leaving the machine
pointed at a dead DNS port; a healthy check resets the count. An unreachable
upstream while our local listener is healthy (stage B, e.g. when the internet
goes down) logs a warning and marks status as degraded ("Needs attention")
without disabling interception or stopping the service, and automatically clears
once connectivity returns. The probe runs on the 45 s reconcile tick.

## Port 53 and ICS

The resolver must bind UDP **and** TCP on both `127.0.0.1:53` and `[::1]:53`.
Common owners of port 53 are:

- `SharedAccess` / Internet Connection Sharing (ICS), often started by Hyper-V,
  WSL, Docker, or the Host Network Service (HNS);
- a Docker backend or another local resolver.

If the bind fails, `enable` aborts and names the common owners rather than
silently failing; finding the exact process is the manual recipe in
docs/TROUBLESHOOTING.md. Stopping ICS usually frees the port, but that also
tears down NAT for Hyper-V/WSL/Docker networking.

Do **not** disable the Windows DNS Client service to free the port — it is
mandatory on Windows 11 24H2.

## Endpoint security / IPS / DPI

Network inspection software (host firewalls, IPS/DPI, some EDR suites) may:

- block outbound **UDP/TCP 853** (DoT/DoQ) or **443** (DoH),
- flag or throttle encrypted DNS, or
- reset the connection.

DoQ needs UDP/853 and is the most likely to be blocked on restrictive networks;
fall back to DoT or DoH if an upstream reports unhealthy. If every upstream
fails, stage B of the health check fails (after a short retry), logs a warning,
and marks status degraded while keeping interception enabled.

Unsigned builds get extra scrutiny from these products: an unknown binary that
installs a LocalSystem service and rewrites NRPT rules matches several
unwanted-software heuristics. Signing does not silence that (behavior is what
gets scored), but it separates "unknown publisher" from "known publisher" in
the alert.

## WSL

WSL2 on the default NAT network does not always route through the Windows
loopback, so WSL workloads can bypass Sigil DNS. Options:

- **`dnsTunneling`** (`.wslconfig`): WSL can tunnel DNS to the Windows host
  resolver, in which case WSL DNS follows Windows and is intercepted.

  ```ini
  # %UserProfile%\.wslconfig
  [wsl2]
  dnsTunneling=true
  ```

- Mirrored networking mode (`networkingMode=mirrored`) generally makes WSL use
  the host's resolver directly.

Neither is automated. If WSL DNS does not behave as expected, verify with
`resolv.conf` / `wsl.exe --debug-shell` which resolver WSL is actually using.

## Why no kernel driver

Closing every gap above requires WFP/NDIS-level interception. That was
explicitly out of scope (see SPEC §1 Non-goals). The trade is a
driver-free, easy-to-restore tool with a documented bypass surface, versus a
kernel driver with much wider reach and much higher install/rollback risk.
