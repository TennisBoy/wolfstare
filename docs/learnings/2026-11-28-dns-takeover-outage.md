# 2026-11-28 — the first website block took the machine offline

The installed service had only ever enforced app blocks. Adding the first website block
(`polytopai.com`, about 20:42) switched on the DNS takeover for the first time on real hardware.
From 21:01 nothing resolved. The user lost the evening, cancelled their plans, and suspected they
had been hacked. They got back online by setting the Wi-Fi's DNS to Automatic, which also
silently turned every website block off.

## Causes

Two independent bugs, either of which alone would have caused an outage:

- **IPv6 DNS pointed at a loopback nobody served.** The takeover set every interface's IPv6 DNS
  to `::1`, but the sinkhole only bound `127.0.0.1`. The spec asked for both; the setting code
  and the listener code were written separately and nothing checked that they agreed. Windows'
  event log showed every failed lookup going to `::1`.
- **The firewall rule was the wrong way round.** It was meant to block outbound DNS for every
  program except the service, and used netsh's `program=` for the exception. `program=` means
  "this rule applies only to that program". So it blocked the service's own upstream lookups
  (every permitted name got SERVFAIL; blocked names still "worked") and left every other program
  free to bypass the sinkhole. The parameter was even called `excludedProgram`. The
  intent was written down, and nothing tested it.

## Why nothing caught it

- Every adapter that changes the machine is untested by design, so `ModifySystem=false` runs
  can't strand a dev box. The pure parts were tested; the bugs lived exactly in the untested
  part.
- `docs/manual-e2e-phase3.md` had the check that would have caught bug 2 ("example.com is
  forwarded", "an allowed site loads"). Its checkboxes were never ticked. Its firewall step only
  checked that the rule *existed*.
- No end-to-end assertion that ordinary browsing still works after a takeover. A blocker that
  checks only that blocked things are blocked can't tell "blocking reddit" from "blocking
  everything".

## Design lessons

- **A failure that blocks everything is not "failing closed".** Fail-closed means the block stays
  on when confused; it does not mean taking the network down. The takeover now checks that it
  can resolve before, right after, and periodically, and backs out if not (`TakeoverGuard`).
  Backing out unblocks websites while DNS is broken. That's a deliberate exception, recorded in
  spec §7.4.
- **Check the path users take, not just your own half.** The first version of the guard only
  asked "can the sinkhole reach 1.1.1.1?". That misses a takeover that applied only partly, or a
  VPN adapter whose DNS the firewall now blocks. After a takeover, the check also resolves a
  random name through Windows' resolver.
- **Apply once, and anything can undo it.** The website takeover was applied only on the engage
  edge. So the user's emergency fix (DNS back to Automatic) switched website blocking off until
  the next restart, and so would anyone who wanted it off. It now re-applies every 10 seconds,
  as app enforcement already did. The guard replaces the manual escape hatch: if a re-applied
  takeover breaks DNS, it backs out by itself within about a minute.
- **Make backoff escalate only on harm.** Refusing to engage while offline harms nothing.
  Escalating there would turn "unplug for an hour" into half an hour unblocked afterwards.
- **Windows Firewall has no "everyone except".** A block rule beats any allow rule. If one
  program must be exempt, move that program off the blocked port instead, which is why upstream
  lookups are now DNS-over-HTTPS.
- **Anything a protective tool does to the machine needs a user-facing explanation.** Manual DNS
  values nobody recognised, an unfamiliar service running a DNS server, a locked folder and a new
  firewall rule look exactly like malware. (Not fixed yet.)

## Testing lessons

- **Windows reports NXDOMAIN to .NET as `SocketError.HostNotFound`** (verified on Windows 11).
  The end-to-end check counts it as healthy. Treating it as broken would release the block on
  every check.
- **This machine's router answers NXDOMAIN for `example.com` and `example.org`** while the ISP's
  resolver answers them. Don't use "does example.com resolve" as a health signal through the
  router.
- **`nslookup -port=N` can't be trusted on Windows.** It asked port 53, which was the installed
  service, and made a working dev instance look broken: blocked names blocked, everything else
  failing. Use `Resolve-DnsName -Server` on port 53, or a raw UDP query for other ports.
- **The configuration binder appends to an array property that already has elements.** With the
  defaults as the initial value, `Upstreams:0=...` added a third upstream instead of replacing
  the first, and the dead-upstream test passed for the wrong reason. Default collection options
  to empty and apply defaults in code.
- **Verify a netsh command on a real machine before trusting it.** A disabled throwaway rule
  (`enable=no`, deleted straight after) proves the syntax without blocking anything.
