# Manual E2E checklist — Phase 3 website enforcement

The DNS/proxy servers and the mutator logic are covered by automated tests. The Windows
adapters that change machine configuration are not — a mocked test of `netsh` or a registry
write proves only that the mock was called (spec §13). This checklist is how that half is
verified, on real hardware, by hand.

**Run an elevated shell.** All of these need administrator rights. Nothing here should be run
on a machine you cannot afford to have its DNS briefly disrupted.

## 0. Baseline

- [ ] Note current DNS: `netsh interface ipv4 show dnsservers name="Wi-Fi"` (use your adapter's name).
- [ ] Note current proxy: `reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" /v ProxyEnable`.
- [ ] `nslookup reddit.com` resolves to a real address.

## 1. Sinkhole, non-privileged (ModifySystem=false)

- [ ] Start: `dotnet run --project src/Wolfstare.Service -- --Wolfstare:DataDirectory=C:/temp/wolf --Wolfstare:Enforcement:ModifySystem=false`.
- [ ] Create a block list containing `reddit.com` and start a timed session (see README for the curl/PowerShell recipe).
- [ ] `Resolve-DnsName reddit.com -Server 127.0.0.1 -DnsOnly` returns `127.0.0.1`. For a
      non-53 port, use a raw UDP query instead — **`nslookup -port=` is not reliable on Windows**
      and can silently ask port 53, i.e. whatever resolver owns it (on 2026-11-28 that was the
      installed service, which made a dev instance look broken).
- [ ] The same for `::1`: `Resolve-DnsName reddit.com -Server ::1 -DnsOnly` returns `127.0.0.1`.
- [ ] `Resolve-DnsName example.com -Server 127.0.0.1 -DnsOnly` returns example.com's **real**
      address (forwarded over DNS-over-HTTPS). A `127.0.0.1` here or a "server failure" means
      permitted names don't resolve — the takeover would cut off the internet.
- [ ] Confirm the machine's own DNS is unchanged: `netsh interface ipv4 show dnsservers name="Wi-Fi"` matches the baseline.

## 2. Full takeover (ModifySystem=true)

- [ ] Restart with `--Wolfstare:Enforcement:ModifySystem=true` and a domain session active.
- [ ] `netsh interface ipv4 show dnsservers name="Wi-Fi"` now shows `127.0.0.1`, and
      `netsh interface ipv6 show dnsservers name="Wi-Fi"` shows `::1`.
- [ ] **Ordinary browsing still works**: `Resolve-DnsName example.com` (the system resolver,
      no `-Server`) returns a real address, and an allowed site loads. This is the check that
      would have caught the 2026-11-28 outage — do not skip it.
- [ ] `/api/status` reports `ok`. `degraded` here means the takeover guard backed out.
- [ ] `reg query "HKLM\SOFTWARE\Policies\Google\Chrome" /v DnsOverHttpsMode` shows `off`.
- [ ] `netsh advfirewall firewall show rule name=all | findstr Wolfstare-DNS` lists the UDP,
      TCP and DoT rules. `show rule name="Wolfstare-DNS-Egress-UDP" verbose` shows **no
      `Program:` line** (the rule covers every program) and a `RemoteIP` that excludes 127/8 and ::1.
- [ ] Bypass sealed: `Resolve-DnsName reddit.com -Server 8.8.8.8 -DnsOnly` fails (blocked by the
      firewall) rather than returning reddit's real address.
- [ ] In a browser, a blocked site shows the block page (HTTP) or a connection error (HTTPS); an allowed site loads.
- [ ] `ProxyServer` under Internet Settings points at the proxy port; an already-open browser picks it up.

- [ ] **Self-repair:** with the session still active, set the adapter's DNS back to
      Automatic in Settings. Within about 10 seconds `show dnsservers` reads `127.0.0.1`
      again. Delete `Wolfstare-DNS-Egress-UDP` with netsh; it is back within about 10 seconds.

## 3. Restore

- [ ] Stop the session (unlocked) or let a short timed lock expire.
- [ ] DNS returns to the baseline value from step 0.
- [ ] The Chrome DoH policy value is gone (was absent at baseline) or back to its prior value.
- [ ] The firewall rules are gone (`show rule name=all | findstr Wolfstare-DNS` prints nothing).
- [ ] `nslookup reddit.com` resolves normally again.

## 4. Crash recovery

- [ ] With a domain session active and `ModifySystem=true`, kill the service with `taskkill /F /IM Wolfstare.Service.exe` **without** stopping the session.
- [ ] Confirm DNS is still `127.0.0.1` (enforcement outlived the process — the point of it).
- [ ] Restart the service.
- [ ] The `mutation_journal` table drove a restore-then-reapply: DNS is `127.0.0.1` again and the session is still counting down.
- [ ] Now let the session end and confirm DNS returns to baseline — the journal still held the true original across the crash.

## 5. Takeover guard

- [ ] Start with `--Wolfstare:Enforcement:Upstreams:0=127.0.0.1:9` (nothing listens there) and a
      domain session active. DNS is **not** taken over (`show dnsservers` matches the baseline),
      `/api/status` reports `degraded`, and the log says it is not taking over the machine's DNS.

## 6. Adapter removed mid-session (unresolved-entry path)

- [ ] With a session active over Wi-Fi and `ModifySystem=true`, disable the Wi-Fi adapter.
- [ ] Restart the service; confirm it logs that the journal key could not be resolved and keeps serving.
- [ ] Re-enable the adapter, restart again; confirm DNS restores.
