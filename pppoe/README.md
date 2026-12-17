# PPPoE transport for the galberik chain (N1 hybrid)

Serve the WebKit chain to the console **over PPPoE** so the webview and the
`sppp_lcp_RCR` (N1) heap overflow share one link. We are the console's ISP; the
`getsockopt` leak is a local syscall, so it survives the overflow disrupting LCP.

Older leads (treat as unconfirmed), adapted to
drive galberik's own `host.py` (direct TLS + fakedns) instead of the old
`static_host.py`/`probe_redirect.py` pair. **No proxy hop** — any extra hop
shifts the FontFace staging heap and kills the chain.

## Files
| File | What it is |
| --- | --- |
| `serve_ppp.sh` | brings up `ppp0` via rp-pppoe `pppoe-server`+`pppd`, then runs `host.py --ip 10.64.0.1` (HTTPS :443 + fakedns :53) over the link |
| `ppp/pppoe-server-options` | pppd opts: `noauth`, `ms-dns 10.64.0.1`, link hygiene |
| `leak.py` | live injector: sets console magic via Conf-Nak, fires the controlled Conf-Req overflow, grooming (`--spray/--hole-*/--pin`). `--n` picks the UMA zone, `--leak-buf1` the aim. `--selftest` runs offline (no root) |
| `trigger.py` | standalone PPPoE access-concentrator panic harness (confirms N1 fires: `--n 400`, `--dry` to print frames) |

## One-time install
```sh
sudo pacman -S rp-pppoe      # provides pppoe-server; pppd already present
```

## Run
```sh
# terminal 1 - serving stack (brings ppp0 up when the console connects)
sudo ./pppoe/serve_ppp.sh
#   console: Settings > Network > Set Up Internet Connection > PPPoE
#            (any username/password; auth skipped). Connect; ignore "Internet: Failed".
#   console: Settings > User's Guide, accept the cert prompt.
#            The chain loads over PPPoE and beacons into logs/host.log.

# terminal 2 - fire the N1 injector once the webview has sprayed its pktopts victims
sudo python3 pppoe/leak.py --inject --iface eno1 --leak-buf1 0x7f --m-tail 60
```

Or let it fire itself (recommended): run the spray payload + `AUTO_INJECT=1` (below).

## Network-side r_hdrlen leak (no webview, no cross-CPU wall)

The standalone `run()` path (leak.py as its OWN PPPoE access concentrator) does the full
PPPwn-style leak entirely on the wire: spray `in6_llentry` (netisr, same CPU as the Nak
buffer), overflow, re-Echo each neighbour, and sniff the console's reply for leaked kernel
bytes. **No webview, no `host.py`, no `getsockopt`** -> it sidesteps the webview<->netisr
cross-CPU wall that blocks the pktopts hybrid.

**Leak mechanism (decomp-verified, `14.22/finding-n1-lle-leak-RE.md`):** `ether_output`'s
ro_lle fast path does `memcpy(m->m_data, lle+0x20, lle[0x38])` UNCAPPED, gated only by
`lle+0x70 & 8`. The overflow enlarges `r_hdrlen` (`lle+0x38`, normally `0x0e`) to a fixed
pattern byte `0xc0`; the next frame the console sends that neighbour then prepends 192 bytes
of adjacent 512-zone heap -> leaked on the wire. `leaked[j] = in6_llentry[0x2e+j]`, so the
`.text` callback at `+0x50` (KASLR) lands at leaked index `0x22`, `lle_tbl` (`+0x40`) at
`0x12`.

```sh
# standalone: STOP serve_ppp.sh/host.py first (leak.py owns the link). Console: PPPoE
# connect (do NOT open the User's Guide). 512-zone needs --n in (127,255] (malloc=2n).
sudo python3 pppoe/leak.py --iface eno1 --spray 512 --hole-start 384 --hole-space 4 \
     --pin 4000 --n 200 [--leak-all]
```

Reading the scan output:
- `LEAK at i=.. r_hdrlen=0x.. -> N bytes leaked` + the `lle+0x50 .text callback = 0xffffffff8…`
  line with `<- KERNEL` -> **the KASLR leak landed.** Bytes saved to `logs/llleak.bin`.
- `replies came back normal-length` -> overflow missed every LLE's `+0x38` (wrong alignment)
  or smashed `+0x70` (clears the valid bit). The overflow spill (~`2n` bytes) must END inside
  a target LLE's `[+0x38, +0x70)` window with `0xc0` on `+0x38`; this is device-geometry.
  **Tune `--n`** (shifts where the spill ends) and groom density (`--spray`/`--hole-*`); sweep
  a few `--n` values. `--sweep lo,hi` first finds the survivable (non-panic) window.
- `re-solicited` -> those LLEs were evicted/`+0x70`-smashed; lower `--n` or raise spray.

`python3 leak.py --selftest` covers the frame parser offline (no root).

## Spray + auto-inject attempt loop (the easy path)
1. `cp src/poc/n1_spray.js src/poc/payload.js` (back up the old payload first).
2. `sudo AUTO_INJECT=1 ./pppoe/serve_ppp.sh`, connect the console, open the User's Guide.
3. The spray payload creates `SPRAY_N` (default 28) 254-zone `ip6_pktopts` victims,
   holds the sockets open, and beacons `N1_READY count=<n> buf1=0x7f mtail=60`.
4. The watcher fires `leak.py --inject --leak-buf1 0x7f --m-tail 60` automatically.
5. **Read the result from the console, not a buffer (yet):**
   - console **survives** -> the overflow landed on one of our 254-zone containers
     (a benign smear). That is a landing hit; proceed to phase 2 (read-back).
   - console **panics/reboots** -> it hit a list-linked 254-zone neighbor instead.
     Raise `SPRAY_N`, add CPU pinning (`--pin`), and retry.

**254-zone math:** `--inject` builds the overflow via `build_controlled_options(buf1,
m_tail)`; `malloc = 4*m_tail + 6`, so `30 < m_tail <= 62` lands the 254-zone.
`m_tail=60` -> malloc 246 -> 254-zone (overflow ~248 B, a full-neighbor smear - fine
for a landing test; precise 4-byte pointer-completion is phase 2). `--m-tail`/`--n`
note: `--n` is only the simple panic path (`trigger.py`-style); `--inject` ignores it.

**Phase 2 (read-back) is not wired yet.** The ROP spray runs *before* `poc_main`
beacons, and the sockets die on a guide reload, so finding the corrupted container
and walking its re-aimed `+0x70` pointer must happen in the **same run**: spray ->
in-ROP UDP signal to the host (host injects) -> `nanosleep` -> `getsockopt` read-back.
That payload is still to be written.

Env overrides for `serve_ppp.sh`: `IFACE` (default `eno1`), `PPP_LOCAL`
(`10.64.0.1`), `PPP_REMOTE` (`10.64.0.2`), `HOST_PORT` (`443`; set to an alt port
only if something else owns `:443`, which adds a `443 -> HOST_PORT` redirect).

## Auto-inject (fire the overflow on the webview's ready beacon)
Instead of a second terminal, let the serve script fire `leak.py --inject`
automatically when the webview signals it has sprayed and is holding its pktopts
sockets open:

```sh
sudo AUTO_INJECT=1 ./pppoe/serve_ppp.sh
```

How it works: `host.py` mirrors every beacon into `logs/host.log`; the script
tails NEW lines (`tail -n0 -F`, so a stale marker from a prior run can't fire it)
for the arm marker and runs `leak.py --inject`. It is one-shot by default.

**Payload contract** — the spray payload must, *after* placing the spray AND
while keeping the sockets open, emit:
```js
beacon('N1_READY', `count=${ok} buf1=0x7f mtail=60`);   // flush_beacons() after
```
(`n1_spray.js` already does this.) `mtail=`/`buf1=` on the line override the
injector params; omit them to fall back to env defaults. The
single-socket self-test deliberately beacons `N1PK`, **not** `N1_READY`, so
auto-inject never fires against it (one pktopts would miss and risk a panic).

Auto-inject env: `AUTO_INJECT` (0), `INJECT_MARKER` (`beacon N1_READY`),
`INJECT_MTAIL` (60 -> 254-zone), `INJECT_BUF1` (`0x7f`), `INJECT_ONCE` (1; set 0 to
re-arm each spray), `INJECT_COOLDOWN` (8s between fires when re-arming). A `mtail=`
or `buf1=` on the beacon line overrides these. Injector output -> `logs/inject.log`.

## N1 vs the old bench — what changed
The old bench targeted the **zone-30** `ip6opt` ext-hdr spray (`slo`, `--n 10`)
for a ~1 KB OOB read (`--n` sets its bucket). The current N1 plan targets the
**254-zone** `ip6_pktopts` container for a *walkable* pointer-completion read/write
(see the project memory `n1-pppoe-lcp-overflow`). The overflow injection mechanism
is identical; only the bucket (`--m-tail` for the controlled `--inject` path) and
the webview spray/read-back differ. The WebKit lane (spray pktopts + `getsockopt`
read-back) is console-confirmed via `src/poc/n1_pktopts_selftest.js`; the spray
payload is `src/poc/n1_spray.js`.

## Open live-verification points
- Does the console honor an injected Conf-Nak magic-set while LCP is already
  Opened by pppd? (handler `0x806b2b60`, gated `opts&0x20` set at attach.)
- 254-zone pktopts-spray vs nak-buffer adjacency hit-rate (cross-CPU UMA: netisr
  nak buffer on the PPPoE-RX CPU vs pktopts on the syscall CPU; pin CPU via
  invalid-frame spam `--pin`). A miss onto a list-linked neighbor panics.
- Does the User's Guide load over PPPoE with no real PSN (expected yes).
