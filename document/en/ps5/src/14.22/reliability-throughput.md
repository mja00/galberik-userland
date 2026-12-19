# Throughput + OOM-avoidance analysis (probe750 / boot.js)

Focus: attempts-per-minute and runs-per-boot. Static analysis of
`src/native/boot.js`, `src/poc/payload.probe750.js`, `src/webkit/arw.js`
+ `logs/host.log`. **No files edited, nothing run on-console.**

Measurements are from the most recent 144-round runs in host.log (all the
tail runs are `ready=0 hit=-1`, i.e. groom-failure, which is the common case).

---

## 1. Per-run time breakdown

The round driver (`boot.js:557` loop) always runs `total_rounds = POC_ROUNDS`
(= `P749_ROUNDS = 144`, payload line 3). `poc_done()` only ever returns `true`
at **round 143** (payload `2317`). So **every run — pass or fail — executes the
full 144-round budget.**

Worked example, run BOOT `12:12:03.875` → VERDICT `12:12:38.245` (34.4 s, failed):

| Phase | Beacons | Wall | Owner |
|---|---|---|---|
| WebKit RCE calibration + stage boot | BOOT → STAGE_READY | **~9.4 s** (median across runs ~5.2 s, range 4.4–9.5 s) | CalibReliability |
| Stack capture | → STACK_CAPTURED | ~0.08 s | — |
| fdtable groom: mmap/mlock + 8220-fd dup spray + scan (R0→R15) | P749A → P749E | **~11.8 s** | GroomReliability |
| fd cleanup: close 8220 dups @ `P749_CLOSE_PER_ROUND=690`/round ≈ 12 rounds (R~16→32) | — | **~1.0 s** | — |
| **cleanup-IDLE: rounds ~33→143 (~110 no-op rounds @ ~0.09 s)** | — | **~10.3 s** | **THIS DOC** |
| Verdict flush | P749$ → VERDICT | ~0.05 s | — |

Per-round cadence in the idle tail (measured): r30 `27.433` → r139 `37.654`
= 10.2 s / 109 rounds ≈ **94 ms/round**, each round doing nothing but a
capture trigger + pivot trigger + one **synchronous** `POC_RESULT` POST.

### Biggest time sink = the ~110 idle rounds after cleanup drains (~10 s/run)

Once the hit outcome is known (R≈15–19) and the fd cleanup has drained
(R≈32), rounds ~33→143 are pure waste: `poc_run()` returns `[p749E()]`
(a no-op errno call, lines 721/747/759 `if (q.stop || !q.exploitReady) return
[p749E()]`) and `poc_done()` falls straight through to `return false`
(payload `2318`). This burns ~10 s on **every** run and is the single largest
*recoverable* cost. Calibration (~5 s) and groom (~12 s) are the irreducible
parts and belong to CalibReliability / GroomReliability.

### The 394 KB elfldr fetch is NOT a hot-path cost

`src/poc/probe750_payload.elf?t=Date.now()` is fetched via sync XHR +
`charCodeAt(394568)` copy into a `0x60000` img (payload `2021`–`2037`).
This runs **only on a hit** (jx/ELF path, reached 17× in the whole log vs
hundreds of runs). It is ~tens of ms and irrelevant to getting-a-hit
throughput. Do **not** spend effort caching it — each run is a fresh JS
context (new page load), so an in-memory cache cannot survive, and the
cache-bust `?t=` is intentional (the Guide caches asset URLs).

### Per-round synchronous beacons (secondary, ~16 ms each)

`POC_RESULT` is in `SYNC_BEACON_TAGS` (arw.js `2055`), so every one is a
blocking XHR POST (arw.js `2187` `send_beacon_sync`). With `POC_QUIET=false`
(payload line 5) `boot.js:648` logs `POC_RESULT` for *every* round. In the
idle rounds this is ~1 sync POST/round (~16 ms); in a cleanup-close round
up to 8. Fixing sink #1 removes ~110 of these for free; `POC_QUIET=true`
would additionally suppress middle-round `POC_RESULT` if any idle survives.

---

## 2. OOM: what actually leaks across reloads

**Good news — the JS heap is already well managed per run:**
- Spray is released mid-run: `release_spray_memory()` nulls all 2000 carrier
  views/contexts + spray strings and calls `collect_garbage()`
  (arw.js `1339`, called at `2025`). Carriers are plain 192-byte ArrayBuffers
  (`make_face_carrier`, arw.js `634`), **not** added to `document.fonts`
  (only `probe_face` is, arw.js `689`), so the `FontFaceSet` does not
  accumulate.
- The large guest regions (`P749_DST` 0xC00000, `P749_P/P2/SRC`, mlock'd)
  are `MAP_FIXED` at constant addresses (payload `7`–`19`, `25`). An in-page
  reload re-maps the **same** VAs, so they are replaced, not accumulated;
  mlock re-applies to the same pages. Not a cumulative leak.
- `q.jxImg` (0x60000) is held on `q` only on the hit path and nulled at reset
  (payload `518`). Minor, hit-only.

**The real cumulative leak is WebContent *process-level*, not content-level:**
1. **PageCache / back-forward cache retention.** When the next attempt is a
   `location.reload()` or a Circle→Cross re-entry of the User's Guide, WebKit
   keeps the *previous* Document alive in PageCache (confirmed by the existing
   note in `dce_cap62.js:636`: "location.reload() reuses the stale heap").
   Each retained page pins a full run's high-water footprint; after ~10–20
   you hit `not enough free system memory` / WebContent crash CE-108262-9.
2. **bmalloc/libpas high-water + fragmentation.** Repeated large transient
   allocations (stage ArrayBuffers, 394 KB strings) raise process RSS;
   bmalloc rarely returns pages to the OS. Cumulative within one process.
3. **Leaked fds** when `closeEnabled=false` (groom range not found) — the
   sprayed dups are never closed. Same in old code; fix in §3b at least keeps
   the 7 setup fds from leaking every run.

### The key OOM lever is external (ps5nav), not in these files

Nothing in the base chain self-reloads (`index.html:396` loads `main.js`
once per navigation). So runs-per-boot is decided by how the driver re-arms:

- **`location.reload()` / Cross-back-into-Guide = same WebContent = stale heap
  accumulates → OOM in ~10–20.**
- **Close the User's Guide app → relaunch = fresh WebContent = clean slate.**

**Recommendation (ps5nav / driver):** between attempts, close+relaunch the
Guide (fresh WebContent) rather than reload. Even every N≈5 attempts resets
the high-water and roughly removes the reboot requirement. This is the
highest-leverage OOM change and needs no edit to these files. Raise with Main
/ whoever owns the ps5nav reload loop.

---

## 3. Concrete minimal edits

### 3a. **[SAFE, headline] Early-break the loop when cleanup drains** — saves ~10 s/run

Removes the ~110 idle rounds. `poc_done()` returning `true` is the
*supported* early-exit path (`boot.js:720` `if (done) { ... break; }`), and
boot.js finishes cleanly afterward (errno read → verdict). The `P749$`
summary is still emitted, so the host sees an identical verdict line, just
~10 s sooner. Currently the only meaningful work left after cleanup drains is
the 7 setup-fd closes that `poc_run` emits at `R===P749_ROUNDS-1` (payload
`1180`–`1186`); the edit simply moves those closes to the drain round so we
can break there instead of idling to 143.

**File: `src/poc/payload.probe750.js`**

(1) Reset flag — line `494`, append to the cleanup-reset line:
```js
// before
  q.closeEnabled = false; q.cleanupCur = 0; q.cleanupEnd = -1;
// after
  q.closeEnabled = false; q.cleanupCur = 0; q.cleanupEnd = -1; q.initClosed = false;
```

(2) `poc_run` cleanup block — lines `1171`–`1187`. Move the setup-fd closes
off the `R===P749_ROUNDS-1` trigger onto the drain round:
```js
// before
    } else if (q.phase === 'cleanup') {
      q.cleanupN = 0;
      if (q.closeEnabled && q.cleanupCur <= q.cleanupEnd) {
        const n = Math.min(P749_CLOSE_PER_ROUND, q.cleanupEnd - q.cleanupCur + 1);
        q.cleanupStartUsed = q.cleanupCur;
        q.cleanupN = n;
        const raw = [];
        for (let i = 0; i < n; i++) raw.push(t.pop_rax, 6, t.pop_rdi, q.cleanupCur + i, t.syscall_wrapper);
        calls.push({ raw, tag: 'closeBatch' });
      }
      if (R === P749_ROUNDS - 1) {
        const init = [q.gcFd, q.shmFd, q.shm2Fd, q.xferFd, q.sv0, q.sv1, q.zeroFd];
        const seen = {}; let ci = 0;
        for (const fd of init) {
          if (fd >= 0 && !seen[fd] && ci < 20) { calls.push(p749S(6, [fd], 'ci' + (ci++))); seen[fd] = 1; }
        }
      }
    }
// after
    } else if (q.phase === 'cleanup') {
      q.cleanupN = 0;
      if (q.closeEnabled && q.cleanupCur <= q.cleanupEnd) {
        const n = Math.min(P749_CLOSE_PER_ROUND, q.cleanupEnd - q.cleanupCur + 1);
        q.cleanupStartUsed = q.cleanupCur;
        q.cleanupN = n;
        const raw = [];
        for (let i = 0; i < n; i++) raw.push(t.pop_rax, 6, t.pop_rdi, q.cleanupCur + i, t.syscall_wrapper);
        calls.push({ raw, tag: 'closeBatch' });
      }
      // Dups are drained this round when either there is no dup range to close
      // or this batch reaches the end. Close the setup fds in the SAME round
      // (one ROP chain) so poc_done() can terminate immediately instead of
      // idling ~110 empty rounds to R=143.
      const dupsDrained = !q.closeEnabled || q.cleanupCur + q.cleanupN > q.cleanupEnd;
      if ((dupsDrained && !q.initClosed) || R === P749_ROUNDS - 1) {
        const init = [q.gcFd, q.shmFd, q.shm2Fd, q.xferFd, q.sv0, q.sv1, q.zeroFd];
        const seen = {}; let ci = 0;
        for (const fd of init) {
          if (fd >= 0 && !seen[fd] && ci < 20) { calls.push(p749S(6, [fd], 'ci' + (ci++))); seen[fd] = 1; }
        }
        q.initClosed = true;
      }
    }
```

(3) `poc_done` cleanup terminal — lines `2312`–`2320`. Terminate on
`initClosed` as well as the R=143 fallback:
```js
// before
    if (ph === 'cleanup') {
      if (q.cleanupN > 0) q.cleanupCur = q.cleanupStartUsed + q.cleanupN;
      const err = p749ReadErrno(v, q);
      if (R === P749_ROUNDS - 1) {
        p749Sync('P749$', `...`);   // (unchanged long summary line)
        return true;
      }
      return false;
    }
// after
    if (ph === 'cleanup') {
      if (q.cleanupN > 0) q.cleanupCur = q.cleanupStartUsed + q.cleanupN;
      const err = p749ReadErrno(v, q);
      if (q.initClosed || R === P749_ROUNDS - 1) {
        p749Sync('P749$', `...`);   // (unchanged long summary line)
        return true;
      }
      return false;
    }
```

**Effect:** failed run ~34 s → ~24 s (~30 % faster); success likewise sheds
the post-cleanup idle. ~30 % more attempts per unit wall-clock → ~30 % more
attempts before the (external) OOM ceiling.
**Why safe:** uses the existing `poc_done→break` contract; still closes dups
*and* setup fds; still emits `P749$`; ordering holds because `poc_run` runs
(sets `initClosed`, builds the close chain) *before* the pivot, and `poc_done`
checks `initClosed` *after*. The `R===P749_ROUNDS-1` clause is retained as a
belt-and-suspenders fallback. `!closeEnabled` case: fires on the first cleanup
round (identical fd outcome to today, just sooner).

### 3b. **[SAFE, OOM] Already covered by 3a** — setup fds now always closed before break

Independently useful: with 3a the 7 setup fds (`gc/shm/shm2/xfer/sv0/sv1/zero`)
are closed on the drain round for **both** `closeEnabled` and `!closeEnabled`
paths, so they stop leaking one-per-kind-per-run into the WebContent process.
No extra edit beyond 3a.

### 3c. **[SAFE, minor] `POC_QUIET=true`** — removes residual per-round sync POSTs

**File: `src/poc/payload.probe750.js:5`**
```js
globalThis.POC_QUIET = false;   // -> true
```
With 3a there are few middle rounds left, but this suppresses `POC_RESULT`
sync POSTs (`boot.js:648`, ~16 ms each) on any that remain and shrinks the
beacon log. Only affects logging verbosity; the payload's own `P749*`
beacons carry all state. Risk: slightly less per-round visibility if
debugging round-by-round — flip back when needed.

### 3d. **[RISKY, optional] Raise `P749_CLOSE_PER_ROUND`** — shaves ~0.5–1 s of cleanup

**File: `src/poc/payload.probe750.js:34`** `P749_CLOSE_PER_ROUND = 690`.
Closing 8220 dups at 690/round is ~12 rounds (~1 s). Raising it packs more
`close()` ROP calls into one chain. **Risky:** the ROP chain shares the stage
buffer; too many calls can overflow the stage/result region and crash the
renderer. 690 was presumably tuned to the chain budget. Only try with a known
stage headroom; otherwise leave it. Low payoff vs 3a.

### Not recommended
- Caching the 394 KB ELF across retries — hit-only, fresh context each load,
  negligible time. Skip.
- Lowering `FACE_CARRIER_COUNT` (2000) / `STREAM_PAIR_COUNT` (1700) to cut
  per-run footprint would help OOM headroom but is **calibration-sensitive**
  (the whole reason CalibReliability exists). Defer to CalibReliability; do
  not change here.

---

## Summary

| Lever | Change | Gain | Risk |
|---|---|---|---|
| **Early-break on cleanup drain (3a)** | `payload.probe750.js` 494 / 1171-1187 / 2312-2320 | **~10 s/run (~30 %)**; more runs/boot | **Safe** |
| Setup-fd leak (3b) | folded into 3a | fewer leaked fds/run | Safe |
| `POC_QUIET=true` (3c) | `payload.probe750.js:5` | residual sync-POST time | Safe |
| Close+relaunch Guide vs reload | **ps5nav driver, not these files** | **removes/greatly delays OOM reboot** | Safe |
| `P749_CLOSE_PER_ROUND` up (3d) | `payload.probe750.js:34` | ~0.5-1 s | Risky (chain overflow) |

Apply 3a (+3c) in one on-console session; expect ready=0 runs to drop from
~34 s to ~24 s with identical `P749$` verdicts. The OOM reboot cadence is
fixed primarily by switching the external reload to close+relaunch.
