# WebKit RCE calibration reliability — ready=0 root cause + ranked fix spec

Scope: `document/en/ps5/src/webkit/arw.js` (CSSFontFace UAF calibration), with
`settle()` in `src/core.js:226` and `arw_handoff` in `src/native/boot.js`.
Read-only analysis. No files edited, nothing run on console.

Target metric: **ready-rate per page load** (currently ~24%: `ready=1` 187 vs
`ready=0` 606 in `logs/host.log`), which gates the whole on-console iteration loop.

---

## 1. Root cause: why calibration is heap-state-sensitive (concrete)

### 1.1 The geometry contract the victim table must satisfy

The UAF fires once per page load inside the `FontFace.prototype.then` getter
(`arw.js:703`). Sequence:

1. Getter sprays `FACE_CARRIER_COUNT` 0xC0 carriers (`make_face_carrier`,
   `arw.js:636`, a 192-byte `ArrayBuffer`) to reclaim the freed CSSFontFace,
   then sprays `STREAM_PAIR_COUNT` (1700) string+linedash pairs and canvas 2D
   contexts (`arw.js:720-725`).
2. The `then` job calls `find_winner()` (`arw.js:1248`) → `early_winner`, the
   carrier that overlapped the freed face. From it it reads **`early_real_table`**
   = the freed face's `m_clients` table pointer (`TABLE_OFFSET=88`, `arw.js:744`).
3. Everything downstream is derived from `early_real_table`'s address:
   - `table_offset = early_real_table & 0x3fff` — offset inside its 0x4000 page.
   - `page0 = page_base_of(early_real_table) + 0x4000` (`arw.js:752`) — the page
     **immediately above** the table page. The 12-node thenable graph is planted
     here.
   - `shared_shift = table_shift_of(table_offset)` (`arw.js:44`) =
     `round((0x3850 - table_offset)/0xa0)`. This shifts the pair-stream base
     index so the graph lands at `page0`.

The m_clients table is itself a 0x50-class bmalloc cell. For calibration to pass,
that cell must satisfy **four** independent constraints, all a pure function of
*where the 0x50 allocator seated the table*:

- **(a) 0x50 cell-aligned, cell 0..203** — `cal_derive_phase` (`arw.js:1114`)
  needs `(early_real_table-0x10) % PAGE % 0x50 === 0`; cell parity selects the
  string vs dash branch.
- **(b) Not in the last page of its 1MB chunk** — `arw.js:1161-1165`:
  if `page0 >= chunk + CHUNK_SIZE`, `page0` falls into the *next* (possibly
  unmapped) chunk → `INCONCLUSIVE_CAL_TARGET_CHUNK_BOUNDARY`. Confirmed in log:
  all 28 boundary victims are `0x…bfcXXX`/`0x…bffXXX` (last page before the
  `0x…c00000` chunk edge), `page0=0x…c00000`.
- **(c) Graph stays inside page0** — the 12 cells `ordinal..ordinal+11` must not
  wrap out of `page0`'s page and `alloc_base` must stay `>= chunk`
  (`s_low/d_low/s_high/d_high`, `arw.js:762-769`) → else `THENABLE_STAGE_BOUNDS`.
- **(d) Predicted bases match actual landing** — the 12 nodes are sprayed via the
  pair stream, then located by 72 markers. If the stream's real landing diverges
  from the `table_shift_of` prediction beyond what the rebuild/reuse fallback can
  recover, `STAGE_ADDRESS_VALIDATION` throws (`arw.js:1830`).

### 1.2 The actual sensitivity: a bimodal table placement the linear model only half-covers

`logs/host.log` WINNER events are strongly **bimodal** in `table_offset`:

| cluster | table_offset | shift | count (WINNER) | model fit |
|---|---|---|---|---|
| HIGH (page end) | 0x3800–0x3f80 | −11…+1 | **988** | near 0x3850 anchor — accurate |
| LOW (page start) | 0x060–0x470 | **+85…+90** | **121** | far extrapolation — inaccurate |

`table_shift_of` is a **linear fit anchored at 0x3850** with K=9 cells/unit, plus a
*hand-tuned* residual table `PLAN_INDEX_BIAS` (`arw.js:36`) that patches only six
HIGH-cluster offsets (0x37b0/0x34e0/0x33a0/0x3670/0x36c0/0x3760, K=13). The LOW
cluster is ~88 index units away from the anchor, so the linear model's per-cell
error accumulates and the predicted graph bases are off by multiple cells —
exactly where `STAGE_ADDRESS_VALIDATION` (60), `CAL_INDEX_DRIFT` (38) and
`DIRECT_DASH_INDEX_DRIFT` (30) concentrate. The HIGH-cluster sweet spot
(0x38f0 shift −1: 79 runs; 0x3990 shift −2: 54 runs) is where passes live.

**Why FACE_CARRIER_COUNT (256 vs 2000) flips pass/fail with heap state.**
The carrier count does *not* move the table pointer (set at `probe_face`
construction in `init_fontface`, before any spray). It is a **groom knob**: the
2000 0xC0 carrier allocations consume bmalloc pages and set the page-allocator
phase that the *subsequent* 0x50 pair-spray draws from, and they bias which 0x50
page regime the freed-then-reused chunk falls into — i.e. **which cluster the
table lands in**. On clean cold-boot the 0x50 free list grows linearly, so heavy
spray (2000) is needed to seat the table in the HIGH cluster near the anchor; on
degraded/fragmented memory the free list already has interior holes, so a light
spray (256) lands HIGH while 2000 overshoots into the LOW cluster or the
last-page boundary. A single fixed count can only favor one heap regime.

**Root cause in one line:** ready-rate is governed by whether the m_clients table
lands in the HIGH offset cluster the `table_shift_of` linear model was fit to.
That cluster probability is an uncontrolled product of (0x50 free-list state at
victim construction) × (carrier groom count), and the code commits to one fixed
groom and one fixed linear model, so it is accurate for only one heap regime at a
time. `PACKED_CLEANUP_UNSAFE` (62) and `STAGE_ADDRESS_VALIDATION` (60) are the
downstream symptoms of a mis-predicted (LOW-cluster or off-anchor) plan.

### 1.3 Pre-write safety (enables retry)

Critical for fixes below: the derived-phase path does **no corrupting write**
during calibration — `cal_derive_phase` removed the old `CAL_ADD`/T0 write and
only *reads* the table pointer and parity (`arw.js:1106-1113` comment,
`run_calibration` 1140-). All of `THENABLE_TABLE_RANGE`, `CHUNK_BOUNDARY`,
`STAGE_BOUNDS`, `CAL_INDEX_DRIFT`, `EARLY_IDENTITY_DRIFT`, `FACE_RECLAIM_MISS`,
`NO_THENABLE_JOB` are decided from pure reads, before any heap mutation. The heap
is therefore **not corrupted** at those failure points → re-arming is
memory-safe.

---

## 2. In-run retry — feasibility

**Verdict: feasible for the memory-safe (pre-write) failures, moderate risk,
the highest *ceiling* but OOM-bounded.**

Today the exploit is strictly single-shot: `then_getter_fired` /
`then_job_executed` / `scan_started` / `started` are one-way latches
(`arw.js:145-168`) and `settle()` sets `terminal=true` permanently
(`core.js:226`). A page load spends ~20-40s to take exactly one ~24% shot.

Two in-run mechanisms are possible:

- **(2a) Pure-compute re-plan (no re-trigger).** On `THENABLE_STAGE_BOUNDS` and
  near-boundary cases, iterate a small shift window around `shared_shift` and the
  base index and pick the first plan whose bounds pass. No allocation, no
  re-fire, no write. Recovers the STAGE_BOUNDS bucket and the off-by-one
  `*_INDEX_DRIFT` cases. **Safe.** (See Fix #2/#3.) Cannot fix CHUNK_BOUNDARY
  (page0 is forced into the next chunk — no base index helps).

- **(2b) Full UAF re-arm loop (true in-run retry).** Wrap arm→trigger→calibrate;
  on any pre-write geometry verdict, reset the latches, re-install a fresh
  `probe_face`, re-issue `document.fonts.load`, and re-measure — optionally
  nudging the groom count toward the HIGH cluster. Multiplies shots per page load:
  per-load ready goes from `p` to `1-(1-p)^k`.

  **Feasibility caveats (must be validated in one on-console session):**
  - The `then` getter is on `FontFace.prototype`, so it applies to a fresh
    instance; resetting `then_getter_fired=false` and issuing a new
    `document.fonts.load('1em a2, x2','AB2')` *should* re-fire. **Unproven on
    console** — the one thing to verify first. If it does not re-fire, fall back
    to Fix #2 (self-correcting plan), which needs no re-fire.
  - **OOM is the binding constraint.** Each arm sprays 1700 canvas 2D contexts —
    these are the heavy objects that already force a reboot after ~10-20 reloads.
    A naive re-arm re-creates all 1700 and will OOM in ~1-2 attempts. To make
    re-arm OOM-cheap, **reuse the existing `carrier_contexts`/`spray_strings`
    stream** (reset their line-dash state) and re-spray only the cheap 0xC0 face
    carriers + re-measure. With reuse, 2-3 in-run attempts are realistic → per
    load ready ~24% → ~50-56% for the *same* OOM budget.

Because of the OOM ceiling and unproven re-fire, in-run re-arm is the biggest
*potential* win but not the safest first move. Pair it with Fix #2 so each arm's
plan is self-correcting rather than re-rolling the same linear-model miss.

---

## 3. Adaptive groom — feasibility

Yes. Two robust, low-risk forms:

- **(3a) Cross-reload hill-climb (fully safe).** `boot.js` already persists state
  between loads; add the groom count to it (or `sessionStorage`). Read the
  previous verdict + observed `table_offset` cluster on load and pick the groom:
  if the last run failed in the LOW cluster, step the groom one way; if it failed
  at CHUNK_BOUNDARY, step the other. Converges in a handful of reloads, no
  per-arm cost. One sample per reload (slow) but zero panic risk.

- **(3b) In-arm two-stage groom (needs re-fire from 2b).** Measure `table_offset`
  from the first draw, and if it is in the LOW cluster / last page, re-arm (2b)
  with a different groom count. This is the adaptive form of in-run retry.

- **(3c) Enable the dormant 0x50 pre-groom.** `CAL_GROOM_COUNT` is wired
  (`arw.js:10`, groom loop `arw.js:2325-2329`) but defaulted to 0. A modest 0x50
  pre-groom biases the table away from the last page (fewer CHUNK_BOUNDARY) and
  stabilizes the 0x50 phase so the table seats in the HIGH cluster. **Safe** (just
  extra startup string allocs); value must be swept on console.

---

## 4. Ranked fixes (exact arw.js edit specs)

### #1 — Replace the linear shift model with a measured self-correcting plan — **SAFE — highest safe leverage**

Attacks the two biggest buckets (STAGE_ADDRESS_VALIDATION 60 + the LOW-cluster
INDEX_DRIFT 68) at their source: stop trusting `table_shift_of`'s extrapolation
and the hand-tuned `PLAN_INDEX_BIAS`; instead locate where the stage block
*actually* landed and re-anchor the 12 bases to it.

- The machinery already exists: `findMarker` / `rebuild_nodes` / `try_chain_reuse`
  (`arw.js:1602`, `1656`, called ~1790-1856) recover the plan when markers are
  found. The throw at `arw.js:1830` fires when `known < 12` **and** the front
  guesses failed.
- **Edit (`arw.js` ~1789-1830):** before throwing `STAGE_ADDRESS_VALIDATION`,
  when `known >= 1` (at least one marker found anywhere via `findMarker`),
  compute the actual landing stride from the two best-known bases and
  re-derive all 12 `actualBases` by that *measured* stride instead of leaving
  the unfound slots at 0. Only throw if `known === 0` (nothing landed at all).
  This converts "predicted wrong, but block is clearly in the heap" from fatal to
  recovered.
- Safe: read-only heap scan + the existing rebuild path; no new writes. If
  nothing is found it still fails cleanly.
- Follow-up (same fix, cheaper long-term): once the measured stride is trusted,
  the hand-tuned `PLAN_INDEX_BIAS` (`arw.js:33`) stops needing new entries per
  offset — it becomes dead once measurement drives the anchor.

### #2 — Bounded multi-shift plan selection in the then-job — **SAFE**

Recovers `THENABLE_STAGE_BOUNDS` (and off-by-one `*_INDEX_DRIFT`) with pure
arithmetic, no re-fire.

- **Edit (`arw.js:750-806`):** today `shared_shift = table_shift_of(table_offset)`
  yields a single `early_string_index`/`early_dash_index`; if the resulting plan
  trips `s_low/d_low/s_high/d_high` it sets `early_error='THENABLE_STAGE_BOUNDS'`
  and dies. Replace the single shift with a small loop over
  `shared_shift + d` for `d ∈ {0,-1,+1,-2,+2}` (one shift unit = 0xa0 = 2 cells),
  rebuild `string_plan`/`dash_plan` each `d`, and keep the **first** `d` whose
  four bounds all pass. Only set `THENABLE_STAGE_BOUNDS` if no `d` passes.
- Constraint from the "no allocation between plan and stage strings" comment
  (`arw.js:760`): the loop must only build plan objects (arithmetic, no heap
  spray) and commit the stage strings exactly once, after the winning `d` — keep
  the `make_phase_plan` calls inside the loop but the `stage_strings` build
  (`arw.js:808+`) strictly after. Safe as long as the loop body allocates only
  the small plan arrays (it already does for a single plan).
- Risk: **low**. Pure geometry; worst case identical to today (no `d` passes →
  same verdict).

### #3 — Full in-run re-arm loop on pre-write failures — **RISKY (moderate) — highest ceiling**

The structural multiplier. See §2b for feasibility. Edit sketch:

- **Add** a `SAFE_RETRY_VERDICTS` set: `THENABLE_TABLE_RANGE`,
  `THENABLE_WRAPPER_RANGE`, `CAL_TARGET_CHUNK_BOUNDARY`, `THENABLE_STAGE_BOUNDS`,
  `CAL_INDEX_DRIFT`, `DIRECT_DASH_INDEX_DRIFT`, `EARLY_IDENTITY_DRIFT`,
  `FACE_RECLAIM_MISS`, `NO_EARLY_PLAN`, `NO_THENABLE_JOB`, `CAL_UNSAFE`
  (all pre-write per §1.3).
- **Edit `verdict()` (`arw.js:2212`)** (or a wrapper around the geometry
  verdict sites): if `value`'s code ∈ `SAFE_RETRY_VERDICTS` and
  `rearm_count < REARM_LIMIT` (2-3), **do not** call `settle`; instead call a new
  `rearm()` that:
  1. beacons `REARM n|reason=…` (so the log shows retry attribution),
  2. resets `then_getter_fired=false; then_job_executed=false;
     scan_started=false; started=false; early_error=''; early_plans=null;
     winner=-1; early_winner=-1; carrier_fill=0; stage_strings=[]`,
  3. **reuses** `carrier_contexts`/`spray_strings` (reset line-dash to `DASH`) to
     stay under OOM — re-create only the 0xC0 face carriers,
  4. nudges groom count toward the HIGH cluster based on the measured
     `table_offset` (ties in Fix #4),
  5. installs a fresh `probe_face`, re-issues `document.fonts.load('1em a,
     x')`, and re-arms the getter.
- **Must leave `settle`/`terminal` untouched** for all non-safe verdicts and for
  any verdict *after* the first corrupting write (the packed-graph phase from
  `run_preplaced_graph`/`PACKED_*`): those are not retryable in-arm.
- Risks: (a) re-fire unproven on console — **validate first**; (b) OOM — mitigated
  only by context reuse in step 3; (c) must be certain no write occurred —
  enforced by the whitelist in §1.3. If (a) fails, drop this and rely on #1/#2/#4.

### #4 — Enable + adaptive-pick the groom count — **SAFE**

- **Edit `arw.js:2` / `arw.js:10`:** drive `FACE_CARRIER_COUNT` and
  `CAL_GROOM_COUNT` from a persisted value (boot.js state or `sessionStorage`)
  instead of the fixed `2000`/`0`. On load, read last verdict + `table_offset`
  cluster and pick: LOW-cluster/last-page last time → step groom; HIGH-cluster
  pass → keep. Default to current 2000 when no history.
- **Edit `arw.js:2325-2329`:** enable `CAL_GROOM_COUNT` (sweep a small 0x50
  pre-groom on console to bias the table off the last page and into the HIGH
  cluster).
- Risk: **low**. Only changes spray counts; worst case equals today's fixed
  tuning. Converges across reloads (slow but monotone).

### #5 — Fail CHUNK_BOUNDARY fast + prefer it for re-arm — **SAFE (tiny)**

`CHUNK_BOUNDARY` (28) is unrecoverable within a single draw (page0 is in the next
chunk). It is already detected early (`arw.js:1161`). Ensure it is in the
`SAFE_RETRY_VERDICTS` whitelist (#3) so a re-arm re-rolls the table rather than
burning the whole page load, and keep the Fix #4 groom nudge biased away from the
last page when it recurs. No standalone geometry change.

---

## 5. Single highest-leverage change

- **If restricted to provably-safe (recommended first move): Fix #1 — the
  measured self-correcting plan.** It attacks the two largest ready=0 buckets
  (STAGE_ADDRESS_VALIDATION 60 + LOW-cluster INDEX_DRIFT 68 ≈ half of all verdict
  failures), reuses code that already exists, adds no writes, cannot panic, and
  kills the hand-tuned `PLAN_INDEX_BIAS` treadmill. One on-console session to
  apply + measure.

- **If one on-console validation budget is available: Fix #3 — the in-run re-arm
  loop (with context reuse, §2b).** It has the highest ceiling because it attacks
  the structural "one ~24% shot per 20-40s page load" bottleneck directly,
  turning each page load into `k` shots for the same reboot budget. Gate it on
  first verifying the `then` getter re-fires, and pair it with Fix #1 so each
  re-armed shot uses a self-correcting plan instead of re-rolling the same
  linear-model miss.

Recommended order: **#1 (safe, biggest single bucket) → #2 (safe, STAGE_BOUNDS) →
#4 (safe, adaptive groom) → then #3 (re-arm) once re-fire is proven.**
