# Calibration hit-rate: OURS vs MotoSquid (chunk-boundary root cause)

Read-only log compare. OURS = `/tmp/logcompare/OUR-host.log` (201k lines, ~24h
of back-to-back runs, no reboot). THEIRS = successful
`14.00-stable-homebrew-loader-host.log` + `14.00-elfldr-payload-init-host.log`.
Harness: `galberik-userland/document/en/ps5/src/webkit/arw.js`.

---

## TL;DR

- **The failure is a single geometric fact: the victim table seats in the
  `0x1001b00000` 1 MB chunk instead of the `0x1001a00000` chunk.** In the
  b‑chunk it lands in the chunk's upper half / top page, which trips both
  `INCONCLUSIVE_CAL_TARGET_CHUNK_BOUNDARY` (page0 rolls to `0x1001c00000`) and
  `PACKED_CLEANUP_UNSAFE|STAGE_ADDRESS_VALIDATION` (split‑plan markers aren't
  where the a‑chunk model expects).
- **MotoSquid uses `fill=2000`, exactly like us.** Carrier count is **not** the
  differentiator. Both of his successful runs seat the table in `0x1001a00000`
  at the low/bottom band (`toff≈0x38f0`/`0x3a80`).
- **We ALSO reproduce his exact a‑chunk placement at `fill=2000` — for 5
  straight hours (12:16→21:04).** Then at ~21:04 wall‑clock the heap base
  **shifted up exactly one 1 MB chunk (a→b) and never returned** for the rest of
  the log, across many KASLR re‑randomizations. **This is a console / WebProcess
  memory‑STATE regression, not an `arw.js` knob.**
- Primary fix is therefore **operational (cold reboot + an a‑chunk guard)**. The
  best *code* hardening is to **wire and enable the 0x50 pre‑groom
  (`CAL_GROOM_COUNT`)** so the table is pushed off the top page even when the
  heap has drifted. A `FACE_CARRIER_COUNT` bump is the only knob testable in one
  run today, but its effect here is **unproven** by the logs.

---

## 1. Table‑placement histograms (chunk‑relative)

`table` field of `WINNER`/`CAL_DERIVED` = the victim table (= MotoSquid's
`0x1001a13a80`). Metric that matters: **1 MB chunk base** (`table & ~0xfffff`)
and **chunk‑relative offset** (`table & 0xfffff`). `CHUNK_SIZE = 0x100000`
(`arw.js:45`); the boundary guard is `arw.js:1158-1160`.

### 1 MB chunk base

| set | `0x1001a00000` (GOOD) | `0x1001b00000` (BAD) |
|---|---|---|
| THEIRS WINNER (n=2) | 2 (100%) | 0 |
| OURS WINNER (n=1129) | 940 (83%) | 188 (17%) |
| OURS CAL_DERIVED (n=332) | 158 (48%) | 174 (52%) |

CAL_DERIVED is one per calibration attempt → **~half of our attempts derive a
b‑chunk table.**

### Chunk‑relative offset (64 KB buckets, OURS WINNER)

```
0x000000-0x02ffff : 933   <- a-chunk, BOTTOM band (GOOD, == theirs)
0x030000-0x07ffff :  47
0x0e0000-0x0fffff : 148   <- b-chunk, TOP band (BAD, at the 0x1001c00000 edge)
```

THEIRS: both at `0x0f8f0` and `0x13a80` → **bottom band, 100% near‑bottom.**
OURS good runs sit in the same bottom band; OURS bad runs sit at `0x0e0000-
0x0fffff`, i.e. the **top 128 KB of the b‑chunk, right under `0x1001c00000`.**

### Failure verdicts map 1:1 to the b‑chunk top

```
CHUNK_BOUNDARY   victimTable chunks: {0x1001b00000: 14}  chunkrel 0xfc060,0xfff30,0xfc0b0 (TOP page)
PACKED_UNSAFE    victimTable chunks: {0x1001b00000: 21, 0x1001a00000: 2}  chunkrel 0xd0000-0xf80d0 (upper half)
```

CAL_DERIVED → next verdict correlation:
- a‑chunk attempts: 2 / 158 PACKED_UNSAFE (**1.3%**).
- b‑chunk attempts: 31 / 174 PACKED_UNSAFE (**18%**) + every CHUNK_BOUNDARY.

**Root geometry:** the table lands in a fixed byte band within whichever 1 MB
chunk it's in. In the good state that band is the *bottom* of the a‑chunk
(`0x1001a0x_xxxx`, like MotoSquid). In the degraded state the whole heap is +1 MB
so the same band is the *top* of the b‑chunk (`0x1001bf_xxxx`), which collides
with the `0x1001c00000` boundary guard.

---

## 2. Is it `FACE_CARRIER_COUNT` (we're at 2000)?  — No.

- THEIRS `WINNER_SCAN` beacons both say `fill=2000`. **Same carrier count as
  us.** Not the differentiator.
- OURS: 610 WINNER_SCANs at `fill=2000`, 77 at `fill=256` (an experiment).
- The `fill=256` runs were all 100% b‑chunk — **but they were all run during the
  degraded (b‑chunk) era (02:xx / 11:xx wall‑clock, after the 21:04 transition),
  so they are confounded.** There is **no `fill=256` sample in the fresh a‑chunk
  era**, so this log **cannot prove** that lower carrier count causes the
  b‑chunk by itself.
- Within the fresh era, `fill=2000` gives 100% a‑chunk; within the degraded era,
  `fill=2000` gives ~100% b‑chunk. **The era, not the fill, sets the chunk.**

Conclusion: carrier count is **not** demonstrated to move the chunk here. Do not
blame/retune it as the primary fix.

---

## 3. Is the console in a different (degraded) state?  — Yes, decisively.

`fill=2000` WINNER_SCAN, b‑chunk % by time decile:

```
decile0 [12:16->16:17]  b=0%     decile5 [21:04->22:48]  b=87%
decile1 [16:18->17:20]  b=0%     decile6 [22:48->00:33]  b=100%
decile2 [17:21->18:04]  b=0%     decile7 [00:35->01:10]  b=98%
decile3 [18:04->19:48]  b=0%     decile8 [01:10->11:21]  b=92%
decile4 [19:48->21:04]  b=0%     decile9 [11:21->12:55]  b=100%
```

**Sharp, permanent transition at ~21:04.** Before: every run matches MotoSquid
(a‑chunk, `fill=2000`). After: every run drifts into the b‑chunk and stays
there, even though the kernel `slide=` kept re‑randomizing afterward
(`0x45130000`, `0x24c0000`, `0x12f90000`, …) — i.e. reboots/respawns happened but
did **not** reset the heap base to the a‑chunk. The b‑era also shows broken leaks
(`slide=0x0` ×9, implausible `slide=0x..c8f0` values), another degraded‑state
tell.

- The chunk base (`0x1001a00000` vs `0x1001b00000`) is a **WebProcess bmalloc
  userland** address, independent of the kernel KASLR slide — so this is a
  **heap seating** regression, not a KASLR difference.
- MotoSquid's logs are tiny (≈1.8k lines each) → **short, fresh sessions**, which
  is exactly our winning a‑chunk condition.

**This is the real "why we fail more": we grind hundreds of runs on one boot and
the WebProcess heap base creeps +1 MB; MotoSquid runs fresh. Not a calibration
bug.**

---

## 4. Would the dormant 0x50 pre‑groom help? — Yes, and it targets the proximate
failure (top‑of‑chunk), but it is NOT actually wired yet.

Mechanics: the victim table is a 0x50‑zone cell (`arw.js:1101-1113`; ~204 cells
per 0x4000 page, `arw.js:293`). Adding 0x50 pressure before the spray moves the
seating band **down** off the chunk's top page, directly defusing both the
boundary guard and the upper‑half STAGE_ADDRESS_VALIDATION. Direction is
consistent with the "more total allocation → lower seating" shape and with the
prior analysis note "biases the table away from the last page."

**Caveat:** `CAL_GROOM_COUNT` and the "groom loop at `arw.js:2325-2329`" cited in
`reliability-calibration.md` **do not exist in the current `arw.js`** (grep:
zero hits; line 10 is `EARLY_STRING_INDEX`, 2325‑2327 is the tail of
`arw_main`). The pre‑groom must be *added*, so it is not a true one‑run knob yet.
Sizing: to move off the top 64 KB page needs ~4×204 ≈ **800–1000** 0x50 cells;
to move one page, ~**512**.

---

## 5. Ranked minimal fix

### #1 — Operational: run fresh + guard the chunk — SAFE, highest leverage, no code risk
- **Cold‑reboot the console before a serious attempt.** The a‑chunk state (=
  MotoSquid's) is what we get for the first ~5 h of every boot at the current
  `fill=2000`. The b‑chunk state is a degraded‑memory artifact of long sessions.
- Cheap in‑harness guard: in the early path **`arw.js:752`** the code already
  computes `const chunk = early_real_table - (early_real_table % CHUNK_SIZE);`.
  Add a re‑arm/abort when `chunk !== 0x1001a00000` (first good chunk) rather than
  proceeding into a doomed b‑chunk calibration. This converts a wasted
  fail‑cycle into an immediate retry and makes the fail self‑healing.

### #2 — Code: wire + enable the 0x50 pre‑groom — SAFE, best code hardening
- **`arw.js:2`** — add the knob next to `FACE_CARRIER_COUNT`:
  `const CAL_GROOM_COUNT = (typeof globalThis!=='undefined' && globalThis.CAL_GROOM_COUNT) || 0;`
- **`arw.js:718`** — insert the groom *immediately before* the carrier spray
  (`for (let s=0; s<FACE_CARRIER_COUNT; s++) make_face_carrier(s);`): allocate
  `CAL_GROOM_COUNT` throwaway 0x50 cells (reuse the existing 0x50 cell allocator
  used by `make_string`/the victim path; keep refs so they aren't freed before
  the spray). Nothing may allocate between the groom and the carrier spray.
- **Value to test:** start **`CAL_GROOM_COUNT = 512`**; sweep **256 / 512 / 1024**
  on‑console. Watch for OOM given `STREAM_PAIR_COUNT=1700`.
- Worst case = today's behavior (count 0). Risk: low.

### #3 — One‑run knob that exists today: `FACE_CARRIER_COUNT` — UNPROVEN here
- **`arw.js:2`** / `globalThis.FACE_CARRIER_COUNT` — try **2600** (then 3000) to
  add seating pressure toward the a‑chunk.
- **Honest caveat:** the logs do **not** show carrier count overcoming the b‑era
  (`fill=2000` stayed 100% b after 21:04), and there's no fresh‑era 256 sample to
  prove the lever's direction. Treat as an experiment, not the fix; OOM‑risky.

**Bottom line:** the console heap state (a‑chunk vs b‑chunk) is genuinely
different between our long session and MotoSquid's fresh runs — it is the root
cause. Fix order: reboot + a‑chunk guard (#1), then land the real 0x50 pre‑groom
at `CAL_GROOM_COUNT≈512` (#2). `FACE_CARRIER_COUNT` is not the lever the earlier
hypothesis assumed.
