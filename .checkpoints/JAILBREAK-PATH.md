# CLASSIC JAILBREAK PATH — synthesized from the 3-agent swarm (2026-12-14)

GOAL: classic PS5 14.00 jailbreak, especially demonstrate the ★ Debug Settings page.
Primitive in hand: GPU stale-PTE one-shot in-kernel ROP (plant on a reclaimed select-parked kstack, run,
clean-resume @0x80e4710c+slide). Confirmed: arbitrary kernel READ (GPU-DMA) + WRITE to RW-heap (cap-62/authid).

## The lynchpin: native_syscall IS fixable (NativeSyscallAutopsy)
ROOT CAUSE of `NATIVE_RETURN_ADDRESS` in poc_main: native_call captures the live native rsp and needs *(rsp)
to be a code addr (is_code). At poc_main depth *(rsp) is DETERMINISTICALLY 0x74 — the fake-StringImpl
PACK_NODE_C carrier header (arw.js:342/415/434), i.e. the capture reads the carrier graph, not a stack frame.
Capture only works at ONE depth: the warmed 3-pass boot loop (boot.js:355-394) where the `target.sizeAdjust=`
store fires from a hot monomorphic PutById one frame under boot_native_stage. The forced-slot c1 (saved at
boot.js:374-377) is the boot-loop setter's rsp — DEAD once that loop exits, so reusing it in poc_main
(invoked at boot.js:423, after the loop) corrupts the live stack => the WebProcess crash.
FIX = control inversion: replace the single poc_main() call at boot.js:421-426 with a DRIVER LOOP in
boot_native_stage's own frame: call a SHALLOW poc_step(prev_result) (never descends into native_call), then
emit the capture+call INLINE here (mirror boot.js:355-394 verbatim: fresh pack_callback_graph + STAGE_K=ap;
arm capture_target; `target.sizeAdjust=next_size_adjust()`; read fresh rsp + saved_return [code-valid, no
0x74]; build_call_sequence; pivot), feed RESULT_OFF back. => STABLE repeatable userland->kernel R/W loop
(open->ioctl->read->decide->write). Residual risk: capture fragile to ±native-frame count; validate on console.
Agent sketch in history://NativeSyscallAutopsy.

## What a one-shot ROP can write (ClassicJailbreakPatchset)
- .text is HV-NPT **execute-only** (XOM) kernel-wide; securityFlags is runtime **READ-ONLY** (seg2 R--, ZERO
  write-xrefs). => one-shot GOR/GST to .text OR securityFlags **FAULTS**. (This is why the earlier SF debug
  writes never took.) One-shot writes are limited to RW-heap: ucred, proc.
- TIER A (pure one-shot, RW-heap; reach: proc=*(TD+0x08), ucred=*(TD+0x140)):
  - A1 cap-62  `GOR(ucred+0x60, 0x4000000000000000)` — PROVEN. (gate ctx_flag_test_bit62@0x80811680)
  - A2 root    `ucred+0x04 cr_uid/ruid=0` (GST/dword 0), svuid/gids similar.
  - A3 dynexec/W^X-bypass `GOR(proc+0xC80, 0x100)` — sets proc+0xC81!=0, the per-proc authority byte that
    vm_mmap_prot_check_flags@0x80ce3860 tests to ALLOW mmap(PROT_RWX) (set by exec_self_imgact@0x8059836f).
  => data-only "classic jailbreak state" (SCE-auth + root + unsigned-exec) for OUR process, no .text, no loop.
- BLOCKED one-shot (need stable R/W loop + dmap_base + GPU physical write): debug menu, mount-RW (bit-CLEAR
  of mnt_flag MNT_RDONLY=0x1, GOR can't clear), SELF sig (SAMU-backed), sysent (.rodata RO).

## The Debug Settings gate (DebugMenuGate)
Gate = `sceSblRcMgrIsAllowULDebugMenu()` -> handler sub_FFFFFFFF80EB8930: kills unprivileged callers, else
copies out a BAKED-IN CONSTANT v8=0. No global consulted; no targetId/console-type check (DIPSW path has the
targetId trap — AVOID). ShellCore is already privileged, so it reads whatever constant we bake.
ENABLE = patch the imm32 at **0xffffffff80eb8954** from 0 to 1 (`mov dword[rbp-0x34],0` -> `,1`).
  dword-write rax=0xffffffff80eb8954 ecx=1, or GOR qword[0xffffffff80eb8951] |= 0x0000000001000000.
BUT it's a **.text write** => NPT execute-only => CR0.WP-clear does NOT help (NPT is HV-level, below CR0).
Only the **GPU stale-PTE PHYSICAL write** (GART bypasses the CPU NPT) can patch it => needs dmap_base +
pointing a GPU PTE at 0xeb8954's physical page => needs the stable R/W loop.
Residual: IsAllowULDebugMenu may be cached in ShellCore USERLAND at boot; if the Settings list doesn't
refresh, re-enter Settings / restart ShellCore to re-query (userland cache, not kernel boot cache).

## THE PLAN (ordered)
1. [LYNCHPIN] Implement the control-inversion native_syscall driver loop (boot.js). Validate stable syscalls.
2. Build arbitrary kernel R/W from userland: stable syscalls + IPv6 pktopts master/slave (StableRW recipe:
   agent://StableRW) — the fire sets up cred (A1/A2/A3); the pktopts pair gives CPU kernel R/W.
3. Leak dmap_base (physical map base) for physical addressing.
4. GPU physical write (GART, bypasses NPT) to 0xffffffff80eb8954 .text => imm 0->1 => debug menu allowed.
5. DEMO: re-enter Settings -> ★ Debug Settings appears. (Loader via A3 RWX + privileged syscalls is the
   alternative/additional demo.)
Note: pktopts CPU R/W cannot write .text (NPT blocks CPU writes) — only GPU physical can. Step 4 is GPU.

## native_syscall fix — VALIDATION RESULT (2026-12-14, console-tested)
IMPLEMENTED the control-inversion driver loop INLINE in boot_native_stage (after poc_main), with poc_step +
STABLE_RW flag (dce_cap62.js) and the 14.00 calibration re-tuned (early_string_index 1509->1510, dash 1510->1511;
our added JS shifted the string index +1, consistent got=1515/want=1514). Calibration now passes clean.
RESULT: the step loop RUNS (no crash once it uses the full arm_stage/trigger_stage, not the minimal arm) BUT the
capture returns **sret=0x74** => cap_notcode => breaks. 0x74 = the carrier PACK_NODE_C header (not a stack frame)
=> SAME failure as poc_main. 
=> NativeSyscallAutopsy's sketch (loop AFTER poc_main at boot body depth) does NOT work: the code-valid capture
   requires the WARMED, monomorphic 3-pass PutById site; after poc_run's pass-2 pivot that site is COLD again,
   so a fresh capture reads the carrier (0x74). The warming does NOT persist past the pass loop.
NEXT (pass-2 integration): run the step loop WITHIN pass 2's warmed context — use the validated c1 (passes 0,1
warmed it; *(c1) IS code there) for step 0, re-capture for subsequent steps BEFORE poc_run perturbs the site.
I.e. replace/branch the pass-2 static build_call_sequence with the dynamic step loop when STABLE_RW. Delicate
(pass 2 is the core pivot) — needs careful restructure + console iteration. Current test flags: STABLE_RW=true,
TERMTEST=true (leak-only, no fire); set STABLE_RW=false to restore the normal fire/self-heal path.
Files: native/boot.js (inline loop after poc_main + its definition), poc/dce_cap62.js (STABLE_RW, _step_pids, poc_step).

## native_syscall — STRONGER CONCLUSION (2026-12-14): re-capture after the passes is BLOCKED
My inline step loop runs immediately after poc_main, and with STABLE_RW poc_main only beacons+returns WITHOUT
issuing a sizeAdjust store => the loop's capture is effectively a fresh capture right after the 3 warming passes.
It STILL returns sret=0x74 (both minimal arm => crash, and full arm_stage => 0x74). So a fresh capture does NOT
work once the warming passes are done; the code-valid capture exists ONLY during passes 0,1 (the JIT PutById
warm-up window). The forced-slot c1 is dead after the passes (native_call forced path crashed).
=> The BRANCHING stable-R/W loop (read kernel -> decide -> write) via native_call re-capture is BLOCKED on this
   target. What DOES work: the STATIC multi-call batch in pass 2 (poc_run's plan / native_sequence - one pivot,
   many pre-built syscalls, no branching) and the one-shot kernel-mode stale-PTE ROP.
IMPLICATION for the jailbreak: build it as STATIC syscall sequences + the one-shot kernel ROP, with any needed
kernel addresses LEAKED FIRST (GPU-DMA gives live kernel pointers) and baked into the static batch. The debug
menu (.text GPU-physical write to 0x80eb8954) and a loader must be expressed without a branching R/W loop:
  - leak pass (GPU-DMA) -> JS computes the needed physical/VA addresses
  - static batch / one-shot ROP applies the fixed writes using those baked addresses.
OPEN (worth a focused RE pass): is the capture-warming truly unfixable, or can a SECOND warm-up burst (N dummy
sizeAdjust stores) before each step re-enter the warm window? Untested. If yes, the branching loop is salvageable.

## REFRAME: branching R/W IS achievable ACROSS LOADS (the self-heal pattern generalizes)
In-process branching (native_call re-capture) is blocked, but each load CAN run a static syscall batch
(poc_run plan) + the one-shot kernel ROP, beacon results, and JS reads them and computes the NEXT load's batch.
That is exactly the self-heal flow (leak load -> JS reads slide -> fire load). Generalized = a multi-load R/W
driver: load N reads/writes a fixed thing (addresses baked from prior beacons), beacons the result, JS decides
load N+1, host drives Circle->Cross. Slow (one batch per fresh heap) but gives true branching R/W.
=> JAILBREAK IS ACHIEVABLE this way. Build a small JS state-machine that, across loads:
   1) GPU-DMA leak -> kernel pointers (td, proc, ucred, and a .text/.data pointer -> derive kbase, dmap_base).
   2) one-shot ROP (or static setsockopt batch) sets cap-62 + root + proc dynexec (A1/A2/A3).
   3) set up the GPU-physical write path to .text 0x80eb8954 (kernel-ROP writes a GART PTE -> .text phys), then
      GPU-DMA write imm 0->1 -> debug menu enabled.
   4) re-enter Settings -> ★ Debug Settings appears.
The hard remaining piece is step 3 (GART PTE -> .text physical). That is the real next RE target, not native_call.

## CONSOLE RESULT (reuse-c1 in-process branching): REFUTED — interpretation B confirmed
Tested CaptureWarmRescue's reuse-c1/no-recapture step loop on-console (getpid x5 at boot depth).
- C1_SAVE clean capture: c1=0x7efdb2678 savedret=0x10004fc168 (valid JIT code ptr).
- pass-2 single pivot WORKS: PIVOT_POST result=0x62 (getpid=98).
- FIRST step-loop pivot (set #4) => "There is not enough free system memory" (WebProcess crash), NO STEP beacon.
=> The fake-vcall rsp is only valid for ONE pivot (set #3). A second pivot (set #4) resumes at a drifted rsp => crash.
   CaptureWarmRescue's interpretation A (rsp stays == c1) is WRONG; interpretation B holds. IN-PROCESS BRANCHING R/W
   via the sizeAdjust site is UNSALVAGEABLE (now proven, not just suspected).
ALSO fixed a real latent bug: pass-2's c1_saved_ret used read_qword (Number); a high saved-return overflowed
safe-int => STAGE_STOP "value must be a safe integer or BigInt". Now read as BigInt (boot.js pass-2). Keep this fix.

## => PROPER R/W = PktoptsStableRW static-batch (one pivot = N syscalls), NOT the step loop
Build the master/slave pktopts R/W as a STATIC poc_run/native_sequence batch (one pivot, ~210 calls max), with
across-load branching (self-heal localStorage pattern) for dependent reads. Disable the step loop (STABLE_RW=false).

## MILESTONE 1 PASSED (on-console): AF_INET6 sockets allowed
RWBUILD static batch [getpid, socket(28,2,0), socket(28,2,0)] ran in ONE pivot; poc_main read fds from RESULT_OFF:
  RWBUILD mfd=5|sfd=8  => AF_INET6/SOCK_DGRAM allowed in the WebKit sandbox; two distinct kernel sockets created.
Validates: multi-syscall static batches work; AF_INET6 path open. (Transients CAL_INDEX_DRIFT / ERRNO_GOT / STRERROR_GOT
are per-run; retry Circle->Cross ~2-4x for a clean run.)

## CRITICAL ARCHITECTURE QUESTION (for pktopts R/W): do sockets survive Circle->Cross?
sessionStorage dies on Circle->Cross (self-heal uses localStorage) => Circle->Cross likely spawns a NEW WebProcess =>
kernel socket fds CLOSE on reload. If so, the PktoptsStableRW "1 load per R/W batch" ACROSS-LOAD model is INVALID
(sockets+pktopts+link don't persist). Then pktopts R/W must be SINGLE-LOAD: sockets+alloc+leak+link(GOR fire)+R/W all
in one process lifetime -- but that needs TWO syscall pivots (setup batch, then R/W batch) and the 2nd pivot CRASHES.
=> Must resolve: (a) test socket survival across reload (Milestone 1b: baked-fd setsockopt after reload), and (b) if
sockets die, decide whether the DEBUG MENU even needs pktopts -- the one-shot ROP (GOR/GST) + GPU-DMA ALREADY give
arbitrary kernel R/W; the GART-PTE .text flip may be doable with just one-shot-ROP writes + GPU-DMA reads (no pktopts).

## CONFIRMED on-console: sockets DIE on Circle->Cross (pktopts R/W = DEAD END)
Reloaded, socket batch returned SAME fds mfd=5 sfd=8 (a persistent process would hand out higher fds). => new
WebProcess per reload; kernel sockets never persist. Pktopts R/W abandoned (across-load invalid; single-load = 2
syscall pivots = crash).

## FINAL R/W architecture: batched-one-fire (one-shot ROP + SFREAD/GPU-DMA), NO sockets
Per LOAD: ONE WebKit syscall pivot + ONE GPU stale-PTE fire + many GPU-DMA reads. Package the PROVEN primitives:
- rw_readN(addrs[]): bake N INDEPENDENT addrs into ONE one-shot-ROP chain (GDEREF/GST each -> distinct DST slots);
  one fire reads N qwords (JS GPU-DMA-reads DST). rw_walk(seed, offsets[]): DEPENDENT chain across separate loads
  (localStorage carries intermediates) for pointer walks.
- rw_writeN(pairs[]): bake N (addr,value) writes into ONE one-shot-ROP chain (GOR/GST per pair).
Debug menu (GartWriteM5) = GART PTE walk expressed as independent-reads-batched + dependent-hops-across-loads, then
PTE-patch write + GPU-DMA .text flip at 0xeb8954. Agents PktoptsLeakM2/RWM34 repurposed to rw_readN/rw_writeN.
