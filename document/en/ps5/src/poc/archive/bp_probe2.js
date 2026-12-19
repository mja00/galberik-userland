// Finding 1 — F1-A diagnostic: why does mmap of the blockpool fd fail?
//
// Three prior runs: open ok (fd 5) but mmap(blockpool fd) returns -1 regardless of
// size (2 MiB) or prot (0x3, 0x33). This run discriminates the cause in ONE pass:
//
//   anon   = mmap(.., MAP_ANON|MAP_PRIVATE, -1, 0)   -> tests pure mmap + the 4th-arg
//            (flags, in rcx) plumbing. If this ALSO fails, the syscall_wrapper isn't
//            moving rcx->r10 and arg4 is garbage (a harness bug, not blockpool).
//   bp3    = mmap(blockpool fd, prot 0x03, MAP_SHARED)
//   bp33   = mmap(blockpool fd, prot 0x33, MAP_SHARED)   CPU+GPU R/W
//
// Non-destructive: only open + mmap attempts, no map/write/read of any page.

const SYS_BLOCKPOOL_OPEN = 0x28d;
const SYS_MMAP = 0x1dd;
// core.js defines PROT_READ/WRITE, MAP_SHARED, MAP_PRIVATE, MAP_FIXED, MAP_ANONYMOUS.
const PROT_CPU_RW = PROT_READ | PROT_WRITE; // 0x3
const PROT_CPU_GPU_RW = PROT_READ | PROT_WRITE | 0x10 | 0x20; // 0x33
const RES_N = 0x200000n; // 2 MiB (blockpool fo_mmap needs size 2 MiB-aligned)

function poc_syscall(id, args = []) {
  return { rax: id, address: native_context.targets.syscall_wrapper, args: args };
}

let d = null;

function poc_run() {
  const anon = poc_syscall(SYS_MMAP, [0, 0x10000n, PROT_CPU_RW, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0]);
  const open = poc_syscall(SYS_BLOCKPOOL_OPEN, [0]);
  const bp3 = poc_syscall(SYS_MMAP, [0, RES_N, PROT_CPU_RW, MAP_SHARED, 0, 0]);
  const bp33 = poc_syscall(SYS_MMAP, [0, RES_N, PROT_CPU_GPU_RW, MAP_SHARED, 0, 0]);
  open.forward = [
    { to: bp3, arg: 4 },
    { to: bp33, arg: 4 },
  ];
  // slots: 0 getpid, 1 anon, 2 open, 3 bp3, 4 bp33
  d = { anon: 1, open: 2, bp3: 3, bp33: 4 };
  return [anon, open, bp3, bp33];
}

function res64(i) {
  const lo = stage_view.getUint32(RESULT_OFF + i * 8, true);
  const hi = stage_view.getUint32(RESULT_OFF + i * 8 + 4, true);
  return (BigInt(hi) << 32n) | BigInt(lo);
}
function ok(v) {
  return v !== 0n && v !== 0xffffffffffffffffn && v >> 48n === 0n ? 'OK' : 'FAIL';
}

function poc_main() {
  if (!d) {
    beacon('BP2', 'state missing');
    flush_beacons();
    return;
  }
  const anon = res64(d.anon);
  const open = res64(d.open);
  const bp3 = res64(d.bp3);
  const bp33 = res64(d.bp33);
  beacon('BP2', `anon=0x${anon.toString(16)} [${ok(anon)}]  open_fd=${res64(d.open) & 0xffffffffn}`);
  beacon('BP2', `bp_prot03=0x${bp3.toString(16)} [${ok(bp3)}]  bp_prot33=0x${bp33.toString(16)} [${ok(bp33)}]`);
  beacon(
    'BP2',
    `verdict: ${ok(anon) === 'FAIL' ? 'ANON FAILED -> 4th-arg(flags/rcx->r10) plumbing broken' : 'anon ok -> mmap/flags plumbing fine; blockpool mmap is prot/maxprot/open-flag gated'}`,
  );
  flush_beacons();
}
