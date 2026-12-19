// Finding 1 — F1-A Probe 1: is a fresh blockpool pool empty? (the mmap-fail diagnosis)
//
// finding1-mmap-abi.md: mmap(blockpool_fd, prot=0x33, MAP_SHARED, size=2MiB) failed
// on console NOT for a prot/flag/addr reason but because the pool holds ZERO physical
// DMEM blocks — mmap COMMITS already-owned pool blocks, it does not reserve new ones.
// A pool straight from blockpool_open(0) has free count 0 at softc+0x48/+0x4c, so the
// pager reserve (0x80bbb590) returns ENOMEM -> MAP_FAILED.
//
// This probe confirms that half of the diagnosis with ZERO dependencies: open the pool,
// then issue the blockpool QUERY ioctl 0x4010a802 (_IOR, 0x10 bytes out, NO priv_check,
// read-only) which copies out [softc+0x4c]=free2, [softc+0x48]=free1, [softc+0x54],
// [softc+0x50]. Expect free1=free2=0 on a fresh pool. Fully non-destructive; cannot
// panic (open + one read-only ioctl + buffer readback, no map/split/free).
//
// If free==0 is confirmed, the next step is the DMEM-budget probe (can the sandbox
// obtain Direct Memory + a GPU-VM context to expand the pool via ioctl 0xc020a801).
//
// Swap over payload.js. Fallbacks: dce_leak.js, bp_probe2.js, payload.f12.js.

const SYS_BLOCKPOOL_OPEN = 0x28d; // 653
const SYS_IOCTL = 0x36;
const BP_QUERY = 0x4010a802; // _IOR, 0x10-byte out: free/used block counts

function poc_syscall(id, args = []) {
  return { rax: id, address: native_context.targets.syscall_wrapper, args: args };
}

let q = null;

function poc_run() {
  const buf = malloc(0x10);
  for (let i = 0; i < 0x10; i += 8) write64(buf + i, 0);

  const open = poc_syscall(SYS_BLOCKPOOL_OPEN, [0]);
  // ioctl arg0 (fd) is patched in at runtime from open's return value.
  const query = poc_syscall(SYS_IOCTL, [0, BP_QUERY, buf]);
  open.forward = [{ to: query, arg: 0 }];

  // slots: 0 getpid, 1 open(fd), 2 ioctl(ret)
  q = { open_slot: 1, query_slot: 2, buf_off: buf - native_context.stage.backing };
  return [open, query];
}

function res32(i) {
  return stage_view.getInt32(RESULT_OFF + i * 8, true);
}

function poc_main() {
  if (!q) {
    beacon('BPQ', 'state missing');
    flush_beacons();
    return;
  }
  const fd = res32(q.open_slot);
  const ret = res32(q.query_slot);
  beacon('BPQ', `open_fd=${fd} query_ret=${ret}`);
  if (fd < 0 || ret !== 0) {
    beacon('BPQ', `open or query failed (fd=${fd} ret=${ret}); cannot read counts`);
    flush_beacons();
    return;
  }
  const u32 = (o) => stage_view.getUint32(q.buf_off + o, true) >>> 0;
  const free2 = u32(0x0); // [softc+0x4c]
  const free1 = u32(0x4); // [softc+0x48]
  const c54 = u32(0x8); // [softc+0x54]
  const c50 = u32(0xc); // [softc+0x50]
  const total = free1 + free2;
  beacon('BPQ', `free1=${free1} free2=${free2} total_free_blocks=${total} c54=${c54} c50=${c50}`);
  beacon(
    'BPQ',
    `verdict: ${total === 0 ? 'pool EMPTY (confirms mmap can only fail until expanded)' : 'pool has ' + total + ' blocks (fresh-open NOT empty — revisit diagnosis)'}`,
  );
  flush_beacons();
}
