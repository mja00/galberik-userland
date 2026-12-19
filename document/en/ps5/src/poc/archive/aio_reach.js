// AIO/evf reachability probe — can the WebKit sandbox reach the primitive set a
// known 14.00 kernel-R/W chain uses (AIO double-free -> pktopts reclaim, evf for the race)?
// Purely a REACHABILITY + GATE check: every call uses num=0 / zeroed buffers so NOTHING
// real is submitted, freed, or raced. We only read true errno to classify each syscall:
//   ENOSYS(78)            -> syscall absent / wrong number
//   EPERM(1)/EACCES(13)   -> present but privilege-gated (sandbox blocked)
//   EINVAL(22)/EFAULT(14)/0/other -> dispatched + UNGATED = reachable (green to build)
// evf_create is expected to just succeed (returns an id) -> we delete it to clean up.
// Read-only / benign. Back up payload.js to a UNIQUE name first.

// Sony syscall numbers (PSDevWiki, self-verified here by errno: wrong number -> ENOSYS)
const SYS_EVF_CREATE = 0x21a;
const SYS_EVF_DELETE = 0x21b;
const SYS_EVF_SET = 0x220;
const SYS_EVF_CLEAR = 0x221;
const SYS_AIO_SUBMIT = 0x295;
const SYS_AIO_MULTI_DELETE = 0x296;
const SYS_AIO_MULTI_WAIT = 0x297;
const SYS_AIO_MULTI_POLL = 0x298;
const SYS_AIO_MULTI_CANCEL = 0x29a;

function errname(n) {
  const m = {
    '0': 'OK', '1': 'EPERM', '9': 'EBADF', '13': 'EACCES', '14': 'EFAULT',
    '22': 'EINVAL', '38': 'ENOTSUP', '42': 'ENOPROTOOPT', '78': 'ENOSYS',
  };
  return m['' + n] || `errno=${n}`;
}

// Classify a (ret, errno) pair into the three reachability buckets.
function aio_verdict(ret, en) {
  if (en === 78) return 'ABSENT (ENOSYS)';
  if (en === 1 || en === 13) return 'GATED';
  if (ret >= 0) return 'REACHABLE (ok)';
  return 'REACHABLE (ungated)';
}

function errno_now() {
  const ep = native_call(native_context.targets.errno_fn, []);
  const epn = typeof ep === 'bigint' ? Number(ep) : ep;
  if (!epn || epn <= 0x1000) return { ptr: epn, val: 'bad-ptr' };
  try {
    return { ptr: epn, val: read_uint32(read_memory(epn, 4, 'AIOR'), 0) };
  } catch (e) {
    return { ptr: epn, val: `read-fail:${e && e.message}` };
  }
}

function call_report(tag, num, args) {
  const ret = Number(native_syscall(num, args));
  const e = errno_now();
  const en = typeof e.val === 'number' ? e.val : -1;
  beacon('AIOR', `${tag} ret=${ret} errno=${e.val}(${en >= 0 ? errname(en) : '?'}) => ${en >= 0 ? aio_verdict(ret, en) : 'errno-read-fail'}`);
  flush_beacons();
  return { ret, en };
}

function poc_run() { return []; } // all work in poc_main's clean context

function poc_main() {
  try {
    // zeroed scratch buffers; num=0 everywhere so no real AIO object is touched
    const name = malloc(0x20); for (let i = 0; i < 0x20; i++) write8(name + i, 0);
    write8(name, 0x65); write8(name + 1, 0x76); write8(name + 2, 0x66); // "evf"
    const reqs = malloc(0x80); for (let i = 0; i < 0x80; i++) write8(reqs + i, 0);
    const ids = malloc(0x40); for (let i = 0; i < 0x40; i++) write8(ids + i, 0);
    const states = malloc(0x40); for (let i = 0; i < 0x40; i++) write8(states + i, 0);

    // --- evf (event flags): create should succeed (returns id); then clean up ---
    const ev = call_report('evf_create', SYS_EVF_CREATE, [name, 0, 0, 0]);
    if (ev.ret >= 0) {
      call_report('evf_set', SYS_EVF_SET, [ev.ret, 1]);
      call_report('evf_clear', SYS_EVF_CLEAR, [ev.ret, 0]);
      call_report('evf_delete', SYS_EVF_DELETE, [ev.ret]); // cleanup
    }

    // --- AIO: num=0 -> benign EINVAL/EFAULT if reachable, never submits/frees ---
    call_report('aio_submit', SYS_AIO_SUBMIT, [0, reqs, 0, 3, ids]);
    call_report('aio_multi_delete', SYS_AIO_MULTI_DELETE, [ids, 0, states]);
    call_report('aio_multi_wait', SYS_AIO_MULTI_WAIT, [ids, 0, states, 0, 0]);
    call_report('aio_multi_poll', SYS_AIO_MULTI_POLL, [ids, 0, states]);
    call_report('aio_multi_cancel', SYS_AIO_MULTI_CANCEL, [ids, 0, states]);

    beacon('AIOR', 'DONE — green iff evf_create REACHABLE(ok) AND the aio_* calls are REACHABLE (not ABSENT/GATED)');
    flush_beacons();
  } catch (e) {
    beacon('AIOR', `EXC ${String((e && e.message) || e).slice(0, 90)}`);
    flush_beacons();
  }
}
