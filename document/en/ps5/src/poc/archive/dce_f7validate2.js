// F7 trigger validation v2: dce_f7validate.js got kevent(filter=-13, ident=0) = EINVAL. EINVAL (not
// EBADF) => the dce-event filter is probably isfd=1 and rejects ident=0 (stdin, wrong file type).
// Give kevent a KNOWN /dev/dce fd as ident via dup2(dce_fd, 100), then ident=100 (static) is a real
// dce fd. If kevent now returns 0 => it was the ident; F7 trigger path validated (filter -13 correct,
// needs a dce-fd ident). If STILL EINVAL => the filter NUMBER differs on 14.00; re-derive it.
// Still NON-DESTRUCTIVE: attach-only, no free/race/fire. rthdr152 already confirmed accepted. Lint: ./lint.sh.

function poc_syscall(id, args = []) { return { rax: id, address: native_context.targets.syscall_wrapper, args: args }; }
function errname(n) {
  const m = { '0': 'OK', '1': 'EPERM', '2': 'ENOENT', '9': 'EBADF', '14': 'EFAULT', '22': 'EINVAL', '38': 'ENOSYS', '45': 'EOPNOTSUPP' };
  return m['' + n] || `errno=${n}`;
}

const SYS_OPEN = 0x5, SYS_DUP2 = 0x5a, SYS_SOCKET = 0x61, SYS_BIND = 0x68, SYS_SETSOCKOPT = 0x69;
const SYS_SENDTO = 0x85, SYS_RECVFROM = 0x1d, SYS_KQUEUE = 0x16a, SYS_KEVENT = 0x16b;
const LVL_IPV6 = 41, OPT_RTHDR = 51;
const DCE_FILTER = 0xfff3;   // (short)-13
const EV_ADD = 0x0001;
const DCE_IDENT_FD = 100;    // dup2 target: a known dce fd for kevent ident
const PORT = 0x3039;
// AF_INET, AF_INET6, SOCK_DGRAM, O_RDWR from core.js.

let st = null;

function poc_run() {
  const backing = native_context.stage.backing;

  const path = malloc(16);
  const nm = '/dev/dce';
  for (let i = 0; i < nm.length; i++) write8(path + i, nm.charCodeAt(i));
  write8(path + nm.length, 0);

  const kev = malloc(0x20);
  for (let i = 0; i < 0x20; i += 8) write64(kev + i, 0n);
  write64(kev + 0x00, BigInt(DCE_IDENT_FD)); // ident = 100 (a real dce fd via dup2)
  write16(kev + 0x08, DCE_FILTER);            // filter = -13
  write16(kev + 0x0a, EV_ADD);                // flags = EV_ADD

  const rbuf = malloc(152);
  for (let i = 0; i < 152; i += 8) write64(rbuf + i, 0xb7b7b7b7b7b7b7b7n);
  write8(rbuf + 0, 0); write8(rbuf + 1, 0x12); write8(rbuf + 2, 0); write8(rbuf + 3, 9);
  write32(rbuf + 4, 0);

  const sa = malloc(16);
  for (let i = 0; i < 16; i++) write8(sa + i, 0);
  write8(sa + 0, 16); write8(sa + 1, AF_INET);
  write8(sa + 2, (PORT >> 8) & 0xff); write8(sa + 3, PORT & 0xff);
  write8(sa + 4, 0x7f); write8(sa + 7, 0x01);
  const scratch = malloc(8); write32(scratch, 0x5a5a5a5a);

  st = { scratch_off: scratch - backing };

  const usock = poc_syscall(SYS_SOCKET, [AF_INET, SOCK_DGRAM, 0]);
  const ubind = poc_syscall(SYS_BIND, [0, sa, 16]);
  const dceopen = poc_syscall(SYS_OPEN, [path, O_RDWR, 0]);
  const dup = poc_syscall(SYS_DUP2, [0, DCE_IDENT_FD]);       // dup2(dce_fd, 100)
  const kq = poc_syscall(SYS_KQUEUE, []);
  const kevc = poc_syscall(SYS_KEVENT, [0, kev, 1, 0, 0, 0]);
  const errcall = { address: native_context.targets.errno_fn, args: [] };
  const csend = poc_syscall(SYS_SENDTO, [0, 0, 4, 0, sa, 16]);
  const crecv = poc_syscall(SYS_RECVFROM, [0, scratch, 4, 0, 0, 0]);
  const isock = poc_syscall(SYS_SOCKET, [AF_INET6, SOCK_DGRAM, 0]);
  const rthc = poc_syscall(SYS_SETSOCKOPT, [0, LVL_IPV6, OPT_RTHDR, rbuf, 152]);

  usock.forward = [{ to: ubind, arg: 0 }, { to: csend, arg: 0 }, { to: crecv, arg: 0 }];
  dceopen.forward = [{ to: dup, arg: 0 }];
  kq.forward = [{ to: kevc, arg: 0 }];
  isock.forward = [{ to: rthc, arg: 0 }];
  errcall.forward = [{ to: csend, arg: 1 }];

  // slots: 0 getpid,1 usock,2 ubind,3 dceopen,4 dup,5 kq,6 kevc,7 errno,8 csend,9 crecv,10 isock,11 rthc
  st.usock = 1; st.ubind = 2; st.dceopen = 3; st.dup = 4; st.kq = 5; st.kevc = 6; st.crecv = 9; st.rthc = 11;
  return [usock, ubind, dceopen, dup, kq, kevc, errcall, csend, crecv, isock, rthc];
}

function res32(i) { return stage_view.getInt32(RESULT_OFF + i * 8, true); }

function poc_main() {
  if (!st) { beacon('F7V2', 'state missing'); flush_beacons(); return; }
  const dce = res32(st.dceopen), dup = res32(st.dup), kq = res32(st.kq), kev = res32(st.kevc), rth = res32(st.rthc);
  const carrier_ok = res32(st.usock) >= 0 && res32(st.ubind) === 0 && res32(st.crecv) === 4;
  const errno_val = stage_view.getUint32(st.scratch_off, true) >>> 0;
  beacon('F7V2', `dce_open=${dce} dup2->100=${dup} kqueue=${kq} kevent=${kev} kevent_errno=${carrier_ok ? errno_val + '(' + errname(errno_val) + ')' : 'CARRIER-FAIL'} rthdr152=${rth}`);
  flush_beacons();

  let v;
  if (dce < 0 || dup < 0) v = `dce open/dup2 failed (dce=${dce} dup=${dup}) — can't set up a known dce-fd ident.`;
  else if (kev === 0) v = `F7 TRIGGER VALIDATED: kevent(filter=-13) ATTACHES when ident is a real /dev/dce fd (100). The EINVAL before was the ident (filter is isfd=1, needs a dce fd — NOT pid-keyed at the fget pre-check). dce-event knote arms on 14.00. Only close-race + fire + gadget-addr remain.`;
  else if (carrier_ok && errno_val === 22) v = `STILL EINVAL with a valid dce-fd ident(100) => the dce-event FILTER NUMBER is not -13 on 14.00 (agents derived it from 14.22). Re-derive the filter: sweep candidate negative filters, or re-RE the 14.00 filter table. F7 trigger blocked until found.`;
  else if (carrier_ok && errno_val === 9) v = `EBADF — fd 100 not valid; dup2 target rejected. Pick a lower free fd.`;
  else v = `kevent=${kev} errno=${carrier_ok ? errname(errno_val) : '?'} — inspect; unexpected.`;
  beacon('F7V2', `VERDICT ${v}`);
  flush_beacons();
}
