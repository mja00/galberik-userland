// cap-62 BORROW probe, stage 2 — name the inherited char-device fds by devfs-inode match
//
// Stage 1 (fd_inventory.js) found WebKit inherits char devices at fd0/1/2 (ino 42/18/19,
// mode 0666 = stdio) and fd7 (ino 4, mode 0644, early-boot) plus two AF_UNIX sockets
// (fd3 uid0, fd6 uid1). On PS5 devfs st_rdev reads 0 for every node, so identity is the
// unique st_ino (offset 4). This probe opens a candidate device list (controls + the
// cap-62/authid-gated set from the Angle-4 audit + plausible mundane nodes), fstat()s each
// opened node to learn name->ino, and re-fstats fds 0..MAXFD. poc_main matches each
// inherited char-device ino to an openable candidate.
//
//   - ino matches an openable candidate  => that device is self-openable => NO bypass (benign).
//   - ino matches NO openable candidate  => inherited-only handle WebKit cannot open itself
//     => the inherited-privileged-fd lead; follow up by firing that node's UNGATED ioctl.
//
// NON-DESTRUCTIVE: O_RDONLY|O_NONBLOCK opens + fstat reads only. No ioctl, no write. Cannot panic.
// Swap over payload.js. Fallback: fd_inventory.js, devsweep.js.

const SYS_OPEN = 0x5;
const SYS_FSTAT = 0xbd;
// O_RDONLY (=0) is implicit; O_NONBLOCK (=0x4) comes from core.js — do not redeclare.

const MAXFD = 32;        // inherited + our opens all live well below this
const STAT_SIZE = 128;

const ST_INO = 0x04;   // u32 (devfs inode = node identity on PS5)
const ST_MODE = 0x08;  // u16
const ST_UID = 0x0c;   // u32
const S_IFMT = 0xf000;
const S_IFCHR = 0x2000;

// Candidate device nodes: controls, the cap-62/authid-gated set (Angle 4), and mundane
// console/debug nodes that fd0/1/2/7 might mundanely be. Exact devfs names are best-effort;
// a miss just means "not identified", never a crash.
const CANDS = [
  '/dev/null', '/dev/zero', '/dev/dce',            // controls (known inodes 40/41/116)
  '/dev/deci5', '/dev/deci5s', '/dev/deci_stdout', '/dev/deci_stderr',
  '/dev/deci_tty6', '/dev/deci_ttya0', '/dev/deci_coredump',
  '/dev/console', '/dev/ttyconsole', '/dev/klog', '/dev/stdout', '/dev/stderr',
  '/dev/dbggc', '/dev/cloudsd', '/dev/cloudsd2', '/dev/sdma',
  '/dev/sc_fw_update', '/dev/pup_update', '/dev/pupdate',
  '/dev/icc_power', '/dev/icc_configuration', '/dev/icc_nvs', '/dev/icc_sys_sts',
  '/dev/notification0', '/dev/a53io', '/dev/dipsw', '/dev/sbl_srv', '/dev/metadata',
];

function poc_syscall(id, args = []) {
  return { rax: id, address: native_context.targets.syscall_wrapper, args: args };
}

let st = null;

function poc_run() {
  const backing = native_context.stage.backing;
  const calls = [];

  for (const nm of CANDS) {
    const path = malloc(nm.length + 1);
    for (let i = 0; i < nm.length; i++) write8(path + i, nm.charCodeAt(i));
    write8(path + nm.length, 0);
    calls.push(poc_syscall(SYS_OPEN, [path, O_NONBLOCK, 0])); // O_RDONLY|O_NONBLOCK
  }

  const stat_off = new Array(MAXFD);
  for (let fd = 0; fd < MAXFD; fd++) {
    const buf = malloc(STAT_SIZE);
    for (let k = 0; k < STAT_SIZE; k += 8) write64(buf + k, 0);
    stat_off[fd] = buf - backing;
    calls.push(poc_syscall(SYS_FSTAT, [fd, buf]));
  }

  st = { cand_slot0: 1, fstat_slot0: 1 + CANDS.length, stat_off };
  return calls;
}

function poc_main() {
  if (!st) { beacon('FDRES', 'state missing'); flush_beacons(); return; }
  const slot = (i) => stage_view.getInt32(RESULT_OFF + i * 8, true);
  const u16 = (o) => stage_view.getUint16(o, true);
  const u32 = (o) => stage_view.getUint32(o, true) >>> 0;
  const hx = (n) => '0x' + (n >>> 0).toString(16);

  // fd -> {ino, mode, type, uid} for every open fd
  const info = {};
  for (let fd = 0; fd < MAXFD; fd++) {
    if (slot(st.fstat_slot0 + fd) < 0) continue;
    const o = st.stat_off[fd];
    info[fd] = { ino: u32(o + ST_INO), mode: u16(o + ST_MODE), uid: u32(o + ST_UID) };
  }

  // ino -> candidate name (from candidates that opened)
  const ino2name = {};
  for (let j = 0; j < CANDS.length; j++) {
    const fd = slot(st.cand_slot0 + j);
    if (fd >= 0 && info[fd]) {
      ino2name[info[fd].ino] = CANDS[j];
      beacon('CAND_OK', `${CANDS[j]} fd=${fd} ino=${info[fd].ino}`);
    } else if (fd < 0) {
      beacon('CAND_X', `${CANDS[j]} ret=${fd}`); // EPERM/ENOENT: can't open (gated or absent)
    }
    if ((j & 7) === 7) flush_beacons();
  }
  flush_beacons();

  // Classify each inherited char device (fds opened by us are the candidates; the rest,
  // i.e. fds present before our opens, are inherited). Our candidate opens take the lowest
  // free fds; inherited char devices are the ones NOT equal to any cand open fd.
  const candFds = new Set();
  for (let j = 0; j < CANDS.length; j++) { const f = slot(st.cand_slot0 + j); if (f >= 0) candFds.add(f); }

  const leads = [];
  for (let fd = 0; fd < MAXFD; fd++) {
    if (!info[fd] || candFds.has(fd)) continue;
    const i = info[fd];
    const isChr = (i.mode & S_IFMT) === S_IFCHR;
    const name = ino2name[i.ino];
    const verdict = !isChr ? 'non-chr' : name ? `self-openable(${name})` : 'INHERITED-ONLY';
    beacon('INH', `fd=${fd} ino=${i.ino} mode=${hx(i.mode)} uid=${i.uid} chr=${isChr ? 1 : 0} => ${verdict}`);
    if (isChr && !name) leads.push(`fd${fd}:ino${i.ino}:mode${hx(i.mode)}`);
    if ((fd & 7) === 7) flush_beacons();
  }
  flush_beacons();
  beacon('FDRES', `inherited_char_not_self_openable=[${leads.join(' ')}]`);
  beacon('FDRES', `(empty => every inherited char dev is self-openable => no open-gate bypass via fd inheritance)`);
  flush_beacons();
}
