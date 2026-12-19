// In-process ELF loader for PS5 14.00 — runs AFTER WebKit code-exec (jitshm dual-view + kernel R/W).
//
// We are root in our OWN process, so unlike ps5-payload-dev/elfldr (which ptrace-injects into
// another pid) we load directly with jitshm + mmap: no pt_* calls. The loader maps one physical
// RWX region behind two views — rxAddr (PROT_READ|EXEC) and rwAddr (PROT_READ|WRITE alias, SAME
// pages) — writes the ELF image through the RW mirror, relocates it, then calls base+e_entry.
//
// Depends on the payload runtime globals: syscall / native_call / write_buffer / read_buffer /
// malloc / write32 / write_string / native_context (see core.js, native/arena.js, native/boot.js).

//#region constants
const EL_SYS_WRITE = 4;
const EL_SYS_CLOSE = 6;
const EL_SYS_MMAP = 477;
const EL_SYS_MUNMAP = 73;
const EL_SYS_LSEEK = 478;
const EL_SYS_JITSHM_CREATE = 533; // jitshm_create(0, size, maxprot) -> execFd
const EL_SYS_JITSHM_ALIAS = 534; // jitshm_alias(execFd, prot)      -> aliasFd

const EL_PROT_READ = 1;
const EL_PROT_WRITE = 2;
const EL_PROT_EXEC = 4;
const EL_PROT_RX = EL_PROT_READ | EL_PROT_EXEC; // 5
const EL_PROT_RW = EL_PROT_READ | EL_PROT_WRITE; // 3
const EL_PROT_RWX = EL_PROT_READ | EL_PROT_WRITE | EL_PROT_EXEC; // 7
const EL_MAP_SHARED = 1;

const EL_PAGE = 0x4000; // PS5 SCE page granularity is 16 KiB (confirmed net_jitshm/probe714)

// Elf64_Ehdr field offsets
const EH_TYPE = 0x10; // u16
const EH_MACHINE = 0x12; // u16
const EH_ENTRY = 0x18; // u64
const EH_PHOFF = 0x20; // u64
const EH_PHENTSIZE = 0x36; // u16
const EH_PHNUM = 0x38; // u16
const ET_EXEC = 2;
const ET_DYN = 3;
const EM_X86_64 = 62;

// Elf64_Phdr field offsets (entry size 0x38)
const PH_TYPE = 0x00; // u32
const PH_FLAGS = 0x04; // u32
const PH_OFFSET = 0x08; // u64
const PH_VADDR = 0x10; // u64
const PH_FILESZ = 0x20; // u64
const PH_MEMSZ = 0x28; // u64
const PT_LOAD = 1;
const PT_DYNAMIC = 2;

// Elf64_Dyn (16 bytes): d_tag@0x00 (i64), d_val@0x08 (u64)
const DT_NULL = 0;
const DT_PLTRELSZ = 2;
const DT_RELA = 7;
const DT_RELASZ = 8;
const DT_RELAENT = 9;
const DT_JMPREL = 23;

// Elf64_Rela (24 bytes): r_offset@0x00, r_info@0x08, r_addend@0x10
const RELA_ENT = 24;
const R_X86_64_64 = 1;
const R_X86_64_GLOB_DAT = 6;
const R_X86_64_JMP_SLOT = 7;
const R_X86_64_RELATIVE = 8;
//#endregion

//#region helpers
function el_align_up(value, align) {
  return (value + align - 1) & ~(align - 1);
}

// 8-byte little-endian encoding of a 64-bit pointer value (relocation writes).
function el_le64(value) {
  const bytes = new Uint8Array(8);
  let v = BigInt.asUintN(64, BigInt(value));
  for (let i = 0; i < 8; i++) {
    bytes[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return bytes;
}

// On-screen toast via sceKernelSendNotificationRequest (notify_fn). Buffer lives in the stage
// arena (normal userland memory), so the stage-scoped write32/write_string reach it fine.
function elf_notify(message) {
  const targets = native_context && native_context.targets;
  if (!targets || !targets.notify_fn) return;
  const request = malloc(0xc30);
  write32(request + 0x10, 0xffffffff);
  write32(request + 0x2c, 1);
  write_string(request + 0x2d, String(message).slice(0, 0x3ff));
  write_string(request + 0x42d, 'cxml://psnotification/tex_icon_system');
  native_call(targets.notify_fn, [0, request, 0xc30, 0]);
}

// Pre-formatted 0xc30 request the LOADED ELF reuses for its own toasts: it overwrites the message
// at +0x2d and calls notify_fn(0, buf, 0xc30, 0). Returned to the entry point as arg[1].
function elf_make_request_buffer(initialMessage) {
  const request = malloc(0xc30);
  write32(request + 0x10, 0xffffffff);
  write32(request + 0x2c, 1);
  write_string(request + 0x2d, String(initialMessage || 'payload').slice(0, 0x3ff));
  write_string(request + 0x42d, 'cxml://psnotification/tex_icon_system');
  return request;
}
//#endregion

//#region ELF parsing
function el_parse(elf) {
  if (!elf || typeof elf.length !== 'number' || elf.length < 0x40) throw new Error('ELF too small');
  const dv = new DataView(elf.buffer, elf.byteOffset, elf.byteLength);
  if (elf[0] !== 0x7f || elf[1] !== 0x45 || elf[2] !== 0x4c || elf[3] !== 0x46) throw new Error('bad ELF magic');
  if (elf[4] !== 2) throw new Error('not ELFCLASS64');

  const etype = dv.getUint16(EH_TYPE, true);
  const machine = dv.getUint16(EH_MACHINE, true);
  if (etype !== ET_DYN && etype !== ET_EXEC) throw new Error('not ET_DYN/ET_EXEC: ' + etype);
  if (machine !== EM_X86_64) throw new Error('not EM_X86_64: ' + machine);

  const entry = Number(dv.getBigUint64(EH_ENTRY, true));
  const phoff = Number(dv.getBigUint64(EH_PHOFF, true));
  const phentsize = dv.getUint16(EH_PHENTSIZE, true);
  const phnum = dv.getUint16(EH_PHNUM, true);

  const loads = [];
  let dynamic = null;
  let maxVaddr = 0;
  for (let i = 0; i < phnum; i++) {
    const ph = phoff + i * phentsize;
    const ptype = dv.getUint32(ph + PH_TYPE, true);
    const poffset = Number(dv.getBigUint64(ph + PH_OFFSET, true));
    const pvaddr = Number(dv.getBigUint64(ph + PH_VADDR, true));
    const pfilesz = Number(dv.getBigUint64(ph + PH_FILESZ, true));
    const pmemsz = Number(dv.getBigUint64(ph + PH_MEMSZ, true));
    const pflags = dv.getUint32(ph + PH_FLAGS, true);
    if (ptype === PT_LOAD) {
      loads.push({ poffset, pvaddr, pfilesz, pmemsz, pflags });
      if (pvaddr + pmemsz > maxVaddr) maxVaddr = pvaddr + pmemsz;
    } else if (ptype === PT_DYNAMIC) {
      dynamic = { poffset, pvaddr, pfilesz };
    }
  }
  if (!loads.length) throw new Error('no PT_LOAD segments');

  return { dv, etype, entry, loads, dynamic, span: el_align_up(maxVaddr, EL_PAGE) };
}

// For a PIE the dynamic tables are addressed by link-time vaddr (base 0); translate a vaddr back
// to its file offset through the PT_LOAD that contains it, so we read the tables from the file.
function el_vaddr_to_off(info, vaddr) {
  for (const seg of info.loads) {
    if (vaddr >= seg.pvaddr && vaddr < seg.pvaddr + seg.pfilesz) return seg.poffset + (vaddr - seg.pvaddr);
  }
  throw new Error('vaddr 0x' + vaddr.toString(16) + ' not in any file-backed PT_LOAD');
}

// Collect the relocation tables (DT_RELA + DT_JMPREL) referenced by PT_DYNAMIC.
function el_read_dynamic(info) {
  const result = { relaOff: 0, relaSz: 0, jmprelOff: 0, jmprelSz: 0, relaEnt: RELA_ENT };
  if (!info.dynamic) return result;
  const dv = info.dv;
  let relaVaddr = 0;
  let jmprelVaddr = 0;
  for (let off = info.dynamic.poffset; off + 16 <= info.dynamic.poffset + info.dynamic.pfilesz; off += 16) {
    const tag = Number(dv.getBigInt64(off, true));
    const val = Number(dv.getBigUint64(off + 8, true));
    if (tag === DT_NULL) break;
    if (tag === DT_RELA) relaVaddr = val;
    else if (tag === DT_RELASZ) result.relaSz = val;
    else if (tag === DT_RELAENT) result.relaEnt = val;
    else if (tag === DT_JMPREL) jmprelVaddr = val;
    else if (tag === DT_PLTRELSZ) result.jmprelSz = val;
  }
  if (relaVaddr && result.relaSz) result.relaOff = el_vaddr_to_off(info, relaVaddr);
  if (jmprelVaddr && result.jmprelSz) result.jmprelOff = el_vaddr_to_off(info, jmprelVaddr);
  return result;
}
//#endregion

//#region jitshm allocation
function el_jitshm_region(size) {
  const execFd = Number(syscall(EL_SYS_JITSHM_CREATE, 0, size, EL_PROT_RWX));
  if (execFd < 0) throw new Error('jitshm_create failed: ' + execFd);
  const aliasFd = Number(syscall(EL_SYS_JITSHM_ALIAS, execFd, EL_PROT_RW));
  if (aliasFd < 0) throw new Error('jitshm_alias failed: ' + aliasFd);

  const rxAddr = Number(syscall(EL_SYS_MMAP, 0, size, EL_PROT_RX, EL_MAP_SHARED, execFd, 0));
  if (rxAddr === -1 || rxAddr <= 0x1000) throw new Error('mmap RX failed: ' + rxAddr);
  const rwAddr = Number(syscall(EL_SYS_MMAP, 0, size, EL_PROT_RW, EL_MAP_SHARED, aliasFd, 0));
  if (rwAddr === -1 || rwAddr <= 0x1000) throw new Error('mmap RW failed: ' + rwAddr);

  return { execFd, aliasFd, rxAddr, rwAddr, size };
}
//#endregion

//#region segment + relocation emit
function el_map_segments(info, region) {
  for (const seg of info.loads) {
    if (seg.pfilesz) {
      const src = new Uint8Array(info.dv.buffer, info.dv.byteOffset + seg.poffset, seg.pfilesz);
      write_buffer(region.rwAddr + seg.pvaddr, src);
    }
    // .bss: jitshm pages are fresh/zeroed, but zero explicitly so a reused region stays correct.
    const bss = seg.pmemsz - seg.pfilesz;
    if (bss > 0) write_buffer(region.rwAddr + seg.pvaddr + seg.pfilesz, new Uint8Array(bss));
  }
}

// Apply one Elf64_Rela read from the file at `off`. base is rxAddr (the executable view's VA).
function el_apply_one(info, region, off, unhandled) {
  const dv = info.dv;
  const rOffset = Number(dv.getBigUint64(off + 0x00, true));
  const rInfo = dv.getBigUint64(off + 0x08, true);
  const rAddend = dv.getBigInt64(off + 0x10, true);
  const type = Number(rInfo & 0xffffffffn);

  if (type === R_X86_64_RELATIVE) {
    // *(mirror + r_offset) = base_addr + r_addend
    const value = BigInt(region.rxAddr) + rAddend;
    write_buffer(region.rwAddr + rOffset, el_le64(value));
    return true;
  }
  // GLOB_DAT / JMP_SLOT / 64 need symbol resolution (DT_SYMTAB/DT_STRTAB + a dlsym); out of scope
  // for a static PIE. Record so the caller can report rather than silently mis-load.
  if (type === R_X86_64_GLOB_DAT || type === R_X86_64_JMP_SLOT || type === R_X86_64_64) {
    unhandled.push(type);
  }
  return false;
}

function el_relocate(info, region) {
  const dyn = el_read_dynamic(info);
  let applied = 0;
  const unhandled = [];
  const ent = dyn.relaEnt || RELA_ENT;
  for (let i = 0; i < dyn.relaSz; i += ent) {
    if (el_apply_one(info, region, dyn.relaOff + i, unhandled)) applied++;
  }
  for (let i = 0; i < dyn.jmprelSz; i += ent) {
    if (el_apply_one(info, region, dyn.jmprelOff + i, unhandled)) applied++;
  }
  return { applied, unhandled };
}
//#endregion

//#region payload args
// Full ps5-payload-sdk payload_args_t (0x30 bytes). The SDK runtime (crt1.o) reads this to wire
// up its dlsym + kernel R/W. Caller supplies the field values (all optional, default 0); for the
// minimal first-test ELF we skip this entirely and pass [notify_fn, request_buf] instead.
function el_build_payload_args(opts) {
  opts = opts || {};
  const args = malloc(0x30);
  write64(args + 0x00, opts.dlsym || 0); // int (*sys_dynlib_dlsym)(int, const char*, void*)
  write64(args + 0x08, opts.rwpipe || 0); // int* rwpipe
  write64(args + 0x10, opts.rwpair || 0); // int* rwpair
  write64(args + 0x18, opts.kpipe_addr || 0); // intptr_t kpipe_addr
  write64(args + 0x20, opts.kdata_base_addr || 0); // intptr_t kdata_base_addr
  write64(args + 0x28, opts.payloadout || 0); // int* payloadout
  return args;
}
//#endregion

//#region public entry
// Load an ELF (Uint8Array) and jump to its entry point.
//   opts.args         explicit arg array for the entry point (overrides the default)
//   opts.payloadArgs  options object -> build a full payload_args_t and pass its pointer as arg[0]
//   opts.notify       show on-screen progress toasts (default true)
// Default args (minimal first-test convention): [notify_fn, request_buf] so the ELF can toast too.
// Returns { rax, rxAddr, rwAddr, entry, size, execFd, aliasFd, applied, unhandled, argsPtr }.
function load_elf(elf, opts) {
  opts = opts || {};
  const notifyOn = opts.notify !== false;

  const info = el_parse(elf);
  if (notifyOn) elf_notify('ELF loader: mapping ' + info.loads.length + ' segment(s), ' + (info.span >> 10) + ' KiB');

  const region = el_jitshm_region(info.span);
  el_map_segments(info, region);
  const reloc = el_relocate(info, region);

  const entry = region.rxAddr + info.entry;
  const requestBuf = elf_make_request_buffer('payload');
  const notifyFn = (native_context && native_context.targets && native_context.targets.notify_fn) || 0;

  let argsPtr = 0;
  let callArgs;
  if (opts.args) {
    callArgs = opts.args;
  } else if (opts.payloadArgs) {
    argsPtr = el_build_payload_args(opts.payloadArgs);
    callArgs = [argsPtr];
  } else {
    callArgs = [notifyFn, requestBuf];
  }

  if (notifyOn) {
    elf_notify('ELF loaded @ 0x' + entry.toString(16) + ', calling entry');
  }
  if (reloc.unhandled.length) {
    elf_notify('ELF loader: ' + reloc.unhandled.length + ' unresolved sym reloc(s) (need dlsym)');
  }

  const rax = native_call(entry, callArgs);

  if (notifyOn) elf_notify('entry returned 0x' + rax.toString(16));

  return {
    rax,
    rxAddr: region.rxAddr,
    rwAddr: region.rwAddr,
    entry,
    size: region.size,
    execFd: region.execFd,
    aliasFd: region.aliasFd,
    applied: reloc.applied,
    unhandled: reloc.unhandled,
    argsPtr,
    requestBuf,
  };
}
//#endregion
