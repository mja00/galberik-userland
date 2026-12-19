# In-process ELF loader — implementation notes (`poc/elf_loader.js`)

**Target:** PS5 14.00. Runs *after* WebKit code-exec (jitshm dual-view + kernel R/W).
**Status:** design + code, static-analysis-verified; logic self-tested off-console with a
hand-built PIE (parse / segment copy / `R_X86_64_RELATIVE` / entry-arg wiring all confirmed).
Operator runs it on-console once the code-exec primitive lands.

Unlike `ps5-payload-dev/elfldr` (which `ptrace`-injects into another pid via `pt_*`), we load
into our **own** process. We are already root with kernel R/W, so there are no `pt_mmap` /
`pt_setlong` calls — we use `jitshm_create` + `jitshm_alias` + `mmap` directly, and write the
image through the writable alias.

---

## 1. Runtime primitives it depends on (payload globals)

| Global | Source | Use |
|---|---|---|
| `syscall(id, ...args) -> BigInt` | `core.js:198` | jitshm/mmap syscalls (signed return) |
| `native_call(addr, args) -> BigInt` | `native/call.js` | call the ELF entry, capture `rax` |
| `write_buffer(addr, u8)` | `native/arena.js:93` | copy segments + reloc words into the RW mirror |
| `read_buffer(addr, len)` | `native/arena.js:80` | (available; not needed on the happy path) |
| `malloc / write32 / write64 / write_string` | `native/arena.js` | build notify + payload_args buffers (stage) |
| `native_context.targets.notify_fn` | `native/boot.js:333` | `sceKernelSendNotificationRequest` |

Syscall numbers (confirmed `net_jitshm.js:5`, `payload.probe714.js:976-981`):
`jitshm_create = 533 (0x215)`, `jitshm_alias = 534 (0x216)`, `mmap = 477 (0x1dd)`.
prot: `R=1 W=2 X=4` (RX=5, RW=3, RWX=7); `MAP_SHARED=1`. **PS5 page = `0x4000` (16 KiB).**

---

## 2. Elf64 struct offsets used

**Ehdr** — magic `7f 45 4c 46` @0, `EI_CLASS=2` (ELFCLASS64) @4,
`e_type` u16 @0x10 (ET_EXEC=2 / ET_DYN=3), `e_machine` u16 @0x12 (EM_X86_64=62),
`e_entry` u64 @0x18, `e_phoff` u64 @0x20, `e_phentsize` u16 @0x36, `e_phnum` u16 @0x38.

**Phdr** (entsize 0x38) — `p_type` u32 @0, `p_flags` u32 @0x04, `p_offset` u64 @0x08,
`p_vaddr` u64 @0x10, `p_filesz` u64 @0x20, `p_memsz` u64 @0x28, `p_align` u64 @0x30.
`PT_LOAD=1`, `PT_DYNAMIC=2`.

**Dyn** (16 bytes) — `d_tag` i64 @0, `d_val`/`d_ptr` u64 @0x08.
`DT_NULL=0 PLTRELSZ=2 RELA=7 RELASZ=8 RELAENT=9 JMPREL=23`.

**Rela** (24 bytes) — `r_offset` u64 @0, `r_info` u64 @0x08, `r_addend` i64 @0x10.
`type = r_info & 0xffffffff`, `sym = r_info >> 32`.
`R_X86_64_64=1 GLOB_DAT=6 JMP_SLOT=7 RELATIVE=8`.

All multi-byte fields are little-endian; the module reads them with a `DataView` over the input
`Uint8Array`. VAs/offsets fit in 2^53 so they are handled as `Number`; the 8-byte relocation word
is built with `BigInt` (`el_le64`).

---

## 3. Load flow (`load_elf(elf, opts)`)

1. **Parse** (`el_parse`): verify magic + ELFCLASS64 + `ET_DYN`/`ET_EXEC` + `EM_X86_64`; collect
   `PT_LOAD`s and the single `PT_DYNAMIC`; `span = roundup(max(p_vaddr+p_memsz), 0x4000)`.
2. **Allocate the dual-view** (`el_jitshm_region`):
   ```
   execFd = jitshm_create(0, span, 7)          // RWX-capable handle
   aliasFd = jitshm_alias(execFd, 3)           // writable alias, SAME physical pages
   rxAddr = mmap(0, span, 5, MAP_SHARED, execFd,  0)   // base_addr (executable view)
   rwAddr = mmap(0, span, 3, MAP_SHARED, aliasFd, 0)   // mirror    (writable view)
   ```
   `base_addr = rxAddr`, `base_mirror = rwAddr`. W^X forbids a single RWX mapping; the alias fd is
   what makes a writable second view of the executable pages possible (cred JIT bits set by the
   preceding code-exec phase).
3. **Map segments** (`el_map_segments`): for each `PT_LOAD`,
   `write_buffer(rwAddr + p_vaddr, elf[p_offset .. p_offset+p_filesz])`, then zero
   `[p_filesz, p_memsz)` (.bss — jitshm pages come up zeroed, done explicitly so a *reused* region
   stays correct).
4. **Relocate** (`el_relocate` / `el_apply_one`): walk `PT_DYNAMIC` for `DT_RELA/RELASZ/RELAENT`
   (and `DT_JMPREL/PLTRELSZ`). The table address is a link-time **vaddr**; `el_vaddr_to_off`
   translates it to a file offset through the containing `PT_LOAD`, so entries are read from the
   input buffer. For each `R_X86_64_RELATIVE`:
   ```
   *(rwAddr + r_offset) = rxAddr + r_addend     // written as 8-byte LE via write_buffer
   ```
   Matches elfldr's `r_relative` exactly (`base_mirror + r_offset = base_addr + r_addend`); writing
   through the RW mirror lands in the physical pages the RX view executes.
5. **Call** (`native_call(rxAddr + e_entry, args)`) and return the captured `rax`.

Returned: `{ rax, rxAddr, rwAddr, entry, size, execFd, aliasFd, applied, unhandled, argsPtr, requestBuf }`.
Mappings and fds are left open and returned so the operator can `munmap`/`close` later; a mapping
keeps its reference after the fd is closed, but we keep them for inspection.

### Relocation scope

Only `R_X86_64_RELATIVE` is applied — the single reloc class a **static PIE** needs. Symbol-based
relocs (`GLOB_DAT` / `JMP_SLOT` / `64`) require `DT_SYMTAB` + `DT_STRTAB` + a `dlsym` resolver and
are **out of scope** for the first test; the loader counts them in `unhandled` (and toasts the
count) rather than silently mis-loading. elfldr itself only handles `R_X86_64_RELATIVE` too — it
iterates `SHT_RELA` sections; we iterate `PT_DYNAMIC` instead because section headers may be absent
at runtime while the dynamic segment is always present in an `ET_DYN` image.

---

## 4. On-screen notifications

`elf_notify(msg)` builds the `sceKernelSendNotificationRequest` request in the stage arena and
calls `notify_fn` (pattern from `payload.js`):

```
req = malloc(0xc30)
write32(req+0x10, 0xffffffff)
write32(req+0x2c, 1)
write_string(req+0x2d,  msg)
write_string(req+0x42d, 'cxml://psnotification/tex_icon_system')
native_call(notify_fn, [0, req, 0xc30, 0])
```

The loader toasts: `mapping N segment(s)` → `loaded @ 0x..., calling entry` → `entry returned 0x..`
(plus an `unresolved sym reloc` warning when relevant). `opts.notify = false` silences them.

---

## 5. Entry calling convention + payload_args

**Minimal first test (default):** the entry is called as
```
native_call(rxAddr + e_entry, [notify_fn, request_buf])
```
`request_buf` is a pre-formatted 0xc30 notification request (`elf_make_request_buffer`, icon +
fixed fields already filled). The test ELF shows its own toast by overwriting the message at
`request_buf + 0x2d` and calling `notify_fn(0, request_buf, 0xc30, 0)`. Any ELF built for this
loader must match this `[notify_fn, request_buf]` prototype, i.e.:
```c
// _start(void* notify_fn, void* request_buf)
int _start(long (*notify_fn)(long,void*,long,long), char* req) {
    // optional toast:
    for (int i=0;i<64 && "hello from ELF"[i];i++) req[0x2d+i]="hello from ELF"[i];
    req[0x2d+13]=0;
    notify_fn(0, req, 0xc30, 0);
    return 0x1337;      // magic in eax -> loader beacons "entry returned 0x1337"
}
```

**Real ps5-payload-sdk form (documented, `el_build_payload_args`):** the SDK CRT (`crt1.o`) reads
`payload_args_t` (0x30 bytes, from `sdk/include/ps5/payload.h`):

| off | field | type |
|---|---|---|
| 0x00 | `sys_dynlib_dlsym` | `int (*)(int, const char*, void*)` |
| 0x08 | `rwpipe` | `int*` |
| 0x10 | `rwpair` | `int*` |
| 0x18 | `kpipe_addr` | `intptr_t` |
| 0x20 | `kdata_base_addr` | `intptr_t` |
| 0x28 | `payloadout` | `int*` |

Pass it with `load_elf(elf, { payloadArgs: { dlsym, rwpipe, rwpair, kpipe_addr, kdata_base_addr,
payloadout } })` → the loader builds the struct and calls `entry([argsPtr])`. A real SDK payload
needs a working `dlsym` (so it can resolve libkernel/libc), the `rwpipe`/`rwpair` fd pairs + their
`kpipe_addr`, our `kdata_base_addr`, and a `payloadout` slot for its return code. Those come from
the kernel-R/W side of the chain; wire them in once that side is finalized. The minimal test needs
none of it.

---

## 6. Minimal first-test ELF spec

A freestanding `x86_64` **PIE** (`ET_DYN`), no libc, one `PT_LOAD`:
- `_start` returns a magic (`mov eax, 0x1337 ; ret`) — simplest smoke test; success =
  loader toasts `entry returned 0x1337` and `load_elf().rax == 0x1337n`.
- or the `[notify_fn, request_buf]` variant above so the ELF raises its **own** toast.
- Optionally one global pointer initializer to exercise `R_X86_64_RELATIVE` (e.g.
  `static void* self = &_start;`) — then `applied >= 1` and the relocated word must read back as
  `rxAddr + addend`.

Build: `clang -target x86_64-pc-none -nostdlib -fPIC -pie -e _start` (or the ps5 clang
`-target x86_64-sie-ps5`), keeping it to `PT_LOAD` + `PT_DYNAMIC` only. Avoid TLS and symbol
imports for the first run.

---

## 7. Caveats

- **`write_buffer` reach.** The loader writes segments/relocs straight to `rwAddr` via
  `write_buffer`, per the stated code-exec contract (arbitrary-userland write, GPU-DMA backed) and
  matching `payload.probe714.js`'s `write_buffer(jxRwAddr, ...)`. The `native/arena.js` copy of
  `write_buffer` is **stage-scoped** (`stage_offset` bounds it to `[backing+0x10000, backing+0x20000]`);
  if the live `write_buffer` turns out stage-scoped too, populate the jitshm object through the
  **alias fd** instead: stage a chunk with `write_buffer(stageBuf, chunk)` then
  `syscall(478 /*lseek*/, aliasFd, p_vaddr, 0)` + `syscall(4 /*write*/, aliasFd, stageBuf, len)`
  (writing to the jitshm fd is already used in `probe714:492`). Same bytes reach the RX view since
  both fds alias one physical region. The public API (`load_elf`) is unchanged either way — only the
  one `write_buffer` call site in `el_map_segments`/`el_apply_one` would swap to the fd path.
- **Address width.** jitshm mmap VAs are < 2^48, handled as exact `Number`s; the relocation word is
  the only value built with `BigInt` (`el_le64`). No KASLR slide is involved in this flow — all
  addresses are live userland mmap results.
- **No W^X toggle.** We never need `mprotect`: the RX view is already executable (elfldr instead
  `mprotect`s per-segment because it maps RW first). Per-segment protection granularity is lost
  (whole region is RX), which is fine for a self-contained payload.
