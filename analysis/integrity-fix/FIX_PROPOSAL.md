# FIX PROPOSAL — surgical neutralisation of the send-path degradation

> **[POST-AUDIT REVISION — DRAFT]** Template B below is an inbound receive fix, not a send fix. Binary patch status is **HOLD — NOT AUTHORIZED** until all seven authorization requirements in §6 are met. The 32-bit emulation and ARM32 libraries contain equivalent code and are NOT covered by this 6-site proposal.

Status: **PROPOSAL ONLY — NOT APPLIED (HOLD — NOT AUTHORIZED).** This document defines the patch and its rollback so it can be
reviewed first. Runtime activation remains unverified. A same-session recording of all relevant gate values and guest-visible versus host syscall results is required (`REPORT_RUNTIME_VALIDATION.md` §8–§9, `REGRESSION_TESTS.md` §2.0–§2.1); see §6 for the full seven-point authorization rule.

---

## 1. Design constraints (from the task)

- Do **not** hook `sendto@plt`.
- Do **not** globally replace / stub the PRNG at `0x25caa8` (it is shared by many unrelated features).
- Do **not** disable all integrity checks or delete unrelated branches.
- Change only the minimum instructions needed to stop the return-value reduction.

## 2. Recommended patch — Variant 1 (arithmetic, 6 × 4 bytes)

Neutralise the reduction at the point where the truncated value is produced, leaving the gate checks,
logging, and PRNG untouched.

`.text` vaddr == file offset in this ELF, and the region is byte-identical in the APK-extracted binary
(`546db78e…`) and the current work-tree binary (`763f6552…`), so these offsets are valid for both.

### 2.1 Template A — restore full return value (3 sites)

Replace `add x0, x20, x8` (`8b080280`) with `mov x0, x20` (`aa1403e0`):

| File offset | Before (bytes) | After (bytes) | Effect |
|---|---|---|---|
| `0x30cc38` | `80 02 08 8b` | `e0 03 14 aa` | `x0 = N` |
| `0x30f058` | `80 02 08 8b` | `e0 03 14 aa` | `x0 = N` |
| `0x310770` | `80 02 08 8b` | `e0 03 14 aa` | `x0 = N` |

Disassembly before/after:
```
30cc38: 8b080280  add x0, x20, x8     ->  aa1403e0  mov x0, x20
30f058: 8b080280  add x0, x20, x8     ->  aa1403e0  mov x0, x20
310770: 8b080280  add x0, x20, x8     ->  aa1403e0  mov x0, x20
```

### 2.2 Template B — disable inbound receive-length reduction (3 sites; recv, recvmsg, recvfrom)

Replace `add x8, x8, x9` (`8b090108`) with `nop` (`d503201f`):

| File offset | Before (bytes) | After (bytes) | Effect |
|---|---|---|---|
| `0x30d3a8` | `08 01 09 8b` | `1f 20 03 d5` | length unchanged |
| `0x30fbd8` | `08 01 09 8b` | `1f 20 03 d5` | length unchanged |
| `0x310b8c` | `08 01 09 8b` | `1f 20 03 d5` | length unchanged |

Disassembly before/after:
```
30d3a8: 8b090108  add x8, x8, x9     ->  d503201f  nop
30fbd8: 8b090108  add x8, x8, x9     ->  d503201f  nop
310b8c: 8b090108  add x8, x8, x9     ->  d503201f  nop
```

At each Template B site the received length `L` is loaded into `x8` a few instructions before the `add`, and the result `L'` is stored back to the same stack slot. The per-site liveness, flags, and method-tail analysis is in §2.5 and must be read site by site; the sites are structurally alike but NOT identical (different slots and base registers). With `nop`, `x8` keeps `L`, the following `str`/`stur` writes `L` back, so the stack slot, `recv`/`recvfrom` `internal_method_return` (`0x30d450`, `0x310cb4`), and `recvmsg` copy-out reload (`0x30fe0c`) see the full length (and `recvmsg` `internal_method_return` at `0x30fcc8` returns `copied_bytes` on the copy-out path or `-errno` on error paths). End-to-end propagation to `guest_visible_return` across runtime-resolved dispatch remains UNVERIFIED (§2.5.4).

### 2.4 Register context verified (read-only disassembly)

Template A (`0x30f038`; `0x30cc18` and `0x310750` are identical in structure):

```
30f038: aa0003f4  mov  x20, x0          ; x20 := N  (saved return value)
30f03c: 97fd369b  bl   0x25caa8         ; prng
30f040: 2a0003e8  mov  w8, w0
30f044: aa1403e0  mov  x0, x20
30f048: 93407d08  sxtw x8, w8
30f04c: 9ad40d09  sdiv x9, x8, x20
30f050: cb0803e8  neg  x8, x8
30f054: 9b142128  madd x8, x9, x20, x8 ; x8 = -(prng % N)
30f058: 8b080280  add  x0, x20, x8      ; x0 = N - (prng % N)   <-- patched to mov x0,x20
30f05c: aa0003f4  mov  x20, x0          ; function returns x20
```

Template B (`0x30fb94`; `0x30d364` and `0x310b48` are identical):

```
30fbc4: f85c03a8  ldur x8, [x29,#-0x40] ; x8 := L  (pending length)
30fbc8: 93407c09  sxtw x9, w0
30fbcc: 9ac80d2a  sdiv x10, x9, x8
30fbd0: cb0903e9  neg  x9, x9
30fbd4: 9b082549  madd x9, x10, x8, x9  ; x9 = -(prng % L)
30fbd8: 8b090108  add  x8, x8, x9       ; x8 = L - (prng % L)   <-- patched to nop
30fbdc: f81c03a8  stur x8, [x29,#-0x40] ; store degraded length (with nop: stores L unchanged)
```

The earlier draft comment on the next line, "x8 then used for the send length", was **incorrect** and is withdrawn: the following instructions overwrite `x8` (`ldp x10, x8, [sp]` at `0x30fbfc`); only the stack slot carries the length.

This shows the patched instructions produce the reduced value stored for Template A / B at the points examined, and that `x20`/`x8` hold the true `N`/`L` there. That no *other* instruction can also reduce a returned length is UNVERIFIED.

### 2.5 Template B — per-site instruction windows, register liveness and flags

Source: read-only `objdump -d` of `lib/arm64-v8a/libuserkernel64.so` in the work tree (unmodified; SHA-256 in the final verification record). Addresses are vaddr == file offset. Applies to the arm64 `libuserkernel64.so` ONLY. Windows are abridged with `...`.

#### 2.5.1 Site 1 — recv, `0x30d3a8`

```
30d38c: b.lt  0x30d3b0                ; gate skip when r1%100 < 50
30d390: bl    0x25caa8                ; r2 := prng()
30d394: ldr   x8, [sp,#0x18]          ; x8 := L
30d398: sxtw  x9, w0
30d39c: sdiv  x10, x9, x8
30d3a0: neg   x9, x9
30d3a4: madd  x9, x10, x8, x9         ; x9 = -(r2 % L)
30d3a8: add   x8, x8, x9              ; <-- patched to nop
30d3ac: str   x8, [sp,#0x18]          ; store length to stack slot
30d3b0: ldr   x0, [x20,#0x398]        ; gate-skip target
...
30d3c4: bl    0x3d76ac
30d3c8: mov   x9, #0xf7cf             ; x9 overwritten
30d3cc: ldp   x10, x8, [sp]           ; x10, x8 overwritten
30d3d4: ldr   x0, [sp,#0x18]          ; reload of the (possibly reduced) length
...
30d3f4: mov   x20, x0                 ; save into callee-saved x20 across unlock
30d400: bl    0x6a1360                ; unlock (x20 preserved by AAPCS64)
30d428: bl    0x6a5850                ; futex syscall@plt (if needed; x20 preserved)
30d434: mov   x0, x20                 ; x0 := L' (or L)
30d450: ret                           ; method 0x30d0e0 returns L' in x0
```

- Liveness: `x9` is written at `0x30d3c8` and `x10`/`x8` by `ldp` at `0x30d3cc` before any read, so none of `x8`/`x9`/`x10` carries a value out of the window; only the stack slot `[sp,#0x18]` does.
- Flags: `cmp w8,#0x32` (`0x30d388`) is consumed by `b.lt` (`0x30d38c`) before the `bl` at `0x30d390`; nothing between `0x30d390` and `0x30d3d4` was seen reading NZCV. `add` (non-`S`) and `nop` do not write flags.
- Return trace boundary: inside method `0x30d0e0`, `0x30d3d4` reloads `[sp,#0x18]` into `x0`, `0x30d3f4` preserves it in `x20`, and `0x30d434`/`0x30d450` returns `L'` in `x0` (**PROVEN** up to `0x30d450: ret`). However, `0x30d0e0` is called indirectly via `.bss:0x780ed0` slot `+0x1d0`; while `fd` wrapper `0x43c644` (`0x43c6b0..0x43c6f8`) forwards `x0`, not all slot `+0x1d0` callers preserve `x0` (e.g. `0x45e500`/`0x4b1078` tail-call unlock with `x0` set to a lock object) and the guest syscall table holds runtime-resolved trampolines (§2.7). **Guest-visible return propagation is therefore UNVERIFIED.**

#### 2.5.2 Site 2 — recvmsg, `0x30fbd8` (reload `0x30fe0c`)

```
30fbbc: b.lt  0x30fbe0                ; gate skip
30fbc0: bl    0x25caa8                ; r2 := prng()
30fbc4: ldur  x8, [x29,#-0x40]        ; x8 := L
30fbc8: sxtw  x9, w0
30fbcc: sdiv  x10, x9, x8
30fbd0: neg   x9, x9
30fbd4: madd  x9, x10, x8, x9         ; x9 = -(r2 % L)
30fbd8: add   x8, x8, x9              ; <-- patched to nop
30fbdc: stur  x8, [x29,#-0x40]        ; store length to stack slot
30fbe0: ldr   x0, [x21,#0x398]        ; gate-skip target
...
30fbf4: bl    0x3d76ac
30fbf8: mov   x9, #0xf7cf             ; x9 overwritten
30fbfc: ldp   x10, x8, [sp]           ; x10, x8 overwritten
...
30fe08: ldr   x8, [x20,#0x18]         ; x8 := msg_iovlen
30fe0c: ldur  w22, [x29,#-0x40]       ; recvmsg copy-out reload (32-bit w22 := (uint32_t)L')
30fe10: mov   x0, xzr                 ; copied_bytes := 0
30fe14: stur  xzr, [x29,#-0x40]       ; clear accumulator slot [x29,#-0x40] := 0
30fe18: cbz   x8, 0x30fc50            ; msg_iovlen == 0 -> x0 = 0
30fe1c: cbz   w22, 0x30fc50           ; (uint32_t)L' == 0 -> x0 = 0
...                                   ; copy-out loop: x21 = min(iov_len, (uint32_t)w22)
30fe44: cbz   w21, 0x30fe80           ; 0-len iov (or w21==0) -> keep x0, check next iov
30fe48: ldr   x8, [x9]                ; iov_base
30fe4c: cbz   x8, 0x30fe98            ; NULL iov_base -> partial copied_bytes or -14
30fe60: bl    0x200280                ; copy_to_guest(iov_base, bounce + w0, x21)
30fe68: ldur  x0, [x29,#-0x40]        ; load copied_bytes so far
30fe6c: cbnz  x8, 0x30fe98            ; copy fault -> partial copied_bytes or -14
30fe74: add   x0, x0, x21             ; copied_bytes += x21
30fe78: sub   w22, w22, w21
30fe7c: stur  x0, [x29,#-0x40]        ; store updated copied_bytes
30fe84: b.ls  0x30fc50                ; msg_iovlen <= iov_idx -> exit with x0 = copied_bytes
30fe90: cbnz  w22, 0x30fe2c
30fe94: b     0x30fc50                ; loop done -> exit with x0 = copied_bytes
30fe98: cbnz  x0, 0x30fc50            ; fault with copied_bytes > 0 -> return copied_bytes
30fe9c: mov   x0, #-0xe               ; fault with copied_bytes == 0 -> -EFAULT (-14)
30fea4: b     0x30fc50
30fc50: mov   x20, x0                 ; save return value across free/unlock
30fca8: mov   x0, x20
30fcc8: ret                           ; internal_method_return in x0
```

- `0x30fe0c` is the **recvmsg copy-out reload**: it reads the slot written at `0x30fbdc`. It is *not* a patch site.
- **Function boundary & mid-function epilogue layout (verified `0x30f55c..0x30fed8`):** A full-binary branch scan found only one external entry (`0x311e5c: b 0x30f55c`) and a single `ret` (`0x30fcc8`) inside `0x30f55c..0x30fed8` (next function starts at `0x30fedc`). The compiler placed the shared epilogue (`0x30fc50..0x30fcc8: ret`) in the middle of the function, so `0x30fe0c..0x30fe94` sits at higher addresses than `0x30fcc8` yet executes **before** it: `0x30fc2c` (`cbz x21, 0x30fd14`) and `0x30fc48` (`cbz x0, 0x30fccc`) jump over `0x30fc4c..0x30fcc8` into `0x30fccc..0x30fe08`, flow through `0x30fe0c..0x30fe94`, and every copy-out exit (`0x30fe18`, `0x30fe1c`, `0x30fe84`, `0x30fe94`, `0x30fe98`, `0x30fea4`) branches backward to `0x30fc50..0x30fcc8: ret`. Thus `0x30fbd8`, `0x30fe0c..0x30fe94`, and `0x30fcc8` belong to the same function `0x30f55c..0x30fed8`.
- Liveness: `x9` rewritten at `0x30fbf8`, `x10`/`x8` by `ldp` at `0x30fbfc`; none live out of the window. Only the stack slot carries `L'`.
- Flags: `cmp w8,#0x32` (`0x30fbb8`) is consumed by `b.lt` (`0x30fbbc`) before the `bl` at `0x30fbc0`; no NZCV reader was seen before the next flag-setting instruction. `add`/`nop` write no flags.
- **Full `x0`/`x20` exit-path return semantics (`internal_method_return` at `0x30fcc8: ret` is exit-path dependent, NOT always `L'`):**
  - **Normal copy-out completion (`0x30fe94`):** `internal_method_return == copied_bytes`, which equals `(uint32_t)L'` only when `msg_iovlen >= 1`, `1 <= L' <= total_iov_cap`, `L' <= 0xffffffff` (`0x30fe0c` loads 32-bit `w22`, `0x30fe58` indexes bounce buffer by `w0, uxtw`), and no `msg_name`/`msg_control`/iovec fault occurs.
  - **Zero-iovec / zero-length paths (`0x30fe18` / `0x30fe1c`):** `msg_iovlen == 0` or `(uint32_t)L' == 0` (including `L == 0` UDP zero-length datagrams and TCP EOF) exits via `x0 = 0` -> `0x30fc50` -> `internal_method_return = 0`.
  - **Partial iovec capacity (`0x30fe84: b.ls 0x30fc50`):** if `total_iov_cap < (uint32_t)L'` (if reachable, e.g. if slot `[x29,#-0x40]` exceeded iovec sum despite the `0x30fb54` guard), the loop stops when `iov_idx == msg_iovlen` with `internal_method_return = copied_bytes = total_iov_cap < L'`. Zero-length iovecs (`w21 == 0`) take `0x30fe44: cbz w21, 0x30fe80` preserving `x0 = copied_bytes`.
  - **Copy-out faults (`0x30fe4c` / `0x30fe6c` -> `0x30fe98`):** if `copied_bytes > 0`, `0x30fe98: cbnz x0, 0x30fc50` yields `internal_method_return = copied_bytes` (`< L'`); if `copied_bytes == 0`, `0x30fe9c..0x30fea4` yields `internal_method_return = -14` (`-EFAULT`).
  - **Pre-copy-out error paths:** `0x30f77c` (`msg_namelen < 0`, jumps to `0x30fcac` keeping `x0`) -> `-22` (`-EINVAL`); `0x30f76c` (`msg_controllen` limit, sets `x20 = -12` and frees/unlocks via `0x30fc5c`/`0x30fc60`) -> `-12` (`-ENOMEM`); `0x30f7f4` (`0x30fedc` error) -> `sxtw(w0) < 0` via `0x30fc50`; `0x30f92c` (host `recvmsg@plt` error with `x25 == 0`) -> `-errno` via `0x30fc50`; `0x30fc4c` (`msg_name`/`msg_namelen`/cmsg/control copy fault) -> `-14` (`-EFAULT`) via `0x30fc50`; `0x30fdcc` (guest `*msg_namelen < 0`) -> `-22` (`-EINVAL`) via `0x30fc50`.
- **Boundary to `guest_visible_return`:** Do not equate `copied_bytes` or `internal_method_return` with `guest_visible_return`. Syscall table slot `0x737200` (`recvmsg`) holds a runtime-resolved trampoline (`0x469b78`), so propagation to `guest_visible_return` is **UNVERIFIED**.

#### 2.5.3 Site 3 — recvfrom, `0x310b8c`

```
310b70: b.lt  0x310b94                ; gate skip
310b74: bl    0x25caa8                ; r2 := prng()
310b78: ldur  x8, [x29,#-0x20]        ; x8 := L
310b7c: sxtw  x9, w0
310b80: sdiv  x10, x9, x8
310b84: neg   x9, x9
310b88: madd  x9, x10, x8, x9         ; x9 = -(r2 % L)
310b8c: add   x8, x8, x9              ; <-- patched to nop
310b90: stur  x8, [x29,#-0x20]        ; store length to stack slot
310b94: ldr   x0, [x22,#0x398]        ; gate-skip target
...
310ba8: bl    0x3d76ac
310bac: mov   x9, #0xf7cf             ; x9 overwritten
310bb0: ldp   x10, x8, [sp,#0x8]      ; x10, x8 overwritten
310bb8: ldr   w22, [sp,#0x1c]         ; host addrlen (socklen_t), NOT data length
...                                   ; 310bdc..310c44: sockaddr & addrlen copy-out
310c48: ldur  x0, [x29,#-0x20]        ; load data length L' (or -14/-22 on addr error)
310c54: mov   x20, x0                 ; save into callee-saved x20 across unlock
310c94: mov   x0, x20
310cb4: ret                           ; method 0x310880 returns x0
```

- Liveness: `x9` rewritten at `0x310bac`, `x10`/`x8` by `ldp` at `0x310bb0`; none live out of the window.
- Flags: `cmp w8,#0x32` (`0x310b6c`) is consumed by `b.lt` (`0x310b70`) before the `bl` at `0x310b74`; no NZCV reader was seen in the window. `add`/`nop` write no flags.
- `[sp,#0x1c]` vs. `0x310c48` (**PROVEN** inside method `0x310880`): `[sp,#0x1c]` is the `socklen_t *addrlen` output from host `recvfrom@plt` (`0x3109e4`); `0x310bb8`/`0x310bcc` copies it into `w22`/`[x29,#0x1c]` solely for peer `sockaddr`/`addrlen` copy-out (`0x310bdc..0x310c44`). On non-faulting `addrlen`/`sockaddr` copy-out, `0x310c48` is the consumer that loads the data-length slot `[x29,#-0x20]` (`L'`) into `x0`, returning `L'` at `0x310cb4: ret`.
- Return trace boundary: propagation from method `0x310880` `ret` (`0x310cb4`) through the guest syscall dispatch is **UNVERIFIED** because syscall table slot `0x7371d8` (`recvfrom`) holds a runtime-resolved trampoline (`0x4699f8`) rather than a static call to `0x43c6fc`.

#### 2.5.4 Template B evidence matrix

| Site | Stack length reduction | Copy-out effect | Guest-visible return | Evidence boundary |
|---|---|---|---|---|
| `recv` (`0x30d3a8`, reload `0x30d3d4`) | **PROVEN** (`[sp,#0x18] := L'`) | None inside `0x30d0e0`; host writes full `L` to caller-supplied buffer (`x22`) | **UNVERIFIED** | Method `0x30d0e0` returns `L'` at `0x30d450: ret` (**PROVEN**); indirect slot `+0x1d0` has non-preserving callers and syscall table dispatch is runtime-resolved |
| `recvmsg` (`0x30fbd8`, reload `0x30fe0c`) | **PROVEN** (`[x29,#-0x40] := L'`) | **PROVEN**: bounce `[sp,#0x28]` holds `L`; `0x30fe0c..0x30fe94` copies `copied_bytes` (capped at `min(total_iov_cap, (uint32_t)L')`) | **UNVERIFIED** | Same function `0x30f55c..0x30fed8` (mid-function epilogue `0x30fc50..0x30fcc8: ret`); `internal_method_return` is exit-path dependent (`copied_bytes` on copy-out/partial fault, `0` on `msg_iovlen==0` or `(uint32_t)L'==0`, `-errno` on error — NOT unconditionally `L'`); syscall slot `0x737200` is a runtime-resolved trampoline (`0x469b78`) |
| `recvfrom` (`0x310b8c`, load `0x310c48`) | **PROVEN** (`[x29,#-0x20] := L'`) | None for payload inside `0x310880`; host writes full `L` to caller buffer (`x24`); `[sp,#0x1c]` (`0x310bb8`) is `addrlen` for `sockaddr` copy-out | **UNVERIFIED** | `0x310c48` loads `[x29,#-0x20]` (`L'`) to `0x310cb4: ret` (**PROVEN**); syscall slot `0x7371d8` is a runtime-resolved trampoline (`0x4699f8`), so guest return propagation is unverified |

#### 2.5.5 Scope

The six-site proposal is for the arm64 `libuserkernel64.so` only. It is **not** extended to the ARM32 / 32-bit binaries (`libuserkernel32emu.so`, `libuserkernel32.so`, `libuserkernel.so`, `libuserkernelemu.so`); their code has separate offsets and was not analysed to this depth.

### 2.6 Zero-length behaviour at the Template B `SDIV` (revision 3)

Question: can `L == 0` (or `L < 0`) reach the `sdiv x10, x9, x8` of each Template B site? Source: read-only `objdump -d` of the unmodified `lib/arm64-v8a/libuserkernel64.so`. Labels PROVEN = read directly from instructions; INFERENCE = reasoning on top of them.

**Result (PROVEN, static control flow):** each site is preceded by an explicit guard `cmp x8,#1 ; b.lt <skip>` (signed) followed by an upper-bound guard `cmp x8,<capacity> ; b.hi <skip>`. `<skip>` is the first instruction after the whole block, so `L <= 0` skips the gate checks, both PRNG calls, the `sdiv`, the `add` and the store. The gate (`0x18ab`/`0x18bc`/`0x1309`/`0x18c6` checks) is evaluated only after the guard passes.

Exact guard evidence:

```
Site 1 recv (0x30d3a8): source of x8 = stack slot [sp,#0x18]
30d308: str  x24, [sp,#0x18]      ; x24 = bytes received so far (loop accumulator)
30d30c: bl   0x30d64c             ; x2 = &[sp,#0x18] (callee may update the slot)
30d310: ldr  x8, [sp,#0x18]       ; x8 := L (reload after callee)
30d31c: cmp  x8, #0x1
30d320: b.lt 0x30d3b0             ; L < 1  -> skip (zero/negative never reaches sdiv)
30d324: cmp  x8, x21              ; x21 = caller buffer length ([x29,#-0x8])
30d328: b.hi 0x30d3b0             ; L > buffer length -> skip
30d32c..30d360: gate checks (0x18ab / 0x18bc / 0x1309, fallback 0x18c6) -> skip target 0x30d3b0
30d364..30d38c: PRNG #1, %100 >= 50 test, b.lt 0x30d3b0
30d390: bl   0x25caa8             ; PRNG #2
30d394: ldr  x8, [sp,#0x18]       ; x8 := L (same slot, no store since 30d310)
30d39c: sdiv x10, x9, x8

Site 2 recvmsg (0x30fbd8): source of x8 = [x29,#-0x40], written by `stur x0` after host recvmsg (0x30f868)
30fb44: ldur x8, [x29,#-0x40]
30fb48: cmp  x8, #0x1
30fb4c: b.lt 0x30fbe0             ; L < 1 -> skip
30fb50: ldur x9, [x29,#-0x38]     ; total iovec capacity
30fb54: cmp  x8, x9
30fb58: b.hi 0x30fbe0             ; L > capacity -> skip
30fb5c..30fb90: gate checks;  30fb94..30fbbc: PRNG #1 and %100 test (b.lt 0x30fbe0)
30fbc0: bl   0x25caa8             ; PRNG #2
30fbc4: ldur x8, [x29,#-0x40]     ; same slot
30fbcc: sdiv x10, x9, x8

Site 3 recvfrom (0x310b8c): source of x8 = [x29,#-0x20]
310ac8: stur x26, [x29,#-0x20]    ; x26 = bytes received so far
310acc: bl   0x310ebc             ; x2 = x29-0x20 (callee may update the slot)
310afc: ldur x8, [x29,#-0x20]
310b00: cmp  x8, #0x1
310b04: b.lt 0x310b94             ; L < 1 -> skip
310b08: cmp  x8, x23              ; x23 = buffer length ([x29,#-0x10])
310b0c: b.hi 0x310b94
310b10..310b44: gate checks; 310b48..310b70: PRNG #1 and %100 test (b.lt 0x310b94)
310b74: bl   0x25caa8             ; PRNG #2
310b78: ldur x8, [x29,#-0x20]
310b80: sdiv x10, x9, x8
```

Supporting facts and evidence boundaries:
- **Direct branch scan (statically checked):** a scan of every direct branch in `0x300000..0x320000` found **no branch from outside** into the guarded regions `0x30d32c..0x30d3b0`, `0x30fb5c..0x30fbe0`, `0x310b10..0x310b94`.
- **Indirect branch destinations (`br`):** not enumerated. Reachability via indirect branches is therefore not ruled out exhaustively.
- **PRNG side-effect assumption (inference):** between each guard and its `sdiv`, the only call is `bl 0x25caa8` (PRNG) and no store writes the length stack slot before `0x30d3ac` / `0x30fbdc` / `0x310b90`. Because `0x25caa8` takes no pointer argument, inferring that it does not modify the caller's stack slot is an **inference**.
- **Static vs. runtime boundary:** under the checked direct control flow and inferred PRNG non-interference, `L` at `sdiv` satisfies `1 <= L <= capacity`, so `L <= 0` takes the skip edge without calling the PRNG and non-zero `L` is not reduced to `0`. Static control-flow evidence must not be described as runtime validation.
- **Zero-length runtime tests (`Z1`–`Z7`):** **not executed** in this documentation-only pass (defined in `REGRESSION_TESTS.md` §2.2b; reaching the guard with `0` on the host-return path was read statically for site 1 at `0x30d25c..0x30d2f0` and site 3 at `0x310a18..0x310aa8`, runtime behaviour remains unverified).
- recvmsg zero-length: when the total iovec length is zero the bounce allocation at `0x30f6bc` is skipped (`cbz x22` / `cbz w22` at `0x30f6ac`/`0x30f6b0`), and the copy-out skips when the reload `w22 == 0` (`cbz w22, 0x30fc50` at `0x30fe1c`).
- **AArch64 `SDIV` by zero (architectural, not runtime-tested):** no exception; the quotient is `0`. If the guard did not exist, `x10 = 0`, `madd x9 = 0*0 + (-r1) = -r`, `add x8 = 0 + (-r) = -r`, i.e. a negative stored length. This sequence is **not reachable** according to the guards above; it is documented only to show what a bypass would do.
- Patch consequence: the six-site proposal (NOP of the `add`) does not touch the guards; zero-length behaviour is unchanged by the patch. Template A is separate: its `sdiv x9, x8, x20` divides by `N = x20`; the entry paths to `0x30cbd8` (from `0x30cbc0`/`0x30cbcc`) are reached only after `cmp x0,#1; b.lt` at `0x30cba8` falls through, and the other path re-checks at `0x30cbd0`. PROVEN for the `0x30cc38` block; the blocks at `0x30f058` and `0x310770` have the same `cmp x0,#1; b.lt` immediately before the gate (`0x30eff0`, `0x310708`) but their predecessor paths were not individually traced: UNVERIFIED.

### 2.7 `readv` and `recvmmsg` paths (revision 3)

What was traced (PROVEN from instructions):
- The six socket methods are stored by a static initialiser into the class table at `.bss:0x780ed0` through the thunks `0x311e20..0x311e60`: slot `+0x1d0` -> thunk `0x311e40` -> `0x30d0e0` (recv, Site 1); `+0x1e0` -> `0x311e48` -> `0x310880` (recvfrom, Site 3); `+0x208` -> `0x311e5c` -> `0x30f55c` (recvmsg, Site 2).
- Socket syscall wrappers call these slots through the file class table after an `S_ISSOCK` check. Example: `0x43c658..0x43c6b0` (`mode & 0xf000 == 0xc000`, then `ldr x8,[x8,#0x1d0]; blr x8`). Callers of slot `0x208`: `0x43cbc0`, `0x449d88`, `0x45638c`, `0x45e824`, `0x47d6c4`, `0x4b144c`, each a single dispatch, none inside an iteration over a message vector.
- recvmsg (`0x30f55c`): a bounce buffer is allocated at `0x30f6bc` whenever the total iovec length is non-zero, **regardless of the iovec count**; the host `recvmsg` is issued at `0x30f864` on a msghdr built over that bounce buffer; copy-out (`0x30fe0c..0x30fe94`) reloads `(uint32_t)L'` into `w22`, clears `[x29,#-0x40]`, loops over the iovec array (16-byte entries, count at `[x20,#0x18]`), copies `min(iov_len, remaining w22)` from the bounce buffer to each iovec base, and accumulates `copied_bytes` in `[x29,#-0x40]`. `internal_method_return` at `0x30fcc8: ret` is exit-path dependent (`copied_bytes` on normal completion / partial iovec capacity / mid-loop fault, `0` when `msg_iovlen == 0` or `w22 == 0`, or `-errno` on error; see §2.5.2).
- recv (`0x30d0e0`) and recvfrom (`0x310880`) receive into a buffer pointer supplied by their caller (`x22` / `x24`); whether that pointer is the guest buffer or a bounce buffer depends on the caller, and a shortened guest-visible return `L'` does not imply shortened contents in that buffer. This is distinct from `recvmsg`'s proven bounce-buffer copy-out (`0x30f6bc`, `0x30fe0c..0x30fe94`).

What could NOT be established (UNVERIFIED):
- `read`: **UNVERIFIED** — `read` does not inherit the proven `recv` behaviour; no static path from `read` to slot `+0x1d0` was traced.
- `readv(1)` and `readv(>=2)`: the syscall table at `0x736b60` (slot `n` = syscall `n`, via the stubs `0x457958...`) holds, for `readv` (slot 65 = `0x736d68`) and for the receive syscalls (`recvfrom` `0x7371d8`, `recvmsg` `0x737200`, `recvmmsg` `0x7372f8`), trampolines (`0x4675d0`, `0x4699f8`, `0x469b78`, `0x46a3d0`) that call `0x3aea98` and `0x3b2514` and then branch through **the same slot**. The static slot content is the trampoline itself, so the real implementation is supplied by something not visible in this file (runtime-populated or patched). No static path from `readv` to a socket receive method was found. Therefore it is **UNVERIFIED** whether `readv(1)` uses a direct guest buffer, whether `readv(>=2)` uses a bounce buffer, and how the returned length controls copy-out for `readv`. The earlier statements for `readv(1)` / `readv(>=2)` are withdrawn as unproven, and `recvmsg`'s proven bounce-buffer copy-out is not generalised to `read`, `readv`, or `recvmmsg`.
- `recvmmsg`: no function that loops over `mmsghdr` entries and calls slot `0x208` was found; the syscall slot is a trampoline as above. It is **UNVERIFIED** whether `recvmmsg` reaches the Template B recvmsg path, how per-message `msg_len` is set, and how each iovec is copied out. Shared helper names are not used as evidence.
- The six-site proposal is therefore only claimed to cover `recv`, `recvfrom` and `recvmsg` through the proven slots; coverage of `read`, `readv(1)`, `readv(>=2)`, and `recvmmsg` is UNVERIFIED and must be measured with the tests in `REGRESSION_TESTS.md` §2.2c in a same-session gate-recorded run.

### 2.3 Why this is minimal and safe

- 24 bytes changed in total; no code cave, no size change, no section/branch-table changes.
- The shared PRNG (`0x25caa8`) is untouched → all other PRNG consumers behave exactly as before.
- The six gate predicates and their side effects (e.g. `[sock+0x1c5]` latch) still execute; only the
  value produced for the caller is corrected.
- Outbound return values (at the three Template A sites) are restored to the host syscall result; inbound stack length slots (`recv`, `recvfrom`, `recvmsg`), `recv`/`recvfrom` `internal_method_return` (`0x30d450`, `0x310cb4`), and `recvmsg` `copied_bytes` cap / `internal_method_return` (`0x30fcc8`) are restored to full `L` on non-error, in-capacity calls (`guest_visible_return` propagation for inbound paths remains UNVERIFIED).
- Not covered: `libuserkernel32emu.so`, `libuserkernel32.so`, `libuserkernel.so`, `libuserkernelemu.so` (equivalent machinery; separate offsets, see `POST_AUDIT_REVIEW.md` §6).

## 3. How to apply (for review; do not run yet)

```bash
# 0) make an untouched working copy
SRC=/storage/emulated/0/MT2/apks/VPhoneOS_4.13.2_src/lib/arm64-v8a/libuserkernel64.so
cp -a "$SRC" "$SRC.bak_prefix"

# 1) verify the six sites still hold the expected bytes
python3 - "$SRC" <<'EOF'
import sys
p=sys.argv[1]; d=open(p,'rb').read()
# NOTE: .hex() prints file (little-endian) byte order, e.g. word 8b080280 -> '8002088b'
sites={0x30cc38:'8002088b',0x30f058:'8002088b',0x310770:'8002088b',
       0x30d3a8:'0801098b',0x30fbd8:'0801098b',0x310b8c:'0801098b'}
for off,exp in sites.items():
    cur=d[off:off+4].hex()
    assert cur==exp, f'{off:#x}: got {cur} expected {exp}'
print('all six sites verified')
EOF

# 2) apply (little-endian)
python3 - "$SRC" <<'EOF'
import sys
p=sys.argv[1]; d=bytearray(open(p,'rb').read())
for off in (0x30cc38,0x30f058,0x310770):
    d[off:off+4]=bytes.fromhex('e00314aa')   # mov x0,x20
for off in (0x30d3a8,0x30fbd8,0x310b8c):
    d[off:off+4]=bytes.fromhex('1f2003d5')   # nop
open(p,'wb').write(d)
print('patched')
EOF

# 3) sanity: only the six instructions differ from .bak_prefix
cmp -l "$SRC.bak_prefix" "$SRC" | wc -l      # expect 24
```

Then repack + align + sign:

```bash
apktool b VPhoneOS_4.13.2_src -o VPhoneOS_4.13.2_fixnet.apk
zipalign -f -p 4 VPhoneOS_4.13.2_fixnet.apk VPhoneOS_4.13.2_fixnet_aligned.apk
apksigner sign --ks <keystore> ... VPhoneOS_4.13.2_fixnet_aligned.apk
apksigner verify --print-certs VPhoneOS_4.13.2_fixnet_aligned.apk
```

Signing note: the arm64 `libVPhoneGaGaLib.so` pin is `61ed377e…` (AOSP test key,
`REPORT_SIGNATURE_INTEGRITY.md`). If you sign with that same test key, the pin still matches. If you
sign with a **different** key, you must also update the 20-byte pin at file offset `0x925a8` of
`lib/arm64-v8a/libVPhoneGaGaLib.so` to the new cert SHA-1, otherwise the arm64 integrity check fails.

## 4. Alternatives (not recommended, listed for completeness)

| Variant | What | Why not preferred |
|---|---|---|
| 2 — gate pin | Force the six `tst w9,#0xffffff81` to always take the "skip" path and neutralise both fallbacks | More edits (6 sites × branch), and still leaves the ~50 % Template-B probability call; opaque to future builds |
| 3 — config | Fix the licence/entitlement so `global+0x1b.bit1` / `ctx+0x18ab` / `ctx+0x18c6` are not set (i.e. address the *source*, keep vendor code) | Semantically cleanest if the flag is licence-derived, but the writer of `global+0x1b` / the boot flag word was not located read-only, so it is not actionable yet |
| 4 — hook | LD_PRELOAD / PLT hook on `sendto` to re-issue the remainder | Explicitly out of scope; causes duplicate datagrams, does not fix `sendmsg`/`write` paths |

## 5. Rollback

- Pre-patch copy: `libuserkernel64.so.bak_prefix` (should equal `763f6552…` before patch).
- Authoritative references available in the tree:
  - APK-extracted reference: `546db78e68be0e5657dc35228e9b15c3b37caa488935655c1514a6d216a6fa2e`
  - `.prelistfix` / git `e6689b30`: `1da2f3c6…`
  - `.bak`: `96db39d3…`
- To roll back: `mv libuserkernel64.so.bak_prefix libuserkernel64.so` and rebuild/re-sign.

## 6. Patch authorization criteria (HOLD — NOT AUTHORIZED)

Current status: **HOLD — NOT AUTHORIZED.**

Applying the patch requires **all seven** of the following conditions simultaneously (no implicit waivers, no partial substitutions):

1. Single-session runtime evidence is available.
2. All relevant runtime gate values (`ctx+0x18ab`, `ctx+0x18bc`, `ctx+0x1309`, `global+0x1b`, `ctx+0x18c6`) are recorded in that same session.
3. Host syscall result and guest-visible result are recorded as paired observations in that same session (with peer-side payload checks for outbound tests).
4. The regression baseline and test results (`REGRESSION_TESTS.md`) are reproducible.
5. The owner explicitly approves the intent and scope of the patch.
6. The 32-bit and sibling binary scope (`libuserkernel32emu.so`, `libuserkernel32.so`, `libuserkernel.so`, `libuserkernelemu.so`) has been decided.
7. All relevant risks and UNVERIFIED findings have been reviewed.

If any single requirement above is unmet, the status remains **HOLD — NOT AUTHORIZED**.

If the owner decides to preserve the vendor "weak network simulation" for non-entitled users, Variant 1 must not be authorized; Variant 3 (fixing the entitlement/config source) would be evaluated separately under the same criteria.
