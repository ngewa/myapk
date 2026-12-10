# REPORT — Binary Forensics (libuserkernel64.so send-path degradation)

Status: READ-ONLY analysis. No binary in the source tree was modified for this report.
Author: Android RE Specialist (Termux)
Date: 2026-12-08

---

## 1. Inputs and integrity

| Artefact | Path | SHA-256 |
|---|---|---|
| Pristine (APK-extracted) `libuserkernel64.so` | `apk_base/lib/arm64-v8a/libuserkernel64.so` (from `VPhoneOS_4.13.2.apk`) | `546db78e68be0e5657dc35228e9b15c3b37caa488935655c1514a6d216a6fa2e` |
| Current work-tree `libuserkernel64.so` | `VPhoneOS_4.13.2_src/lib/arm64-v8a/libuserkernel64.so` | `763f655234431805cb094ed973310654b7d73c661150b5f89be6651e8035587f` |
| `.bak` | `…/libuserkernel64.so.bak` | `96db39d3d170e87b42eb8a5c6a0ab0eeaff482dfc63e47a702e3524197c011ea` |
| `.bak_wr458` | `…/libuserkernel64.so.bak_wr458` | `d42e8bfc59d28bcf3df0dd0ec96b5f1eeac69cef08a77cca848c7bd7105c3d98` |
| `.prelistfix` | `…/libuserkernel64.so.prelistfix` | `1da2f3c65ae1a95d5de399037f8e33c3bb0914e3cf1549c097af1364ab807289` |
| APK | `VPhoneOS_4.13.2.apk` | `d7c6d94b35de2e15f28af923a4755eebb548d788197714c644c06ef56cadb4e8` |
| APK.bak | `VPhoneOS_4.13.2.apk.bak` | `4f54aed844dc643d0f01f8685e93a7d94906c683861363fd6d4a1da8b6599d2c` |

The `.so` is byte-identical between `VPhoneOS_4.13.2.apk` and `VPhoneOS_4.13.2.apk.bak`
(both `546db78e…`). `.apk.bak` is therefore **not** a pristine backup of the vendor build — it is the
same repackaged build.

> IMPORTANT: the "pristine" reference is pristine with respect to *this APK* only. Section 4 of
> `REPORT_SIGNATURE_INTEGRITY.md` shows this APK is a **re-signed/modified** build, so "pristine" here
> means "as shipped inside this APK", not "vendor-original".

## 2. ELF metadata

```
$ file libuserkernel64.so
ELF 64-bit LSB shared object, ARM aarch64, version 1 (SYSV), dynamically linked, stripped
BuildID     : d3a204515138340a330ac0810550d28746949995
Toolchain   : Android NDK r27c clang
Sections    : 27
```

Relevant sections (vaddr == file offset for `.text`, so patch offsets below are also file offsets):

| Idx | Name | Vaddr | File off | Size | Flags |
|---|---|---|---|---|---|
| 11 | .rodata | 0x78700 | 0x78700 | 0x90234 | A |
| 15 | .text | 0x1fe000 | 0x1fe000 | 0x4a77fc | AX |
| 24 | .data | 0x6dbdc0 | 0x6d3dc0 | 0x85958 | WA |
| 25 | .bss | 0x761720 | (NOBITS) | 0x3d838 | WA |

Verified with:
```
readelf -SW apk_base/lib/arm64-v8a/libuserkernel64.so
objdump -d --start-address=… --stop-address=… -j .text apk_base/lib/arm64-v8a/libuserkernel64.so
```

## 3. Finding — send-path return-value truncation

Six send/write syscall wrappers contain a predicate that, when satisfied, replaces a **successful**
`sendto`/`send` return value `N (N>=1)` with a *random positive value <= N*.

The gate predicate (two templates, three sites each):

```
                       ; x20 (or x21/x22) = TLS net-context
ldr  x8, [x20, #0x398]            ; kernel_ctx
mov  w9, #0x18ab
ldrb w9, [x8, x9]
tst  w9, #0xffffff81              ; bit0 or bit7 of ctx+0x18ab
b.eq FALLBACK
ldr  w9, [x8, #0x18bc]           ; boot progress
cmp  w9, #100
b.lt FALLBACK
mov  w9, #0x1309
ldrb w9, [x8, x9]
cbz  w9, TRUNCATE                ; 0x1309 == 0
FALLBACK:
adrp x8, 0x79d000
add  x8, x8, #0x260              ; &global settings pointer
ldr  x8, [x8]
ldrb w8, [x8, #0x1b]
tbz  w8, #1, EXIT                ; template A: global.bit1
;   template B instead: mov w9,#0x18c6 ; ldrb ; cbz -> EXIT ; fallthrough TRUNCATE
TRUNCATE:
...
```

### 3.1 Template A — direct return-value truncation (3 sites)

Canonical disassembly (site W1, function block @ `0x30cbd0`):

```
30cbd0: f100041f  cmp    x0, #0x1
30cbd4: 5400034b  b.lt   0x30cc3c          ; result < 1 -> skip
30cbd8: f941ce88  ldr    x8, [x20,#0x398]  ; kernel_ctx
30cbdc: 52831569  mov    w9, #0x18ab
30cbe0: 38696909  ldrb   w9, [x8,x9]
30cbe4: 7219653f  tst    w9, #0xffffff81
30cbe8: 540000e0  b.eq   0x30cc04          ; flag clear -> fallback
30cbec: b958bd09  ldr    w9, [x8,#0x18bc]  ; boot progress
30cbf0: 7101913f  cmp    w9, #0x64
30cbf4: 5400008b  b.lt   0x30cc04          ; < 100 -> fallback
30cbf8: 52826129  mov    w9, #0x1309
30cbfc: 38696908  ldrb   w8, [x8,x9]
30cc00: 340000c8  cbz    w8, 0x30cc18      ; 0x1309 == 0 -> truncate
30cc04: b0002488  adrp   x8, 0x79d000      ; FALLBACK
30cc08: 91098108  add    x8, x8, #0x260
30cc0c: f9400108  ldr    x8, [x8]
30cc10: 39406d08  ldrb   w8, [x8,#0x1b]
30cc14: 36080148  tbz    w8, #0x1, 0x30cc3c ; global.bit1 clear -> skip
30cc18: aa0003f4  mov    x20, x0           ; save N
30cc1c: 97fd3fa3  bl     0x25caa8          ; internal PRNG
30cc20: 2a0003e8  mov    w8, w0
30cc24: aa1403e0  mov    x0, x20
30cc28: 93407d08  sxtw   x8, w8
30cc2c: 9ad40d09  sdiv   x9, x8, x20
30cc30: cb0803e8  neg    x8, x8
30cc34: 9b142128  madd   x8, x9, x20, x8      ; x8 = -(prng % N)
30cc38: 8b080280  add    x0, x20, x8          ; x0 = N - (prng % N)   <== partial!
30cc3c: aa0003f4  mov    x20, x0
```

The other two Template-A equivalents are `0x30f038…0x30f058` and `0x310750…0x310770`
(plus the `0x3106e0` variant which additionally tests `[sock+0xf4]==2` and latches `[sock+0x1c5]`;
see §3.4).

**Effect:** `sendto()` returns `N - (prng % N)`, in `[1, N]` (approximately uniform over `[1, N]` only under the assumption of a uniformly distributed PRNG state over the Park–Miller cycle; actual runtime frequency is unmeasured). Because UDP datagrams are atomic, a host `sendto` result cannot represent a successful partial datagram; a guest-visible `0 < ret < len` when `host_result == len` and `peer_payload == len` is consistent with Template A's post-syscall return rewrite, not proof of exclusivity (other return-rewriting paths remain UNVERIFIED; see `ROOT_CAUSE.md` §2).

### 3.2 Template B — probabilistic *receive* length reduction (3 sites) **[CORRECTED: inbound, not send-side]**

Canonical disassembly (site W2 gate @ `0x30d32c`, reduction @ `0x30d364`/`0x30d390`):

```
30d32c: f941ce88  ldr    x8, [x20,#0x398]
30d330: 52831569  mov    w9, #0x18ab
30d334: 38696909  ldrb   w9, [x8,x9]
30d338: 7219653f  tst    w9, #0xffffff81
30d33c: 540000e0  b.eq   0x30d358
30d340: b958bd09  ldr    w9, [x8,#0x18bc]
30d344: 7101913f  cmp    w9, #0x64
30d348: 5400008b  b.lt   0x30d358
30d34c: 52826129  mov    w9, #0x1309
30d350: 38696909  ldrb   w9, [x8,x9]
30d354: 34000089  cbz    w9, 0x30d364           ; 0x1309==0 -> truncate
30d358: 528318c9  mov    w9, #0x18c6           ; FALLBACK (template B)
30d35c: 38696908  ldrb   w8, [x8,x9]
30d360: 34000288  cbz    w8, 0x30d3b0           ; 0x18c6==0 -> skip
30d364: 97fd3dd1  bl     0x25caa8               ; prng #1  -> loss probability
30d368: 5290a3e8  mov    w8, #0x851f
30d36c: 72aa3d68  movk   w8, #0x51eb, lsl #16   ; magic 0x51eb851f (divide by 100)
30d370: 9b287c08  smull  x8, w0, w8
30d374: d37ffd09  lsr    x9, x8, #63
30d378: 9365fd08  asr    x8, x8, #37
30d37c: 0b090108  add    w8, w8, w9
30d380: 52800c89  mov    w9, #0x64
30d384: 1b098108  msub   w8, w8, w9, w0         ; w8 = prng % 100
30d388: 7100c91f  cmp    w8, #0x32              ; >= 50 ?
30d38c: 5400012b  b.lt   0x30d3b0              ; ~50% skip
30d390: 97fd3dc6  bl     0x25caa8               ; prng #2
30d394: f9400fe8  ldr    x8, [sp,#0x18]         ; pending length L
30d398: 93407c09  sxtw   x9, w0
30d39c: 9ac80d2a  sdiv   x10, x9, x8
30d3a0: cb0903e9  neg    x9, x9
30d3a4: 9b082549  madd   x9, x10, x8, x9        ; x9 = -(prng % L)
30d3a8: 8b090108  add    x8, x8, x9             ; L' = L - (prng % L)
30d3ac: f9000fe8  str    x8, [sp,#0x18]         ; store degraded length
```

Template-B equivalents: `0x30fb5c` (store @ `0x30fbd8`) and `0x310b10` (store @ `0x310b8c`).

**Effect [revised]:** the block is entered with gate-entry probability ~50 % (`r1 % 100 >= 50`; uniformity unmeasured). Inside it the length becomes `L - (r2 % L)` in the stack length slot (and `recvmsg` caps iovec copy-out at `L'`), so it is actually shortened only if `r2 % L != 0`; `L = 1` can never be shortened. End-to-end guest-visible return propagation across runtime-resolved syscall dispatch is UNVERIFIED (`FIX_PROPOSAL.md` §2.5.4). `r1`/`r2` are consecutive outputs of one LCG; independence is UNVERIFIED, so no combined probability is claimed. This is a second, separate impairment layer (separate code, receive side — see `POST_AUDIT_REVIEW.md`). **[Revision 3]** Each Template B block is preceded by `cmp x8,#1; b.lt` and `cmp x8,<capacity>; b.hi` guards (`0x30d31c`, `0x30fb48`, `0x310b00`), so `L <= 0` never reaches the `SDIV` and `L' = L - (r2 % L)` is in `[1, L]` (direct branches checked statically, indirect branches not enumerated, PRNG non-interference inferred, runtime tests `Z1`–`Z7` not executed; static control-flow evidence is not runtime validation; `FIX_PROPOSAL.md` §2.6). The Template A probability formula assumes a uniformly distributed Park–Miller state; runtime frequency is unmeasured. (The `%100 >= 50` test is a
textbook packet-loss probability.)

### 3.3 PRNG used by both templates (`0x25caa8`)

This is **not** libc `rand()`. It is an in-binary Park–Miller / Schrage generator:

```
25caa8: adrp x8, 0x6e3000
25cab0: ldr  w9, [x8,#0x9f8]     ; state = *(u32*)0x6e39f8
...
25cad8: mov  w11,#0x41a7         ; 16807
25cae8: mov  w10,#0x7fffffff     ; 2^31-1
...                              ; result returned in w0
```

So globally hooking `rand@plt` (as a naive fix might) would **not** affect this path; the generator is
internal (`libuserkernel64.so` private `.bss` state at `0x6e39f8`).

### 3.4 The `[sock+0xf4]==2` variant (`0x3106e0` inside the `0x3103f4` wrapper)

```
3106e0: f100041f  cmp    x0, #0x1
3106e4: 5400012b  b.lt   0x310708
3106e8: b940f668  ldr    w8, [x19,#0xf4]    ; per-socket field
3106ec: 7100091f  cmp    w8, #0x2           ; SOCK_DGRAM == 2 on Linux
3106f0: 540000c1  b.ne   0x310708
3106f4: 39471668  ldrb   w8, [x19,#0x1c5]   ; one-shot latch
3106f8: 350000c8  cbnz   w8, 0x310710
3106fc: 52800028  mov    w8, #0x1
310700: 39071668  strb   w8, [x19,#0x1c5]
310704: 14000003  b      0x310710
310708: f100041f  cmp    x0, #0x1
31070c: 5400034b  b.lt   0x310774
310710: … (same Template-A gate → PRNG truncation)
```

Note (important, do not mis-state): because `0x310708` falls through to `0x310710` whenever
`result >= 1`, the `[sock+0xf4]==2` test **does not actually gate** the truncation in this build — it
only sets the `+0x1c5` latch. The truncation is therefore not restricted to UDP here; the UDP
association (`+0xf4 == 2 == SOCK_DGRAM`) is corroborating context, not a hard filter.

## 4. Config/state fields referenced by the gate

| Field | Access | Meaning (evidence) |
|---|---|---|
| `kernel_ctx+0x18ab` | `ldrb` + `tst #0xffffff81` | high byte of a 32-bit flag word at `+0x18a8`; bit24/bit31 of the dword (checked elsewhere as `tst x8,#0x81000000` @ `0x2bcaa8`) |
| `kernel_ctx+0x18bc` | `ldr w` + `cmp #100` | boot progress, written by `0x330da8` (`SetBootProgress`) |
| `kernel_ctx+0x1309` | `ldrb` + `cbz` | secondary state byte; zeroed at ctx init (`str wzr,[x19,#0x1308]` @ `0x412168`) |
| `kernel_ctx+0x18c6` | `ldrb` | Template-B fallback flag |
| `*(u64*)0x79d260 + 0x1b` | `ldrb` + `tbz #1` | global settings flag byte (bit1 = Template-A fallback; bits 2/3 read at `0x2b5ecc`) |

Init of the flag word (proves `0x18a8..0x18af` is a single copied 64-bit value, so `+0x18ab` is its
high byte):

```
322984: ldr  x8, [x21,#0x18]      ; boot/config object
322994: str  x8, [x19,#0x18a8]    ; ctx+0x18a8..0x18af := object+0x18
3229a0: str  w8, [x19,#0x18b0]
3229a8: str  w8, [x19,#0x18b4]
3229c8: strh w10,[x19,#0x18b8]
```

`0x79d260` is a `.bss` pointer whose GOT slot `0x6d6368` carries an `R_AARCH64_RELATIVE -> 0x79d260`
relocation. The pointer is populated at runtime; the pointee is a global settings object.

`kernel_ctx+0x18ab` is read in ~30 distinct places in the binary (block-device handling, mount,
platform detection, etc.), i.e. it is a **general runtime mode flag**, not a send-specific switch.

## 5. Cross-variant corroboration (vendor code, not a one-off injection)

The same aarch64 predicate + PRNG is present in the other AArch64 user-kernel variants shipped in the
same APK:

| Variant | AArch64? | `mov w9,#0x18ab` sites | `mov w11,#0x41a7` (16807) | `mov w10,#0x7fffffff` |
|---|---|---|---|---|
| `libuserkernel64.so` | yes | 30 | 1 | 1 |
| `libuserkernel32emu.so` | yes | 29 | 2 | 2 |
| `libuserkernelemu.so` | yes | 1 | 1 | 3 |
| `libuserkernel.so` | ARM32 | **[CORRECTED]** equivalent code exists (movw `#0x1383/#0x1394/#0x139e` at `0x228ac0..0x228af0`) | n/a | n/a |
| `libuserkernel32.so` (in `lib/arm64-v8a/`) | ARM32 | **[CORRECTED]** all six equivalent sites (PRNG `0x15aaf4`) | n/a | n/a |

**[SUPERSEDED]** The previous version of this table searched AArch64 opcode bytes in ARM32 binaries and reported 0 hits; that method was invalid.

(Bytes searched: `69 15 83 52` = `mov w9,#0x18ab`; `eb 34 88 52` = `mov w11,#0x41a7`;
`0a 00 b0 12` = `mov w10,#0x7fffffff`. The `w9` counts are a lower bound — other register
allocations (`mov w8,#0x18ab` = `68 15 83 52`, etc.) also exist. `libuserkernelemu.so` shows only 1
`w9` hit and may use different codegen / omit part of the network path; the strong cross-variant
corroboration is `libuserkernel64.so` (30) and `libuserkernel32emu.so` (29).)

This shows the degradation logic is a **vendor feature present across the emulator variants**, not a
patch injected by a repackager into `libuserkernel64.so` alone.

Additionally, the entire region `0x30c000–0x311200` is **byte-identical** across every build observed
in this workspace:

| Build | SHA-256 (first 16) | Region identical to APK ref |
|---|---|---|
| APK-extracted ref | `546db78e68be0e56` | — |
| git `e6689b30` | `1da2f3c65ae1a95d` | yes (verified) |
| work-tree current | `763f655234431805` | yes |
| `installed_base.apk` | `83cf3051efea1269` | yes |
| `current_base.apk` | `8dd690c6d41c50b1` | yes |
| `VPhoneOS_4.13.2_fix.apk` | `287a4918b0f99ffe` | yes |

So the six degradation blocks are present in the static installed build as well, at the same offsets (runtime activation unverified without same-session gate values).

## 6. Negative findings (what this region is NOT)

- It is **not** a signature/anti-tamper check. No cert/hash compare, no `apksigner`-style digest, no
  reference to `libVPhoneGaGaLib`'s pin table is present in any of the six blocks. See
  `REPORT_SIGNATURE_INTEGRITY.md`.
- It is **not** caused by the user's existing patches: the delta `pristine(546db78e) → current(763f6552)`
  has **zero** differing bytes in the whole `0x30c000–0x311200` range. The block is untouched in the
  current work-tree binary too.
- It is **not** libc `rand()` (see §3.3), so `rand@plt` hooks are irrelevant.

## 7. Reproduce

```bash
cd /data/data/com.termux/files/usr/tmp/vp_audit
# canonical Template-A site
objdump -d --start-address=0x30cbd0 --stop-address=0x30cc3c -j .text \
        apk_base/lib/arm64-v8a/libuserkernel64.so
# Template-B site
objdump -d --start-address=0x30d32c --stop-address=0x30d3b0 -j .text \
        apk_base/lib/arm64-v8a/libuserkernel64.so
# PRNG
objdump -d --start-address=0x25caa8 --stop-address=0x25caf0 -j .text \
        apk_base/lib/arm64-v8a/libuserkernel64.so
```
