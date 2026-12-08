# Independent Forensic Audit — VPhoneOS 4.13.2 UDP Send-Path Degradation

- **Audit Date**: 2026-12-08
- **Target Repository**: `https://github.com/ngewa/VPhoneOS_4.13.2.git` (Private repository)
- **Audited Branch / Commit**: `main` @ `a4802d102576e876efdc3ef860eee413dce60b0a` (parent `2d084f83e31524c26bf697e2193e859409d35172`)
- **Primary Audited Binary**: `lib/arm64-v8a/libuserkernel64.so` (`7,708,392` bytes, Git blob `0b41dba7069fb889f5ce4bca63b152ec90ad54ee`, SHA-256 `763f655234431805cb094ed973310654b7d73c661150b5f89be6651e8035587f`)
- **Audit Mandate**: Strictly **READ-ONLY** independent forensic audit. Zero binary patches, source edits, APK rebuilds/signatures, runtime memory modifications, or Git commits/pushes were performed.

---

## A. Executive Verdict

**VERDICT: `REVISE`**

The proposed Variant 1 binary patch (`FIX_PROPOSAL.md` at commit `a4802d102576e876efdc3ef860eee413dce60b0a`) **cannot be authorized as written** and must be revised together with its supporting forensic reports (`ROOT_CAUSE.md`, `REPORT_BINARY_FORENSICS.md`, `REGRESSION_TESTS.md`) before patch authorization is reconsidered.

### Primary Grounds for `REVISE`

1. **Fundamental Misidentification of Template B (`0x30d3a8`, `0x30fbd8`, `0x310b8c`) [Fact — Disassembly & `.eh_frame` FDE Proof]**:
   - All eight investigation documents claim that Template B reduces a *"pending write length"* or *"send payload length"* prior to invoking an outbound socket syscall. In `FIX_PROPOSAL.md` line 89, disassembly stops at `0x30fbdc` with the comment `; x8 then used for the send length`.
   - Complete `.eh_frame` FDE boundaries, socket vtable mapping (`.bss:0x780ed0`, initialized by `.init_array` constructor `0x311eac`), and full-function data-flow tracing prove that **none of the three Template B sites are in send functions**. All three reside **after** inbound `recvfrom@plt` / `recvmsg@plt` calls inside the **receive-path** vtable methods:
     - `0x30d3a8` is inside FDE `0x30d0e0..0x30d478` (`recv`, vtable `+0x1d0` via thunk `0x311e40`), **115 instructions after** `bl recvfrom@plt` (`0x30d234`). Its reduced stack slot `[sp, #0x18]` is reloaded into return register `x0` at `0x30d3d4`.
     - `0x30fbd8` is inside FDE `0x30f55c..0x30fedc` (`recvmsg`, vtable `+0x208` via thunk `0x311e5c`), **221 instructions after** `bl recvmsg@plt` (`0x30f864`). Its reduced stack slot `[x29, #-0x40]` is reloaded into `w22` at `0x30fe0c`, where it **both caps the `msg_iov` copy-out loop (`0x30fe2c..0x30fe94`) into guest memory (without setting `MSG_TRUNC`) and becomes the `recvmsg` return value `x0`**.
     - `0x310b8c` is inside FDE `0x310880..0x310ce8` (`recvfrom`, vtable `+0x1e0` via thunk `0x311e48`), **103 instructions after** `bl recvfrom@plt` (`0x3109f0`). Its reduced stack slot `[x29, #-0x20]` is reloaded into return register `x0` at `0x310c48`.
   - Consequently, **Template B has zero data-flow path to any outbound send syscall argument**. Under the Section 3 audit rule (*"trace original length → reduction calculation → stack store → stack reload → subsequent transformations → syscall/wrapper length argument"*), the proposal's pre-send pending-length claim is **REFUTED** (and if evaluated strictly as a send-argument control chain, does not exist), whereas its actual role as **post-syscall receive truncation** is **INDEPENDENTLY PROVEN**.
   - While replacing `add x8, x8, x9` (`08 01 09 8b`) with `nop` (`1f 20 03 d5`) at `0x30d3a8`, `0x30fbd8`, and `0x310b8c` is instruction-safe and genuinely neutralizes **inbound receive truncation** (`recv`/`recvmsg`/`recvfrom`, plus `read`/`readv` on sockets), authorizing a binary patch under a false functional specification invalidates the impact analysis, rollback reasoning, and Test 2.2 of `REGRESSION_TESTS.md`.

2. **Unrecognized Protocol Scope — `SOCK_STREAM` (TCP / `AF_UNIX`) Corruption When Active [Fact — Control-Flow Proof]**:
   - Contrary to `REPORT_BINARY_FORENSICS.md` §§3.1/3.4 and `REGRESSION_TESTS.md` §§2.4/7 (which assume TCP/HTTPS is unaffected), the `[x19, #0xf4] == 2` (`SOCK_DGRAM`) check present in **all three** Template A functions (`0x30cbb0`, `0x30efd0`, `0x3106e8`) only latches byte `[x19, #0x1c5] = 1` and **falls straight through** to the `ACTIVE_A` truncation gate for `SOCK_STREAM` (`1`) as well. Likewise, Template B has no `SOCK_DGRAM` restriction on its truncation block.
   - When `ACTIVE_A` triggers on TCP, `sendto@plt` transmits all `N` bytes to the host kernel, but the wrapper returns `N' < N`; standard POSIX TCP/TLS write loops retry with `buf + N'`, **injecting duplicate bytes into TCP/TLS streams**. When `ACTIVE_B` triggers on TCP, `recvfrom@plt` consumes `N` bytes from the kernel receive buffer while reporting `N' < N` (and copying only `N'` bytes in `recvmsg` / multi-iovec `readv`), **permanently dropping `N - N'` stream bytes**.

3. **Unaddressed Multi-Binary / 32-Bit Guest Scope (`libuserkernel32emu.so`) [Fact — Binary Scan]**:
   - `lib/arm64-v8a/libuserkernel32emu.so` (`7,438,232` bytes, SHA-256 `468162fb68dcbb6b1485b925614a09ed161c72caaa75aa4ca280a5c8ca7d0d65`) is an AArch64 shared library inside `lib/arm64-v8a/` that emulates 32-bit guest processes on arm64 hosts. Independent scan confirms it contains the **same degradation machinery** (`29` `mov w9, #0x18ab` gate checks, `3` `mov w9, #0x18c6` fallback checks, and `2` Park–Miller `16807` constants). Patching only `libuserkernel64.so` leaves 32-bit guest binaries inside the arm64 VM unpatched.

4. **Missing Correlated Live Runtime Evidence [Fact — Log Audit]**:
   - Across all repository and workspace logs, only `ctx + 0x18bc >= 100` (`OnBootProgress: progress=100`) is directly observed. The remaining gate operands (`(ctx + 0x18ab) & 0x81`, `ctx + 0x1309`, `(global + 0x1b) & 2`, `ctx + 0x18c6`) are unobserved in the current build, indirect cross-session indicators are contradictory (`2d084f83` patch at `0x292b34` vs `adb_dns_diag4_log.txt`), and **zero captured logs record an actual short `sendto()` return (`0 < ret < len`) correlated with gate state**.

---

## B. GitHub Repository Inventory & Evidence Matrix

### B.1 Mandatory GitHub Repository & Commit Inspection

| Inspection Item | Verified Value / State | Verification Method & Notes |
| :--- | :--- | :--- |
| **Repository URL** | `https://github.com/ngewa/VPhoneOS_4.13.2.git` | `git remote -v` & `gh repo view ngewa/VPhoneOS_4.13.2` |
| **Visibility & Access** | **`PRIVATE`** (`isPrivate: true`) | Unauthenticated `curl -I https://github.com/ngewa/VPhoneOS_4.13.2` returns `HTTP/2 404` and unauthenticated GitHub REST API returns `403`/`404`. Authenticated `gh` CLI and `git ls-remote --symref origin` succeed with read access. |
| **Default Branch** | `main` (`ref: refs/heads/main HEAD`) | Verified via `gh repo view` and `git ls-remote --symref origin`. |
| **Reported Commit (`a4802d10`)** | `a4802d102576e876efdc3ef860eee413dce60b0a` | `HEAD == main == origin/main`. Authored `2026-12-08 18:49:27 +0700`: `docs(analysis): add integrity-fix forensic reports, root cause, and fix proposal` (adds 8 files, `1,216` lines; 0 binary changes). |
| **Parent Commit (`2d084f83`)** | `2d084f83e31524c26bf697e2193e859409d35172` | Direct parent of `a4802d10`. Authored `2026-12-08 07:43:41 +0700`: `fix(arm64): resolve black screen, touch input gates, and destroyRequested ANR/SIGSEGV` (`libuserkernel64.so` modified at `0x292b34` & `0x29329c` [4 ranges / 6 bytes]; `libVPhoneGaGaLib.so` modified). |
| **Ancestor Commits** | `109ff74035ec29e2c63a2d8c388cbeabb13c46b5` → `e6689b30a9e5ca152a5fb4353b44b1e67749a221` | `109ff740` (`2026-12-08 06:16:19 +0700`): `Patch VIP bypass, anti-reboot, Render.xml, and libuserkernel64.so` (5 ranges / 15 bytes in `libuserkernel64.so`, plus `.bak_wr458`, `.prelistfix`, `assets/Render.xml`, and 3 Smali files). `e6689b30` (`2026-12-07 19:32:16 +0700`): root commit (`Initial commit: VPhoneOS 4.13.2 source`, already 105 ranges / 1,443 bytes changed vs stock APK `libuserkernel64.so`). |
| **Working Tree Status** | Clean (`0` modified, `0` staged, `0` untracked prior to creating `analysis/INDEPENDENT_AUDIT.md`) | Verified via `git status --short` and SHA-256 comparison against Git blobs at `a4802d10`. |
| **`analysis/` Directory Layout** | `analysis/` (tree `56a8dca282153f4561b90145f54fa684e6c79d8a`) contains subdirectory `analysis/integrity-fix/` (tree `7131900294de15262e35f021191172509f0b7227`) | The 8 mandatory documents are located inside `analysis/integrity-fix/`, not directly at `analysis/*.md`. |

### B.2 Mandatory Eight-Document Inventory (`commit a4802d102576e876efdc3ef860eee413dce60b0a`)

All eight required documents exist on GitHub in commit `a4802d102576e876efdc3ef860eee413dce60b0a` under `analysis/integrity-fix/` and match the local working tree byte-for-byte:

| # | Requested Name | Actual GitHub Path | Git Blob SHA | Commit SHA | Lines | Bytes | SHA-256 | Access & Match Status |
| :- | :--- | :--- | :--- | :--- | --: | --: | :--- | :--- |
| 1 | `INDEX.md` | `analysis/integrity-fix/INDEX.md` | `db54bf1505ea1a6d09062fdcd58dee1c4057854a` | `a4802d102576e876efdc3ef860eee413dce60b0a` | 45 | 2,918 | `546da71c6058f7de2d958b91591263d7908c64db4413007f09f2ae495329de81` | Accessible; 100% match (Note: line 43 contains stale pre-commit statement that `analysis/` is untracked) |
| 2 | `ROOT_CAUSE.md` | `analysis/integrity-fix/ROOT_CAUSE.md` | `60cc8b84c72cd4739996e97dfbdce03281b06ac8` | `a4802d102576e876efdc3ef860eee413dce60b0a` | 124 | 6,743 | `a529bf70d5df70a143365e358be625e14d9a08f71cdf68f83d0484cace158033` | Accessible; 100% match |
| 3 | `REPORT_BINARY_FORENSICS.md` | `analysis/integrity-fix/REPORT_BINARY_FORENSICS.md` | `7854adabc7a4d563569dcfa6ec0f744dcfba3109` | `a4802d102576e876efdc3ef860eee413dce60b0a` | 298 | 13,364 | `60d9e47d5140696db5d899acec2be092ab733c5c51b26a7e4e70bd283299733b` | Accessible; 100% match |
| 4 | `REPORT_RUNTIME_VALIDATION.md` | `analysis/integrity-fix/REPORT_RUNTIME_VALIDATION.md` | `297872bcb7f6e7abc29cde056e452ae3f0120a68` | `a4802d102576e876efdc3ef860eee413dce60b0a` | 147 | 7,035 | `231c64bdd0b75fdbf9e7f5e819e9646dbc04ff990ae1c64748bb5969812c2a1e` | Accessible; 100% match |
| 5 | `REPORT_SIGNATURE_INTEGRITY.md` | `analysis/integrity-fix/REPORT_SIGNATURE_INTEGRITY.md` | `95911d1637bedf081f04528b0a3adff752c98803` | `a4802d102576e876efdc3ef860eee413dce60b0a` | 140 | 6,538 | `05e6a9c34fb1dbfbfc48034c524580bed46f0d65e800d592638948b416657ef4` | Accessible; 100% match |
| 6 | `REGRESSION_TESTS.md` | `analysis/integrity-fix/REGRESSION_TESTS.md` | `53851491f0fce3bf7ddb33b9e3f9363e7bfa4f0d` | `a4802d102576e876efdc3ef860eee413dce60b0a` | 133 | 5,716 | `26186fbef10ad67a64e8462e7da8c8ddd4b247779f7d49706abd18d3ce7bc411` | Accessible; 100% match |
| 7 | `FIX_PROPOSAL.md` | `analysis/integrity-fix/FIX_PROPOSAL.md` | `22ac4f17f24708b8d13f7bc3051e91648aa27bbe` | `a4802d102576e876efdc3ef860eee413dce60b0a` | 179 | 7,987 | `abe0f85723e5d3b64e28bfb529baecc0b59c0743b91372b6e90055e7266df3e1` | Accessible; 100% match |
| 8 | `PATCH_CHANGELOG.md` | `analysis/integrity-fix/PATCH_CHANGELOG.md` | `7183b9c934f60935e0e3b032518da5e4c16cf75b` | `a4802d102576e876efdc3ef860eee413dce60b0a` | 150 | 7,510 | `72b4d96f0af1b475292353410263529eb49d7c6d1969c3deb8904315ed248c08` | Accessible; 100% match |

#### Missing / Inaccessible External Paths Referenced by the Original Reports

- `/data/data/com.termux/files/usr/tmp/vp_audit` (cited in `INDEX.md:34` and `REPORT_BINARY_FORENSICS.md:288`): **INACCESSIBLE / DOES NOT EXIST** (`No such file or directory`). Ephemeral temporary directory from the prior investigator's session. However, the underlying stock APK `/storage/emulated/0/MT2/apks/VPhoneOS_4.13.2.apk` (`705,834,768` bytes, SHA-256 `d7c6d94b35de2e15a56527cc0b99044e657bf2211e5d3880f6c1130e19ffca57`) and its embedded `lib/arm64-v8a/libuserkernel64.so` (SHA-256 `546db78e68be0e5657dc35228e9b15c3b37caa488935655c1514a6d216a6fa2e`) ARE present in the parent workspace and were verified directly without extracting to `/tmp`.
- Historical diagnostic binary emitting `UK_DIAG : pre 209 ...` in `/storage/emulated/0/MT2/apks/adb_dns_diag4_log.txt`: **MISSING / UNARCHIVED**. None of the Git commits or five `.apk` archives in `/storage/emulated/0/MT2/apks/` contain the `UK_DIAG` / `pre %d` instrumentation build.

### B.3 Comprehensive Forensic Evidence Matrix

| ID | Claim Under Audit | Evidence & Classification (Fact / Deduction / Hypothesis) | Source File / Binary Offset | GitHub Reference (`ngewa/VPhoneOS_4.13.2`) | Independent Verification Status | Confidence | Remaining Uncertainty |
| :- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **E-01** | `libuserkernel64.so` is little-endian AArch64 `ET_DYN` where `.text` `vaddr == file_offset`. | **Fact**: ELF64 LSB, `EM_AARCH64` (`183`), `PT_LOAD[0]` `Offset 0x0 == VirtAddr 0x0`, `FileSiz 0x6a6a50`, `R E`, `Align 0x4000`; `.text` at `0x1fe000`, size `0x4a77fc`. | `lib/arm64-v8a/libuserkernel64.so` (`0x0..0x6a57fc`) | `a4802d10`: `lib/arm64-v8a/libuserkernel64.so` (blob `0b41dba7`), `REPORT_BINARY_FORENSICS.md:14-24` | **VERIFIED** (`llvm-readelf -h -l -S`) | High (100%) | None. |
| **E-02** | The 6 target offsets contain exact bytes `80 02 08 8b` (×3) and `08 01 09 8b` (×3), untouched across all prior patches. | **Fact**: Exact bytes verified at `0x30cc38`, `0x30f058`, `0x310770`, `0x30d3a8`, `0x30fbd8`, `0x310b8c`; entire `0x30c000..0x311200` range is byte-identical between stock APK (`546db78e...`) and `a4802d10` (`763f6552...`). | `libuserkernel64.so` @ `0x30cc38`, `0x30d3a8`, `0x30f058`, `0x30fbd8`, `0x310770`, `0x310b8c` | `a4802d10`: `REPORT_BINARY_FORENSICS.md:27-57`, `PATCH_CHANGELOG.md:14-56` | **VERIFIED** (Python byte diff & `llvm-objdump -d`) | High (100%) | None. |
| **E-03** | `0x25caa8` is a Park–Miller `minstd_rand0` PRNG (`X_{n+1} = (X_n * 16807) mod 2147483647`) whose state resides in `.bss` at `0x6e39f8`. | **Fact (PRNG math) / Refuted section detail**: Disassembly of `0x25caa8..0x25cb00` confirms multiplier `0x41a7` (`16807`) and modulus `0x7fffffff` (`2^31 - 1`) with `83` `bl 0x25caa8` callers across `.text`. However, `0x6e39f8` is in **`.data`** (`vaddr 0x6dbdc0..0x761718`, `PT_LOAD[2]` load bias `+0x8000`, file offset `0x6db9f8`), pre-initialized to `uint32_t = 1` (since seed `0` is a degenerate fixed point in Park–Miller), NOT `.bss` (`0x761720..0x79ef58`). | `libuserkernel64.so` @ `0x25caa8..0x25cb00`, file offset `0x6db9f8` (`vaddr 0x6e39f8`) | `a4802d10`: `REPORT_BINARY_FORENSICS.md:175-193` | **PARTIALLY VERIFIED / SECTION CORRECTED** | High (100%) | Thread-safety race on unlocked `0x6e39f8` could theoretically produce transient non-standard sequences, though `csinc` at `0x25caac` guards `0 -> 1`. |
| **E-04** | Template A (`0x30cc38`, `0x30f058`, `0x310770`) truncates the post-syscall return register `x0` of `send`, `sendmsg`, and `sendto` to `N - (prng() % N) ∈ [1, N]` after the host kernel transmits `N` bytes. | **Fact**: Verified via `.eh_frame` FDEs (`0x30c9e4`, `0x30e898`, `0x3103f4`), vtable `.bss:0x780ed0` slots `+0x1c8`/`+0x200`/`+0x1d8`, and full instruction trace from `bl sendto@plt` / `bl sendmsg@plt` through `add x0, x20, x8` to `ret`. Also reached indirectly by socket `write` (`0x3d0a48`), `writev` (`0x3d0cf4`), and `sendmmsg` (`0x449d04`). | `libuserkernel64.so` @ `0x30cc18..0x30cc94`, `0x30f038..0x30f0ec`, `0x310750..0x3107d0`, `0x311eac..0x312220` | `a4802d10`: `ROOT_CAUSE.md:31-51`, `REPORT_BINARY_FORENSICS.md:62-97`, `FIX_PROPOSAL.md:38-67` | **VERIFIED** | High (100%) | None on binary semantics. |
| **E-05** | Template B (`0x30d3a8`, `0x30fbd8`, `0x310b8c`) reduces a *"pending write length"* / *"send length"* before the outbound send syscall executes. | **Fact — REFUTED**: All 3 Template B offsets lie inside **receive** vtable functions (`recv` `0x30d0e0`, `recvmsg` `0x30f55c`, `recvfrom` `0x310880`) **after** `bl recvfrom@plt` (`0x30d234`, `0x3109f0`) or `bl recvmsg@plt` (`0x30f864`) has already returned. They truncate the **received** byte count (50% probability when `ACTIVE_B` holds) and, in `recvmsg` (`0x30fe0c`) and multi-iovec `readv` (`0x3d0c1c`), truncate the bytes copied to guest buffers. | `libuserkernel64.so` @ `0x30d0e0..0x30d478`, `0x30f55c..0x30fedc`, `0x310880..0x310ce8` | `a4802d10`: `ROOT_CAUSE.md:52-66`, `REPORT_BINARY_FORENSICS.md:99-128`, `FIX_PROPOSAL.md:69-97`, `REGRESSION_TESTS.md:54-60` | **REFUTED (Send-path claim FALSE; Receive-path post-syscall truncation PROVEN)** | High (100%) | None — complete data-flow from entry to `ret` is proven. |
| **E-06** | No other arithmetic payload/return-length `prng() % N` truncation sites exist in `libuserkernel64.so` networking code. | **Fact**: Exhaustive scan of all `1,219,583` `.text` words found `41` `SDIV` instructions total; in the entire networking range `0x2fc000..0x350000`, the **only** `SDIV` instructions are the 6 audited sites (`0x30cc2c`, `0x30d39c`, `0x30f04c`, `0x30fbcc`, `0x310764`, `0x310b80`). Note: `bl 0x25caa8` is also called at `0x307810` for legitimate ephemeral port randomization (`[1024..65534]`) and at 27 other `0x18ab`-gated subsystems outside `send`/`recv`. | `libuserkernel64.so` `.text` (`0x1fe000..0x6a57fc`) | `a4802d10`: `REPORT_BINARY_FORENSICS.md:195-218`, `FIX_PROPOSAL.md:27-35` | **VERIFIED (for `libuserkernel64.so` send/recv length truncation)** | High (99%) | Non-`SDIV` degradation in other subsystems (`29` total `0x18ab` gate checks across `libuserkernel64.so`) may affect other kernel emulation behaviors when `0x18ab` is set. |
| **E-07** | Degradation is restricted to UDP (`SOCK_DGRAM == 2`), leaving TCP (`SOCK_STREAM == 1`) unaffected. | **Fact — REFUTED**: In all three Template A functions (`0x30cbb0..0x30cbd4`, `0x30efd0..0x30eff4`, `0x3106e8..0x31070c`), `[x19, #0xf4] != 2` branches to `cmp x0, #0x1; b.lt skip`, falling directly into the `ACTIVE_A` gate for `x0 >= 1` regardless of socket type. Template B has no `[x19, #0xf4]` check around its gate at all. | `libuserkernel64.so` @ `0x30cba8..0x30cbd8`, `0x30efc8..0x30eff8`, `0x3106e0..0x310710` | `a4802d10`: `REPORT_BINARY_FORENSICS.md:67-76,149-157`, `REGRESSION_TESTS.md:67-73,119-125` | **REFUTED** | High (100%) | None. |
| **E-08** | Patching `libuserkernel64.so` fixes all guest processes on an arm64 device. | **Fact — REFUTED**: `lib/arm64-v8a/libuserkernel32emu.so` emulates 32-bit guest apps on arm64 hosts and independently embeds `29` `0x18ab` gate checks, `3` `0x18c6` fallback checks, and `2` `16807` PRNG sites. 32-bit hosts additionally use `lib/armeabi-v7a/libuserkernel.so` and `libuserkernel32.so`. | `lib/arm64-v8a/libuserkernel32emu.so` | `a4802d10`: `FIX_PROPOSAL.md:19-35,156-168` | **REFUTED (64-bit guest only)** | High (100%) | Exact offsets inside `libuserkernel32emu.so` require a parallel 6-site audit if 32-bit guest apps are supported. |
| **E-09** | Runtime gate `ACTIVE_A` / `ACTIVE_B` activation is proven in current runtime logs and correlated with short `sendto()` returns. | **Fact — UNPROVEN / INSUFFICIENT RUNTIME CORRELATION**: Only `ctx + 0x18bc >= 100` is directly observed in current logs (`titan_latest.log`). `ctx + 0x18ab`, `ctx + 0x1309`, `global + 0x1b`, and `ctx + 0x18c6` are unobserved at runtime, indirect cross-session logs conflict, and zero logs record a live short `sendto()` return (`0 < ret < len`). | `vphone-debug/titan_latest.log`, `/storage/emulated/0/MT2/apks/adb_dns_diag4_log.txt` | `a4802d10`: `REPORT_RUNTIME_VALIDATION.md:27-146` | **UNVERIFIED AT RUNTIME** | High (100% on log contents) | Actual runtime values of `0x18ab`, `0x1309`, `global+0x1b`, `0x18c6` during an observed short `sendto()` event remain unknown. |
| **E-10** | VIP/entitlement Smali bypass (`isVip() -> true` with `uid=null` in commit `109ff740`) caused the native degradation flags to set. | **Hypothesis (Unproven Causation)**: `User.isVip()` is forced `true` in `109ff740` and `titan_latest.log` logs `uid=null, isVip=true`, while native code has integrity/state writers (`0x322994`, `0x4236f0`, indirect table `0x325460..0x325520`). However, `109ff740` and `e6689b30` also modified `1,458` bytes of `libuserkernel64.so` (including integrity check routines `0x20f748` and `0x42bef0`). Causation between Java `isVip` and `ctx+0x18ab` / `global+0x1b` / `ctx+0x18c6` is unproven. | `smali_classes2/com/vphonegaga/titan/user/User.smali`, `libuserkernel64.so` @ `0x322994`, `0x4236f0` | `109ff740` & `a4802d10`: `ROOT_CAUSE.md:83-107`, `FIX_PROPOSAL.md:122-136` | **HYPOTHESIS ONLY (Correlation, not proven causation)** | Low–Medium | Requires tracing JNI bridge calls into `0x322994` / `0x4236f0` / `0x79d260` to determine what sets the flags. |
| **E-11** | `VPhoneOS_4.13.2.apk` is signed with AOSP `testkey` (`61ed377e...`), matching `arm64-v8a/libVPhoneGaGaLib.so` (`0x925a8`) while mismatching `armeabi-v7a/libVPhoneGaGaLib.so` (`0x74950`). | **Fact**: `apksigner verify --print-certs` confirms v1/v2/v3 valid under SHA-1 `61ed377e85d386a8dfee6b864bd85b0bfaa5af81` (exact AOSP `testkey.x509.pem` DER SHA-1). `arm64-v8a/libVPhoneGaGaLib.so` at `0x925a8` holds ASCII `61ED377E...`; `armeabi-v7a/libVPhoneGaGaLib.so` at `0x74950` holds `44A81C45451D624BDDE29EC865A8BF2026F3A4E5`. Offset `0x59641c` in arm64 `libVPhoneGaGaLib.so` is `ff c3 02 d1` (`sub sp, sp, #0xb0`). | `/storage/emulated/0/MT2/apks/VPhoneOS_4.13.2.apk`, `lib/*/libVPhoneGaGaLib.so` | `a4802d10`: `REPORT_SIGNATURE_INTEGRITY.md:14-139` | **VERIFIED** | High (100%) | None for arm64; 32-bit host ABI installation would fail vendor pin check in `armeabi-v7a/libVPhoneGaGaLib.so`. |

---

## C. Independent Binary & Six-Offset Audit

### C.1 ELF Architecture, Program Headers, and Virtual-Address-to-File-Offset Mapping

Independent inspection of `lib/arm64-v8a/libuserkernel64.so` (`7,708,392` bytes, SHA-256 `763f655234431805cb094ed973310654b7d73c661150b5f89be6651e8035587f`, BuildID `d3a204515138340a330ac0810550d28746949995`) via `llvm-readelf -h -l -S`:

- **ELF Header**: `ELF64`, 2's complement little-endian (`ELFDATA2LSB`), `ET_DYN` (Shared object file), `EM_AARCH64` (`183`), Entry `0x1fe000`, `9` program headers, `28` section headers.
- **`PT_LOAD` Segments**:

| Segment | `p_offset` | `p_vaddr` | `p_filesz` | `p_memsz` | Flags | `p_align` | Segment Bias (`p_vaddr - p_offset`) | Key Sections Contained |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `PT_LOAD[0]` | `0x000000` | `0x000000` | `0x6a6a50` | `0x6a6a50` | `R E` | `0x4000` | **`0x0`** (`vaddr == file_offset`) | `.rodata` (`0x6f2c0`), `.eh_frame` (`0x160960`), `.text` (`0x1fe000..0x6a57fc`), `.plt` (`0x6a5800`) |
| `PT_LOAD[1]` | `0x6a6a50` | `0x6aaa50` | `0x02d370` | `0x02d370` | `R W` | `0x4000` | **`+0x4000`** (`GNU_RELRO`) | `.data.rel.ro`, `.init_array` (`0x6d5cf8`), `.got`, `.got.plt` |
| `PT_LOAD[2]` | `0x6d3dc0` | `0x6dbdc0` | `0x085958` | `0x0c3198` | `R W` | `0x4000` | **`+0x8000`** | `.data` (`0x6dbdc0..0x761718`), `.bss` (`0x761720..0x79ef58`, `NOBITS`) |

- **`.text` Offset Formula**: For any virtual address $V \in [\text{0x1fe000}, \text{0x6a57fc})$, $V$ lies inside `PT_LOAD[0]`, so:
  $$\text{file\_offset}(V) = p\_offset_0 + (V - p\_vaddr_0) = 0 + (V - 0) = V$$
  All six audited offsets (`0x30cc38`, `0x30d3a8`, `0x30f058`, `0x30fbd8`, `0x310770`, `0x310b8c`) lie within `.text` (`0x1fe000..0x6a57fc`), confirming `file_offset == vaddr` for all six sites. (Note: `PT_LOAD` `p_align = 0x4000` [16 KiB], which satisfies Android 15+ 16 KB page-size ELF segment alignment requirements.)

### C.2 Socket Vtable Architecture & PRNG Verification

1. **Socket Operations Vtable (`.bss:0x780ed0`)**:
   - `.init_array` registers constructor `0x311eac..0x312220`, which populates the socket file-description vtable at `.bss:0x780ed0`. Every socket operation dispatches through virtual-method thunks (`0x311e3c..0x311e5c`):
     - Vtable `+0x1c8` → thunk `0x311e3c` → **`0x30c9e4`** (`send`, FDE `0x30c9e4..0x30cd44`) — **contains Template A1 (`0x30cc38`)**. Also invoked by generic fd `write` (`0x3d0a48` → vtable `+0x1c8`) and `writev` (`0x3d0cf4` → vtable `+0x1c8`).
     - Vtable `+0x1d0` → thunk `0x311e40` → **`0x30d0e0`** (`recv`, FDE `0x30d0e0..0x30d478`) — **contains Template B1 (`0x30d3a8`)**. Also invoked by generic fd `read` (`0x3d09f4` → vtable `+0x1d0`) and `readv` (`0x3d0c1c` → vtable `+0x1d0`).
     - Vtable `+0x1d8` → thunk `0x311e44` → **`0x3103f4`** (`sendto`, FDE `0x3103f4..0x310880`) — **contains Template A3 (`0x310770`)**.
     - Vtable `+0x1e0` → thunk `0x311e48` → **`0x310880`** (`recvfrom`, FDE `0x310880..0x310ce8`) — **contains Template B3 (`0x310b8c`)**.
     - Vtable `+0x200` → thunk `0x311e58` → **`0x30e898`** (`sendmsg`, FDE `0x30e898..0x30f19c`) — **contains Template A2 (`0x30f058`)**. Also invoked per-message in a loop by `sendmmsg` (`0x449cbc` at `0x449d04`).
     - Vtable `+0x208` → thunk `0x311e5c` → **`0x30f55c`** (`recvmsg`, FDE `0x30f55c..0x30fedc`) — **contains Template B2 (`0x30fbd8`)**.

2. **PRNG Function at `0x25caa8` (`minstd_rand0`)**:
   - Disassembly of `0x25caa8..0x25cb00` loads `uint32_t` state from `vaddr 0x6e39f8` (`.data` file offset `0x6db9f8`, initialized to `0x00000001`), substitutes `1` if `0` (`cmp w9, #0; csinc w9, w9, wzr, ne`), multiplies by `16807` (`0x41a7`), reduces modulo `2147483647` (`2^31 - 1`), writes back to `0x6e39f8`, and returns `w0 ∈ [1, 2147483646]`.
   - Because `0x25caa8` has **`83` call sites** across `.text`—including legitimate ephemeral UDP/TCP port selection at `0x307810` (`1024 + (prng() % 64511)`)—modifying `0x25caa8` would break unrelated VM subsystems. Variant 1 rightly leaves `0x25caa8` untouched.

### C.3 Master Six-Offset Summary Table

| Site | File Offset / VAddr | FDE Function & Vtable Role | Original Bytes (LE Word) | Decoded Original Instruction | Proposed Bytes (LE Word) | Decoded Replacement Instruction | Actual Runtime Effect of Original Code | Audit Verdict on Offset |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **A1** | `0x30cc38` | `0x30c9e4..0x30cd44` (`send`, vtable `+0x1c8`; also `write`/`writev`) | `80 02 08 8b` (`0x8b080280`) | `add x0, x20, x8` | `e0 03 14 aa` (`0xaa1403e0`) | `mov x0, x20` (`orr x0, xzr, x20`) | **Post-send return truncation**: Host `sendto@plt` (`0x30caec`) already sent `N = x20` bytes; sets `x0 = N - (prng() % N) ∈ [1, N]`. | **Instruction Safe & Semantically Valid** (fixes `send`/`write`/`writev` return value) |
| **A2** | `0x30f058` | `0x30e898..0x30f19c` (`sendmsg`, vtable `+0x200`; also `sendmmsg`) | `80 02 08 8b` (`0x8b080280`) | `add x0, x20, x8` | `e0 03 14 aa` (`0xaa1403e0`) | `mov x0, x20` (`orr x0, xzr, x20`) | **Post-send return truncation**: Host `sendmsg@plt` (`0x30ece8`) / `sendto@plt` (`0x30ecc4`) already sent `N = x20` bytes; sets `x0 = N - (prng() % N) ∈ [1, N]`. | **Instruction Safe & Semantically Valid** (fixes `sendmsg`/`sendmmsg` return value) |
| **A3** | `0x310770` | `0x3103f4..0x310880` (`sendto`, vtable `+0x1d8`) | `80 02 08 8b` (`0x8b080280`) | `add x0, x20, x8` | `e0 03 14 aa` (`0xaa1403e0`) | `mov x0, x20` (`orr x0, xzr, x20`) | **Post-send return truncation**: Host `sendto@plt` (`0x31061c`) already sent `N = x20` bytes; sets `x0 = N - (prng() % N) ∈ [1, N]`. | **Instruction Safe & Semantically Valid** (fixes `sendto` return value) |
| **B1** | `0x30d3a8` | `0x30d0e0..0x30d478` (**`recv`**, vtable `+0x1d0`; also `read`/`readv`) | `08 01 09 8b` (`0x8b090108`) | `add x8, x8, x9` | `1f 20 03 d5` (`0xd503201f`) | `nop` (`hint #0`) | **Post-receive return truncation** (50% prob): Host `recvfrom@plt` (`0x30d234`) already received `L` bytes; sets `[sp, #0x18] = L - (prng() % L)`, reloaded into `x0` at `0x30d3d4` (and caps `readv` scatter copy at `0x3d0c1c`). | **Pre-Send Claim REFUTED**; instruction `nop` safely restores **`recv`/`read`/`readv`**, NOT send |
| **B2** | `0x30fbd8` | `0x30f55c..0x30fedc` (**`recvmsg`**, vtable `+0x208`) | `08 01 09 8b` (`0x8b090108`) | `add x8, x8, x9` | `1f 20 03 d5` (`0xd503201f`) | `nop` (`hint #0`) | **Post-receive payload & return truncation** (50% prob): Host `recvmsg@plt` (`0x30f864`) already received `L` bytes; sets `[x29, #-0x40] = L - (prng() % L)`, reloaded into `w22` at `0x30fe0c` to cap guest `msg_iov` copy-out AND `x0`. | **Pre-Send Claim REFUTED**; instruction `nop` safely restores **`recvmsg`**, NOT send |
| **B3** | `0x310b8c` | `0x310880..0x310ce8` (**`recvfrom`**, vtable `+0x1e0`) | `08 01 09 8b` (`0x8b090108`) | `add x8, x8, x9` | `1f 20 03 d5` (`0xd503201f`) | `nop` (`hint #0`) | **Post-receive return truncation** (50% prob): Host `recvfrom@plt` (`0x3109f0`) already received `L` bytes; sets `[x29, #-0x20] = L - (prng() % L)`, reloaded into `x0` at `0x310c48`. | **Pre-Send Claim REFUTED**; instruction `nop` safely restores **`recvfrom`**, NOT send |

### C.4 Bit-Level Instruction Decoding

1. **Template A Original (`80 02 08 8b` → `0x8b080280` = `add x0, x20, x8`)**:
   - Arm A64 `ADD (shifted register)` 64-bit encoding: `sf=1` (`[31]`), `op=0` (`[30]`), `S=0` (`[29]`), `01011` (`[28:24]`), `shift=00` (`[23:22]`, `LSL`), `0` (`[21]`), `Rm=01000` (`[20:16]`, `x8`), `imm6=000000` (`[15:10]`), `Rn=10100` (`[9:5]`, `x20`), `Rd=00000` (`[4:0]`, `x0`).
   - Binary: `1_0_0_01011_00_0_01000_000000_10100_00000` = `0x8b080280` → little-endian bytes `80 02 08 8b`. Does not modify `NZCV` (`S=0`).
2. **Template A Proposed (`e0 03 14 aa` → `0xaa1403e0` = `mov x0, x20` / `orr x0, xzr, x20`)**:
   - Arm A64 `ORR (shifted register)` 64-bit (`MOV (register)` preferred alias when `Rn == XZR` and `imm6 == 0`): `sf=1` (`[31]`), `opc=01` (`[30:29]`), `01010` (`[28:24]`), `shift=00` (`[23:22]`), `N=0` (`[21]`), `Rm=10100` (`[20:16]`, `x20`), `imm6=000000` (`[15:10]`), `Rn=11111` (`[9:5]`, `xzr`), `Rd=00000` (`[4:0]`, `x0`).
   - Binary: `1_01_01010_00_0_10100_000000_11111_00000` = `0xaa1403e0` → little-endian bytes `e0 03 14 aa`. Does not modify `NZCV`.
3. **Template B Original (`08 01 09 8b` → `0x8b090108` = `add x8, x8, x9`)**:
   - `sf=1`, `op=0`, `S=0`, `01011`, `shift=00`, `0`, `Rm=01001` (`x9`), `imm6=000000`, `Rn=01000` (`x8`), `Rd=01000` (`x8`) → `0x8b090108` → `08 01 09 8b`. Does not modify `NZCV`.
4. **Template B Proposed (`1f 20 03 d5` → `0xd503201f` = `nop`)**:
   - Arm A64 `HINT #0` (`NOP` alias): `1101010100_0_00_011_0010_0000_000_11111` (`CRm=0000`, `op2=000`) = `0xd503201f` → little-endian bytes `1f 20 03 d5`. Architectural no-op; preserves all registers and `NZCV`.
5. **Surrounding Reduction Sequence (`SXTW`, `SDIV`, `NEG`, `MADD`)**:
   - `sxtw Rd, Wn` (`SBFM Xd, Xn, #0, #31`): sign-extends 32-bit positive PRNG output $r \in [1, 2^{31}-2]$ into 64-bit positive integer $r$.
   - `sdiv Xq, Xr, Xn`: computes truncated signed integer quotient $q = \lfloor r / N \rfloor$ (for $r > 0, N \ge 1$; division-by-zero is impossible because `cmp N, #1; b.lt` guards entry, and even unguarded AArch64 `SDIV` never traps).
   - `neg Xr_neg, Xr` (`sub Xr_neg, xzr, Xr`): computes $-r$.
   - `madd Xrem_neg, Xq, Xn, Xr_neg`: computes $(-r) + q \cdot N = -(r \bmod N) \in [-(N-1), 0]$.
   - Adding this negative remainder to $N$ yields $N' = N - (r \bmod N) \in [1, N]$. Note: when $N = 1$, $r \bmod 1 = 0$, so $N' = 1$ (1-byte sends/receives never shrink; for $N \ge 2$, $\mathbb{E}[N'/N] = \frac{N+1}{2N} \approx 50\%$).

### C.5 Per-Offset Control-Flow, Register Liveness, and Complete Data-Flow Proof

#### 1. Template A1 (`0x30cc38` in `send` `0x30c9e4..0x30cd44`), A2 (`0x30f058` in `sendmsg` `0x30e898..0x30f19c`), and A3 (`0x310770` in `sendto` `0x3103f4..0x310880`)

- **Pre-Syscall & Syscall Execution**:
  - **A1 (`send`)**: Stores guest `(len, buf)` at `0x30ca08: stp x2, x1, [x29, #-0x10]`, saves initial `len` in `x21` (`0x30ca5c`), runs optional SOCKS5 UDP encapsulation helper `0x30cd44` (which adds header bytes only if `[x19, #0x231] != 0`), and invokes **`0x30caec: bl 0x6a5ab0 <sendto@plt>`** with full length `x2 = [x29, #-0x10] - x22`. Accumulated sent bytes in `x22` are adjusted for any SOCKS5 header delta `(new_len - orig_len)` at `0x30cb90..0x30cba4`, placing the true guest payload bytes transmitted ($N$) into **`x0`**.
  - **A2 (`sendmsg`)**: Sums guest `msg_iov` lengths into `x21` (`[x29, #-0x18]`), copies guest buffers via `0x200280`, invokes **`0x30ece8: bl 0x6a60d0 <sendmsg@plt>`** (or `0x30ecc4: bl sendto@plt` for SOCKS5), subtracts any proxy header delta at `0x30efb0..0x30efc4`, and places true guest payload bytes sent ($N$) into **`x0`**.
  - **A3 (`sendto`)**: Stores `(flags, len)` / `buf` at `[x29, #-0x10]` / `[x29, #-0x8]`, translates destination `sockaddr` if needed, invokes **`0x31061c: bl 0x6a5ab0 <sendto@plt>`** with full length, adjusts any SOCKS5 header delta at `0x3106c8..0x3106dc`, and places true guest payload bytes sent ($N$) into **`x0`**.
- **Socket-Type Latch & Non-Gating Fallthrough (All Three Sites Structurally Identical)**:
  - At `0x30cba8..0x30cbd4` (A1), `0x30efc8..0x30eff4` (A2), and `0x3106e0..0x31070c` (A3):
    - If `x0 >= 1` and `[x19, #0xf4] == 2` (`SOCK_DGRAM`), sets `[x19, #0x1c5] = 1` and jumps to the `ACTIVE_A` gate (`0x30cbd8` / `0x30eff8` / `0x310710`).
    - **Crucial finding**: If `[x19, #0xf4] != 2` (e.g., `SOCK_STREAM == 1` TCP or `SOCK_SEQPACKET`), the `b.ne` jumps to `0x30cbd0` / `0x30eff0` / `0x310708` (`cmp x0, #1; b.lt skip`), which **still falls straight into the `ACTIVE_A` gate whenever `x0 >= 1`**! (`REPORT_BINARY_FORENSICS.md` §3.4 erroneously reported this `[x19, #0xf4] == 2` block only for `0x3106e8` and falsely assumed non-UDP traffic bypassed truncation.)
- **Gate Check & Register Liveness Through `ret`**:
  - During the `ACTIVE_A` check (`0x30cbd8..0x30cc14` / `0x30eff8..0x30f034` / `0x310710..0x31074c`), `x20` holds the thread/process context pointer (`ldr x8, [x20, #0x398]`), while `x0` holds $N \ge 1$. Notice `x20` is **never read again as a context pointer** after `ldr x8, [x20, #0x398]`.
  - When `ACTIVE_A` evaluates true (`0x30cc18` / `0x30f038` / `0x310750`):
    1. `mov x20, x0` — saves true sent byte count $N$ into callee-saved `x20`.
    2. `bl 0x25caa8` — clobbers caller-saved `x0` with `w0 = prng()`.
    3. `mov w8, w0` / `mov x0, x20` — restores `x0 = N` while keeping `x20 = N`.
    4. `sxtw x8, w8` → `sdiv x9, x8, x20` → `neg x8, x8` → `madd x8, x9, x20, x8` — computes `x8 = -(r % N)` without touching `x0` or `x20`.
    5. **`0x30cc38` / `0x30f058` / `0x310770`: `add x0, x20, x8`** — overwrites `x0` with $N' = N - (r \bmod N)$. (Under proposed replacement `mov x0, x20`, `x0` receives $N$; in fact `x0` already held `x20` from 4 instructions prior.)
    6. Next instruction (`0x30cc3c` / `0x30f05c` / `0x310774`): `mov x20, x0` — latches the final return value into callee-saved `x20` across the socket futex unlock (`bl 0x6a1360` and optional `SYS_futex = 0x62` via `syscall@plt`).
    7. `0x30cc7c` / `0x30f09c` / `0x3107b4`: `mov x0, x20` — restores return value into `x0`. (In A2 `sendmsg`, `0x30f0a0..0x30f0cc` additionally frees temporary heap buffers `[x29, #-0xa0]` and `[x29, #-0x90]` while preserving `x0` in `x19`, whose socket pointer is dead.)
    8. Epilogue restores `x20, x19` (`ldp x20, x19, [sp, ...]`), all other callee-saved registers, `x29, x30`, adjusts `sp`, and executes `ret` (`0x30cc94` / `0x30f0ec` / `0x3107d0`).
- **Template A Structural Equivalence & Verdict**: All three Template A sites are **100% structurally and semantically equivalent**. Replacing `80 02 08 8b` with `e0 03 14 aa` (`mov x0, x20`) preserves AAPCS64 register invariants and restores exact host return values for `send` (and `write`/`writev`), `sendmsg` (and `sendmmsg`), and `sendto`.

#### 2. Template B1 (`0x30d3a8` in `recv` `0x30d0e0..0x30d478`), B2 (`0x30fbd8` in `recvmsg` `0x30f55c..0x30fedc`), and B3 (`0x310b8c` in `recvfrom` `0x310880..0x310ce8`)

Complete end-to-end data-flow trace per Section 3 mandate:

- **Site B1 — `0x30d3a8` (inside `recv`, FDE `0x30d0e0..0x30d478`)**:
  1. **Original requested length**: Entry `0x30d0e0` saves guest `buf` (`x1`) at `[x29, #0x18]` (`0x30d108`) and `req_len` (`x2`) at `[x29, #-0x8]` (`0x30d10c`), copying `req_len` into `x21` (`0x30d1b0`).
  2. **Inbound Syscall Executes BEFORE `0x30d3a8`**: At `0x30d214..0x30d234`, `x2 = req_len - x24`, `x1 = buf + x24`, and **`0x30d234: bl 0x6a6120 <recvfrom@plt>`** reads directly from the host kernel socket fd (`[sp, #0x14]`). Positive return `x0` is accumulated into `x24` (`0x30d268: add x24, x0, x24`).
  3. **Post-Syscall Stack Store**: At `0x30d308`, `str x24, [sp, #0x18]` stores actual received length $L$ into `[sp, #0x18]`, followed by `0x30d30c: bl 0x30d64c` (SOCKS5 UDP header stripper, which returns immediately if `[x19, #0x231] == 0`, leaving `[sp, #0x18] = L`).
  4. **Bounds, `ACTIVE_B` Gate, and 50% Coin Flip**: `0x30d310..0x30d328` checks $1 \le L \le \text{req\_len}$ (`x21`). `0x30d32c..0x30d360` evaluates `ACTIVE_B = PRIMARY OR (ctx[0x18c6] != 0)`. `0x30d364..0x30d38c` calls `bl 0x25caa8` and skips truncation if `(prng() % 100) < 50` (using magic multiplier `0x51eb851f`, shift `37` → $\lfloor r / 100 \rfloor$).
  5. **Reduction Calculation & Stack Store**: `0x30d390: bl 0x25caa8` → `0x30d394: ldr x8, [sp, #0x18]` ($L$) → `0x30d398..0x30d3a4` computes `x9 = -(r2 % L)` → **`0x30d3a8: add x8, x8, x9`** ($L' = L - (r_2 \bmod L) \in [1, L]$) → `0x30d3ac: str x8, [sp, #0x18]`.
  6. **Subsequent Overwrites & Stack Reload**: `0x30d3b0..0x30d3c4` calls timestamp helper `0x3d76ac` (`0x30d3cc: ldp x10, x8, [sp]` immediately overwrites register `x8`!). At **`0x30d3d4: ldr x0, [sp, #0x18]`**, the truncated stack value $L'$ is reloaded directly into return register **`x0`**, saved in `x20` (`0x30d3f4`) across futex unlock, restored to `x0` (`0x30d434`), and returned at `0x30d450: ret` (**zero subsequent syscalls**). Furthermore, when guest `readv` (`0x3d0aac`) with `iovcnt > 1` calls `recv` via vtable `+0x1d0` at `0x3d0c1c`, `readv` uses the returned `x0` ($L'$) to scatter bytes from its temporary buffer into guest `iovec` entries—truncating actual guest payload data as well.

- **Site B2 — `0x30fbd8` (inside `recvmsg`, FDE `0x30f55c..0x30fedc`)**:
  1. **Original requested length**: Entry sums guest `msg_iov` capacity into `[x29, #-0x38]` (`x22`) and allocates temporary host buffer `[sp, #0x28]`.
  2. **Inbound Syscall Executes BEFORE `0x30fbd8`**: At **`0x30f864: bl 0x6a6130 <recvmsg@plt>`**, the host kernel receives the datagram/stream bytes into `[sp, #0x28]`. Received byte count is accumulated into `x25` (`0x30f8a4`) and stored at `0x30f94c: stur x25, [x29, #-0x40]` (followed by optional SOCKS5 unwrap `0x310078` and `scm` / address translation `0x30f954..0x30fb40`).
  3. **Reduction Calculation & Stack Store**: If $1 \le L \le \text{cap}$, `ACTIVE_B` holds (`0x30fb5c..0x30fb90`, using `x21` as thread context pointer), and `prng() % 100 >= 50` (`0x30fb94..0x30fbbc`), `0x30fbc0..0x30fbd4` loads `x8 = [x29, #-0x40]` ($L$) and computes `x9 = -(r2 % L)`. **`0x30fbd8: add x8, x8, x9`** sets $L' = L - (r_2 \bmod L)$, and `0x30fbdc: stur x8, [x29, #-0x40]` writes $L'$ back (`x8` is clobbered 8 instructions later at `0x30fbfc`).
  4. **Stack Reload → Guest `msg_iov` Copy-Out Truncation & Return Register**: After copying source address and control messages (`0x30fc20..0x30fe04`), **`0x30fe0c: ldur w22, [x29, #-0x40]`** reloads $L'$ into loop counter `w22`, zeros `[x29, #-0x40]` (`0x30fe14`), and runs the guest scatter-copy loop (`0x30fe2c..0x30fe94`), copying `min(iov_len, w22)` bytes via `bl 0x200280` from `[sp, #0x28]` into guest `msg_iov` buffers while accumulating the copied total into `x0` / `[x29, #-0x40]`, without setting `MSG_TRUNC` (`0x20` / `0x8`). It then branches to `0x30fc50` (`mov x20, x0` → free temp buffers → unlock futex → `0x30fca8: mov x0, x20` → `0x30fcc8: ret`). **Thus B2 silently truncates both the actual received payload delivered to guest memory and the `recvmsg()` return value.**

- **Site B3 — `0x310b8c` (inside `recvfrom`, FDE `0x310880..0x310ce8`)**:
  1. **Original requested length**: Entry saves `(len, buf)` at `[x29, #-0x10]` (`0x3108ac`, `x23 = req_len`).
  2. **Inbound Syscall Executes BEFORE `0x310b8c`**: At **`0x3109f0: bl 0x6a6120 <recvfrom@plt>`**, the host kernel receives bytes into guest buffer `buf` and source address `[sp, #0x20]`. Received length `x26` is stored at `0x310ac8: stur x26, [x29, #-0x20]` (optional SOCKS5 unwrap `0x310ebc`).
  3. **Reduction Calculation & Stack Store**: Under $1 \le L \le \text{req\_len}$, `ACTIVE_B` (`0x310b10..0x310b44`, `x22` = thread context), and `prng() % 100 >= 50` (`0x310b48..0x310b70`), `0x310b78` loads `x8 = [x29, #-0x20]`, **`0x310b8c: add x8, x8, x9`** reduces `x8` to $L'$, and `0x310b90: stur x8, [x29, #-0x20]` stores $L'$.
  4. **Stack Reload → Return Register**: Register `x8` is overwritten at `0x310bb0`. After optional peer `sockaddr` copy-out (`0x310bdc..0x310c44`), **`0x310c48: ldur x0, [x29, #-0x20]`** loads $L'$ directly into `x0`, preserved in `x20` (`0x310c54`) across futex unlock to `0x310c94: mov x0, x20` and `0x310cb4: ret`.

- **Template B Structural Equivalence & Audit Verdict**:
  - The three Template B sites are structurally parallel across the three inbound receive primitives (`recv`, `recvmsg`, `recvfrom`), differing only in stack slot offset and `recvmsg`'s temporary bounce-buffer copy-out (`0x30fe0c`).
  - **Crucial Practical Implication for DNS/UDP**: A standard UDP DNS transaction performs **both** `send`/`sendto`/`sendmsg` (hitting Template A, 100% probability when `ACTIVE_A` holds) **and** `recvfrom`/`recvmsg` (hitting Template B, 50% probability when `ACTIVE_B` holds, where `recvmsg` truncates the actual DNS response wire bytes delivered to the guest resolver!). Thus, neutralizing Template B via `nop` (`1f 20 03 d5`) IS functionally desirable to restore end-to-end UDP/TCP socket integrity, **provided** the engineering documentation, scope statement, and regression tests are corrected to reflect that Template B patches the **receive path**, not a pre-send pending length.

---

## D. Runtime Gate Activation Audit

### D.1 Exact Boolean Gate Predicates Verified from Disassembly

Let `ctx = *(uint8_t **)(thread_ctx + 0x398)` and `global = *(uint8_t **)(0x79d260)` (`.bss:0x79d260`). Notice `tst w9, #0xffffff81` tests `w9 & 0xffffff81`; because `w9` is zero-extended by `ldrb w9, [x8, x9]` (`w9 ∈ [0, 255]`), `w9 & 0xffffff81` is algebraically identical to `(ctx[0x18ab] & 0x81) != 0`.

- **Primary Predicate (`PRIMARY`)**:
  $$\text{PRIMARY} \equiv \big((\text{ctx}[\text{0x18ab}] \mathbin{\&} \text{0x81}) \neq 0\big) \;\land\; \big(*(\text{int32\_t *})(\text{ctx} + \text{0x18bc}) \ge 100\big) \;\land\; \big(\text{ctx}[\text{0x1309}] == 0\big)$$
  *(Note: `cmp w9, #0x64; b.lt` at `0x30cbf0` / `0x30d344` is a signed 32-bit comparison against `100`.)*
- **Template A Fallback (`FALLBACK_A`)** — checked at `0x30cc04..0x30cc14`, `0x30f024..0x30f034`, `0x31073c..0x31074c` whenever **any** clause of `PRIMARY` fails:
  $$\text{FALLBACK\_A} \equiv \big((\text{global}[\text{0x1b}] \mathbin{\&} \text{0x2}) \neq 0\big)$$
- **Template B Fallback (`FALLBACK_B`)** — checked at `0x30d358..0x30d360`, `0x30fb88..0x30fb90`, `0x310b3c..0x310b44` whenever **any** clause of `PRIMARY` fails (plus an additional 50% PRNG gate `(prng() % 100) >= 50`):
  $$\text{FALLBACK\_B} \equiv \big(\text{ctx}[\text{0x18c6}] \neq 0\big)$$
- **Effective Activation Equations**:
  $$\text{ACTIVE\_A} = \text{PRIMARY} \lor \text{FALLBACK\_A}$$
  $$\text{ACTIVE\_B} = \text{PRIMARY} \lor \text{FALLBACK\_B} \quad (\text{with } 50\% \text{ per-call probability via } \text{prng}() \bmod 100 \ge 50)$$
- **Critical Asymmetry Confirmed**: `ctx[0x1309] == 0` gates **`PRIMARY` only**. If `ctx[0x1309] != 0`, control branches directly to `FALLBACK_A` (in `send`/`sendmsg`/`sendto`) or `FALLBACK_B` (in `recv`/`recvmsg`/`recvfrom`), meaning `FALLBACK_A` and `FALLBACK_B` fire **independently** of `ctx[0x1309]`, `ctx[0x18ab]`, and `ctx[0x18bc]`.

### D.2 Evidence Classification & Cross-Session / Cross-Build Separation

| Term / Observable | Status Classification | Concrete Log / Binary Source | Session / Build Provenance | Audit Evaluation |
| :--- | :--- | :--- | :--- | :--- |
| `*(int32_t *)(ctx + 0x18bc) >= 100` | **OBSERVED** | `vphone-debug/titan_latest.log`, `titan_now.log`, `titan_12183.log`: `OnBootProgress: instance=1, progress=100` (`Start Progress (100%)`); `libuserkernel64.so` setter `0x31fc94` (`vm_set_boot_progress` → `str w1, [x0, #0x18bc]`). | Current unpatched-for-UDP debug sessions (`Dec 2026`, PIDs `12183`, etc.) | Necessary for `PRIMARY`, **not sufficient** to prove `PRIMARY`, `ACTIVE_A`, or `ACTIVE_B`. |
| `(ctx[0x18ab] & 0x81) != 0` | **CONTRADICTORY INDIRECT / UNOBSERVED DIRECTLY** | **(1) Pro-activation indirect indicator**: Commit `2d084f83` (`libuserkernel64.so` @ `0x292b34`) had to patch `tst w8, #0xffffff81; b.eq` on `ctx + 0x18ab` to `nop` to stop touch/black-screen degradation in the active build.<br>**(2) Counter-indicator (different build/session)**: `/storage/emulated/0/MT2/apks/adb_dns_diag4_log.txt` logs `UK_DIAG : pre 209 0 1 0` during `ping -c 1 223.5.5.5`. | **(1)** Commit `2d084f83` (`2026-12-08 07:43 +0700`)<br>**(2)** Earlier unarchived custom diagnostic binary (`adb_dns_diag4_log.txt`, different session & unverified format string) | **Cannot be treated as observed**. In `adb_dns_diag4_log.txt`, `pre 209 0 1 0` comes from an unarchived instrumentation binary whose `printf`/`__android_log_print` argument list is unavailable, and `209` is Linux `__NR_recvfrom` (`207`) + 2 or `__NR_setsockopt` (`208`) + 1 (`__NR_shutdown = 210`, whereas `__NR_sendto = 206` and `__NR_sendmsg = 211`!). Preserving both conflicting facts leaves `ctx[0x18ab]` **UNKNOWN** at send time. |
| `ctx[0x1309] == 0` | **UNKNOWN (Static Deduction Only)** | Static inspection of `ctx + 0x1309` writers/readers in `libuserkernel64.so`; zero runtime dumps. | Static binary (`a4802d10`) | Unobserved at runtime. |
| `(global[0x1b] & 2) != 0` (`FALLBACK_A`) | **INFERRED / UNKNOWN** | `REPORT_RUNTIME_VALIDATION.md` §7 inferred `FALLBACK_A == true` solely by assuming `PRIMARY == false` from `pre 209 0 1 0` AND assuming short `sendto()` occurred. | Cross-session deduction (`adb_dns_diag4_log.txt` + user problem report) | **Unverified**. No memory dump or diagnostic log records `(*(0x79d260))[0x1b]`. |
| `ctx[0x18c6] != 0` (`FALLBACK_B`) | **UNKNOWN** | Zero runtime log entries in `vphone-debug/` or `/storage/emulated/0/MT2/apks/*.txt`. | None | Completely unobserved at runtime. |
| Decrypted guest logs (`UserKernel.log`) | **HISTORICAL CROSS-SESSION ONLY** | `/storage/emulated/0/MT2/apks/titan_all_decrypted_3/1_UserKernel.log` (contrary to `REPORT_RUNTIME_VALIDATION.md:20` claiming no `UserKernel.log` was decoded). | Historical session (`Nov 20`), tokenized `@id@` log format | Contains no `sendto`/`recvfrom` short-return diagnostics or gate values; cannot be mixed with `Dec 8` commit `2d084f83` state. |
| Live short `sendto()` return (`0 < ret < req_len`) | **UNOBSERVED IN REPO LOGS** | Searched all `vphone-debug/*`, `adb_*.txt`, and `titan_all_decrypted*`: `adb_dns_diag4_log.txt` shows `ping: unknown host baidu.com` and `ping 223.5.5.5` (`0% packet loss`), with zero `sendto()` return-value traces. | All workspace logs | **Critical evidentiary gap**: No archived runtime log demonstrates `sendto(fd, buf, N, ...)` returning `0 < ret < N` alongside the 5 gate operands. |

---

## E. Authoritative Upstream References

Every reference below was directly fetched and verified (HTTP `200 OK` or exact GitHub commit/tag + line range) and separates **Upstream Specification Semantics** from **VPhoneOS-Specific Evidence**.

### E.1 Linux Networking & Kernel UDP Semantics

1. **Linux `send(2)`, `sendto(2)`, `sendmsg(2)` — Return Value & Datagram Atomicity**
   - **Direct URL**: `https://man7.org/linux/man-pages/man2/send.2.html`
   - **Upstream Semantics**: On success, `send()`, `sendto()`, and `sendmsg()` return the number of bytes sent, or `-1` on error (`errno` set). For datagram sockets, if a message is too long to pass atomically through the underlying protocol, the error `EMSGSIZE` is returned and **the message is not transmitted**.
   - **VPhoneOS Evidence**: In `libuserkernel64.so` (`0x30cc38`, `0x30f058`, `0x310770`), `sendto@plt` / `sendmsg@plt` succeeds in transmitting all $N$ bytes to the host kernel, after which VPhoneOS synthetic logic rewrites `x0` to $N' \in [1, N]$, violating standard Linux atomic UDP return expectations (such as Bionic `res_send` / `libc` checking `res !=elen`).

2. **Linux `recv(2)`, `recvfrom(2)`, `recvmsg(2)` — Datagram Truncation & `MSG_TRUNC`**
   - **Direct URL**: `https://man7.org/linux/man-pages/man2/recv.2.html`
   - **Upstream Semantics**: These calls return the number of bytes received, or `-1` on error. For datagram sockets, excess bytes beyond the caller-supplied buffer are discarded only when the *supplied buffer* is smaller than the datagram, in which case `recvmsg()` sets `MSG_TRUNC` in `msg.msg_flags`.
   - **VPhoneOS Evidence**: Template B (`0x30d3a8`, `0x30fbd8`, `0x310b8c`) artificially truncates `x0` (and in `recvmsg` at `0x30fe0c..0x30fe94`, truncates the `msg_iov` copy-out loop) even when the guest supplied a buffer larger than $L$ (`cmp x8, req_len; b.hi skip`), **without** setting `MSG_TRUNC`.

3. **Linux `udp(7)` — Datagram Boundaries & `EMSGSIZE`**
   - **Direct URL**: `https://man7.org/linux/man-pages/man7/udp.7.html`
   - **Upstream Semantics**: UDP preserves message boundaries; read operations yield one whole packet (up to buffer size) and write operations fail with `EMSGSIZE` rather than splitting/short-writing a datagram above MTU/limit.
   - **VPhoneOS Evidence**: Distinguishes genuine kernel `EMSGSIZE` (`-90`, negative return handled at `0x30caf0` / `0x30ed08` / `0x310620`) from VPhoneOS's positive `1..N` post-syscall return rewrite.

4. **Linux Kernel IPv4 UDP Implementation (`torvalds/linux`, tag `v6.12`, commit `adc218676eef25575469234709c2d87185ca223a`)**
   - **Direct URL**: `https://github.com/torvalds/linux/blob/adc218676eef25575469234709c2d87185ca223a/net/ipv4/udp.c#L1059-L1318` (and `udp_recvmsg` at `#L1816-L1925`)
   - **Exact Lines**:
     - `net/ipv4/udp.c:1059`: `int udp_sendmsg(struct sock *sk, struct msghdr *msg, size_t len)`
     - `net/ipv4/udp.c:1081-1082`: `if (ulen > 0xFFFF) return -EMSGSIZE;`
     - `net/ipv4/udp.c:1314-1315`: `if (!err) return len;` (never returns a partial positive integer $0 < \text{ret} < \text{len}$ for non-corked standard `sendto`/`sendmsg`).
     - `net/ipv4/udp.c:1816-1841`: `udp_recvmsg` sets `msg->msg_flags |= MSG_TRUNC` only when `copied < ulen`.
   - **VPhoneOS Evidence**: Proves the host Linux kernel invoked via `sendto@plt`/`sendmsg@plt`/`recvfrom@plt`/`recvmsg@plt` cannot produce the `1..N-1` truncation when `len <= buffer_cap`; the truncation originates inside `libuserkernel64.so`.

### E.2 Arm A64 Instruction Set & Procedure Call Standard (AAPCS64)

5. **AAPCS64 — Calling Convention & Register Preservation (`ARM-software/abi-aa`, commit `47ff1c95a125e34ada367b497684e5b3fd4670a9`)**
   - **Direct URL**: `https://github.com/ARM-software/abi-aa/blob/47ff1c95a125e34ada367b497684e5b3fd4670a9/aapcs64/aapcs64.rst#L827-L865`
   - **Exact Lines**: `aapcs64/aapcs64.rst:827-862` (`Table 2`): `r0–r7` (`x0–x7`) are parameter and result registers (`x0` carries 64-bit `ssize_t` return values); `r9–r15` (`x9–x15`) and `r8` (indirect result / scratch when not returning large struct) are caller-saved corruptible registers; `r19–r28` (`x19–x28`) are callee-saved across calls (all 64 bits preserved); `r29` (`FP`) is frame pointer and `r30` (`LR`) is link register.
   - **VPhoneOS Evidence**: Validates register liveness across `bl 0x25caa8` (`x20` preserved across PRNG and futex unlock calls, then restored in epilogue `ldp x20, x19, [sp, ...]`; `x8, x9, x10` freely corruptible scratch registers).

6. **LLVM/Clang Official AArch64 Target Instruction Encodings & Aliases (`llvm/llvm-project`, tag `llvmorg-19.1.0`, commit `a4bf6cd7cfb1a1421ba92bca9d017b49936c55e4`)**
   - **Direct URLs & Exact Lines**:
     - `ADD (shifted register)` (`0x8b080280` / `0x8b090108`): `https://github.com/llvm/llvm-project/blob/a4bf6cd7cfb1a1421ba92bca9d017b49936c55e4/llvm/lib/Target/AArch64/AArch64InstrFormats.td#L2903-L2945` and `AArch64InstrInfo.td#L2291`.
     - `ORR (shifted register)` & `MOV (register)` alias (`0xaa1403e0` = `orr x0, xzr, x20` → `mov x0, x20`): `https://github.com/llvm/llvm-project/blob/a4bf6cd7cfb1a1421ba92bca9d017b49936c55e4/llvm/lib/Target/AArch64/AArch64InstrFormats.td#L3324-L3355` and `https://github.com/llvm/llvm-project/blob/a4bf6cd7cfb1a1421ba92bca9d017b49936c55e4/llvm/lib/Target/AArch64/AArch64InstrInfo.td#L2750-L2751` (`InstAlias<"mov $dst, $src", (ORRXrs GPR64:$dst, XZR, GPR64:$src, 0), 2>`).
     - `NOP` (`HINT #0`, `0xd503201f`): `https://github.com/llvm/llvm-project/blob/a4bf6cd7cfb1a1421ba92bca9d017b49936c55e4/llvm/lib/Target/AArch64/AArch64InstrFormats.td#L1724-L1739` and `AArch64InstrInfo.td#L1208-L1209` (`InstAlias<"nop", (HINT 0b000)>`).
     - `SDIV` (`0x9ad40d09` / `0x9ac80d2a`): `AArch64InstrFormats.td#L2553-L2575` and `AArch64InstrInfo.td#L2378`.
     - `MADD` (`0x9b142128` / `0x9b082549`): `AArch64InstrFormats.td#L2599-L2625` and `AArch64InstrInfo.td#L2402`.
     - `SXTW` (`SBFM` alias, `0x93407d08` / `0x93407c09`): `AArch64InstrInfo.td#L2854` and `#L2935` (`InstAlias<"sxtw $dst, $src", (SBFMXri GPR64:$dst, GPR64:$src, 0, 31)>`).
   - **VPhoneOS Evidence**: Independently confirms every byte encoding, operand order, zero-flag side effect (`S=0`), and alias equivalence at all six audited offsets.

### E.3 ELF Program Headers, Load Bias, and Android APK Signing

7. **System V Application Binary Interface (gABI) — Program Headers (`PT_LOAD`, `p_vaddr`, `p_offset`)**
   - **Direct URL**: `https://www.sco.com/developers/gabi/latest/ch5.pheader.html` (corroborated by Oracle Linker & Libraries Guide: `https://docs.oracle.com/cd/E19683-01/816-1386/chapter6-83432/index.html`)
   - **Upstream Semantics**: `PT_LOAD` segments map file bytes `[p_offset, p_offset + p_filesz)` to virtual memory `[p_vaddr, p_vaddr + p_memsz)` with congruence `p_vaddr ≡ p_offset (mod p_align)`.
   - **VPhoneOS Evidence**: Confirms `file_offset = V` in `PT_LOAD[0]` (`0x0..0x6a6a50`) and `file_offset = V - 0x8000` in `PT_LOAD[2]` (proving PRNG state `vaddr 0x6e39f8` maps to `.data` file offset `0x6db9f8` holding `0x00000001`).

8. **AOSP Bionic Dynamic Linker — `load_bias` Computation (`platform/bionic`, commit `731631f300090436d7f5df80d50b6275c8c60a93`)**
   - **Direct URL**: `https://android.googlesource.com/platform/bionic/+/731631f300090436d7f5df80d50b6275c8c60a93/linker/linker_phdr.cpp#72` (lines `72–145`)
   - **Upstream Semantics**: `load_bias = phdr0_load_address - page_start(phdr0->p_vaddr)`, added to every `p_vaddr` in the shared object at runtime.
   - **VPhoneOS Evidence**: Because `phdr0->p_vaddr == 0` and `phdr0->p_offset == 0` in `libuserkernel64.so`, runtime address minus base load address equals both `p_vaddr` and static file offset for all `.text` instructions.

9. **Android APK Signature Schemes v1 / v2 / v3, `apksigner`, `zipalign`, and AOSP `testkey`**
   - **Direct URLs**:
     - APK Signing Overview: `https://source.android.com/docs/security/features/apksigning`
     - APK Signature Scheme v2: `https://source.android.com/docs/security/features/apksigning/v2`
     - APK Signature Scheme v3: `https://source.android.com/docs/security/features/apksigning/v3`
     - `apksigner` Tool Reference: `https://developer.android.com/tools/apksigner`
     - `zipalign` Tool Reference: `https://developer.android.com/tools/zipalign`
     - AOSP Public Development `testkey` (`platform/build`): `https://android.googlesource.com/platform/build/+/refs/heads/main/target/product/security/testkey.x509.pem` (and warning `README`: `https://android.googlesource.com/platform/build/+/refs/heads/main/target/product/security/README`)
   - **Upstream Semantics**: Modifying any byte inside an APK invalidates whole-file APK Signature Scheme v2/v3 blocks and v1 JAR manifest digests; `zipalign` must run **before** `apksigner sign` (never after). AOSP `testkey.x509.pem` (`DER` SHA-1 `61ed377e85d386a8dfee6b864bd85b0bfaa5af81`, SHA-256 `a40da80a59d170caa950cf15c18c454d47a39b26989d8b640ecd745ba71bf5dc`) is publicly published in AOSP.
   - **VPhoneOS Evidence**: Verifies `VPhoneOS_4.13.2.apk` is already re-signed with the public AOSP `testkey` matching the hardcoded ASCII SHA-1 pin at `0x925a8` in `arm64-v8a/libVPhoneGaGaLib.so`, while `armeabi-v7a/libVPhoneGaGaLib.so` (`0x74950`) retains original vendor pin `44A81C45451D624BDDE29EC865A8BF2026F3A4E5`.

---

## F. Evaluation of Proposed Fix Variants & Regression-Test Corrections

### F.1 Comparative Audit of Proposed Variants 1–4 (`FIX_PROPOSAL.md`)

| Criterion | Variant 1: 6-Opcode Arithmetic Neutralization (24 B) | Variant 2: Gate Branch Pinning | Variant 3: Upstream Config / Entitlement Fix | Variant 4: Runtime PLT / Trampoline Hook |
| :--- | :--- | :--- | :--- | :--- |
| **Actual Semantic Effect** | Neutralizes post-send return truncation (`send`/`sendmsg`/`sendto` + `write`/`writev`/`sendmmsg`) **AND** post-receive return/payload truncation (`recv`/`recvmsg`/`recvfrom` + `read`/`readv`) in 64-bit guest kernel emulation. | Requires patching **both** `PRIMARY` and `FALLBACK_A`/`FALLBACK_B` branches across all 6 functions (12 branch sites if uncoalesced, or 6 merged jump targets); error-prone PC-relative offset encoding. | Fixing the writer(s) of `ctx+0x18ab`, `global+0x1b`, and `ctx+0x18c6` (`0x322994`, `0x4236f0`, indirect table `0x325460..0x325520`) could disable **all `29` `0x18ab`-gated degradation checks** across the VM, not just socket I/O—if and only if root trigger is proven. | **Cannot fix the bug via PLT hooking**: `sendto@plt`/`recvfrom@plt` are called *inside* `libuserkernel64.so` **before** Template A/B truncates the post-syscall return value! Only an inline mid-function hook inside `libuserkernel64.so` could intercept it. |
| **Proposal Accuracy** | **Flawed description**: Mislabels Template B as pre-send pending-length reduction and omits `SOCK_STREAM` (TCP) & `libuserkernel32emu.so`. Byte encodings themselves (`e0 03 14 aa` ×3, `1f 20 03 d5` ×3) are valid and instruction-safe. | Correctly flagged as higher-risk branch surgery, though `FIX_PROPOSAL.md` undercounts fallback branch interactions. | **Speculative**: Treats VIP Smali bypass (`109ff740`) correlation as probable cause without proving JNI→flag causation. | `FIX_PROPOSAL.md` §3.3 mentions PLT hooking without realizing Template A/B occurs **after** `@plt` returns, making pure PLT hooks ineffective. |
| **Regression Risk** | **Low** on normal POSIX sockets (`x0`/`x8` register lifetimes proven); **Medium** if vendor weak-network simulation UI is intentionally used by a user. | **Medium** (branch target miscalculation or skipped post-block side effects). | **High** until all writers/readers of `0x18ab` (29 sites), `0x1309`, `0x18c6`, and `0x79d260` are mapped. | **High** (inline code splicing, thread-race during load, SELinux/W^X pages). |
| **Scope & Reversibility** | 24 bytes in `libuserkernel64.so`, 0 size delta, trivially reversible via exact 24-byte restore. | 24–48 bytes, reversible. | Multi-layer (Smali + native), hard to isolate without symbol table. | External `.so` injection + loader change; poor hygiene. |
| **Cross-Architecture / Multi-Binary Compatibility** | **Incomplete**: Covers 64-bit guest processes (`libuserkernel64.so`) only. Misses 32-bit guests on arm64 (`lib/arm64-v8a/libuserkernel32emu.so`) and 32-bit hosts (`lib/armeabi-v7a/libuserkernel.so`, `libuserkernel32.so`). | Same multi-binary gap. | Same multi-binary gap unless trigger is purely in shared Java config. | Architecture-specific inline trampolines required per binary. |
| **Preserves Intended Vendor Weak-Network Simulation?** | **No**: Unconditionally disables socket send/receive truncation even if `ctx+0x18c6` or `global+0x1b` represents an intentional user-togglable "weak network" VM test feature. | **No** (if fallback gates are also pinned off). | **Potentially Yes**, *if* `0x18ab` (tamper flag) is separated from `0x18c6` / `global+0x1b` (feature flag). | **No** unless hook re-implements gate logic. |

### F.2 Audit of Weaknesses in `REGRESSION_TESTS.md`

Independent review identified **13 concrete methodological defects** in `analysis/integrity-fix/REGRESSION_TESTS.md`:

1. **`cmp -l` Byte Count vs Instruction Count & Offset Blindness (`§1.1`)**: `cmp -l orig patched | wc -l` counts **differing bytes**, not changed instructions, and **exits early on EOF** if file sizes differ unless `stat -c%s` is checked separately. Although `80 02 08 8b → e0 03 14 aa` and `08 01 09 8b → 1f 20 03 d5` happen to differ in all 4 bytes of every 32-bit word (`6 × 4 = 24` bytes), `wc -l == 24` does **not** verify *which* offsets changed—24 corrupted bytes in `.got` would pass `wc -l == 24`! Worse, `§1.1` states *"6 instructions / ≤ 24 bytes"* without requiring the exact `(offset, old_byte, new_byte)` tuple list.
2. **Missing Pre-Patch Baseline SHA-256 & Exact Size Gate (`§1.1–1.2`)**: Fails to pin the exact pre-patch binary size (`7,708,392` bytes) and SHA-256 (`763f655234431805cb094ed973310654b7d73c661150b5f89be6651e8035587f`) and verify that **zero bytes** outside the 6 four-byte ranges `[offset, offset+4)` differ.
3. **False Premise in Test `§2.2` ("Full Payload Actually Reaches Wire — Template B")**: `REGRESSION_TESTS.md` §2.2 claims an echo server receiving `1,400` bytes proves Template B no longer truncates outbound send length. Because Template A already sent all `1,400` bytes to the wire *even before patching*, an external receiver **always** received `1,400` bytes pre-patch! Test `§2.2` would pass on an unpatched Template B if the receiver ran on the host, or fail to isolate `recv`/`recvfrom`/`recvmsg` inside the guest.
4. **Missing Explicit Inbound `recv()` / `recvfrom()` / `recvmsg()` / `readv()` Tests**: Because Template B actually lives in `recv` (`0x30d3a8`), `recvmsg` (`0x30fbd8`), and `recvfrom` (`0x310b8c`) with a 50% coin flip, any valid test suite **must** test inbound `recv()`, `recvfrom()`, `recvmsg()` (multi-`iovec`), and multi-`iovec` `readv()` over ≥100 iterations each, checking both return value `ret == L` and guest buffer bytes `[0..L-1]`.
5. **Conflating Return-Value Truncation, Wire-Payload Truncation, Receive Truncation, and Packet Loss (`§§2.1–2.2`)**: Without an external/host packet capture or host-side UDP peer independent of `libuserkernel64.so`, guest-to-guest loopback (`127.0.0.1` inside the VM) traverses **both** Template A (on guest sender) and Template B (on guest receiver)! Tests must pair an **in-VM guest endpoint** with an **out-of-VM host endpoint** so send-path and receive-path are measured independently.
6. **No Per-Datagram Sequence Number or Cryptographic/CRC Payload Checksum (`§2.2`)**: Repeating `'A' * 1400` cannot detect stale buffer tails, zero-padded tails (as in `recvmsg` short copy-out!), reorderings, or dropped datagrams. Every datagram must carry `[uint32_be seq][uint32_be total_len][payload][uint32_be crc32_or_sha256_prefix]`, and guest receive buffers must be pre-poisoned (`0xAA` / `0x55`) before every `recv*` call.
7. **Conflation of ICMP, DNS, and UDP (`§2.3`)**: `ping -c 3 baidu.com` combines libc DNS resolution (`sendto`/`recvfrom`/`recvmsg` on UDP/53) with `ICMP` (`SOCK_DGRAM`/`IPPROTO_ICMP` or `SOCK_RAW`). DNS UDP/53 query/response, raw UDP application sockets, and IP-literal ICMP (`ping -n 223.5.5.5`) must be isolated into separate test cases.
8. **Invalid TCP Pre-Patch Baseline Assumption (`§2.4` & `§7`)**: `§7` lists pre-patch TCP/HTTPS as `"ok"`. As proven in Section C.5, when `ACTIVE_A` / `ACTIVE_B` is active, TCP `send*` duplicates stream bytes on retry and TCP `recv*` drops stream bytes! TCP throughput and SHA-256 stream integrity (e.g., transferring 16 MiB over TCP between guest and host and comparing SHA-256) must be verified.
9. **Missing Large UDP Burst / Boundary Matrix**: Does not test boundary sizes `1` byte (degenerate `r % 1 == 0` case), `2` bytes, `512` bytes (classic DNS), `1,200` / `1,400` bytes (QUIC/MTU), `1,472` bytes (Ethernet IPv4 UDP max without fragmentation), `8,192` bytes (IP-fragmented UDP), and `65,508` bytes (`> 65,507` IPv4 UDP max → must still return `-1` with `errno == EMSGSIZE`!).
10. **Coverage Gap on `send()`, `sendmsg()`, `sendmmsg()`, `write()`, `writev()`**: `§2.1` only exercises `socket.sendto()` (`0x310770`), leaving `0x30cc38` (`send`/`write`/`writev`) and `0x30f058` (`sendmsg`/`sendmmsg`) completely unexercised!
11. **32-Bit Guest ABI Blind Spot**: Fails to test 32-bit ARMv7 guest binaries running inside the 64-bit VM (which execute through `libuserkernel32emu.so`, not `libuserkernel64.so`).
12. **APK Packaging, Alignment, and Signature Hygiene (`§4`)**: `lib/*.so` compression mode in the APK (`STORED` vs `DEFLATED` + `zipalign -p -f -v 4` / 16 KB page alignment check) and `apksigner verify --verbose --print-certs` exit status + `61ed377e85d386a8dfee6b864bd85b0bfaa5af81` certificate pin match must have explicit automated assertions, not informal inspection of `META-INF/*` warnings.
13. **Uncontrolled Pre-Patch / Post-Patch Comparison Methodology**: Requires running the **exact same test binary** against pre-patch (`2d084f83`/`a4802d10` binary) and post-patch builds under identical boot progress (`progress == 100`), identical network namespace/host route, and recording whether pre-patch actually exhibits `ret < len` (otherwise a test passing post-patch could merely reflect an inactive gate!).

### F.3 Corrected Regression Test Plan (PLAN ONLY — Not Executed During Read-Only Audit)

> **Execution Status**: **NOT EXECUTED** (strictly a test specification per Read-Only Audit Mandate).

| Test ID | Scope | Exact Procedure (Authorized Test Environment Only) | Objective `PASS` Criterion | Objective `FAIL` Criterion |
| :--- | :--- | :--- | :--- | :--- |
| **T-01** | Static Binary Exact-Diff & Hash Gate | Compare baseline `libuserkernel64.so` (`7,708,392` B, SHA-256 `763f655234431805cb094ed973310654b7d73c661150b5f89be6651e8035587f`) vs patched binary via Python byte-array check & `llvm-objdump -d`. | `size == 7,708,392`; diff set equals **exclusively** the 6 four-byte slices (`0x30cc38`, `0x30f058`, `0x310770` == `e0 03 14 aa`; `0x30d3a8`, `0x30fbd8`, `0x310b8c` == `1f 20 03 d5`); `0` other differing bytes anywhere in file. | Size differs, diff count $\neq 24$ bytes, or any byte outside the 6 four-byte ranges differs. |
| **T-02** | APK Alignment & v1/v2/v3 Cert Pin Gate | Run `zipalign -c -v -p 4 <apk>` and `apksigner verify --verbose --print-certs <apk>`. | `zipalign` exits `0`; `apksigner` exits `0` with `Verified using v1/v2/v3` = `true` and Signer #1 SHA-1 == `61ed377e85d386a8dfee6b864bd85b0bfaa5af81`. | Non-zero exit, missing v2/v3 scheme, misaligned uncompressed `.so`, or different signer SHA-1. |
| **T-03** | Controlled Pre- vs Post-Patch Gate Reproduction | Run native C harness `udp_audit_64` on **pre-patch** build after `OnBootProgress: progress=100`, then on **post-patch** build under identical conditions. | Pre-patch baseline explicitly records whether `ret < req_len` occurred (proving gate active during test); post-patch records `0` short returns across all calls. | Pre-patch shows `0` short returns without gate-state verification (inconclusive test: gate never activated). |
| **T-04** | Outbound Send Matrix (`sendto`, `send`, `sendmsg`, `sendmmsg`, `write`, `writev`) — Guest → Host | Native C 64-bit guest binary sends 200 UDP datagrams **per API** across payload lengths `{1, 2, 64, 512, 1200, 1400, 1472, 8192}` to an **external/host** UDP verifier; each packet embeds `[seq:4][len:4][prng_fill][crc32:4]`; test `65508` B for `EMSGSIZE`. | `100%` of valid calls return `ret == req_len`; host verifier confirms `len` and `crc32` match on every received packet; `65508` B returns `-1` with `errno == EMSGSIZE (90)`. | Any call with `req_len <= 8192` returns `0 <= ret < req_len`, host receives corrupted/short payload, or `65508` B fails to return `-EMSGSIZE`. |
| **T-05** | Inbound Receive Matrix (`recv`, `recvfrom`, `recvmsg`, `read`, `readv`) — Host → Guest | External/host sender transmits 200 UDP datagrams **per API** across `{2, 64, 512, 1400, 4096}` B to 64-bit guest C harness; guest pre-fills receive buffers (incl. multi-element `iovec[3]`) with `0xA5` before every call; also test short buffer (`cap = 100`, `pkt = 200`, `MSG_TRUNC`). | `100%` of full-buffer calls return `ret == pkt_len` AND guest buffer `[0..pkt_len-1]` passes `crc32` (no `0xA5` poison inside `[0..pkt_len-1]`); short-buffer `recvmsg` sets `msg_flags & MSG_TRUNC`. | Any full-buffer call returns `ret < pkt_len` (note: pre-patch fails ~50% of calls when `ACTIVE_B` holds!), leaves `0xA5` poison inside `[0..pkt_len-1]`, or breaks `MSG_TRUNC`. |
| **T-06** | Protocol Isolation: IP-Literal ICMP vs UDP/53 DNS vs TCP Stream SHA-256 | (a) `ping -n -c 20 223.5.5.5`; (b) 100 direct UDP/53 `getaddrinfo`/EDNS0 (`4096` B) queries; (c) 16 MiB bidirectional TCP stream transfer between host and guest with SHA-256 verification. | (a) ICMP runs without crash; (b) 100/100 DNS responses parse cleanly without `TC`/short-write retries; (c) Guest→Host and Host→Guest 16 MiB TCP streams match exact byte length and SHA-256 (`0` duplicated or dropped stream bytes). | DNS short-write/short-read errors, or TCP stream byte count / SHA-256 mismatch. |
| **T-07** | Multi-ABI Guest Check (64-bit vs 32-bit Guest Binary) | Compile identical C socket harness as `arm64-v8a` (`udp_audit_64`) and `armeabi-v7a` (`udp_audit_32`) and run both inside the arm64 VM. | Explicitly measures whether 32-bit guest processes (`libuserkernel32emu.so`) pass T-04/T-05/T-06 or still exhibit truncation. | Unreported 32-bit guest failure if 32-bit guest support is in release scope. |
| **T-08** | VM Lifecycle, Boot, Mount, Touch, VIP & Stability Soak | Cold boot ×3 to `progress=100`, verify `/data` mount, touch input (`0x292b34`/`0x29329c` regression check), VIP status, and 15-minute concurrent UDP+TCP soak checking `logcat` / tombstones. | 3/3 boots reach `progress=100` in `< 90s`; `0` `SIGSEGV`/`SIGABRT`/ANR tombstones in `libuserkernel64.so` or `libVPhoneGaGaLib.so`. | Boot hang, black screen, input regression, ANR, or native crash. |

---

## G. Risk Assessment

### Critical Risks
1. **[CRITICAL] Patching Under a Misidentified Functional Specification (Template B = Receive Path, Not Pre-Send Length)**:
   - Authorizing binary modifications whose official engineering documentation (`ROOT_CAUSE.md`, `REPORT_BINARY_FORENSICS.md`, `FIX_PROPOSAL.md`, `REGRESSION_TESTS.md`) misidentifies 50% of the patched sites (`0x30d3a8`, `0x30fbd8`, `0x310b8c`) as outbound pre-send length calculations instead of inbound `recv`/`recvmsg`/`recvfrom` post-syscall truncations corrupts root-cause traceability, misdirects future debugging of inbound packet corruption, and causes `REGRESSION_TESTS.md` §2.2 to test the wrong direction of traffic.
2. **[CRITICAL] Silent TCP / `SOCK_STREAM` Stream Corruption When `ACTIVE_A` or `ACTIVE_B` Fires**:
   - Because neither Template A nor Template B restricts truncation to `SOCK_DGRAM`, any unpatched binary (e.g., `libuserkernel32emu.so` for 32-bit guest apps, or `libuserkernel64.so` if only partially patched) suffers **silent TCP byte duplication on send retry** and **permanent TCP stream byte loss on receive** whenever the gate activates—corrupting TLS records, HTTP downloads, and IPC sockets.

### High Risks
3. **[HIGH] Unpatched 32-Bit Guest Processes on Arm64 Hosts (`lib/arm64-v8a/libuserkernel32emu.so`)**:
   - `libuserkernel32emu.so` contains the same `0x18ab` / `0x18c6` / `16807` degradation infrastructure (`29` `0x18ab` checks, `3` `0x18c6` checks). Applying Variant 1 solely to `libuserkernel64.so` leaves every 32-bit Android app/service running inside the VM exposed to identical UDP/TCP send and receive corruption.
4. **[HIGH] Unverified Runtime Gate State & Unresolved `29` Sibling `0x18ab` Checks**:
   - Without runtime observation of `ctx[0x18ab]`, `ctx[0x1309]`, `global[0x1b]`, and `ctx[0x18c6]` during an actual short `sendto()` event, it remains unproven whether the active trigger is `PRIMARY` (`0x18ab` tamper state, which also gates **23+ other non-socket checks** across `libuserkernel64.so`—already requiring emergency patches in commit `2d084f83` at `0x292b34`) or `FALLBACK_A`/`FALLBACK_B`. Patching socket symptoms alone leaves other `0x18ab`-gated VM subsystems latent.

### Medium Risks
5. **[MEDIUM] Permanent Removal of Vendor Weak-Network Simulation Capability**:
   - If `FALLBACK_A` (`global[0x1b] & 2`) and `FALLBACK_B` (`ctx[0x18c6] != 0`) back an intentional user-facing VPhoneOS "weak-network / packet-corruption simulator" setting while `PRIMARY` (`ctx[0x18ab] & 0x81`) is an anti-tamper punishment path sharing the same truncation block, Variant 1 permanently disables the vendor simulation feature even when legitimately toggled.
6. **[MEDIUM] 32-Bit Host ABI Installation / Pin Failure (`armeabi-v7a`)**:
   - `lib/armeabi-v7a/libVPhoneGaGaLib.so` (`0x74950`) still pins vendor SHA-1 `44A81C45451D624BDDE29EC865A8BF2026F3A4E5` (mismatching the APK's AOSP `testkey` `61ED377E...`), and `lib/armeabi-v7a/libuserkernel*.so` are unpatched. Packaging the APK as universal multi-ABI without either updating or stripping `armeabi-v7a` risks broken execution on 32-bit hosts.

### Low Risks
7. **[LOW] Instruction-Level Register / Flag Side-Effect Risk at the 6 Audited `libuserkernel64.so` Offsets**:
   - At the pure A64 ISA level inside `libuserkernel64.so`, replacing `80 02 08 8b` (`add x0, x20, x8`) with `e0 03 14 aa` (`mov x0, x20`) at `0x30cc38`, `0x30f058`, `0x310770` and replacing `08 01 09 8b` (`add x8, x8, x9`) with `1f 20 03 d5` (`nop`) at `0x30d3a8`, `0x30fbd8`, `0x310b8c` preserves binary size (`7,708,392` B), 16 KB `PT_LOAD` alignment, AAPCS64 register liveness, `NZCV` flags, and PRNG state (`0x25caa8` continues advancing identically so timing/entropy callers such as `0x307810` are unaffected).

---

## H. Final Recommendation & Prerequisites Before Patch Authorization

**Decision**: **DO NOT AUTHORIZE PATCH DEPLOYMENT YET — RETURN PROPOSAL FOR REVISION (`REVISE`).**

While the six 4-byte A64 replacement encodings (`e0 03 14 aa` ×3 and `1f 20 03 d5` ×3) are mechanically safe inside `libuserkernel64.so` and together neutralize **both** 64-bit post-send return-value truncation (`send`/`sendmsg`/`sendto` + `write`/`writev`/`sendmmsg`) **and** 64-bit post-receive return/payload truncation (`recv`/`recvmsg`/`recvfrom` + `read`/`readv`), the following **five mandatory prerequisites** must be satisfied before patch authorization is granted:

1. **Correct the Technical Documentation (`ROOT_CAUSE.md`, `REPORT_BINARY_FORENSICS.md`, `FIX_PROPOSAL.md`, `INDEX.md`)**:
   - Retract the false claim that Template B (`0x30d3a8`, `0x30fbd8`, `0x310b8c`) reduces a pre-send pending payload length; document its true proven function as post-syscall inbound truncation in `recv` (`0x30d0e0`), `recvmsg` (`0x30f55c`, including guest `msg_iov` copy-out truncation at `0x30fe0c`), and `recvfrom` (`0x310880`).
   - Correct the protocol scope from "UDP-only" to **all socket types traversing `.bss:0x780ed0` (`SOCK_DGRAM` UDP and `SOCK_STREAM` TCP / `AF_UNIX`)**, and correct PRNG state `0x6e39f8` from `.bss` to `.data` (file offset `0x6db9f8`, initial seed `1`).
   - Remove stale references to untracked `analysis/` (`INDEX.md:43`) and non-existent `/data/data/com.termux/files/usr/tmp/vp_audit`.

2. **Capture One Reproducible Pre-Patch Runtime Baseline Correlating Short Return with Gate State**:
   - In an authorized VM test session running the unpatched `a4802d10` (`2d084f83` binary) build after `OnBootProgress: progress=100`, run a non-invasive guest user-space C socket probe (`sendto`, `sendmsg`, `recvfrom`, `recvmsg` against a host UDP peer) that logs actual `ssize_t` return values alongside requested/transmitted lengths (`ret` vs `req_len`), demonstrating whether `ACTIVE_A` and/or `ACTIVE_B` are actually firing in the current build (and disambiguating `ACTIVE_A` [100% rate] vs `ACTIVE_B` [~50% rate]).
   - If authorized diagnostic logging in `libuserkernel64.so` is used in a throwaway test build, record the exact 5 gate values (`ctx[0x18ab]`, `*(int32_t*)(ctx+0x18bc)`, `ctx[0x1309]`, `global[0x1b]`, `ctx[0x18c6]`) during the observed short return so engineering knows whether `PRIMARY` (shared across 29 VM checks) or `FALLBACK_A`/`FALLBACK_B` is active.

3. **Resolve Multi-Binary Scope (`lib/arm64-v8a/libuserkernel32emu.so` and `lib/armeabi-v7a/*`)**:
   - Explicitly decide and document whether 32-bit guest processes on arm64 hosts (`libuserkernel32emu.so`) and/or 32-bit host ABIs (`armeabi-v7a`) are within support scope. If 32-bit guest apps are supported on arm64, perform an equivalent FDE/offset audit of `lib/arm64-v8a/libuserkernel32emu.so` so 64-bit and 32-bit guest sockets do not behave inconsistently.

4. **Confirm Product Intent on Vendor Weak-Network Simulation**:
   - Confirm whether permanently disabling weak-network socket truncation (including `FALLBACK_A` / `FALLBACK_B`) is acceptable, or whether only the `PRIMARY` tamper-degradation path (`ctx[0x18ab] & 0x81`) should be neutralized while preserving intentional weak-network simulation flags.

5. **Adopt the Corrected Regression Test Plan (`REGRESSION_TESTS.md` → Section F.3 T-01..T-08)**:
   - Replace `cmp -l | wc -l` with exact 6-slice offset/byte verification + full-file SHA-256 gating (`T-01`), decouple guest-to-host send (`T-04`) from host-to-guest receive (`T-05`) with sequence numbers, pre-poisoned receive buffers, and CRC32/SHA-256 verification across all 11 socket entry points (`send`, `sendto`, `sendmsg`, `sendmmsg`, `write`, `writev`, `recv`, `recvfrom`, `recvmsg`, `read`, `readv`), and include TCP 16 MiB SHA-256 stream integrity (`T-06`) and 32-bit guest verification (`T-07`).
