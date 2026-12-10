# POST-AUDIT REVIEW — VPhoneOS 4.13.2 (DRAFT, not applied)

Baseline: `a4802d10` (HEAD == origin/main), parent `2d084f83`. Mode: documentation-only (read-only binary analysis).
- No binary or APK was modified.
- Six tracked documentation files were modified.
- Two new documentation files were created.
- Documentation revision committed to `main` (binary patch NOT applied; `HOLD — NOT AUTHORIZED`).
Reference audit: `ngewa/myapk` `INDEPENDENT_AUDIT.md` (blob `08303547…`, SHA-256 `6de52172…`, 412 lines).

## 1. Verdict

- Documentation revision: **DOCUMENTATION CONSISTENCY PASS — NOT APPLIED** (pending final review).
- Binary patch: **HOLD — NOT AUTHORIZED**. All seven mandatory authorization requirements (`FIX_PROPOSAL.md` §6) must be satisfied before any binary modification; none are currently complete (same-session runtime gate/paired syscall evidence is missing, owner intent/scope approval is pending, 32-bit scope is undecided, and UNVERIFIED risks remain).

## 2. Evidence hierarchy

1. Static ELF bytes and disassembly (reproducible).
2. Single-session runtime logs that were observed directly.
3. Cross-session or other-build logs (context only).
4. Hypotheses (licence, weak-network intent). Not evidence.

## 3. Template A: outbound, post-syscall return rewrite

Offsets `0x30cc38`, `0x30f058`, `0x310770`. Original `add x0, x20, x8`; proposed `mov x0, x20`.

- `x20` is saved from the host return value (`mov x20, x0`) before the PRNG call. It is callee-saved under AAPCS64, so it survives the call.
- Formula: `N' = N - (r mod N)`.
- The host syscall result (full `N`) is distinguished from the value returned to the guest (`N'`). A short positive return does not by itself prove the wire payload was shortened. The bytes were already sent.
- Consequences: UDP retry duplicates datagrams; TCP retry can duplicate stream bytes; application accounting is wrong; higher-level protocols (e.g. TLS) can fail.
- `sendmmsg` (`0x3dbe98`, helper `0x3dbd44`) stops its batch early when `sendmsg` returns less than `msg_len` (`0x3dbf2c`).
- Probability: the gate is entered with probability 1 when ACTIVE_A holds. Actual shortening happens only when `r mod N != 0`. **The formula below is conditional on a uniformly distributed PRNG state over the Park–Miller cycle. Actual runtime frequency has not been measured.** It describes one draw from that idealised distribution; it does not imply independent random samples across calls and is not a measured probability:
  - `N = 1`: never shortened.
  - `N >= 2`: P(shortened) = 1 - floor((2^31-2)/N)/(2^31-2), about (N-1)/N (50 % for N=2, ~96.9 % for N=32). It is never 100 %.
- Corrects `INDEPENDENT_AUDIT.md` lines 208 and 402 ("100 %"). The three sites are structurally equivalent.

## 4. Template B: inbound receive path

Offsets `0x30d3a8` (recv), `0x30fbd8` (recvmsg), `0x310b8c` (recvfrom), plus the copy-out reload at `0x30fe0c`. It is not an outbound send reduction.

### Template B evidence matrix

| Site | Stack length reduction | Copy-out effect | Guest-visible return | Evidence boundary |
|---|---|---|---|---|
| `recv` (`0x30d3a8`, reload `0x30d3d4`) | **PROVEN** (`[sp,#0x18] := L'`) | None inside `0x30d0e0`; host writes full `L` into caller-supplied buffer (`x22`) | **UNVERIFIED** | Method `0x30d0e0` returns `L'` at `0x30d450: ret` (**PROVEN**); indirect slot `+0x1d0` has non-preserving callers and syscall table dispatch is runtime-resolved |
| `recvmsg` (`0x30fbd8`, reload `0x30fe0c`) | **PROVEN** (`[x29,#-0x40] := L'`) | **PROVEN**: bounce `[sp,#0x28]` holds `L`; `0x30fe0c..0x30fe94` copies `copied_bytes` (capped at `min(total_iov_cap, (uint32_t)L')`) | **UNVERIFIED** | Same function `0x30f55c..0x30fed8` (mid-function epilogue `0x30fc50..0x30fcc8: ret`); `internal_method_return` is exit-path dependent (`copied_bytes`, `0`, or `-errno`, NOT unconditionally `L'`); syscall slot `0x737200` is a runtime-resolved trampoline (`0x469b78`) |
| `recvfrom` (`0x310b8c`, load `0x310c48`) | **PROVEN** (`[x29,#-0x20] := L'`) | None for payload inside `0x310880`; host writes full `L` into caller buffer (`x24`); `[sp,#0x1c]` (`0x310bb8`) is `addrlen` for `sockaddr` copy-out | **UNVERIFIED** | `0x310c48` loads `[x29,#-0x20]` (`L'`) to `0x310cb4: ret` (**PROVEN**); syscall slot `0x7371d8` is a runtime-resolved trampoline (`0x4699f8`), so guest return propagation is unverified |

| Function | A: host syscall length | B: host buffer | C: guest buffer / copy-out | D: internal method return vs. guest-visible return |
|---|---|---|---|---|
| `recv` | full L | caller-supplied buffer (guest vs. bounce depends on the caller) | written by host into that buffer; shortened return does not mean shortened buffer contents | `internal_method_return` (`0x30d450`): `L'` (PROVEN on non-error); `guest_visible_return`: **UNVERIFIED** |
| `read` | UNVERIFIED | UNVERIFIED (`read` does not inherit the proven `recv` behaviour) | UNVERIFIED | UNVERIFIED |
| `readv(1)` | UNVERIFIED | UNVERIFIED (syscall slot is a runtime-resolved trampoline, not traceable statically) | UNVERIFIED | UNVERIFIED |
| `readv(>=2)` | UNVERIFIED | UNVERIFIED (syscall slot is a runtime-resolved trampoline, not traceable statically) | UNVERIFIED | UNVERIFIED |
| `recvmsg` | full L | bounce `[sp,#0x28]` allocated whenever total iovec length > 0, for any iovec count (`0x30f6bc`) | **PROVEN**: `0x30fe0c..0x30fe94` copies `copied_bytes` (each iovec `min(iov_len, remaining w22)`, kept separate from `read`/`readv`/`recvmmsg`) | `internal_method_return` (`0x30fcc8`): exit-path dependent (`copied_bytes`, `0` on `msg_iovlen==0` or `(uint32_t)L'==0`, or `-errno` — equals `L'` only when `1<=L'<=min(total_iov_cap,0xffffffff)` without fault); `guest_visible_return`: **UNVERIFIED** |
| `recvmmsg` | UNVERIFIED | UNVERIFIED (no mmsghdr loop calling the recvmsg slot found; syscall slot is a trampoline) | UNVERIFIED | UNVERIFIED |
| `recvfrom` | full L | caller-supplied buffer (guest vs. bounce depends on the caller) | written by host into that buffer, peer address intact; `[sp,#0x1c]` is `addrlen` | `internal_method_return` (`0x310c48` -> `0x310cb4`): `L'` (PROVEN on non-faulting `addrlen`); `guest_visible_return`: **UNVERIFIED** |

- `MSG_TRUNC` from the kernel is preserved. The synthetic reduction does not set `MSG_TRUNC`; `MSG_CTRUNC` is ORed only on a real control-buffer overflow.
- `0x30fe0c` (`ldur w22,[x29,#-0x40]`) is the copy-out reload inside `0x30f55c..0x30fed8` (`0x30fc50..0x30fcc8: ret` is a mid-function shared epilogue; `0x30fc2c`/`0x30fc48` jump over it to `0x30fd14`/`0x30fccc` -> `0x30fe0c..0x30fe94`, which accumulates `copied_bytes` and branches backward to `0x30fc50`). `internal_method_return` is exit-path dependent (`copied_bytes`, `0`, or `-errno`), NOT unconditionally `L'`. NOP-ing `0x30fbd8` restores `w22 = (uint32_t)L`.
- NOP safety at all three sites: `x8` is loaded a few instructions earlier, `x9`/`x10` are dead afterwards, `add` (no S) does not set flags, and the next instruction stores `x8` back to the same slot. See `FIX_PROPOSAL.md` §2.5.

### 4.1 Zero-length and readv/recvmmsg evidence (revision 3)

- Each Template B site is guarded by `cmp x8,#1; b.lt <skip>` and `cmp x8,<capacity>; b.hi <skip>` (`0x30d31c`/`0x30d320`, `0x30fb48`/`0x30fb4c`, `0x310b00`/`0x310b04`). Evidence boundaries (`FIX_PROPOSAL.md` §2.6):
  - Direct branch scan: statically checked (`0x300000..0x320000`, no external direct entry).
  - Indirect branch destinations (`br`): not enumerated.
  - PRNG side-effect assumption (`bl 0x25caa8` does not modify the length stack slot): inference.
  - Zero-length runtime tests `Z1`–`Z7`: not executed.
  - Static control-flow evidence must not be described as runtime validation.
- `read`, `readv(1)`, `readv(>=2)`, `recvmmsg`: `read` does not inherit the proven `recv` path, and the syscall table slots (`0x736d68`, `0x7372f8`, and `recvfrom` `0x7371d8`, `recvmsg` `0x737200`) hold trampolines that branch through their own slot, so the real implementation is not statically resolvable. Claims about direct vs. bounce buffers for `read`/`readv`, and about `recvmmsg` reaching the Template B `recvmsg` path, are **UNVERIFIED** and are kept separate from `recvmsg`'s proven bounce-buffer copy-out. Shared helper names were not used as evidence.

## 5. Scope (corrects the reference audit)

`sys_socket` / `sys_socketpair` dispatch by domain. AF_INET and AF_INET6 use `[netns+0xc0]` (`.bss:0x780ed0`, which holds all six methods). AF_UNIX uses `[netns+0xd0]` and AF_NETLINK `[netns+0xe0]`. These do not reach the gates, so the reference audit's IPC claim is **not supported**. A scan of all 41 `.text` SDIV instructions found no other `prng % N` block outside `0x30cc2c..0x310b80`.

| Function | Direction | Socket types | Return affected | Payload affected |
|---|---|---|---|---|
| send / write | out | AF_INET(6) DGRAM, STREAM, RAW | yes (A) | no (wire bytes already sent) |
| sendmsg / sendmmsg | out | same | yes (A) | no; sendmmsg batch aborts early |
| sendto | out | same | yes (A) | no |
| `recv` | in | same | Template B stack + method return `L'` (`0x30d450`); guest-visible return **UNVERIFIED** | caller-supplied buffer; shortened return does not shorten buffer contents |
| `read` | in | same | UNVERIFIED (`read` does not inherit `recv`) | UNVERIFIED |
| `readv(1)` | in | same | UNVERIFIED | UNVERIFIED |
| `readv(>=2)` | in | same | UNVERIFIED | UNVERIFIED |
| `recvmsg` | in | same | Template B stack `L'` + copy-out `copied_bytes` (`internal_method_return` at `0x30fcc8` is exit-path dependent: `copied_bytes`/`0`/`-errno`); `guest_visible_return` **UNVERIFIED** | yes: bounce-buffer iov copy-out capped at `min(total_iov_cap, (uint32_t)L')` (PROVEN) |
| `recvmmsg` | in | same | UNVERIFIED | UNVERIFIED |
| `recvfrom` | in | same | Template B stack + method return `L'` (`0x310c48` -> `0x310cb4`); guest-visible return **UNVERIFIED** | caller-supplied buffer; shortened return does not shorten buffer contents |

## 6. 32-bit and sibling binaries

- `libuserkernel32emu.so` (7,550,928 B, SHA-256 `b6b73470…`): the reference audit's size/hash is stale. Exact sites: A `0x3096e4`, `0x30b9ac`, `0x30d3dc`; B `0x309e5c`, `0x30c84c` (reload `0x30ca58`), `0x30d7f8`. PRNG `0x257884`.
- `lib/arm64-v8a/libuserkernel32.so` (ARM32): equivalent logic. Gates at `0x235958`, `0x238774`, `0x23a390`; PRNG `0x15aaf4`. This **refutes** `REPORT_BINARY_FORENSICS.md` §5, which searched AArch64 opcodes in ARM32 files.
- `lib/armeabi-v7a/libuserkernel.so` (ARM32): the same structure exists under different ctx offsets (`0x1383`, `0x1394`, `0xef5`, `0x139e`) at `0x228ab0..0x228b3c`.
- `libuserkernelemu.so`: no Template A pattern in `0x300000..0x312000`; two Template B-like `add x8,x8,x9` at `0x302f24` and `0x3032b4`. Not fully analysed (UNVERIFIED).

## 7. Runtime gate status

PRIMARY = `(ab & 0x81) != 0 && ctx+0x18bc >= 100 && ctx+0x1309 == 0`; ACTIVE_A = PRIMARY or FALLBACK_A; ACTIVE_B = PRIMARY or FALLBACK_B.

- Observed: `progress=100` in one session (`titan_latest.log`).
- Unknown: `0x18ab`, `0x1309`, `global+0x1b`, `0x18c6`. Reaching 100 % does not activate the gate.
- `UK_DIAG` lines come from a different instrumentation build, so their meaning is inference only.
- Needed to close the gap: one session recording all gate values and a short return, with a short-return count, from the same session.

## 8. Intent

Confirmed: the code exists in the shipped binary. Hypothesised and unproven: licence-derived gating, weak-network simulation. Whether to keep, disable, or fix the source of the flag is an owner decision, separate from the technical findings.

## 9. Blockers and authorization requirements (`HOLD — NOT AUTHORIZED`)

Patch authorization requires **all seven** conditions in `FIX_PROPOSAL.md` §6 simultaneously (no partial approval or implicit waiver):

1. Single-session runtime evidence available.
2. Same-session runtime gate values (`ctx+0x18ab`, `ctx+0x18bc`, `ctx+0x1309`, `global+0x1b`, `ctx+0x18c6`) recorded.
3. Paired host syscall result and guest-visible result recorded in the same session.
4. Reproducible regression baseline and test results (`REGRESSION_TESTS.md`).
5. Explicit owner approval of patch intent and scope.
6. Explicit decision on 32-bit and sibling binaries (`libuserkernel32emu.so`, `libuserkernel32.so`, `libuserkernel.so`, `libuserkernelemu.so`, plus `libuserkernelemu.so` analysis completion).
7. Review of all relevant risks and UNVERIFIED findings (including Template B guest-visible return propagation and `read`/`readv`/`recvmmsg` paths).
