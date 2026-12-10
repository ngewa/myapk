# ROOT CAUSE — partial UDP `sendto()` return in VPhoneOS 4.13.2

> **[POST-AUDIT REVISION — DRAFT]** Template A is an *outbound post-syscall return rewrite*; Template B is an *inbound receive-path* reduction (not outbound truncation). Sections below that say otherwise are marked **[SUPERSEDED]**. See `POST_AUDIT_REVIEW.md`.

> **[POST-AUDIT REVISION 2 — DRAFT]** (a) Engine progress `100` in a log is NOT proof that the native gate is active; equivalence with `ctx+0x18bc` is UNVERIFIED. (b) PRIMARY needs all three conditions. (c) Template A being the only source of short positive returns is NOT established exhaustively (see §2). (d) Template B probability is split into gate-entry and shortening probability (§3.1).

Status: READ-ONLY. No binary patched.
Confidence: **High** that the *mechanism* producing a partial positive `sendto()` return is the
vendor send-path degradation block. **Medium** on the exact trigger state (which config bits are set
at runtime) because no root / no live memory access was available (see §5 and
`REPORT_RUNTIME_VALIDATION.md`).

---

## 1. Symptom restated

A guest process calls `sendto()` on a UDP socket. The emulated syscall in `libuserkernel64.so`
returns a **positive value smaller than the requested length**, although the datagram was accepted.
Callers treat the short return as "partially sent" and either retry (duplicating packets), stall, or
tear down the socket — which manifests as broken DNS / broken UDP networking inside the VM.

## 2. Why this cannot be a genuine kernel short-write

On Linux, `sendto()` for `SOCK_DGRAM` (UDP) is **atomic**: it either enqueues the whole datagram and
returns the full length, or it fails with `-1`/`errno` (`EMSGSIZE`, `ENOBUFS`, `EAGAIN`, …). It never
returns a partial positive count for UDP. (Partial positive returns are a `SOCK_STREAM`/`SOCK_SEQPACKET`
concept.)

Because UDP datagrams are atomic, a host `sendto` result cannot represent a successful partial datagram. A guest-visible `0 < ret < len`, when `host_result == len` and `peer_payload == len`, is **consistent with** Template A's post-syscall return rewrite documented in `REPORT_BINARY_FORENSICS.md`:

```
x0 = N - (prng() % N)     ; N = real host send result, result in [1, N]
; host syscall result is N (bytes were sent); only the guest-visible return is rewritten.
; Shortened only if prng % N != 0; N == 1 is never shortened. NOT 100 % truncation.
```

This shows Template A is **a sufficient mechanism** for a reduced-positive UDP return when `host_result == len` and `peer_payload == len`. It is **not proof of exclusivity**: other return-rewriting paths remain **UNVERIFIED** (proving exclusivity would require an exhaustive review of every return path of every network-related syscall wrapper in `libuserkernel64.so` and any other loaded emulation layer, and no such exhaustive enumeration is on record). Template A is therefore the *identified* source, not a proven *exclusive* source. Template B affects receive paths only and does not shorten `sendto()`.

## 3. Mechanism (two layers, same feature)

1. **Template A — direct return truncation** (3 sites: `0x30cc38`, `0x30f058`, `0x310770`):
   after a successful send of `N` bytes, the wrapper overwrites the return register with
   `N - (prng % N)`.
2. **Template B — inbound receive reduction** (3 sites: `0x30d3a8` recv, `0x30fbd8` recvmsg, `0x310b8c` recvfrom; `0x30fe0c` is the recvmsg copy-out reload of the stored length):
   when the gate is entered (`prng % 100 >= 50`, see §3.1) the post-syscall *received length* on the stack is reduced to `L' = L - (prng % L)`.
      **[SUPERSEDED]** The earlier text said this yields a short *send*; it does not. The host syscall holds the full `L`. End-to-end propagation to **`guest_visible_return`** across runtime-resolved syscall dispatch is **UNVERIFIED** for all three sites (`FIX_PROPOSAL.md` §2.5.4). Inside the internal methods: `recv` (`0x30d450`) and `recvfrom` (`0x310cb4`) return `L'` as `internal_method_return` on non-error paths (while the host writes full `L` into their caller-supplied buffer, and `[sp,#0x1c]` in `recvfrom` is `addrlen`, not data length). By contrast, for `recvmsg` (`0x30f55c..0x30fed8`, PROVEN: bounce buffer `0x30f6bc`, per-iovec copy-out `0x30fe0c..0x30fe94` accumulating `copied_bytes` capped at `min(total_iov_cap, (uint32_t)L')` without `MSG_TRUNC`, then branching backward to `0x30fc50..0x30fcc8: ret`), `internal_method_return` depends on the exit path (`copied_bytes` on copy-out completion or partial fault, `0` on zero-iovec / `(uint32_t)L' == 0`, or `-errno` on error — NOT unconditionally `L'`, and kept distinct from `guest_visible_return`). The `read`, `readv(1)`, `readv(>=2)`, and `recvmmsg` paths could not be traced statically and are **UNVERIFIED** (`FIX_PROPOSAL.md` §2.7); `read` does not inherit the proven `recv` behaviour.

### 3.1 Template B probability (gate entry vs. actual shortening)

- **Gate-entry probability** `P_gate`: first PRNG call `r1`; the block is entered iff `r1 % 100 >= 50` (`cmp w8,#0x32; b.lt skip`). This is approximately 50 % if `r1 % 100` is close to uniform; uniformity of the PRNG output was not measured (UNVERIFIED).
- **Shortening probability** `P_short`: a *second* PRNG call `r2` computes `L' = L - (r2 % L)`. The length is reduced iff `r2 % L != 0`; for a given `L >= 2` this is about `(L-1)/L` *conditional on gate entry*, again assuming near-uniform `r2`.
- **`L = 1` can never be shortened**: `r2 % 1 == 0`, so `L' = 1`. Entering the gate with `L = 1` is a no-op on the length.
- Overall `P_short` is NOT stated as `0.5 * (L-1)/L`: `r1` and `r2` are consecutive outputs of one Park–Miller LCG (`s' = 16807*s mod 2^31-1`), so they are deterministic functions of each other and independence is **UNVERIFIED** (not proven, not assumed). Any per-call figure is an estimate; the observable rate also depends on the `L` distribution of real traffic and on the other `0x25caa8` consumers advancing the shared state between calls.
- Template A uses a single PRNG call and is not gated by the 50 % check; it shortens iff `r % N != 0` (never for `N = 1`). **Assumption for any figure:** the formula `P(shortened) = 1 - floor((2^31-2)/N)/(2^31-2)` (about `(N-1)/N`) is **conditional on a uniformly distributed PRNG state over the Park–Miller cycle**. Actual runtime frequency has **not** been measured. Successive calls are not independent random samples (one deterministic LCG sequence, shared state), so no frequency over several calls follows from the formula.
- **Zero length (revision 3, static control flow only):** each Template B site is preceded by `cmp x8,#1 ; b.lt <skip>` and `cmp x8,<capacity> ; b.hi <skip>` (`0x30d31c`, `0x30fb48`, `0x310b00`; details and boundaries in `FIX_PROPOSAL.md` §2.6: direct branches checked statically, indirect `br` destinations not enumerated, PRNG non-interference inferred, zero-length runtime tests `Z1`–`Z7` not executed). Under that checked direct control flow and inference, `L <= 0` never reaches the `SDIV`, the PRNG is not called, and a non-zero `L` is not reduced to `0` (`L' = L - (r2 % L)` is in `[1, L]`). `L >= 1` is *not assumed*: it is enforced by the static guard, and static control-flow evidence is not runtime validation. For Template A the `0x30cc38` block is reached only after `cmp x0,#1; b.lt` (`0x30cba8`), PROVEN statically; the other two Template A blocks are structurally identical but their predecessor paths were not individually traced (UNVERIFIED). AArch64 `SDIV` by zero (no trap, quotient 0) is documented as architectural background only; the path is not reachable on the checked direct paths.

Both use the same internal Park–Miller PRNG (`0x25caa8`, 16807 mod 2^31-1, state `0x6e39f8`), not libc
`rand()`. This is consistent with a deliberate "weak/unreliable network" simulation or a
degradation-on-condition feature, not an accidental bug.

## 4. Trigger condition (the gate chain)

Both layers are gated identically (two fallback variants). **PRIMARY requires ALL THREE conditions simultaneously** (`0x18ab & 0x81 != 0` AND `0x18bc >= 100` AND `0x1309 == 0`); satisfying one or two of them is not enough. FALLBACK_A and FALLBACK_B are separate alternative paths with their own conditions.

```
kernel_ctx = [tls_net_ctx + 0x398]
PRIMARY:
    (kernel_ctx[0x18ab] & 0x81) != 0
AND (kernel_ctx[0x18bc] >= 100)             # boot progress >= 100
AND (kernel_ctx[0x1309] == 0)
FALLBACK_A: (global_settings[0x1b] & 0x02) != 0
FALLBACK_B: (kernel_ctx[0x18c6] != 0)
```

Evidence for each gate is in `REPORT_BINARY_FORENSICS.md` §3–§4.

### What is known about the gate values at runtime

- `kernel_ctx[0x18bc] >= 100`: **UNVERIFIED**. `titan_latest.log` shows
  `Engine::OnBootProgress: progress=100` (00:54:26.560) followed by
  `direct inject input event enabled!`. This records an *engine-level* progress event only. That the engine progress value is the same quantity as the byte at `ctx+0x18bc` (same writer, same lifetime, same ctx instance) is **not verified**, so the log does not prove the runtime gate condition and does not show the gate is active. See `REPORT_RUNTIME_VALIDATION.md`.
- `kernel_ctx[0x18ab]`, `kernel_ctx[0x1309]`, `global_settings[0x1b]`, `kernel_ctx[0x18c6]`:
  **not directly observed** (logs are compressed/encrypted; no root to read process memory; app not
  running during analysis). Their init shows `0x18a8` is a copied 64-bit flag word and `0x1308` is
  zeroed at ctx init, so `0x1309` defaults to 0 (which is the truncating value on the primary path).

## 5. Ranked hypotheses for *what the flag means* (intent)

The flag semantics are not proven. Ranked by available evidence:

1. **Licence / entitlement degradation (leading).** The gate is a general runtime mode flag loaded at
   kernel init from a host config object, and the host emits a licensing heartbeat containing
   `apk_cert_sha1`, `machine_id`, `token`, `instance_id`, `uid`, `isVip` (`libuserkernel64.so` .rodata
   string at `0x8f92b`). Runtime log shows `Titan.UserInfo|onUserLogin: uid=null, isVip=true` — i.e. a
   VIP state is forced while the account `uid` is null. A native "genuinely licensed" bit derived from
   `uid`/token would plausibly still be false, which would leave the degradation enabled. This would
   make the network failure a side effect of the pre-existing VIP bypass.
2. **"Weak network" simulation toggle.** The 50 % loss probability and `N - rand%N` pattern are
   textbook network-condition simulation. Could be an intentional feature toggled by a setting.
3. **Anti-tamper retaliation.** Less likely in this exact form: the gate is a general mode flag read
   in ~30 unrelated places (mount/block-device/platform detection), not a hash/signature comparison.
   See §6.

## 6. Signature / integrity is *not* the cause on this device

- The APK is signed with the **AOSP test key** (SHA-1 `61ed377e…`), not a vendor key.
- `lib/arm64-v8a/libVPhoneGaGaLib.so` pins `61ed377e…` (offset `0x925a8`), matching the APK signature,
  so the arm64 signature check passes.
- The untouched `lib/armeabi-v7a/libVPhoneGaGaLib.so` still pins the original vendor SHA-1
  `44a81c45…` (offset `0x74950`) — proof the APK was re-signed and the arm64 pin was swapped
  `44a81c45… → 61ed377e…`.
- The device runs arm64 (`aarch64` userkernel; `isWifi`/network logs from arm64 process), so the arm64
  pin is the one evaluated → **signature passes**.

Full evidence: `REPORT_SIGNATURE_INTEGRITY.md`.

The six degradation sites contain **no** signature/cert/hash comparison and no call into
`libVPhoneGaGaLib`'s pin table. Signature state therefore does not gate the truncation; the truncation
is gated by the config bits in §4.

## 7. Conclusion

- **Root cause (mechanism):** vendor-implemented return/length degradation in `libuserkernel64.so`
  (outbound `N - prng%N` post-syscall at three Template A sites; inbound stack length `L - prng%L` at three Template B sites with `recvmsg` bounce copy-out capped at `L'`, while Template B guest-visible return propagation and `read`/`readv`/`recvmmsg` paths are **UNVERIFIED**). Scope: AF_INET/AF_INET6 sockets only (AF_UNIX/AF_NETLINK use other factories). Activation at runtime is **unproven**, gated by `ctx+0x18ab` / `ctx+0x18bc>=100` /
  `ctx+0x1309==0` (fallbacks: global settings bit1, `ctx+0x18c6`).
- **Why now:** UNVERIFIED. Engine progress 100 was logged, but its equivalence with `ctx+0x18bc` is unproven, and PRIMARY additionally needs `ctx+0x18ab & 0x81 != 0` and `ctx+0x1309 == 0` (or a fallback). Coupling to the VIP bypass remains a hypothesis only.
- **Not the cause:** APK signature/integrity (arm64 pin matches), libc `rand`, and the user's existing
  binary patches (none touch this region).

## 8. What would raise runtime confidence (diagnostic only; not patch authorization)

Diagnostic collection options (not executed here): (a) root shell → read the four bytes at the resolved addresses in the running app, or (b) run a temporary log-only build that prints the gate values (`REPORT_RUNTIME_VALIDATION.md` §8) alongside paired host/guest syscall measurements (`REGRESSION_TESTS.md` §2.0–§2.2). Obtaining runtime evidence alone does **not** authorize applying the binary patch; all seven requirements in `FIX_PROPOSAL.md` §6 must be satisfied (status remains **HOLD — NOT AUTHORIZED**).
