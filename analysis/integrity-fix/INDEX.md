# INDEX — VPhoneOS 4.13.2 UDP send-path investigation

> **[POST-AUDIT REVISION — DRAFT]** Outbound (Template A) and inbound (Template B) are now separated; activation remains unproven; equivalent code exists in the 32-bit libraries. New: `POST_AUDIT_REVIEW.md`, `POST_AUDIT_CHANGELOG.md`. Revision 3 / surgical pass: Template B zero-length guards checked via static direct control flow (`FIX_PROPOSAL.md` §2.6 — indirect branches not enumerated, PRNG non-interference inferred, runtime tests `Z1`–`Z7` not executed); Template B guest-visible return propagation across syscall dispatch is **UNVERIFIED** (`FIX_PROPOSAL.md` §2.5.4); `read`, `readv(1)`, `readv(>=2)`, and `recvmmsg` paths UNVERIFIED (§2.7); runtime activation stays unverified until same-session gate values and guest vs. host syscall results are recorded; ARM32 excluded; patch status is **HOLD — NOT AUTHORIZED** (`FIX_PROPOSAL.md` §6).

Read-only forensic investigation of the `sendto()` partial-return failure in
`lib/arm64-v8a/libuserkernel64.so`. **No binary in this repository was modified.**

Date: 2026-12-08 · Device: arm64 Android host running VPhoneOS 4.13.2 (guest Android 12).

## Deliverables

| File | Purpose | Key result |
|---|---|---|
| [`REPORT_BINARY_FORENSICS.md`](REPORT_BINARY_FORENSICS.md) | Static ELF/disassembly proof | 6 degradation sites, `x0 = N - prng%N` + ~50 % gate-entry receive cut; internal PRNG `0x25caa8` |
| [`ROOT_CAUSE.md`](ROOT_CAUSE.md) | Causal chain | Mechanism **proven**; trigger state **conditional** (no root/live memory) |
| [`REPORT_SIGNATURE_INTEGRITY.md`](REPORT_SIGNATURE_INTEGRITY.md) | Validate 3 prior claims | `44a81c45…` in v7a ✔, `61ed377e…` test-key re-sign ✔, `0x59641c` compare ✘ (misattributed) |
| [`REPORT_RUNTIME_VALIDATION.md`](REPORT_RUNTIME_VALIDATION.md) | Evidence from logs / adb | Engine `progress=100` logged (`ctx+0x18bc` equivalence UNVERIFIED); gate bytes not observable without root |
| [`FIX_PROPOSAL.md`](FIX_PROPOSAL.md) | Surgical patch (HOLD — NOT AUTHORIZED) | 6 × 4-byte edits, 24 bytes, PRNG untouched; 7 mandatory authorization criteria |
| [`REGRESSION_TESTS.md`](REGRESSION_TESTS.md) | Test plan + acceptance matrix | Paired guest/host/peer measurements + same-session gate (pending runtime verification) |
| [`PATCH_CHANGELOG.md`](PATCH_CHANGELOG.md) | Binary states, prior edits, rollback | 112 ranges / 1456 bytes delta vs APK; send region untouched |

## One-paragraph conclusion

The emulation layer (`libuserkernel64.so`) contains vendor code that rewrites a successful
`sendto`/`send` return value `N` to `N - (prng % N)` (3 sites, Template A) and, on gate entry
(~50 %), may reduce the pending *received* length (3 sites, Template B; receive-side, shortens only
if `r2 % L != 0`, never for `L = 1`). On a real UDP socket a partial-positive return is
impossible, so Template A is the identified source of the outbound symptom (exclusivity UNVERIFIED). It is gated by
`ctx[0x18ab]&0x81`, `ctx[0x18bc]>=100` (boot progress), `ctx[0x1309]==0`, with fallbacks
`global[0x1b]&2` / `ctx[0x18c6]`. Engine boot progress 100 is logged, but its equivalence with `ctx[0x18bc]` is UNVERIFIED and PRIMARY needs all three conditions; the flag bytes
could not be read without root. The APK is re-signed with the AOSP test key and the arm64 cert pin was
swapped accordingly, so signature/integrity is **not** the cause on this arm64 device, and none of the
existing user patches touch the send region.

## Evidence artifacts (working copies, not in repo)

`/data/data/com.termux/files/usr/tmp/vp_audit/`
- `apk_base/lib/arm64-v8a/libuserkernel64.so` — APK-extracted reference (`546db78e…`)
- `orig_text.asm` — full pristine `.text` disassembly
- `reloc.txt`, `plt.asm` — relocations / PLT map
- `v7a/libVPhoneGaGaLib.so` — vendor-original 32-bit GaGalib (`44a81c45…` pin @ `0x74950`)

## Status

- Reports complete. Source tree binaries unchanged (`763f6552…` / `bf57e75d…`).
- `analysis/integrity-fix/` holds 6 revised files, 2 unchanged baseline files (`a4802d10`), and 2 new post-audit files (`POST_AUDIT_REVIEW.md`, `POST_AUDIT_CHANGELOG.md`); `analysis/INDEPENDENT_AUDIT.md` remains untracked.
- Binary patch status: **HOLD — NOT AUTHORIZED** (`FIX_PROPOSAL.md` §6). Requires all seven authorization requirements (same-session gate + paired host/guest evidence, reproducible baseline, owner intent/scope approval, 32-bit scope decision, and review of UNVERIFIED risks).
