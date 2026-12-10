# PATCH CHANGELOG — libuserkernel64.so states, prior edits, and rollback

Status: this file documents existing modifications so they can be understood/rolled back. The proposed
network fix in `FIX_PROPOSAL.md` is **not applied** here.

All hashes are SHA-256. `.text` vaddr == file offset in this ELF (`.text` vaddr `0x1fe000`,
file offset `0x1fe000`).

---

## 1. Reference hashes

### libuserkernel64.so

| State | Where | SHA-256 |
|---|---|---|
| **APK-extracted reference** | `VPhoneOS_4.13.2.apk` → `lib/arm64-v8a/` (also `.apk.bak`) | `546db78e68be0e5657dc35228e9b15c3b37caa488935655c1514a6d216a6fa2e` |
| git `e6689b30` (initial commit) | `git show e6689b30:lib/arm64-v8a/libuserkernel64.so` | `1da2f3c65ae1a95d5de399037f8e33c3bb0914e3cf1549c097af1364ab807289` |
| `.prelistfix` | `lib/arm64-v8a/libuserkernel64.so.prelistfix` | `1da2f3c65ae1a95d5de399037f8e33c3bb0914e3cf1549c097af1364ab807289` |
| git `109ff740` | `git show 109ff740:…` | `124181288eacf35818f03eadf7a000d286d312b80c4d2a85bc9c4fa108dc3058` |
| `.bak_wr458` | `lib/arm64-v8a/libuserkernel64.so.bak_wr458` | `d42e8bfc59d28bcf3df0dd0ec96b5f1eeac69cef08a77cca848c7bd7105c3d98` |
| `.bak` | `lib/arm64-v8a/libuserkernel64.so.bak` | `96db39d3d170e87b42eb8a5c6a0ab0eeaff482dfc63e47a702e3524197c011ea` |
| git `2d084f83` == **current** | `lib/arm64-v8a/libuserkernel64.so` | `763f655234431805cb094ed973310654b7d73c661150b5f89be6651e8035587f` |

### libVPhoneGaGaLib.so

| State | SHA-256 |
|---|---|
| APK-extracted reference | `81eed98539b91e38d5a7e7845920e9c6182ca585b524fca2770fc02c5c4186a0` |
| git `e6689b30` == `109ff740` == `.orig` | `0e9271ae0042c8cd8d26087d2722305ad59267709f55b16570dbbeaff9723fcf` |
| git `2d084f83` == current | `bf57e75dc8e46e69cfdeb8451df0bc333537cfc885369a42162c08d029973f15` |

> The APK-extracted reference differs from the git initial commit. The source tree was **not**
> initialised from the same bytes as `VPhoneOS_4.13.2.apk`: the first commit already carried
> **105 ranges / 1443 bytes** of modifications relative to the APK. Treat the APK-extracted binary as
> the "as-shipped" reference and the git commits as later work, not as "vendor original".

## 2. Net delta APK-extracted reference → current

```
apk(546db78e) -> current(763f6552) : 112 ranges / 1456 bytes
```
Breakdown of where that delta came from:

```
apk(546db78e) -> git e6689b30(1da2f3c6) : 105 ranges / 1443 bytes   (pre-history)
e6689b30(1da2f3c6) -> 109ff740(124181288) :  5 ranges /   15 bytes
109ff740(124181288) -> 2d084f83(763f6552) :  4 ranges /    6 bytes
```

**The send-degradation region `0x30c000–0x311200` is byte-identical in all states** (APK, e6689b30,
109ff740, current). Verified:
```
for T in 0x30cbd0 0x30d32c 0x30eff0 0x30fb5c 0x3103f4 0x310b10 :
    apk[T:T+0x350] == init[T:T+0x350] == cur[T:T+0x350]   # all True
```
The same region is also byte-identical in the installed/built APKs:
`installed_base.apk` (`83cf3051…`), `current_base.apk` (`8dd690c6…`),
`VPhoneOS_4.13.2_fix.apk` (`287a4918…`) — all match the APK reference over `0x30c000–0x311200`.
So nothing the user has done so far touches the truncation logic, in any build.

## 3. Git commit deltas (exact)

### 3.1 `109ff740` — "Patch VIP bypass, anti-reboot, Render.xml, libuserkernel64.so"

5 ranges / 15 bytes in the lib:

| Offset | Before bytes | After bytes | Note |
|---|---|---|---|
| `0x2d712c` | `06 58 0b 14` (`b …`) | `1f 20 03 d5` (`nop`) | branch removed |
| `0x2d8be0` | `08 01 00 f9` (`str x8,[x8]`) | `1f 20 03 d5` (`nop`) | store removed |
| `0x31bbdc` | `09 … 00 12` | `29 … 80 52` | one instruction rewritten (≈ `mov`) |
| `0x31bbde` | (see above) | | |
| `0x3b9248` | `7e 62 05 14` (`b …`) | `1f 20 03 d5` (`nop`) | branch removed |

This commit also added `.bak_wr458` and `.prelistfix` and changed smali
(`MyNativeActivity`, `MaterialBean$Material`, `User`) for the VIP bypass.

### 3.2 `2d084f83` — "black screen, touch input gates, destroyRequested ANR/SIGSEGV"

4 ranges / 6 bytes in the lib (two `b.cond` → unconditional `b` rewrites):

| Offset | Before bytes | After bytes |
|---|---|---|
| `0x292b34` | `60 01` | `17 00` |
| `0x292b37` | `54` | `14` |
| `0x29329c` | `e1 03` | `1f 00` |
| `0x29329f` | `54` | `14` |

(At `0x292b34` the word changes from `0x54…` = `b.cond` family to `0x14…` = unconditional `b`; idem
at `0x29329c`. Both are **outside** the send region.) This commit also changed
`libVPhoneGaGaLib.so` (`0e9271ae… → bf57e75d…`, 20 ranges) for the black-screen/touch fix.

## 4. Pre-history delta (present in first commit), grouped

105 ranges / 1443 bytes. Grouped by region (from `apk_base` vs `git e6689b30`):

| Region | Approx. content |
|---|---|
| `0x1fdf98–0x1fdfdf` | code cave in pre-`.text` padding + `UK_DIAG` string/stub |
| `0x20f748–0x20f74f` | big check function stubbed to `mov w0,#1; ret` (licence/entitlement "true") |
| `0x27abdc–0x27ac43` | small branch/store edits |
| `0x2d712c`, `0x2d8be0`, `0x2db37c…`, `0x2e78…`, `0x2e85…`, `0x2e93…`, `0x2e9b…`, `0x2e9f…` | 4-byte instruction edits (NOPs of branches/stores) |
| `0x31bbdc`, `0x324588`, `0x32e9d0`, `0x32f210`, `0x332338`, `0x332360` | 4-byte edits |
| `0x3b606c…0x3b9780` | multiple branch/store NOPs |
| `0x3d7268…`, `0x3dc7dc…` | branch/store NOPs |
| `0x416618…`, `0x42bef0` | `0x42bef0` stubbed to `mov w0,#0; ret` (flag check → false) |
| `0x4290c4` | 4-byte edit |
| `0x4e6c1f–0x4e6c7b` | `UK_DIAG` / `UK_DIAG clone flags=%lx ret=%ld` strings + stubs |
| `0x511b48–0x511fde` | `UK_CHK_%c`, `UK_PROBE_A/B/C` instrumentation |
| `0x5ad144–0x5ad207` | `UK_ALOG`, `UK_WR_458` instrumentation |

Added strings present only in the modified build:
`UK_ALOG`, `UK_CHK_%c …`, `UK_DIAG`, `UK_DIAG clone flags=%lx ret=%ld`,
`UK_PROBE_A/B`, `UK_PROBE_C_OK/SKIP`, `UK_WR_458 …`, `exec %s`.

## 5. Important interpretation

- The `0x20f748` and `0x42bef0` stubs are **licence/entitlement checks** (pristine versions are large
  obfuscated `mov wN,#imm` hash/crypto bodies; the patches make them return constant true/false). These
  are the "VIP bypass" edits — they are in the **pre-history delta** (already present in the first git
  commit).
- None of these edits touch the send-degradation sites, which is why the network symptom persists.
- This is consistent with `ROOT_CAUSE.md` §5 hypothesis #1: the licence bypass may leave a native
  entitlement bit unset, enabling a config-gated degradation.

## 6. Rollback

| Goal | Restore from | SHA-256 |
|---|---|---|
| Back to APK-extracted "as shipped" | re-extract `lib/arm64-v8a/libuserkernel64.so` from `VPhoneOS_4.13.2.apk` | `546db78e…` |
| Back to first git commit | `git checkout e6689b30 -- lib/arm64-v8a/libuserkernel64.so` (or `.prelistfix`) | `1da2f3c6…` |
| Back to just before black-screen/touch fix | `.bak` | `96db39d3…` |
| Back to just after VIP commit (alt) | `.bak_wr458` | `d42e8bfc…` |
| Back to previous work-tree (pre-`2d084f83`) | `git checkout 109ff740 -- …` | `124181288…` |

`libVPhoneGaGaLib.so` rollback: `.orig` (`0e9271ae…`) or `git checkout e6689b30 -- …`.

## 7. Reproduce this changelog

```bash
cd /storage/emulated/0/MT2/apks/VPhoneOS_4.13.2_src
for c in e6689b30 109ff740 2d084f83; do
  git show "$c:lib/arm64-v8a/libuserkernel64.so" | sha256sum
done
# net delta
A=/data/data/com.termux/files/usr/tmp/vp_audit
cmp -l "$A/apk_base/lib/arm64-v8a/libuserkernel64.so" \
       lib/arm64-v8a/libuserkernel64.so | wc -l        # 1456 bytes differ
```
