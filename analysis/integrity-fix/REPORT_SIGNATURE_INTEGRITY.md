# REPORT — Signature / Integrity (validate prior findings against real artefacts)

Status: READ-ONLY. No APK or library modified.
Date: 2026-12-08

This report validates the three prior claims:

1. "expected vendor SHA-1 `44a81c45…`"
2. "re-signed with `61ed377e…`"
3. "compare function `0x59641c` in `libVPhoneGaGaLib.so`"

Verdicts: **(1) corroborated**, **(2) corroborated**, **(3) NOT corroborated (misattribution)**.

---

## 1. APK signing facts (`apksigner`)

```
$ apksigner verify --print-certs --verbose VPhoneOS_4.13.2.apk
Verifies
Verified using v1 scheme (JAR signing): true
Verified using v2 scheme (APK Signature Scheme v2): true
Verified using v3 scheme (APK Signature Scheme v3): true
Verified using v3.1 scheme: false
Verified using v3.2 scheme: false
Verified using v4 scheme: false
Number of signers: 1
Signer cert DN : EMAILADDRESS=android@android.com, CN=Android, OU=Android, O=Android,
                 L=Mountain View, ST=California, C=US
Signer SHA-256 : a40da80a59d170caa950cf15c18c454d47a39b26989d8b640ecd745ba71bf5dc
Signer SHA-1   : 61ed377e85d386a8dfee6b864bd85b0bfaa5af81
Signer MD5     : e89b158e4bcf988ebd09eb83f5378e87
Key algo / size: RSA / 2048
```

`61ed377e…af81` is the well-known **AOSP test key** (`platform`/`testkey`) SHA-1. It is a public,
world-known key — anybody can sign with it. A production vendor would not ship with it.
Therefore this APK is **not vendor-original**; it is a **re-signed/repackaged** build.

## 2. The `libVPhoneGaGaLib.so` signer-hash pin table

Both ABI variants embed a table of allowed signer SHA-1s. The **only** structural difference between
them is the 20-byte hash itself — the surrounding 24 bytes are byte-identical, which proves a targeted
pin replacement rather than an independently built binary.

### 2.1 `lib/armeabi-v7a/libVPhoneGaGaLib.so` — original vendor pin

```
sha256 0d9c53eb3bf4105d5e0bdaf0b032a0f57cdf9bc6ff4e92a8401a046d623bac8c
file offset 0x74950:
  44a81c45 451d624b dde29ec8 65a8bf20 26f3a4e5     <- 20-byte SHA-1  (vendor)
  context: ... a3860100 01000000 e2038599 00000000 b1cb3132 00000000 | <hash> | 00 24 "{ro.hardwa…"
```

### 2.2 `lib/arm64-v8a/libVPhoneGaGaLib.so` — swapped to the test key

```
sha256 (as shipped in APK) 81eed98539b91e38d5a7e7845920e9c6182ca585b524fca2770fc02c5c4186a0
file offset 0x925a8:
  61ed377e 85d386a8 dfee6b86 4bd85b0b faa5af81     <- 20-byte SHA-1  (AOSP test key)
  context before hash (offset 0x92590):
  a3860100 01000000 e2038599 00000000 b1cb3132 00000000   <- IDENTICAL to v7a
```

Key observations:

- `44a81c45…a4e5` appears **only** in the v7a lib (`offset 0x74950`); absent from arm64.
- `61ed377e…af81` appears **only** in the arm64 lib (`offset 0x925a8`); absent from v7a.
- Both are the same table slot; the 24 bytes preceding the hash are byte-identical.
- The APK signature is `61ed377e…` → matches the **arm64** pin, **not** the v7a pin.

**Interpretation:** the APK was originally signed by the vendor key `44a81c45…`. It was then re-signed
with the public AOSP test key `61ed377e…`, and the **arm64** pin was edited `44a81c45… → 61ed377e…`
so the arm64 signature check would pass. The **v7a** pin was left untouched, so it still expects the
original vendor key and would fail on a 32-bit device.

Verification of absence/presence:
```bash
python3 - <<'EOF'
d=open('lib/armeabi-v7a/libVPhoneGaGaLib.so','rb').read()
e=open('lib/arm64-v8a/libVPhoneGaGaLib.so','rb').read()
print('v7a has 44a81c45 :', b'\x44\xa8\x1c\x45' in d, 'at', hex(d.find(b'\x44\xa8\x1c\x45')))
print('v7a has 61ed377e :', b'\x61\xed\x37\x7e' in d)
print('arm64 has 44a81c45:', b'\x44\xa8\x1c\x45' in e)
print('arm64 has 61ed377e:', b'\x61\xed\x37\x7e' in e, 'at', hex(e.find(b'\x61\xed\x37\x7e')))
EOF
```
(Expected: v7a `True @0x74950`, `False`; arm64 `False`, `True @0x925a8`.)

## 3. Claim (3): "compare function `0x59641c`" — NOT corroborated

Disassembly around `0x5963fc`–`0x59641c` in the **pristine** `apk_base/…/libVPhoneGaGaLib.so`:

```
5963fc: f9408b28  ldr    x8, [x25,#0x110]
596400: f9400669  ldr    x9, [x19,#0x8]
596404: f9401529  ldr    x9, [x9,#0x28]
596408: f85f03aa  ldur   x10, [x29,#-0x10]
59640c: eb0a013f  cmp    x9, x10
596410: 54000041  b.ne   0x596418
596414: d63f0100  blr    x8
596418: 940b3406  bl     0x863430 <__stack_chk_fail@plt>
59641c: d102c3ff  sub    sp, sp, #0xb0        <-- start of the NEXT function
```

`0x59641c` is the **entry point of a new, unrelated function** (prologue `sub sp,sp,#0xb0`), placed
immediately after a `__stack_chk_fail` call. It contains no certificate comparison, no SHA-1 table
reference, and is not linked to the pin table at `.rodata:0x925a8`. The nearest exported symbol is
`JNI_OnLoad` (`0x561930`), i.e. this is deep inside stripped JNI glue.

The code that actually references the pin table lives on page `0x92000` (functions around
`0x4475e4`, `0x451a64`, `0x45bd74`, …). Claim (3) is therefore a **misattributed offset** — it is not a
signature-compare routine.

## 4. Does the signature check affect the network failure? No (on arm64)

- Device is arm64: the emulator loads `lib/arm64-v8a/*` (userkernel64, GaGalib arm64). Only the arm64
  pin (`61ed377e…`) is evaluated.
- arm64 pin == APK signer → check **passes**.
- The six send-degradation blocks contain no signature/cert logic (`REPORT_BINARY_FORENSICS.md` §6).
- Therefore signature/integrity is **not** the cause of the partial `sendto` on this device.

Caveats to record:
- On a 32-bit device the v7a pin (`44a81c45…`) would not match the re-signed APK → the app's 32-bit
  path would report a signature failure. That is a latent second bug, unrelated to this symptom.
- If the APK is ever re-signed with a **new** key, the arm64 pin at `0x925a8` must be updated to the new
  cert SHA-1, otherwise the arm64 check will fail.

## 5. Summary of validation

| Prior claim | Real artefact | Verdict |
|---|---|---|
| expected vendor SHA-1 `44a81c45…` | present in v7a lib @ `0x74950` | **corroborated** |
| re-signed `61ed377e…` | APK signer SHA-1; arm64 pin @ `0x925a8` | **corroborated** |
| compare func `0x59641c` | next-function prologue, not a compare | **not corroborated** |

Conclusion: the APK is a re-signed/repackaged build with the arm64 cert pin patched to the AOSP test
key (v7a pin left original). This explains why the arm64 signature check passes while the app is not
vendor-original. It does **not** explain the network failure; that is the config-gated send
degradation documented in `ROOT_CAUSE.md`.
