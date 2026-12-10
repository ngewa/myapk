# REPORT — Runtime Validation (read-only evidence)

Status: READ-ONLY. No destructive test re-run. No root, no live memory read.
Date: 2026-12-08

---

## 1. Available runtime evidence

| File | Type | Usable? |
|---|---|---|
| `vphone-debug/titan_latest.log` | plain text (engine log) | **yes** |
| `vphone-debug/titan_now.log` | plain text | **yes** |
| `vphone-debug/titan_test_nodirect.log` | plain text | yes |
| `vphone-debug/UserKernel_latest.log` | `data` (compressed/encrypted, not plaintext) | no |
| `vphone-debug/AndroidLog_latest.log` | `data` | no |
| `logs/1/UserKernel.log`, `AndroidLog.log` | `data` | no |
| `adb_dns_diag4_log.txt` | text (from an earlier *instrumented* build) | partial |

`file` reports the `UserKernel*.log` / `AndroidLog*.log` as `data` — they are not plaintext and could
not be decoded read-only. The `titan_*.log` engine logs, however, are plaintext and contain the
boot/network/licence events needed below.

## 2. Engine boot progress reaches 100 (gate #2 NOT verified)

From `titan_latest.log`:

```
[21252][21437][00:54:14.174]: Engine::OnBootProgress: progress=10
[21252][21436][00:54:16.630]: Engine::OnBootProgress: progress=20
[21252][21437][00:54:18.220]: Engine::OnBootProgress: progress=30
[21252][21436][00:54:18.710]: Engine::OnBootProgress: progress=40
[21252][21436][00:54:19.533]: Engine::OnBootProgress: progress=50
[21252][21437][00:54:19.964]: Engine::OnBootProgress: progress=60
[21252][21436][00:54:20.571]: Engine::OnBootProgress: progress=70
[21252][21437][00:54:21.748]: Engine::OnBootProgress: progress=80
[21252][21437][00:54:22.627]: Engine::OnBootProgress: progress=90
[21252][21435][00:54:23.215]: Engine::OnBootProgress: progress=95
[21252][21433][00:54:26.560]: Engine::OnBootProgress: progress=100
[21252][21433][00:54:26.560]: Engine::OnBootProgress: direct inject input event enabled!
```

**[CORRECTED — revision 2]** The log shows the *engine's* progress event only. Equivalence between engine progress and `kernel_ctx+0x18bc` (the byte compared with `cmp #100` by the gate) is **UNVERIFIED**: the writer of `ctx+0x18bc` was not shown to be this event. The event therefore neither proves that `ctx+0x18bc >= 100` nor that the runtime gate is active. PRIMARY needs all three conditions (`0x18ab & 0x81`, `0x18bc >= 100`, `0x1309 == 0`).

## 3. Host network is up (so the failure is inside the guest/user-kernel)

```
[21252][21252][00:54:11.149]: OnNetworkConnected: networkId=1, isWifi=true, interface=wlan0
[21252][21252][00:54:11.149]: OnNetworkConnected: ip=192.168.1.7, prefix=24
[21252][21252][00:54:11.149]: OnNetworkConnected: gateway=192.168.1.1
[21252][21252][00:54:11.165]: NetworkCallback::onCapabilitiesChanged: network=103 got NET_CAPABILITY_VALIDATED!
[21252][21380][00:54:11.164]: HwNetwork::WriteEvent: send event=1, size=0x1bc, fdcnt=0, result=1
```

`HwNetwork::WriteEvent … result=1` means the host-side virtio/hw network sends succeed. So the fault is
not the host socket; it is the emulated (guest) networking that returns short `sendto`.

## 4. Guest DNS overrides

```
PropertyEditor::SetProperty: name=net.dns1,       value=114.114.114.114
PropertyEditor::SetProperty: name=net.eth0.dns1,  value=114.114.114.114
PropertyEditor::SetProperty: name=net.eth1.dns1,  value=114.114.114.114
PropertyEditor::SetProperty: name=net.dns2,       value=8.8.8.8
```

The guest is told `dns1=114.114.114.114`, `dns2=8.8.8.8`, while `Engine::OnNetworkConnected` reports
`dns0=192.168.1.1`. This is a separate DNS-consistency anomaly worth noting but not the truncation.

## 5. Licence / VIP state (couples to the leading hypothesis)

```
[21252][21252][00:54:10.552]: I|Titan.UserInfo|onUserLogin: uid=null, isVip=true
```

VIP is forced true while `uid` is `null`. The IP/licence heartbeat in `libuserkernel64.so` `.rodata`
(`0x8f92b`) reports `apk_cert_sha1`, `machine_id`, `token`, `instance_id`, `uid`, `isVip`. A native
"genuinely entitled" flag derived from `uid`/`token` could remain false even though the Java-side
`isVip` is forced true — which would leave a config-gated degradation enabled (see `ROOT_CAUSE.md` §5).

## 6. Why the remaining gate bytes could not be read here

Read-only checks performed:

```
$ adb devices
192.168.1.7:34353   device
emulator-5554       device

$ adb -s 192.168.1.7:34353 shell id
uid=2000(shell) ...                 # ordinary shell, no root
$ adb -s 192.168.1.7:34353 shell su -c id
/system/bin/sh: su: inaccessible or not found
$ adb -s 192.168.1.7:34353 shell pidof com.vphoneos.titan
                                    # app not running at analysis time
$ dumpsys package com.vphoneos.titan | grep version
versionCode=5669  versionName=4.13.2
```

Without root the analysis cannot read another app's `/proc/<pid>/mem`, and the app was not running.
No live instrumentation (Frida) is installed and would also need root. Hence
`ctx+0x18ab`, `ctx+0x1309`, `global+0x1b`, `ctx+0x18c6` were **not** directly observed.

## 7. Earlier instrumented-build diagnostics (secondary, non-decisive)

`adb_dns_diag4_log.txt` (produced by a previous instrumentation, not the current binary) shows:

```
12-08 11:26:28.262  3149  3149 I UK_DIAG : pre 209 0 1 0
12-08 11:26:28.274  3802  6393 I UK_DIAG : pre 212 0 1 0
...
12-08 11:26:28.404  6417  6438 I UK_DIAG : pre 254 0 1 0
12-08 11:26:28.422  6417  6438 I UK_DIAG : pre 257 0 1 0
```

- The first field varies 209…257; the trailing fields are always `0 1 0` across all 18 lines.
- The format string is **not** present in the current or `_fix.apk` `libuserkernel64.so`
  (only the bare tags `UK_DIAG`, `UK_DIAG clone flags=%lx ret=%ld` exist), so this file came from a
  different/older instrumentation and its field meanings cannot be asserted.
- Plausible (unproven) reading: `0 1 0` = `(0x18ab&0x81==0, progress>=100==1, 0x1309==0)`. If so, the
  primary gate is inactive on 0x18ab and the **fallback** (`global+0x1b bit1` or `0x18c6`) would be
  what enables truncation. Marked **inference only** — do not cite as proof.

## 8. Read-only validation procedure (to upgrade "mechanism" to "observed activation")

Option A — root + memory read (no rebuild):
1. Boot the VM, wait for `progress=100`, then `pidof com.vphoneos.titan`.
2. `cat /proc/<pid>/maps | grep libuserkernel64` → get load base `B`.
3. Resolve `kernel_ctx`: it is `pthread_getspecific(slot)`-based; instead read through the fallback
   global which is simpler: read 8 bytes at `B + 0x79d260` → `G`; read byte `G + 0x1b`.
4. For `ctx`: add a one-shot read via an existing logging code cave, or use the `UK_PROBE` hook the
   tree already contains; print `ctx[0x18ab]`, `ctx[0x18bc]`, `ctx[0x1309]`, `ctx[0x18c6]`.

Option B — log-only rebuild (no behaviour change):
- Reuse the existing `UK_DIAG` code cave (`0x1fdf98` region) to emit, once per process, the four gate
  bytes. Expected line:
  `UK_GATE ab=%02x prog=%d f1309=%02x f18c6=%02x g1b=%02x`
- Do not alter the arithmetic; only log. This preserves the symptom while proving activation.

## 9. Acceptance for runtime activation evidence (diagnostic only; not patch authorization)

Runtime activation is proved only when a single-session recording shows:
- `prog >= 100` (native `ctx+0x18bc >= 100`; engine log `progress=100` was observed in an earlier session, equivalence UNVERIFIED), **and**
- `(ab & 0x81) != 0` OR `(g1b & 2) != 0` (Template A), or `f18c6 != 0` (Template B), **and**
- `f1309 == 0` (primary path),
- together with paired host syscall vs. guest-visible `sendto` results in that same session (`REGRESSION_TESTS.md` §2.1).

Establishing runtime activation alone does **not** authorize applying the binary patch; all seven requirements in `FIX_PROPOSAL.md` §6 must be satisfied (status remains **HOLD — NOT AUTHORIZED**).
