# REGRESSION TESTS — send-path degradation fix

Status: test plan only. No tests executed in this read-only phase.
Applies to Variant 1 (`FIX_PROPOSAL.md` §2) or Variant 3.

---

## 0. Environment

- Host: Android device running VPhoneOS 4.13.2, arm64 (e.g. `192.168.1.7:34353`).
- Guest: the VPhoneOS VM (Android 12 image, `raven` Pixel 6 Pro profile).
- Canonical test toolkit inside guest: `toybox`/`busybox`, `ping`, `toybox nc -u`, `curl`.
- Reference binaries: `libuserkernel64.so.bak_prefix` (pre-patch) vs patched.

## 1. Static acceptance (must pass before flashing)

```bash
# 1.1 patched binary is same size and only 6 instructions differ
SRC=lib/arm64-v8a/libuserkernel64.so
cmp -l "$SRC.bak_prefix" "$SRC" | wc -l          # EXPECT 24
# 1.2 hashes
sha256sum "$SRC.bak_prefix" "$SRC"               # different, as expected
# 1.3 re-verify the six patched words
python3 - "$SRC" <<'EOF'
import sys
d=open(sys.argv[1],'rb').read()
want={0x30cc38:'e00314aa',0x30f058:'e00314aa',0x310770:'e00314aa',
      0x30d3a8:'1f2003d5',0x30fbd8:'1f2003d5',0x310b8c:'1f2003d5'}
for o,w in want.items(): assert d[o:o+4].hex()==w,(hex(o),d[o:o+4].hex())
print('patched words OK')
EOF
# 1.4 signature
apksigner verify --print-certs VPhoneOS_4.13.2_fixnet_aligned.apk
#      EXPECT: v1/v2/v3 true; signer SHA-1 == arm64 pin 61ed377e…af81 (or updated pin)
```

## 2. Core functional tests (inside guest)

### 2.0a Three-layer acceptance structure (static vs. measured vs. UNVERIFIED)

All regression criteria are separated into three layers so unexecuted or unverified claims are not treated as established results:

- **Layer A — Static expectations (proven from disassembly only; not runtime validation):**
  - Template A (`0x30cc38`, `0x30f058`, `0x310770`): pre-patch `add x0, x20, x8` computes `N - (r mod N)` in `[1, N]`; proposed `mov x0, x20` preserves `x20 = N`.
  - Template B (`0x30d3a8`, `0x30fbd8`, `0x310b8c`): pre-patch `add x8, x8, x9` stores `L' = L - (r2 mod L)` in `[1, L]` to the stack length slot (`[sp,#0x18]`, `[x29,#-0x40]`, `[x29,#-0x20]`); `recv`/`recvfrom` `internal_method_return` (`0x30d450`, `0x310cb4`) equals `L'` on non-error paths, whereas `recvmsg` (`0x30f55c..0x30fed8`) reloads `(uint32_t)L'` at `0x30fe0c`, accumulates `copied_bytes` in `0x30fe0c..0x30fe94` (capped at `min(total_iov_cap, (uint32_t)L')`), and returns `copied_bytes`, `0`, or `-errno` at `0x30fcc8: ret` depending on the exit path (`FIX_PROPOSAL.md` §2.5.2). Proposed `nop` preserves `L` in the slot and copy-out.
  - Zero-length guards (`0x30d31c`, `0x30fb48`, `0x310b00`): `cmp x8,#1; b.lt <skip>` and `cmp x8,<capacity>; b.hi <skip>` (direct branches checked in `0x300000..0x320000`; indirect `br` destinations not enumerated; PRNG non-interference inferred).
- **Layer B — Runtime measurements (mandatory per run; no outcomes predetermined before execution):**
  - Same-session gate state (`§2.0`).
  - Host syscall result (via `strace` on host process or log-only build).
  - Guest-visible return value.
  - Guest buffer contents (bytes written beyond returned length; sentinel checks).
  - Per-iovec contents (independent sentinel verification for multi-iovec `recvmsg`, `readv`, `recvmmsg`).
  - `MSG_TRUNC` and `MSG_CTRUNC` flags (where applicable).
  - Outbound peer-side payload length, sequence number, and checksum (`§2.1`, `§2.4b`).
- **Layer C — UNVERIFIED behavior (hypotheses to test; pending runtime verification):**
  - Guest-visible return propagation for `recv`, `recvmsg`, and `recvfrom` across runtime-resolved syscall dispatch (`FIX_PROPOSAL.md` §2.5.4) — **pending runtime verification**; do not pre-assert whether a test passes or fails.
  - `read`, `readv(1)`, `readv(>=2)`, and `recvmmsg` call paths and buffer/copy-out behavior (`§2.2c` `R0`–`R5`) — **pending runtime verification**.
  - Zero-length runtime behavior (`§2.2b` `Z1`–`Z7`) — **not executed**; **pending runtime verification**.
  - Runtime gate activation and shortening frequencies — **pending runtime verification**.

### 2.0 Gate-state recording (mandatory, same runtime session)

For every test run, record the gate state **in the same process/runtime session** as the traffic, using the log-only build (`REPORT_RUNTIME_VALIDATION.md` §8) or a root memory read: `ctx+0x18ab`, `ctx+0x18bc`, `ctx+0x1309`, `global+0x1b`, `ctx+0x18c6`, with a timestamp before and after the traffic and the PID. A run without a same-session gate record is **INVALID**: a clean pre-patch run proves nothing if the gate was inactive, and a clean post-patch run proves nothing about the patch. Engine log lines such as `OnBootProgress: progress=100` are NOT accepted as a substitute (equivalence with `ctx+0x18bc` is UNVERIFIED). A session whose gate changes mid-run must be split and reported per state.

### 2.1 UDP `sendto` returns full length (primary regression)
Compile/run a tiny UDP sender that reports the `sendto` return value:
```c
// udp_probe.c — compile with NDK or use a prebuilt toybox nc if available
int n = sendto(fd, buf, len, 0, &sa, sizeof sa);
printf("sendto len=%zu ret=%d\n", len, n);
```
Steps:
1. Send 32, 128, 512, 1400-byte datagrams to a reachable UDP echo/`nc -u -l` peer on the host LAN.
2. **Three different quantities must be recorded separately; none may be inferred from another:** (i) `guest_visible_return` (`ret` printed by the probe); (ii) `host_result` (what the host `sendto`/`send` returned; obtainable from `strace` on the host process or a log-only build, same session); (iii) `peer_payload` (actual peer-side payload length, sequence number, and checksum). Because UDP datagrams are atomic, a host `sendto` result cannot represent a successful partial datagram. Pre-patch Template A can rewrite (i) to `N - (r mod N)` **after** the host syscall already sent all `N` bytes (`host_result == N`), so the peer can still receive the complete, correct payload. A short return is NOT evidence of wire-level truncation, and a complete peer payload is NOT evidence that the return was full. Classify **every** datagram using all three measurements:
   - **(a) clean:** `ret == host_result == peer_payload == len` (checksum matches);
   - **(b) post-syscall guest return shortening:** `0 < ret < len` AND `host_result == len` AND `peer_payload == len` (checksum matches) — **consistent with Template A's post-syscall return rewrite; NOT proof of exclusivity** (other return-rewriting paths remain **UNVERIFIED**);
   - **(c) wire/payload anomaly:** `peer_payload < len` or checksum mismatch (NOT explained by Template A; investigate separately);
   - **(d) host-side anomaly:** `host_result != len` (e.g. `0 < host_result < len` on UDP or host errno, which cannot represent a successful partial UDP datagram — investigate host/emulation syscall path separately);
   - **(e) duplicate or missing sequence numbers** at the peer (e.g. caller retry artefact after a short return).
   Do not trust the guest-side return alone. On the peer (host LAN), capture each datagram (e.g. `tcpdump -w` or a receiver logging per datagram) and verify the **actual peer-side payload length and checksum** (e.g. CRC32/SHA-256 of the payload) against what the sender built; embed a sequence number in each payload to detect missing or duplicate datagrams.
2a. **Post-patch acceptance (if executed after authorization):** class (a) on every attempt (`ret == host_result == peer_payload == len`, checksum matches, no duplicates/missing sequence numbers, over ≥200 datagrams) with same-session gate record (§2.0). Note: `len == 1` can never show Template A shortening; use `len >= 32`.
2b. Add `sendmmsg` batches and TCP `send` stream-integrity checks using **sequence-numbered TCP payloads**: the sender writes a stream of fixed-size records each carrying a monotonically increasing sequence number (plus a per-record checksum); the peer verifies the sequence is gapless, with no repeated or missing records or bytes, and that the total byte count and stream checksum match the sender's. A gap indicates missing bytes; a repeat indicates duplicated bytes after a retry on a short return.
3. **Pre-patch observation / classification (pending runtime verification):** record observed counts across classes (a)–(e) together with the same-session gate state. Hypothesis to test (not pre-asserted): if the gate is active, class (b) rows (`0 < ret < len` with `host_result == len` and `peer_payload == len`) may occur. Any class (c) or (d) row is a separate defect, not Template A.

Because UDP datagrams are atomic, a host `sendto` result cannot represent a successful partial datagram; classifying by all three measurements distinguishes post-syscall return rewrites (`0 < ret < len` with `host_result == len` and `peer_payload == len`, consistent with Template A but not proof of exclusivity) from wire or host-side defects. Other return-rewriting paths remain **UNVERIFIED**.

### 2.2 Template B (inbound receive reduction) — **[CORRECTED]**
Test the *receive* side, per function (`recv`, `recvfrom`, `recvmsg`, and the statically UNVERIFIED paths `read`, `readv(1)`, `readv(>=2)`, `recvmmsg`). Do not equate a shortened guest-visible return with shortened buffer contents on `recv`/`recvfrom` (the buffer may still hold full `L`); keep `recvmsg`'s proven bounce-buffer copy-out cap separate from `read`/`readv`/`recvmmsg`. For `recvmsg`/`readv`/`recvmmsg` with several iovecs, verify **each iovec independently**: pre-fill every iovec with a distinct sentinel, then check per iovec (a) bytes written == expected share of the returned length, (b) content matches the sent pattern at the right offset, (c) untouched tail still holds the sentinel, and (d) the sum of per-iovec bytes equals the return value. Use `L >= 2` (and several values, e.g. 2, 32, 1400); `L = 1` can never exhibit the symptom and does not count as a pass. Record the gate state per §2.0.
Procedure: send a known-pattern datagram of `L` bytes from a peer and record separately (Layer B): (a) host syscall result, (b) guest-visible return value, (c) guest buffer bytes beyond the returned length, (d) `msg_flags` incl. `MSG_TRUNC`/`MSG_CTRUNC`, and (e) per-iovec contents.
- **Hypothesis to test (Layer C, pending runtime verification — do not pre-assert outcome):** whether an active gate produces guest-visible `return < L` on `recv`/`recvfrom`/`recvmsg`, whether `recvmsg` iovecs are filled only to `L'` (statically expected at `0x30fe0c..0x30fe94`), and whether `recv`/`recvfrom` buffers still hold full `L`. `read`, `readv(1)`, `readv(>=2)`, and `recvmmsg` are UNVERIFIED statically and must be measured via §2.2c rather than assuming `recv`/`recvmsg` behavior.
- **Post-patch acceptance (if executed after authorization):** `guest return == L`, `host result == L`, full buffer and full per-iovec pattern match, `MSG_TRUNC`/`MSG_CTRUNC` unchanged. Do not expect "~50 % short sends"; gate entry (~50 %) and shortening (`r mod L != 0`) are separate, Park–Miller formulas assume a uniformly distributed state over the cycle, and runtime frequency is unmeasured. Report observed counts only.

### 2.2b Zero-length receive tests (revision 3; not executed)

Static result: all three Template B sites are guarded by `cmp x8,#1; b.lt` (`FIX_PROPOSAL.md` §2.6; direct branches checked statically, indirect `br` destinations not enumerated, PRNG non-interference inferred). Static control-flow evidence is not runtime validation; these tests (`Z1`–`Z7`) are **not executed** and are required to validate runtime behaviour. Record the gate state per §2.0 and run the same cases pre-patch and post-patch; results must be identical.

| # | Case | Expected (both builds) |
|---|---|---|
| Z1 | Peer sends a zero-length UDP datagram; guest `recvfrom` with a >=32-byte buffer | return `0`, no crash, peer address filled, next datagram still received |
| Z2 | Same with `recv` (connected UDP socket) | return `0` |
| Z3 | Same with `recvmsg` (one iovec, 32 bytes) | return `0`, `msg_flags` unchanged, iovec untouched (sentinel intact) |
| Z4 | `recvmsg` with `iov_len == 0` and `msg_iovlen == 1`, then with `msg_iovlen == 0`, against a pending 32-byte datagram | return `0` (datagram truncated away, as on Linux, `MSG_TRUNC` set); no crash |
| Z5 | `recv`/`recvfrom` with `len == 0` on a UDP socket with a pending datagram and on a TCP socket | return `0`, no crash; the pending datagram handling (consumed vs. kept) is recorded, not asserted |
| Z6 | TCP stream EOF: peer `shutdown(SHUT_WR)` after N bytes; guest reads until `0` with `recv`, `recvfrom`, `recvmsg` | all N bytes (sequence-checked) then a clean `0` on every call, repeated calls keep returning `0` |
| Z7 | Loop of >=1000 mixed zero-length and 1-byte and 32-byte datagrams, sequence-numbered | no missing/duplicate datagram, no return value outside `[0, len]`, no negative values other than documented errno |

Any negative length, hang, or crash in Z1-Z7 on either build is a finding (it would contradict the static guard analysis).

### 2.2c `read` / `readv` / `recvmmsg` tests (paths UNVERIFIED statically)

Because the `read` (socket path), `readv(1)`, `readv(>=2)`, and `recvmmsg` call paths could not be traced (`FIX_PROPOSAL.md` §2.7; `read` does not inherit the proven `recv` behaviour), these tests are what establish their behaviour; none of their results are assumed.

- R0 `read` on a connected UDP/TCP socket: sentinel-fill buffer, send an L-byte pattern (`L>=32`); record return, bytes written beyond the return, and whether the buffer holds full `L` bytes.
- R1 `readv(1)` on a socket with ONE iovec: sentinel-fill the buffer, send an L-byte pattern (L>=32); record return, bytes written beyond the return, and whether the buffer holds the full L bytes.
- R2 `readv(>=2)` with 2 and 4 iovecs of uneven sizes (e.g. 7, 9, 16): check each iovec independently (written bytes, offset content, untouched tail); compare the sum with the return.
- R3 `recvmsg` with 1, 2 and 4 iovecs: same per-iovec checks (the copy-out cap at the reloaded length is PROVEN statically for recvmsg only).
- R4 `recvmmsg` with `vlen` 1, 2 and 4, each message with its own iovec set: check per message `msg_len` against the bytes actually present in that message's iovecs, per iovec content, and that messages are not skipped or merged; use sequence-numbered datagrams and `MSG_WAITFORONE`/non-blocking variants.
- R5 For every R0-R4 row record the gate state in the same session; if the gate is inactive the row proves nothing and is marked INCONCLUSIVE.

### 2.3 Guest DNS still works
```bash
# inside guest
getprop | grep -E 'net.(dns|eth.*dns)'      # expect dns1=114.114.114.114, dns2=8.8.8.8 (or 192.168.1.1)
nslookup example.com
ping -c 3 example.com                        # ICMP (also uses raw/UDP path)
```
PASS: resolution + echo succeed reliably.

### 2.4 TCP path unaffected
```bash
curl -sS -o /dev/null -w '%{http_code} %{size_download}\n' https://example.com
curl -sS -o /dev/null https://speed.cloudflare.com/__down?bytes=10000000
```
PASS: 200 and full byte count; throughput within ±10 % of pre-patch.

### 2.5 UDP throughput / large datagrams
- Send/receive a 5 MB UDP stream (loop of 1400-byte datagrams) and verify the receiver sees all
  datagrams and byte counts (allow normal loss < 0.1 % on Wi-Fi).
- PASS: no systematic truncation; loss comparable to pre-patch.

## 3. Platform regression (build must not break other PRNG users)

Because Variant 1 leaves `0x25caa8` intact, these should be unchanged; still verify:
- Boot to completion: `titan_*.log` shows `OnBootProgress: progress=100` and
  `direct inject input event enabled!`.
- Mount / block-device enumeration works (the same `ctx+0x18ab` flag is read by mount/block code):
  guest `mount`, `df`.
- Telephony/modem events: `_amodem_switch_technology`, `HwGsm` events present (as in `titan_now.log`).
- No new crashes/ANRs in `titan_latest.log` (`E|` lines) or `dumpsys activity` crash entries.

## 4. Licence / VIP regression

```
# expected, as in the recorded session:
I|Titan.UserInfo|onUserLogin: uid=..., isVip=true
```
- If Variant 3 (config/entitlement) is chosen: verify a genuine VIP account is not degraded and a
  non-entitled account behaves as the vendor intends.
- If Variant 1: verify VIP state is unchanged and the app does not enter a different degraded mode.

## 5. Signature / install regression

- `apksigner verify` passes v1/v2/v3.
- Fresh install over the old package (or uninstall/reinstall) succeeds.
- On a 32-bit-only device, note the pre-existing v7a pin mismatch (`44a81c45…` vs re-signed key) — this
  is a separate known issue (`REPORT_SIGNATURE_INTEGRITY.md` §4) and is **out of scope** for this fix.

## 6. Negative controls (must remain broken / must not be masked)

- Do **not** "fix" the symptom by pointing the guest DNS at a dead resolver; the test must exercise the
  `sendto` return value directly (2.1/2.2).
- Confirm the patched build still *contains* the gate strings/instructions elsewhere (e.g. `0x25caa8`
  still present, `.text` size unchanged) so the test is not passing because the whole feature was
  deleted.

## 7. Acceptance matrix (Layer A static / Layer B measured / Layer C pending runtime verification)

| # | Test | Layer | Pre-patch baseline | Post-patch criterion (if authorized) | Blocker |
|---|---|---|---|---|---|
| 2.0 | Same-session gate state recorded | B | required (measure) | required (measure) | yes |
| 2.1 | UDP `sendto`: paired guest return, host syscall, peer length/checksum/seq (200+ pkts) | B / C | measure & classify (a)-(e); **pending runtime verification** | class (a) on all pkts (`ret == host_result == peer_payload == len`) | yes |
| 2.2 | Inbound receive per function (`recv`, `recvfrom`, `recvmsg`), buffers + `msg_flags` (`L>=2`) | A / B / C | measure Layer B; guest return propagation **UNVERIFIED (pending runtime verification)** | `guest == host == L`, full buffer/iovecs, flags unchanged | yes |
| 2.4b | Sequence-numbered TCP stream (no gap/dup) | B / C | measure & verify sequence; **pending runtime verification** | gapless, no duplicate/missing bytes | yes |
| 2.2b | Zero-length receive `Z1`–`Z7` (**not executed**) | A / C | static guard checked only; runtime **pending runtime verification** | identical to pre-patch (`0`, no crash/hang) | yes |
| 2.2c | `read`, `readv(1)`, `readv(>=2)`, `recvmmsg` `R0`–`R5` (**not executed**) | B / C | **UNVERIFIED — pending runtime verification** | full length, each iovec verified independently | yes |
| 2.3 | DNS resolves | B / C | measure; **pending runtime verification** | stable resolution + ping | yes |
| 2.4 | TCP HTTPS/throughput | B | measure; **pending runtime verification** | HTTP 200, full bytes, ±10 % baseline | yes |
| 2.5 | Large UDP stream (5 MB) | B / C | measure peer counts; **pending runtime verification** | full byte/datagram receipt (normal Wi-Fi loss < 0.1 %) | yes |
| 3 | Boot=100, mount, modem, no ANR | B | measure baseline | unchanged, no new crashes/ANRs | yes |
| 4 | VIP state unchanged | B | measure baseline | unchanged | yes |
| 5 | Signature/install | A / B | `apksigner` passes | `apksigner` + install pass | yes |

## 8. Evidence to attach to the changelog

- `sendto len/ret` capture for 200+ datagrams (before/after).
- `titan_*.log` snippet showing `progress=100`.
- `apksigner verify` output.
- `cmp -l` output (24 bytes).
- Optional: `UK_GATE` line from the log-only validation build
  (`REPORT_RUNTIME_VALIDATION.md` §8) showing the gate values.
