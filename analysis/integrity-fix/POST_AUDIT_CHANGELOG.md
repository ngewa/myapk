# POST_AUDIT_CHANGELOG (DRAFT — DOCUMENTATION REVIEW — NOT APPLIED)

Line numbers refer to the unmodified `a4802d10` files. Historical content is kept; superseded text is marked in the drafts. No binary was modified; the six-site patch is not applied.

## File inventory (vs baseline `a4802d10`)

### Modified baseline files (6)

| File | State vs `a4802d10` |
|---|---|
| `analysis/integrity-fix/ROOT_CAUSE.md` | modified |
| `analysis/integrity-fix/FIX_PROPOSAL.md` | modified |
| `analysis/integrity-fix/REGRESSION_TESTS.md` | modified |
| `analysis/integrity-fix/REPORT_BINARY_FORENSICS.md` | modified |
| `analysis/integrity-fix/REPORT_RUNTIME_VALIDATION.md` | modified |
| `analysis/integrity-fix/INDEX.md` | modified |

### Restored / unchanged tracked files (2)

| File | State vs `a4802d10` |
|---|---|
| `analysis/integrity-fix/PATCH_CHANGELOG.md` | **unchanged** (restored byte-identical from `a4802d10`) |
| `analysis/integrity-fix/REPORT_SIGNATURE_INTEGRITY.md` | **unchanged** (restored byte-identical from `a4802d10`) |

### New post-audit files added (2)

| File | Origin |
|---|---|
| `analysis/integrity-fix/POST_AUDIT_REVIEW.md` | new (created in post-audit revision) |
| `analysis/integrity-fix/POST_AUDIT_CHANGELOG.md` | new (created in post-audit revision) |

### Untracked reference file (1)

| File | Origin |
|---|---|
| `analysis/INDEPENDENT_AUDIT.md` | pre-existing untracked file, not edited or committed here |

## Changes

| # | Document (line) | Before | After |
|---|---|---|---|
| 1 | ROOT_CAUSE.md:40-42 | Template B reduces pending length "which also yields a short send" | Template B is inbound; host syscall holds full L; return and recvmsg copy-out are reduced (readv/recvmmsg claims withdrawn as UNVERIFIED in revision 3, see rows 25-27) |
| 2 | ROOT_CAUSE.md:30 | `x0 = N - prng%N` presented as truncating a send | host result stays N; only the guest-visible return changes; not 100 % (N=1 never) |
| 3 | ROOT_CAUSE.md:110 | "send-path degradation" | return-value degradation, AF_INET/AF_INET6 only, activation unproven |
| 4 | ROOT_CAUSE.md:29,37 | Template A "the only code" / "can only originate here" | "only code identified so far"; exclusivity UNVERIFIED (no exhaustive enumeration) |
| 5 | ROOT_CAUSE.md:70-72 | "`ctx+0x18bc >= 100` satisfied" from engine `progress=100` | UNVERIFIED; engine progress ≠ proven `ctx+0x18bc`; log does not show gate active |
| 6 | ROOT_CAUSE.md:52-54 | gate chain listed | PRIMARY explicitly requires all three conditions |
| 7 | ROOT_CAUSE.md:117-119 | "Why now: progress 100 observed, gate is live" | "Why now: UNVERIFIED" |
| 8 | ROOT_CAUSE.md (new §3.1) | ~50 % stated for Template B | gate-entry vs shortening probability separated; independence of consecutive LCG outputs UNVERIFIED and not assumed; `L=1` can never be shortened |
| 9 | REPORT_BINARY_FORENSICS.md:127 | Template B "length reduction" (send) | receive-side; classification A-E in POST_AUDIT_REVIEW §4 |
| 10 | REPORT_BINARY_FORENSICS.md:169-170 | "with ~50 % probability ... reduced" / "independent impairment layer" | gate-entry ~50 %, shortening needs `r2 % L != 0`, `L=1` never; no combined probability claimed |
| 11 | REPORT_BINARY_FORENSICS.md:249-250 | ARM32 libs: 0 hits | invalid method; equivalent code in `libuserkernel32.so` and `libuserkernel.so` |
| 12 | REPORT_BINARY_FORENSICS.md:209 | truncation "not restricted to UDP" | confirmed, and further bounded to AF_INET/AF_INET6 (AF_UNIX/NETLINK use other factories) |
| 13 | REPORT_RUNTIME_VALIDATION.md:24,43-44 | "gate #2 satisfied"; "same `ctx+0x18bc` value" | heading and text: not verified; engine event only; one of three primary conditions |
| 14 | FIX_PROPOSAL.md:42,59-60 | Template B fix described as send-length fix | inbound receive fix; NOP safety re-proved |
| 15 | FIX_PROPOSAL.md:61,80-94 | single generic liveness note; comment "x8 then used for the send length" | note replaced; incorrect comment withdrawn |
| 16 | FIX_PROPOSAL.md (new §2.5) | none | per-site (0x30d3a8, 0x30fbd8, 0x310b8c) instruction windows, register liveness, flags; `0x30fe0c` kept as recvmsg copy-out reload; site-3 and slot-reader gaps marked UNVERIFIED |
| 17 | FIX_PROPOSAL.md:101,103 | send semantics restored | outbound return and inbound return/copy-out restored; 32-bit libs not covered; ARM32 explicitly excluded (§2.5.4) |
| 18 | REGRESSION_TESTS.md:49-55, 118 | "~50 % short sends" for Template B | per-function receive tests; len=1 cannot show symptom |
| 19 | REGRESSION_TESTS.md (new §2.0) | gate state mentioned | gate-state recording in the same runtime session required; run invalid without it |
| 20 | REGRESSION_TESTS.md §2.1 | guest-side return only | peer-side payload length + checksum + sequence number |
| 21 | REGRESSION_TESTS.md §2.2 | per-function receive | each iovec verified independently |
| 22 | REGRESSION_TESTS.md §2.1 item 2b, §7 | TCP duplicate-byte check, loosely worded | sequence-numbered TCP records detect duplicate/missing bytes; acceptance rows 2.0, 2.4b added |
| 23 | INDEX.md:1,25-29 | send-path investigation; "only possible source"; "progress 100 observed" | revision banner; Template A "identified source" (exclusivity UNVERIFIED); Template B receive-side with probability split; progress equivalence UNVERIFIED |
| 24 | FIX_PROPOSAL.md (new §2.6) | `L >= 1` not examined | per-site zero-length guards (`cmp x8,#1; b.lt`) with exact disassembly; SDIV-by-zero behaviour documented as unreachable background; Template A `0x30cc38` entry proven, other two UNVERIFIED |
| 25 | FIX_PROPOSAL.md (new §2.7) | readv/recvmmsg assumed | traced socket class slots and recvmsg bounce/copy-out; readv and recvmmsg marked UNVERIFIED (syscall slots are self-referencing trampolines) |
| 26 | ROOT_CAUSE.md §3.1, §3 item 2 | `readv(>=2)` copy-out claim; no zero-length analysis; Template A formula unqualified | claim restricted to recvmsg; zero-length bullet; uniform-state assumption stated, no measured frequency, no independent-samples implication |
| 27 | POST_AUDIT_REVIEW.md §3, §4 table, §4.1, §5 table | `readv(1)`/`readv(>=2)`/`recvmmsg` rows asserted | formula qualified; rows set to UNVERIFIED; §4.1 evidence summary |
| 28 | REGRESSION_TESTS.md §2.1, §2.2, new §2.2b, §2.2c, §7 | outbound short return treated as the symptom | guest return vs host syscall result vs peer payload separated (classes a-d); zero-length tests Z1-Z7; readv/recvmmsg tests R1-R5; matrix rows |
| 29 | REPORT_BINARY_FORENSICS.md:124,169-170,274; REPORT_RUNTIME_VALIDATION.md §9; REGRESSION_TESTS.md §2.2; INDEX.md; POST_AUDIT_REVIEW.md §4-5 | unqualified uniform/live/progress=100/readv(>=2)/recvfrom-guest-buffer summaries | reconciled across all 8 docs: uniform-state assumption, static presence vs runtime activation, `read`/`readv`/`recvmmsg` UNVERIFIED, `recvfrom` caller-supplied buffer |
| 30 | POST_AUDIT_REVIEW.md:3, §4-5; FIX_PROPOSAL.md:5-8, §2.6-2.7, §6; ROOT_CAUSE.md §3, §3.1; REGRESSION_TESTS.md §2.2, §2.2b, §2.2c, §7; INDEX.md | "No binary, APK, or tracked file was changed"; `recv / read` shared row; "activation is pending one runtime assertion"; compressed guard wording | consistency pass: exact file/commit status in POST_AUDIT_REVIEW.md; `recv` and `read` separated (`read`/`readv(1)`/`readv(>=2)`/`recvmmsg` all UNVERIFIED); same-session gate + guest/host requirement in FIX_PROPOSAL.md; explicit zero-length evidence boundaries (direct branch scan, unenumerated `br`, PRNG inference, `Z1`–`Z7` not executed, static != runtime); `recv`/`recvfrom` buffer vs return separated from `recvmsg` bounce copy-out |
| 31 | FIX_PROPOSAL.md §2.2, §2.3, §2.5.1-2.5.4, §6; POST_AUDIT_REVIEW.md §1, §4-5, §9; ROOT_CAUSE.md §3, §7-8; REGRESSION_TESTS.md §2.0a, §2.1-2.2, §7; REPORT_BINARY_FORENSICS.md §3.2; REPORT_RUNTIME_VALIDATION.md §9; INDEX.md | Template B guest-visible return stated as `L'`; `0x310c48` vs `[sp,#0x1c]` unresolved; §6 used "either"/"or"; acceptance matrix assumed pre-patch `partial random`/`return < L`/`truncated` | surgical revision: traced method tails (`0x30d450`, `0x30fcc8`, `0x310cb4`) and `[sp,#0x1c]` (`addrlen`); marked Template B guest-visible return **UNVERIFIED** across runtime-resolved dispatch in new evidence matrix; unified 7 mandatory authorization criteria (`HOLD — NOT AUTHORIZED`, no `either`/`or`); separated acceptance criteria into Static / Measured / UNVERIFIED layers |
| 32 | FIX_PROPOSAL.md §2.2, §2.3, §2.5.2, §2.5.4, §2.7; POST_AUDIT_REVIEW.md §4-5; ROOT_CAUSE.md §3; REGRESSION_TESTS.md §2.0a; INDEX.md; POST_AUDIT_CHANGELOG.md | `0x30fe0c..0x30fe94` copy-out order vs `0x30fcc8` unexplained; `recvmsg` internal return described as `L'`; inventory combined tracked & untracked; INDEX line 46 called `analysis/` untracked | proved `0x30f55c..0x30fed8` has mid-function epilogue `0x30fc50..0x30fcc8: ret`; traced all `x0`/`x20` exits: `internal_method_return` is exit-path dependent (`copied_bytes`, `0`, or `-errno`, NOT always `L'`); separated `L'`, `copied_bytes`, `internal_method_return`, `guest_visible_return`; split tracked vs untracked inventory |
| 33 | REGRESSION_TESTS.md §2.1; ROOT_CAUSE.md §2; REPORT_BINARY_FORENSICS.md §3.1; INDEX.md | "any `0 < ret < len` is the shim" / "signature of this shim" / "UDP atomicity is the decisive test" | qualified UDP atomicity: `0 < ret < len` with `host_result == len` and `peer_payload == len` is consistent with Template A, not proof of exclusivity; other return-rewriting paths remain UNVERIFIED; classified using all three measurements (classes a–e) |

## Refinements to INDEPENDENT_AUDIT.md (not edited here)

1. AF_UNIX/IPC is not routed through `.bss:0x780ed0`.
2. `sendmmsg` is `0x3dbe98` (helper `0x3dbd44`), not `0x449cbc/0x449d04` (thin wrapper).
3. `libuserkernel32emu.so` is 7,550,928 B, SHA-256 `b6b73470…`; the quoted size/hash is stale.
4. "100 % probability" is not exact (see review §3).
5. `libuserkernel32.so` is under `lib/arm64-v8a/`.

## Not changed

`REPORT_SIGNATURE_INTEGRITY.md` and `PATCH_CHANGELOG.md` are byte-identical to `a4802d10` (an earlier draft deleted them; restored).
