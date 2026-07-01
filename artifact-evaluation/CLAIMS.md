# Artifact Claims Verification Guide


> **Paper**: *Protocol Prying: Systematic Vulnerability Research in the Apple AirDrop and Android Quick Share Proximity Transfer Protocols*  
> **Venue**: WOOT'26 (20th USENIX WOOT Conference on Offensive Technologies)  
> **Authors**: Arash Ale Ebrahim, Nils Ole Tippenhauer

---

This document maps each claim in the paper to the artifact that supports it and explains how to verify each claim.

---

## Claim 1 — AirDrop's TLS listener accepts unauthenticated connections from any proximity device (§2.3)

**Artifact**: `airfuzz/targets/macos_local.py`, `protocol-docs/AIRDROP_PROTOCOL.md`

**Verification**:
```bash
# Confirm port 8770 accepts a raw TLS connection from any client:
python3 -c "
import ssl, socket
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
s = socket.create_connection(('fe80::TARGET%awdl0', 8770))
tls = ctx.wrap_socket(s)
print('TLS handshake succeeded — no client cert required:', tls.cipher())
tls.close()
"
```
Expected: TLS handshake completes without any client certificate, confirming the claim.

---

## Claim 2 — V1: Swift `fatalError` in AirDrop's unhandled-path handler is remotely triggerable (§4.1)

**Artifact**: `vulnerabilities/V1-airdrop-fatal-assertion/poc_sharingd_unhandled_path.py`  
**Evidence**: `vulnerabilities/V1-airdrop-fatal-assertion/crash-logs/` (5 crash logs)

**Verification**:
```bash
cd vulnerabilities/V1-airdrop-fatal-assertion
python3 poc_sharingd_unhandled_path.py --target fe80::TARGET_ADDR%awdl0
```
Expected: `sharingd` crashes with SIGTRAP (`EXC_BAD_INSTRUCTION`). PID changes on restart. Crash log appears in `~/Library/Logs/DiagnosticReports/sharingd-*.ips`.

**Pre-captured evidence**: The 5 `.ips` files in `crash-logs/` show `Exception Type: EXC_BAD_INSTRUCTION (SIGTRAP)` with `fatalError` in the thread backtrace.

---

## Claim 3 — V2: Foundation's `XMLPlistScanner.scanDict()` has unbounded recursion, triggerable remotely via sharingd (§4.2)

**Artifact**: `vulnerabilities/V2-airdrop-xml-plist-recursion/reproduce_crash_002.py`  
**Evidence**: `vulnerabilities/V2-airdrop-xml-plist-recursion/crash-logs/` (8 crash logs)

**Verification (network attack)**:
```bash
cd vulnerabilities/V2-airdrop-xml-plist-recursion
python3 reproduce_crash_002.py --target fe80::TARGET_ADDR%awdl0 --depth 200 --mode single
```
Expected: `sharingd` crashes with SIGBUS (`EXC_BAD_ACCESS`). Stack trace shows `XMLPlistScanner.scanDict` recursion consuming the 512 KB thread stack.

**Verification (Foundation isolation, no network)**:
```bash
swiftc swift-standalone/foundation_crash_decoder.swift -o foundation_crash
./foundation_crash
```
Expected: crashes with SIGBUS at depth 200 via `PropertyListDecoder`. This proves the bug is in Foundation, not in `sharingd`-specific code.

**Persistent DoS verification**:
```bash
python3 impact_assessment.py --target fe80::TARGET_ADDR%awdl0 --count 4
```
Expected: 4 consecutive crashes; `consecutiveCrashCount` field in crash logs increments 0→1→2→3; launchd imposes a ~60s `throttleTimeout` after the 3rd crash.

**Pre-captured evidence**: `crash-logs/sharingd-2026-03-05-07*.ips` — four consecutive crash logs from a live macOS 26.3 ARM64e target, with `consecutiveCrashCount` 0–3. `sharingd-crash002-macos15.7.4-remote-awdl.ips` is the corresponding x86_64 crash.

---

## Claim 4 — V2 affects both macOS 15.7.4 (Intel x86_64) and macOS 26.3 (ARM64e) (§4.2, Table 2)

**Evidence**:
- `crash-logs/sharingd-crash002-macos15.7.4-remote-awdl.ips` — macOS 15.7.4, PID 553, Intel x86_64
- `crash-logs/sharingd-2026-03-05-071904.ips` — macOS 26.3, PID 51778, Apple Silicon ARM64e

Both logs show the identical `XMLPlistScanner.scanDict` recursion stack, confirming cross-version, cross-architecture impact.

---

## Claim 5 — V3: Conflicting HTTP headers cause a NULL dereference in `nw_http_transaction` (§4.3)

**Artifact**: `vulnerabilities/V3-airdrop-http-smuggling/reproduce_crash_004.py`  
**Evidence**: `vulnerabilities/V3-airdrop-http-smuggling/crash-logs/sharingd-crash-s4-bug001.ips`

**Verification**:
```bash
cd vulnerabilities/V3-airdrop-http-smuggling
python3 reproduce_crash_004.py --target fe80::TARGET_ADDR%awdl0
```
Expected: `sharingd` crashes with SIGSEGV (`EXC_BAD_ACCESS`, read of NULL) in `nw_http_transaction` / `_http_parser_execute`.

---

## Claim 6 — AirFuzz achieves coverage-guided fuzzing of the AirDrop 7-layer protocol stack (§3)

**Artifact**: `airfuzz/`

**Verification**:
```bash
cd airfuzz
# Run for 5 minutes on local target:
python3 -m airfuzz --local --duration 300 --output /tmp/airfuzz_demo

# After the run, inspect discovered paths:
ls /tmp/airfuzz_demo/corpus/ | wc -l   # should grow from ~10 seeds to 40+
```

The `mutators/` directory contains protocol-aware mutators for each AirDrop layer:
- `bplist_mutator.py` — binary plist type confusion
- `cpio_mutator.py` — archive path manipulation
- `dvzip_mutator.py` — DVZip chunk fuzzing
- `http_mutator.py` — HTTP header smuggling
- `plist_mutator.py` — XML plist nesting depth control

---

## Claim 7 — Frida-based auto-accept daemon enables unattended fuzzing (§3.1)

**Artifact**: `frida-scripts/frida_auto_accept_daemon.py`, `frida-scripts/frida_auto_accept.js`

**Verification**:
```bash
# On the target Mac (requires SIP disabled or frida-server running):
python3 frida-scripts/frida_auto_accept_daemon.py
# Then trigger an AirDrop send from the attacker — it is accepted automatically
```

---

## Claim 8 — V4: Quick Share processes certain OfflineFrame types before authentication (§5.1)

**Artifact**: `vulnerabilities/V4-quickshare-auth-bypass/README.md`

This vulnerability is in Samsung's Quick Share (closed-source Android/Windows binary). Live reproduction requires a Samsung device running Quick Share. The README documents the dispatch path, the specific frame types that bypass auth, and our test methodology.

---

## Claim 9 — V5: Quick Share posts post-handshake frames without SecureMessage encryption wrapper (§5.2)

**Artifact**: `vulnerabilities/V5-quickshare-enc-bypass/README.md`

Same scope note as V4. README documents the missing encryption enforcement path.

---

## Claim 10 — V6: Google Quick Share for Windows has a use-after-free in endpoint lifecycle management (§5.3)

**Artifact**: `vulnerabilities/V6-quickshare-use-after-free/README.md`

Live reproduction requires a Windows machine running Google Quick Share. README documents the race condition, the concurrent disconnect/connect trigger, and Google's acknowledgement of the report.

---

## Seed Corpus

`corpus/seed-corpus/` contains 463 seed inputs collected across 21 fuzzing campaigns (v1–v21). Each seed is a serialized Python object (`*.pkl`) representing one complete AirDrop HTTP request with its bplist payload, produced by the `macos_local` target harness.

To inspect a seed:
```bash
python3 -c "
import pickle, pprint
with open('corpus/seed-corpus/id_000001.pkl','rb') as f:
    pprint.pprint(pickle.load(f))
"
```

---

## How to Obtain the AWDL Target Address

```bash
# On the target Mac:
ifconfig awdl0 | grep inet6 | awk '{print $2}'
# Output: fe80::xxxx:xxxx:xxxx:xxxx%awdl0
```

Pass this address (with the `%awdl0` interface scope) as `--target` to the PoC scripts.
